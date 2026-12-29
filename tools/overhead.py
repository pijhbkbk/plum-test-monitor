"""PTM-36. Offline orchestration and independent read-only measurement replay."""
import argparse
import csv
import hashlib
import json
import math
import os
from pathlib import Path
import resource
import shutil
import statistics as stat
import subprocess
import time
import zipfile

ORDER = [("fixture", "background", "panel", "export"),
         ("panel", "export", "fixture", "background"),
         ("export", "panel", "background", "fixture")]
ROLES = ("executor", "host", "ui", "target", "guardian", "sampler", "WindowServer")
MONITOR = ("executor", "host", "guardian", "sampler", "ui")
PERIOD = 500_000_000
FRAMES = 180


def require(condition, diagnostic):
    if not condition:
        raise ValueError(diagnostic)


def now():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, data):
    path.write_text(json.dumps(data, sort_keys=True, indent=2, ensure_ascii=False,
                               allow_nan=False) + "\n", encoding="utf-8")


def wait_file(path, timeout=15):
    limit = time.monotonic() + timeout
    while not path.is_file():
        if time.monotonic() >= limit:
            raise TimeoutError(path.name)
        time.sleep(0.04)
    return now()


def command(args, log, env):
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = now()
    subprocess.run(args, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                   env=env, check=True, timeout=20)
    end = now()
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    return {"start_ns": start, "end_ns": end,
            "user_us": round((after.ru_utime - usage.ru_utime) * 1e6),
            "system_us": round((after.ru_stime - usage.ru_stime) * 1e6)}


def measure(app, out, plan, *, order=ORDER):
    binary = app / "Contents" / "MacOS"
    images = {}
    for name in ("PlumTestMonitor", "ptm", "ptm-fixture", "ptm-sampler"):
        file = binary / name
        require(file.resolve(strict=True) == file and file.is_file(), f"invalid binding {name}")
        with file.open("rb") as fp:
            require(fp.read(8) == bytes.fromhex("cffaedfe0c000001"), f"not native ARM64: {name}")
        images[name] = sha(file)
    spec = json.loads(plan.read_bytes())
    require(spec["adapter"] == "fixture" and len(spec["steps"]) == 1 and
            spec["steps"][0]["image"] == "fixture" and spec["steps"][0]["args"] == ["load"],
            "load plan must bind one bundled load fixture")
    plan_hash = sha(plan)
    out.mkdir(parents=True, exist_ok=True)
    raw, private = out / "raw", out / "private"
    raw.mkdir()
    private.mkdir()
    write_json(raw / "inputs.json", {"images": images, "plan_sha256": plan_hash,
                                     "rounds": order, "period_ns": PERIOD})
    for block, modes in enumerate(order, 1):
        for mode in modes:
            key = f"{block}-{mode}"
            print("PTM-36", key, flush=True)
            for name, identity in images.items():
                require(sha(binary / name) == identity, "image changed")
            require(sha(plan) == plan_hash, "plan changed")
            sample = raw / key
            sample.mkdir()
            run = private / key
            load = sample / "load.csv"
            env = dict(PTM_LOAD_FILE=str(load), PATH="/nonexistent", HOME=str(private),
                       TMPDIR=str(private), LANG="en_US.UTF-8")
            cli = binary / "ptm"
            ctx = {"block": block, "mode": mode, "start_unix_ns": time.time_ns()}
            panel = None
            with (private / f"{key}.log").open("xb") as log:
                if mode == "fixture":
                    ctx["fixture"] = command([binary / "ptm-fixture", "load"], log, env)
                else:
                    try:
                        ctx["start"] = command([cli, "start", plan, run], log, env)
                        ctx["seen_ns"] = wait_file(load)
                        if mode == "panel":
                            panel = subprocess.Popen([binary / "PlumTestMonitor", "--panel", run],
                                                     stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=env)
                            ctx["ui_pid"] = panel.pid
                            ctx["panel_ns"] = wait_file(run / "panel-open.txt", 5)
                            ctx["panel_open"] = (run / "panel-open.txt").read_text().split()
                        if mode == "export":
                            # Separate CLI export costs. Do not mix Python validation into the load.
                            ctx["exports"] = []
                            for n in range(3):
                                time.sleep(0.55)
                                dest = private / f"{key}-{n}.zip"
                                ctx["exports"].append(command([cli, "export", run, dest, "all"], log, env))
                        ctx["done_ns"] = wait_file(run / "done")
                        if panel:
                            require(panel.poll() is None and not (run / "panel-close.txt").exists(),
                                    "premature panel exit or hide")
                    finally:
                        try:
                            if panel and panel.poll() is None:
                                panel.terminate()
                                ctx["panel_exit"] = panel.wait(timeout=6)
                                ctx["panel_close"] = (run / "panel-close.txt").read_text().split()
                        finally:
                            if (run / "ledger.sqlite").exists():
                                ctx["shutdown"] = command([cli, "shutdown", run], log, env)
                    require(not (run / "pids.txt").exists(), "service has not shut down")
                    ctx["run"] = (run / "run.id").read_text().strip()
                    ctx["queue_peak_bytes"] = int((run / "queue.txt").read_text())
                    ctx["attempts"] = json.loads((run / "status.json").read_bytes())["attempts"]
                    require(sha(run / "plan.json") == plan_hash, "frozen input mismatch")
                    shutil.copyfile(run / "samples.csv", sample / "samples.csv")
                    if mode == "export":
                        for n, export in enumerate(ctx["exports"]):
                            dest = private / f"{key}-{n}.zip"
                            with zipfile.ZipFile(dest) as z:
                                require(z.testzip() is None and "manifest.json" in z.namelist(),
                                        "export incomplete")
                            export["sha256"] = sha(dest)
                            export["bytes"] = dest.stat().st_size
                ctx["end_unix_ns"] = time.time_ns()
            write_json(sample / "context.json", ctx)


def dist(seq):
    ordered = sorted(seq)
    if not ordered:
        return None
    return {"n": len(ordered), "min": ordered[0], "max": ordered[-1],
            "mean": stat.fmean(ordered), "sd": stat.pstdev(ordered),
            **{f"p{q}": ordered[math.ceil(q*len(ordered)/100)-1] for q in (50, 95, 99)}}


def read_csv(file):
    with file.open(encoding="utf-8", newline="") as fp:
        rows = list(csv.DictReader(fp, strict=True))
    require(rows and not any(None in row or None in row.values() for row in rows), "short record")
    return rows


def parse_frames(file):
    frames = [{k: int(v) for k, v in row.items()} for row in read_csv(file)]
    require(len(frames) == FRAMES, "missing frame")
    pid = frames[0]["pid"]
    last = 0
    cpu = 0
    for i, row in enumerate(frames):
        require(row["frame"] == i and row["pid"] == pid and
                last <= row["start_ns"] <= row["work_end_ns"] < row["end_ns"] and
                cpu <= row["cpu_ns"], "fixture time or identity changed")
        last = row["end_ns"]
        cpu = row["cpu_ns"]
    require(frames[-1]["checksum"] == 1040211745, "load workload does not match")
    return frames


def values(rows, field):
    return [int(r[field]) for r in rows if r[field] != "NA"]


def role_stats(rows):
    def peak(name):
        return max(values(rows, name), default=None)
    diffs, valid = [], []
    for a, b in zip(rows, rows[1:]):
        if b["cpu_pct"] == "NA":
            continue
        require(all(a[key] == b[key] for key in ("pid", "birth_us", "start_ticks", "source"))
                and a["birth_us"] != "NA", "cross-instance delta")
        elapsed = int(b["proc_mono_ns"]) - int(a["proc_mono_ns"])
        awake = int(b["proc_awake_ns"]) - int(a["proc_awake_ns"])
        require(0 < elapsed < 2*PERIOD and abs(elapsed-awake) < 10_000_000 and
                elapsed == int(b["elapsed_ns"]), "gap bridged")
        delta = {k: int(b[k])-int(a[k]) for k in ("user_ns", "system_ns")}
        require(min(delta.values()) >= 0 and
                abs(sum(delta.values())*100/elapsed - float(b["cpu_pct"])) <= 0.000051,
                "cpu recomputation failed")
        for field, change in (("read_bytes", "read_delta"), ("written_bytes", "written_delta"),
                              ("wakes", "wakes_delta")):
            if a[field] != "NA" and b[field] != "NA":
                difference = int(b[field]) - int(a[field])
                if difference >= 0:
                    require(str(difference) == b[change], "incorrect counter delta")
                    delta[field] = difference
        diffs.append(delta)
        valid.append(elapsed)
    result = {"samples": len(values(rows, "user_ns")), "intervals": len(valid),
              "observed_ms": sum(valid)/1e6, "source": sorted({r["source"] for r in rows}),
              "queue_peak_bytes": peak("queue_peak_bytes"), "rss_peak": peak("rss_bytes"),
              "footprint_peak": peak("footprint_bytes"), "fds_peak": peak("fds"),
              "fds_values": values(rows, "fds"), "rss_values": values(rows, "rss_bytes")}
    for field in ("user_ns", "system_ns", "read_bytes", "written_bytes", "wakes"):
        seq = [d[field] for d in diffs if field in d]
        result[field] = sum(seq) if seq else None
    return result


def verify_no_estimates(rows):
    for row in rows:
        require(row["gpu_per_core"] == "NA" and row["gpu_process"] == "NA",
                "no mapped GPU counter, even zero is invalid")
        if row["source"] in ("denied", "denied_or_gone", "no_pid", "identity_changed"):
            require(all(row[k] == "NA" for k in ("user_ns", "system_ns", "rss_bytes", "cpu_pct")),
                    "missing process reading replaced with value")


def negative_controls(raw):
    # Faults are introduced in fresh dictionaries, never the immutable CSV.
    original = read_csv(raw / "1-background" / "samples.csv")
    unavailable = next(r for r in original if r["source"] == "no_pid")
    mutants = {
        "per_core_GPU_zero": dict(original[0], gpu_per_core="0"),
        "missing_RSS_zero": dict(unavailable, rss_bytes="0"),
    }
    evidence = {}
    for name, mutant in mutants.items():
        try:
            verify_no_estimates([mutant])
        except ValueError as error:
            evidence[name] = str(error)
        else:
            raise ValueError(f"mutant survived: {name}")
    verify_no_estimates(original)
    return evidence


def analyze_run(directory, block, mode, checksums):
    context = json.loads((directory / "context.json").read_bytes())
    require(context["block"] == block and context["mode"] == mode, "wrong case identity")
    frames = parse_frames(directory / "load.csv")
    require(checksums == [r["checksum"] for r in frames], "workload mismatch")
    start, end = frames[0]["start_ns"], frames[-1]["end_ns"]
    result = {"mode": mode, "block": block, "start_unix_ns": context["start_unix_ns"],
              "duration_ms": (end-start)/1e6,
              "frame_ms": dist((r["end_ns"]-r["start_ns"])/1e6 for r in frames),
              "work_ms": dist((r["work_end_ns"]-r["start_ns"])/1e6 for r in frames),
              "fixture_cpu_ms": (frames[-1]["cpu_ns"]-frames[0]["cpu_ns"])/1e6}
    if mode == "fixture":
        require(context["fixture"]["start_ns"] <= start < end <= context["fixture"]["end_ns"],
                "fixture timer mismatch")
        return result
    require(context["start"]["start_ns"] <= start < end <= context["done_ns"] and
            context["shutdown"]["end_ns"] >= context["done_ns"], "load lifecycle mismatch")
    if mode == "panel":
        require(start <= context["panel_ns"] < end, "panel not open during measurement")
        opened, closed = context["panel_open"], context["panel_close"]
        require(int(opened[0]) == int(closed[0]) == context["ui_pid"] and
                float(opened[1]) < float(closed[1]) and closed[2] == "signal" and
                context["panel_exit"] == 0, "panel lifecycle mismatch")
        result["panel_ms"] = (end-context["panel_ns"])/1e6
    if mode == "export":
        exports = context["exports"]
        require(len(exports) == 3 and all(start <= e["start_ns"] < e["end_ns"] <= end and
                e["bytes"] > 0 and len(e["sha256"]) == 64 for e in exports), "export timing")
        result["export_ms"] = dist((e["end_ns"]-e["start_ns"])/1e6 for e in exports)
        result["export_cpu_ms"] = sum(e["user_us"]+e["system_us"] for e in exports)/1000
    rows = read_csv(directory / "samples.csv")
    verify_no_estimates(rows)
    # Denominator includes coverage missed at startup and at the end of load.
    batches = [r for r in rows if r["role"] == "sampler" and start <= int(r["mono_ns"]) < end]
    require(batches and len({r["mono_ns"] for r in batches}) == len(batches), "missing/duplicate batches")
    ticks = [int(r["mono_ns"]) for r in batches]
    covered_ns = sum(min(b-a, PERIOD) for a, b in zip(ticks, ticks[1:]+[end]))
    by_role = {role: [r for r in rows if r["role"] == role and int(r["mono_ns"]) in ticks]
               for role in ROLES}
    require(all([int(r["mono_ns"]) for r in group] == ticks for group in by_role.values()),
            "role coverage mismatch")
    require(set(values(by_role["target"], "pid")) == {frames[0]["pid"]}, "wrong target PID")
    if mode == "panel":
        require(set(values(by_role["ui"], "pid")) == {context["ui_pid"]}, "wrong panel PID")
    roles = {role: role_stats(group) for role, group in by_role.items()}
    active = [k for k in MONITOR if k != "ui" or mode == "panel"]
    require(all(roles[k]["intervals"] > 0 for k in active+["target"]), "insufficient role deltas")
    attempts = context["attempts"]
    require(len(attempts) == 1 and attempts[0]["pid"] == frames[0]["pid"] and
            attempts[0]["result"] == "已完成", "fixture completion not confirmed")
    roles["host"]["queue_peak_bytes"] = context["queue_peak_bytes"]
    result.update({"run": context["run"], "roles": roles,
                   "batches": len(ticks), "missed": sum(values(batches, "missed")),
                   "coverage_pct": 100*covered_ns/(end-start),
                   "covered_ms": covered_ns/1e6, "first_delay_ms": (ticks[0]-start)/1e6,
                   "wake_lag_ms": dist((int(r["mono_ns"])-int(r["scheduled_ns"]))/1e6 for r in batches),
                   "collection_ms": dist(v/1e6 for v in values(batches, "collection_ns")),
                   "monitor_cpu_ms": sum(roles[k]["user_ns"]+roles[k]["system_ns"] for k in active)/1e6,
                   "monitor_rss_peak": max(sum(int(by_role[k][i]["rss_bytes"]) for k in active)
                            for i in range(len(ticks)) if all(by_role[k][i]["rss_bytes"] != "NA" for k in active))})
    return result


def replay(out):
    raw = out / "raw"
    inputs = json.loads((raw / "inputs.json").read_bytes())
    require(inputs["rounds"] == [list(x) for x in ORDER] and inputs["period_ns"] == PERIOD,
            "wrong experimental design")
    expected = [r["checksum"] for r in parse_frames(raw / "1-fixture" / "load.csv")]
    runs = [analyze_run(raw / f"{b}-{mode}", b, mode, expected)
            for b, modes in enumerate(ORDER, 1) for mode in modes]
    require(len({r["run"] for r in runs if "run" in r}) == 9, "reused run")
    baseline = {r["block"]: r for r in runs if r["mode"] == "fixture"}
    for r in runs:
        ref = baseline[r["block"]]
        r["duration_delta_ms"] = r["duration_ms"] - ref["duration_ms"]
        r["p99_delta_ms"] = r["frame_ms"]["p99"] - ref["frame_ms"]["p99"]
    groups = {}
    for mode in ORDER[0]:
        group = [r for r in runs if r["mode"] == mode]
        groups[mode] = {key: dist(r[key] for r in group if key in r)
                        for key in ("duration_ms","duration_delta_ms","p99_delta_ms","fixture_cpu_ms",
                                    "monitor_cpu_ms","coverage_pct","monitor_rss_peak")}
    return {"version": 1, "case": "PTM-36", "runs": runs, "groups": groups,
            "negative_controls": negative_controls(raw)}


def fmt(value, scale=1):
    return "—" if value is None else f"{value/scale:.3f}"


def describe(d):
    return "/".join(fmt(d[k]) for k in ("p50", "p95", "p99", "max")) if d else "—"


def report(data):
    lines = [
        "# PTM-36 原生夹具开销对照",
        "",
        "同一构建交错运行 3 轮，每组 180 次固定整数工作与 15 ms 休眠请求。"
        "下表保留实际次序。各组差值减去同轮仅夹具结果。时间单位为 ms。"
        "每格四值依次为最近秩 P50、P95、P99、最大值。仅夹具组未启动采集器。",
        "",
        "|轮次|模式|实际时长|时长差|夹具间隔|P99 差|采集耗时|调度延迟|批次/漏点|时间覆盖率|",
        "|---|---|---:|---:|---|---:|---|---|---|---|",
    ]
    for row in data["runs"]:
        lines.append("|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|".format(
            row["block"], row["mode"], fmt(row["duration_ms"]), fmt(row["duration_delta_ms"]),
            describe(row["frame_ms"]), fmt(row["p99_delta_ms"]), describe(row.get("collection_ms")),
            describe(row.get("wake_lag_ms")),
            f'{row["batches"]}/{row["missed"]}' if "batches" in row else "—",
            fmt(row["coverage_pct"])+"%" if "coverage_pct" in row else "—"))
    lines += ["", "每个采样点覆盖到下一个点或夹具结束，最多 500 ms。"
              "夹具开始到首个批次不算已覆盖。漏点按采集器自身绝对调度表计数。",
              "", "## 分组波动", "",
              "|模式|时长均值 ± 总体标准差 ms|时长差均值 ± 标准差 ms|P99 差均值 ± 标准差 ms|",
              "|---|---:|---:|---:|"]
    for name, group in data["groups"].items():
        values = [f'{fmt(group[key]["mean"])} ± {fmt(group[key]["sd"])}'
                  for key in ("duration_ms", "duration_delta_ms", "p99_delta_ms")]
        lines.append(f'|{name}|' + '|'.join(values) + '|')
    lines += ["", "## 进程与资源", "",
              "CPU 数据按可比的相邻快照求差，始末未观测片段和采样外寿命未作外推。"
              "内存为同一批快照加总 RSS 的峰值，含共享页。单独列出每次采集与夹具的时间窗口。"
              "主动导出用子进程 getrusage 单列，未混入常驻组件 CPU。"
              "负载计时由独立夹具自行记录，无外部硬件仪器。", "",
              "|轮次|模式|夹具 CPU ms¹|常驻组件 CPU ms|合计 RSS 峰值 MiB|面板打开 ms|三次导出耗时分布 ms|导出 CPU ms|",
              "|---|---|---:|---:|---:|---:|---:|---:|"]
    for row in data["runs"]:
        lines.append("|{}|{}|{}|{}|{}|{}|{}|{}|".format(
            row["block"], row["mode"], fmt(row["fixture_cpu_ms"]), fmt(row.get("monitor_cpu_ms")),
            fmt(row.get("monitor_rss_peak"), 1048576), fmt(row.get("panel_ms")),
            describe(row.get("export_ms")), fmt(row.get("export_cpu_ms"))))
    lines += ["", "¹ 夹具自计 CPU 覆盖首个间隔结束到最后一个间隔结束。", "",
              "|轮次|模式|角色|有效点|覆盖 ms|用户/内核 ms|RSS/足迹峰值 MiB|唤醒|读/写 B|FD 峰值|输出队列峰值 B|",
              "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for row in data["runs"]:
        for name, role in row.get("roles", {}).items():
            show = lambda key: role[key] if role[key] is not None else "—"
            lines.append("|{}|{}|{}|{}|{}|{}/{}|{}/{}|{}|{}/{}|{}|{}|".format(
                row["block"], row["mode"], name, role["samples"], fmt(role["observed_ms"]),
                fmt(role["user_ns"], 1e6), fmt(role["system_ns"], 1e6),
                fmt(role["rss_peak"], 1048576), fmt(role["footprint_peak"], 1048576),
                show("wakes"), show("read_bytes"), show("written_bytes"),
                show("fds_peak"), show("queue_peak_bytes")))
    lines.extend(["", "空白或横线代表无可用来源、无此角色或无有效区间。"
                  "来源字段见原始 samples.csv。输出队列按占用槽位容量计。"
                  "实际面板显示和导出覆盖在夹具时段内，各阶段耗时有交叠。"
                  "单次短负载的波动无法推断其他应用的性能。", ""])
    return "\n".join(lines)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--replay", type=Path)
    parser.add_argument("app", type=Path, nargs="?")
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("plan", type=Path, nargs="?", default=Path(__file__).resolve().parents[1]/"plans"/"load.json")
    args = parser.parse_args()
    if args.replay:
        result = replay(args.replay)
        reference = json.loads((args.replay / "summary.json").read_bytes())
        require(result == reference, "raw independent recomputation mismatch")
        print(json.dumps(result, sort_keys=True, ensure_ascii=False, allow_nan=False))
        return
    if not args.app or not args.output:
        parser.error("expected APP OUTPUT [PLAN] or --replay OUTPUT")
    out = args.output.resolve()
    measure(args.app.resolve(strict=True), out, args.plan.resolve(strict=True))
    result = replay(out)
    write_json(out / "summary.json", result)
    (out / "report.md").write_text(report(result), encoding="utf-8")
    require(replay(out) == json.loads((out / "summary.json").read_bytes()), "round trip mismatch")
    print("PTM-36 12 runs, 2160 measured intervals, raw replay matched")


if __name__ == "__main__":
    main()
