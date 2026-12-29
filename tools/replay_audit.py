"""Read-only, independent reconstruction of a complete synthetic replay export.

This verifier does not use the native parser, calculated acceptance status or
an engine. Attempts, same-run handoffs and raw intervals are the primary data.
"""
import argparse
import csv
import hashlib
import json
import math
from pathlib import Path
import statistics
from uuid import UUID
from xml.etree import ElementTree


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique(items):
    fields = {}
    for name, value in items:
        require(name not in fields, f"duplicate field {name}")
        fields[name] = value
    return fields


def rows(file):
    with file.open(encoding="utf-8-sig", newline="") as src:
        return list(csv.DictReader(src))


def validate_plan(plan):
    scenario = plan["scenario"]
    require(scenario in ("nine", "full", "recover"), "not a runnable mock protocol")
    require(plan["version"] == 1 and plan["adapter"] == "replay", "replay plan required")
    profile = dict(
        source="controlled-clock", physical_engine="unbound", live_score=False,
        arch="arm64", screen="internal", display_hz=60, width=1280, height=800,
        renderer="Metal/Mobile", audio="Dummy", units=4096, bars=4096,
        visible=8192, uploads=4, phases=240, seed=20261226,
        warmup_s=10, pace_steady_s=120, free_intervals=6000, handshake_ms=240,
        request_ms=240, table_ms=230, core_ms=320, health_ms=5500,
        schedule_ms=4800, import_lt_ms=50, markers=40, g0_s=180, draw_s=20,
        proof_s=8, tests=2, assertions=5, historical_score="unbound",
        mock_score="nearest-rank-p99,slowest-ceil-1pct,ge50ms",
    )
    require(plan["profile"] == profile, "profile differs from synthetic v1")
    order = ["C-tests", "cold", "warm", "repeat", "C-export", "smoke-pace-A", "smoke-pace-C"]
    if scenario == "nine":
        order += ["smoke-pace-C2", "smoke-pace-A2"]
    else:
        order += ["smoke-free-A", "smoke-free-C", "C-service"]
        for mode, pairs in [("pace", "AC CA CA AC AC CA"), ("free", "CA AC AC CA CA AC")]:
            for index, sides in enumerate(pairs.split(), 1):
                order.extend(f"{mode}-{index}-{side}" for side in sides)
    require(len(plan["steps"]) == len(order), "unexpected logical step count")
    for i, (step, point) in enumerate(zip(plan["steps"], order)):
        pair = point.rsplit("-", 1)[0] if i >= 10 else "point"
        args = ["X."] if scenario == "recover" and i == 11 else ["ok"]
        required = dict(id=point, stage=point, image="fixture", cwd="attempt", args=args,
                        success="receipt", input="synthetic-v1", resource="serial",
                        timeout_ms=5000, depends=order[i - 1:i] if i else [], unit=pair)
        if point.startswith(("smoke-", "pace-", "free-")):
            required.update(mode=point.removeprefix("smoke-").split("-")[0], side=point.split("-")[-1][0])
        require(all(step[k] == v for k, v in required.items()), f"unexpected binding {point}")
    if scenario == "recover":
        order[12:12] = order[10:12]
    return order


def markers(folder, run):
    xml = (folder / "tests.xml").read_bytes()
    require(len(xml) < 1024 and b"<!" not in xml, "unexpected test vocabulary")
    root = ElementTree.fromstring(xml)
    require(root.tag == "suite" and root.attrib ==
            dict(run=run, attempt="1", tests="2", assertions="5", failures="0"), "XML header")
    require([(e.tag, e.get("id"), e.get("assertions")) for e in root] ==
            [("testcase", "synthetic-import", "2"), ("testcase", "synthetic-frame", "3")]
            and not any(len(e) for e in root), "XML test hits")
    for lane, name in enumerate(("health-a.csv", "health-b.csv", "archive.csv")):
        points = rows(folder / name)
        require(len(points) == 40, f"{name} missing marker")
        commits = []
        for n, row in enumerate(points, 1):
            require(row["run"] == run and int(row["lane"]) == lane and
                    int(row["marker"]) == n and int(row["attempt"]) == 1, f"{name} identity")
            start, end = int(row["sample_ns"]), int(row["commit_ns"])
            require(start == 4800000000 * n and end - start == 30000000, f"{name} frozen timing")
            if commits:
                require(0 < end - commits[-1] <= 5500000000, f"{name} health gap")
            commits.append(end)
        require(commits[-1] - commits[0] >= 180000000000, f"{name} G0 coverage")
    return sha(xml)


def intervals(folder, mode, proof):
    file = folder / "frames.csv"
    raw = rows(file)
    expected = 7200 if mode == "pace" else 6000
    require(len(raw) == expected, f"{folder.name} incomplete frame series")
    dt = []
    base, remainder = divmod(120000000000 - 199000000, 7199)
    for index, row in enumerate(raw, 1):
        elapsed = int(row["dt_ns"])
        require(int(row["index"]) == index and elapsed > 0, f"frame order {index}")
        normal = index - int(index > 17)
        frozen = base + int(normal <= remainder) if mode == "pace" else 8000000
        require(elapsed == (199000000 if index == 17 else frozen), f"frame value {index}")
        dt.append(elapsed)
    count = len(dt)
    total = sum(dt)
    ordered = sorted(dt, reverse=True)
    tail = math.ceil(count / 100)
    results = dict(count=count, duration_ns=total, max_ns=max(dt),
                   p99_ns=ordered[count - math.ceil(count * 99 / 100)],
                   long_count=sum(x >= 50000000 for x in dt),
                   fps=count * 1e9 / total, low_fps=tail * 1e9 / sum(ordered[:tail]))
    # Compare the receipt only after reconstructing every statistic.
    for field, value in results.items():
        if isinstance(value, int):
            require(int(proof[field]) == value, f"invalid {field}")
        else:
            require(abs(float(proof[field]) - value) < 1e-8, f"invalid {field}")
    require(proof["frames_sha256"] == sha(file.read_bytes()), "interval file digest")
    require(int(proof["warmup_ns"]) == 10**10 and
            int(proof["end_ns"]) - int(proof["proof_ns"]) == total + 10**10, "steady bounds")
    if mode == "pace":
        require(total == 120 * 10**9, "pace duration")
    return results


def verify_attempt(folder, point, n, run, plan_hash, inputs):
    require((folder / "receipt").read_text().strip() == f"{run} {n} {point} OK",
            f"stale receipt {n}")
    proof = unique(line.split("=", 1) for line in (folder / "replay.txt").read_text().splitlines())
    reference = dict(source="controlled-clock", run=run, attempt=str(n), step=point,
                     plan_sha256=plan_hash, engine_eligible="0")
    require(all(proof[k] == v for k, v in reference.items()), f"stale replay {n}")
    if n == 1:
        require(proof["tests_sha256"] == markers(folder, run), "test digest")
        return None
    if n == 2:
        raw = (folder / "cache.txt").read_bytes()
        require(raw == f"cache-v1 {run} 2 {plan_hash}\n".encode(), "wrong cache batch")
        inputs["cache"] = sha(raw)
    require(proof["cache_source"] == "2" and proof["cache_sha256"] == inputs["cache"],
            "cache handoff")
    if n <= 4:
        require(all(int(proof[key]) == n for key in
                    ("registered_attempt", "exit_attempt", "artifact_attempt"))
                and int(proof["birth"]) == int(proof["registered_birth"]) > 0
                and proof["exit_race"] == "ESRCH" and int(proof["exit_code"]) == 0
                and 0 <= int(proof["confirm_ns"]) < 50000000
                and int(proof["cache_hit"]) == int(n != 2), f"import identity {n}")
        return None
    if n == 5:
        raw = (folder / "pack.txt").read_bytes()
        clock = sha(f"clock-v1 {run} 5\n".encode())
        require(raw == f"mock-pck {run} 5 {inputs['cache']} {clock}\n".encode(), "old PCK")
        inputs.update(pack=sha(raw), clock=clock)
    require(proof["pack_sha256"] == proof["loaded_sha256"] == inputs["pack"]
            and proof["clock_sha256"] == inputs["clock"]
            and proof["signature"] == "mock-v1" and proof["export_attempt"] == "5",
            "wrong pack or clock")
    if n == 5:
        return None
    if point == "C-service":
        require((proof["units"], proof["bars"], proof["correct"]) == ("4096", "4096", "1"),
                "service proof")
        return None
    expected = dict(backend="Metal/Mobile", audio="Dummy", display="internal-60Hz-1280x800",
                    visible="8192", uploads="4", phases="240", seed="20261226",
                    focused_at_draw="1", focused_at_proof="1", continuous_focus="1")
    require(all(proof[k] == v for k, v in expected.items()), f"window identity {n}")
    launch, draw, shown, end = (int(proof[k]) for k in ("launch_ns", "draw_ns", "proof_ns", "end_ns"))
    require(0 < launch <= draw <= shown <= end and draw - launch <= 20000000000 and
            shown - draw <= 8000000000 and int(proof["sustained"]) > 1, f"window interval {n}")
    if point.startswith("smoke-"):
        return None
    return intervals(folder, point.split("-")[0], proof)


def summarize(pairs):
    result = {}
    for mode, metric in [("pace", "p99_ns"), ("free", "fps")]:
        entries = [v for key, v in pairs.items() if key.startswith(mode + "-")]
        summary = {"pairs": len(entries), "metric": metric}
        if entries:
            for side in ("A", "C"):
                summary[side] = statistics.mean(v[side]["frames"][metric] for v in entries)
            summary["C_minus_A"] = summary["C"] - summary["A"]
        result[mode] = summary
    return result


def audit(root):
    """Require a complete export, never a time slice. Return a JSON-ready result."""
    root = Path(root)
    manifest = json.loads((root / "manifest.json").read_bytes(), object_pairs_hook=unique)
    run = manifest["run_id"]
    require(str(UUID(run)) == run and manifest["build"], "run or build identity")
    plan_bytes = (root / "plan.json").read_bytes()
    plan_hash = sha(plan_bytes)
    plan = json.loads(plan_bytes, object_pairs_hook=unique)
    require(manifest["scope"] == "all" and manifest["plan_sha256"] == plan_hash,
            "full replay scope and exact plan required")
    expected = validate_plan(plan)
    attempts = rows(root / "attempts.csv")
    require([a["point"] for a in attempts] == expected, "physical launch sequence differs")
    process_rows = rows(root / "processes.csv")
    require(len(process_rows) == len(attempts), "process table coverage")
    images = {p["sha"] for p in process_rows}
    require(len(images) == 1 and len(next(iter(images))) == 64, "fixture image changed")
    facts = {}
    for line in (root / "events.jsonl").read_text().splitlines():
        event = json.loads(line, object_pairs_hook=unique)
        if event["kind"] in ("launch", "waitpid", "intent", "handoff", "commit"):
            key = event["attempt"], event["kind"]
            require(key not in facts, f"duplicate event {key}")
            facts[key] = event
    require(sum(kind == "launch" for _, kind in facts) == len(expected), "launch event count")
    process_keys, seen, inputs, groups, crashes = set(), {}, {}, {}, []
    last_reap = 0
    for n, a in enumerate(attempts, 1):
        point = a["point"]
        previous = seen.setdefault(point, [])
        require(int(a["id"]) == n and int(a["ordinal"]) == len(previous) + 1 and
                int(a["previous"]) == (previous[-1] if previous else 0), f"retry lineage {n}")
        previous.append(n)
        process = process_rows[n-1]
        require(all(a[k] == process[k] for k in ("id", "pid", "birth", "parent", "boot",
                                                "raw", "reaped_ns", "phase")), f"process table {n}")
        intent, launch, wait, commit = (facts[n, kind] for kind in
                                        ("intent", "launch", "waitpid", "commit"))
        require(intent["seq"] < launch["seq"] < wait["seq"] < commit["seq"], "event order")
        require(json.loads(intent["detail"])["point"] == point, f"intent {n}")
        image = json.loads(launch["detail"])
        require(image["sha"] == process["sha"] and image["pid"] == int(a["pid"]) and
                image["birth_us"] == int(a["birth"]) and image["parent"] == int(a["parent"]) and
                launch["source"] == wait["source"] == int(a["parent"]), f"parent identity {n}")
        require(json.loads(wait["detail"])["raw"] == int(a["raw"]) and
                ((n, "handoff") in facts) == (int(a["raw"]) == 0), f"wait or handoff {n}")
        key = (a["boot"], int(a["pid"]), int(a["birth"]))
        require(key[0] and min(key[1:]) > 0 and key not in process_keys and int(a["parent"]) > 0,
                f"ambiguous process {n}")
        process_keys.add(key)
        started, reaped = int(a["started_mono"]), int(a["reaped_ns"])
        require(0 < started < reaped and started >= last_reap and a["phase"] == "committed",
                f"missing or overlapping wait {n}")
        last_reap = reaped
        folder = root / "streams" / str(n)
        raw = int(a["raw"])
        if raw:
            require(raw == 9 and not a["cause"] and n == 12 and plan["scenario"] == "recover"
                    and not (folder / "receipt").exists(), f"unexpected wait status {n}")
            crashes.append(n)
            frames = None
        else:
            frames = verify_attempt(folder, point, n, run, plan_hash, inputs)
        if n <= 10:
            require(raw == 0 and int(a["eligible"]) == 1, "failed preflight")
            continue
        unit, side = point.rsplit("-", 1)
        generation = int(a["pair_attempt"])
        require(a["pair_id"] == unit and generation>0 and int(a["arm_ok"])==int(raw==0),
                f"pair identity {n}")
        group = groups.setdefault((unit, generation), {})
        require(side not in group, "side reused")
        group[side] = dict(id=n, raw=raw, elapsed_ns=reaped-started, frames=frames)
    require(crashes == ([12] if plan["scenario"] == "recover" else []), "missing crash")
    initial, final, pairs = {}, {}, []
    for (unit, ordinal), group in groups.items():
        require(set(group) == {"A", "C"} and abs(group["A"]["id"] - group["C"]["id"]) == 1,
                f"mixed pair attempts {unit}")
        valid = all(arm["frames"] is not None for arm in group.values())
        for arm in group.values():
            require(int(attempts[arm["id"]-1]["eligible"]) == int(valid),
                    f"mixed pair eligibility {unit} attempt {ordinal}")
        pairs.append(dict(unit=unit, ordinal=ordinal, valid=valid, **group))
        if valid:
            require(unit not in final, "multiple successful pair attempts")
            final[unit] = group
            if ordinal == 1:
                initial[unit] = group
    by_generation = rows(root/"pairs.csv")
    require(len(by_generation)==len(groups), "group count")
    for item in by_generation:
        key = (item["pair_id"], int(item["pair_attempt"]))
        require(key in groups and item["run"]==run and
                {int(item["first_id"]), int(item["second_id"])} ==
                {arm["id"] for arm in groups[key].values()}, "pair binding")
    common = sorted(initial.keys() & final.keys())
    summaries = dict(first=summarize(initial), final=summarize(final),
                     common_first=summarize({k: initial[k] for k in common}),
                     common_final=summarize({k: final[k] for k in common}))
    retry_gap_ns, recovery_ns = 0, 0
    if crashes:
        loss = int(attempts[crashes[0]-1]["reaped_ns"])
        retry_gap_ns = int(attempts[crashes[0]]["started_mono"]) - loss
        recovery_ns = int(attempts[crashes[0]+1]["reaped_ns"]) - loss
    return dict(run_id=run, build=manifest["build"], plan_sha256=plan_hash,
                scenario=plan["scenario"], order=expected, launches=len(process_keys),
                preflight_launches=min(len(attempts), 10), arm_launches=max(len(attempts)-10, 0),
                crashes=len(crashes), crash_attempts=crashes,
                first_valid=len(initial), final_valid=len(final), common_pairs=common,
                extra_launches=len(attempts)-len(plan["steps"]), recovery_ns=recovery_ns,
                retry_gap_ns=retry_gap_ns, pairs=pairs, summaries=summaries,
                engine_launches=0, engine_qualification="NOT_RUN", frames="synthetic")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="unpacked full replay directory")
    print(json.dumps(audit(parser.parse_args().root), indent=2, ensure_ascii=False))
