"""Additional isolation test: repeated idle snapshots of one real service."""
import argparse
import csv
import ctypes
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import zipfile

ROLES = ("guardian", "executor", "host", "sampler")
LIB = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
LIB.proc_listchildpids.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_int)
LIB.proc_listchildpids.restype = ctypes.c_int


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def until(query, limit=12):
    deadline = time.monotonic() + limit
    while time.monotonic() < deadline:
        result = query()
        if result:
            return result
        time.sleep(.05)
    raise TimeoutError(query.__name__)


def children(pid):
    buf = (ctypes.c_int * 64)()
    n = LIB.proc_listchildpids(pid, buf, ctypes.sizeof(buf))
    check(n >= 0 and buf[-1] == 0, "child process listing failed or truncated")
    return sorted(p for p in buf if p > 0)


def read_idle(run):
    cutoff = time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)

    def complete():
        if not (run / "samples.csv").exists():
            return None
        with (run / "samples.csv").open(newline="") as handle:
            rows = list(csv.DictReader(handle))
        selected = [r for r in rows if None not in r.values() and int(r["mono_ns"]) > cutoff]
        if not selected:
            return None
        batch = {r["role"]: r for r in selected if r["mono_ns"] == selected[-1]["mono_ns"]}
        if not all(k in batch for k in (*ROLES, "ui", "target", "WindowServer")):
            return None
        if any(batch[k]["pid"] != "NA" for k in ("target", "ui")):
            return None
        return batch

    batch = until(complete)
    vals = {k: {f: int(batch[k][f]) for f in ("pid", "birth_us", "fds", "rss_bytes",
                                              "footprint_bytes")} for k in ROLES}
    ids = {k: v["pid"] for k, v in vals.items()}
    tree = {k: children(pid) for k, pid in ids.items()}
    check(tree["guardian"] == sorted(ids[k] for k in ROLES[1:]), "unexpected guardian children")
    check(all(not tree[k] for k in ROLES[1:]), "child not reaped")
    queue = int((run / "queue-current.txt").read_text())
    check(queue == 0, "writer queue retained output after join")
    return {"roles": vals, "mono_ns": int(batch["guardian"]["mono_ns"]),
            "queue_bytes": queue, "queue_peak_bytes": int((run / "queue.txt").read_text()),
            "processes": 1 + sum(map(len, tree.values())), "children": tree}


def stress(binary, out, run, version, log, env):
    marker = run / "panel-open.txt"
    previous = marker.read_bytes() if marker.exists() else b""
    headless = os.environ.get("PTM_OFFLINE_ONLY") == "1"
    ui = None if headless else subprocess.Popen([binary / "PlumTestMonitor", "--panel", run],
                          stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=env)
    exports = []
    try:
        if not headless:
            until(lambda: marker.exists() and marker.read_bytes() != previous)
            check(int(marker.read_text().split()[0]) == ui.pid, "wrong panel PID")
        for i in (1, 2):
            dest = out / f"snapshot-{version}-{i}.zip"
            proc = subprocess.Popen([binary / "ptm", "export", run, dest, "all"],
                                    stdin=subprocess.DEVNULL, stdout=log, stderr=log, env=env)
            exports.append((proc, dest))
        statuses = [proc.wait(timeout=10) for proc, _ in exports]
        check(statuses == [0, 0], "concurrent exports failed")
        for _, dest in exports:
            with zipfile.ZipFile(dest) as archive:
                check(archive.testzip() is None and "manifest.json" in archive.namelist(),
                      "bad concurrent export")
        if not headless:
            check(ui.poll() is None, "panel lost")
    finally:
        for proc, _ in exports:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)
        if ui is not None and ui.poll() is None:
            ui.terminate()
            ui.wait(timeout=8)
    check(not (run / "ui.pid").exists(), "UI did not detach")
    return {"pid": ui.pid if ui else None, "exit": ui.returncode if ui else None,
            "archives": [hashlib.sha256(path.read_bytes()).hexdigest() for _, path in exports]}


def run_test(app, out):
    binary = app / "Contents" / "MacOS"
    for name in ("ptm", "ptm-fixture", "ptm-sampler", "PlumTestMonitor"):
        file = binary / name
        check(file.resolve(strict=True) == file, "unbound component")
        with file.open("rb") as source:
            check(source.read(8) == bytes.fromhex("cffaedfe0c000001"), "not a native ARM64 image")
    plan = json.loads((app / "Contents" / "Resources" / "plans" / "demo.json").read_bytes())
    gate = next(x for x in plan["steps"] if x["id"] == "gate")
    check(plan["adapter"] == "fixture" and gate["image"] == "fixture", "requires fixture domain")
    gate.update(args=["XXXXXXXXXX."], depends=[])
    plan.update(name="隔离回收回归", steps=[gate])
    out.mkdir(parents=True, exist_ok=False)
    spec, run = out / "fixture.json", out / "run"
    spec.write_text(json.dumps(plan, ensure_ascii=False) + "\n", encoding="utf-8")
    snapshots = []
    env = dict(PATH="/nonexistent", HOME=str(out), TMPDIR=str(out), LANG="en_US.UTF-8")
    with (out / "cycles.log").open("xb") as log:
        def invoke(*args):
            subprocess.run([binary / "ptm", *args], env=env, stdin=subprocess.DEVNULL, stdout=log,
                           stderr=log, check=True, timeout=20)

        def state(count):
            status_file = run / "status.json"
            if not status_file.exists() or not (run / "done").exists():
                return None
            status = json.loads(status_file.read_bytes())
            return status if len(status["attempts"]) == count else None

        try:
            invoke("start", spec, run)
            check((run / "plan.json").read_bytes() == spec.read_bytes(), "frozen plan mismatch")
            for version in range(1, 9):
                status = until(lambda: state(version+2))
                check(status["pending"] == 1 and status["steps"][0]["version"] == version,
                      "unexpected gate version")
                reconnect = stress(binary, out, run, version, log, env) if version in (1,4,8) else None
                reading = read_idle(run)
                reading.update(version=version, attempts=version+2, ui=reconnect)
                snapshots.append(reading)
                print("idle", version, reading, flush=True)
                # Exactly one test decision in this fixture run. No production run is accepted.
                check((run / "run.id").read_text().strip() == status["run_id"] and
                      spec.read_bytes() == (run / "plan.json").read_bytes(), "domain changed")
                invoke("command", run, "retry", "gate", str(version), status["run_id"])
            status = until(lambda: state(11))
            check(status["completed"] == 1 and status["pending"] == 0 and status["failures"] == 10,
                  "final receipt missing")
            snapshots.append(dict(read_idle(run), attempts=11))
        finally:
            if (run / "ledger.sqlite").exists():
                invoke("shutdown", run)
    check(not (run / "pids.txt").exists(), "service did not exit")
    deltas = {}
    for name in ROLES:
        seq = [s["roles"][name] for s in snapshots]
        check(len({(s["pid"], s["birth_us"]) for s in seq}) == 1, "service restarted")
        deltas[name] = {field: seq[-1][field]-seq[0][field] for field in ("fds", "rss_bytes", "footprint_bytes")}
    result = {"domain": "fixture", "run": status["run_id"], "attempts": 11,
              "measurements": snapshots, "last_minus_first": deltas}
    (out / "cycles.json").write_text(json.dumps(result, indent=2, sort_keys=True)+"\n", encoding="utf-8")
    panel = "panel NOT_RUN" if os.environ.get("PTM_OFFLINE_ONLY") == "1" else "3 panel attachments"
    print(f"cycles: 11 attempts, {panel}, 6 concurrent exports", deltas)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("app", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    run_test(args.app.resolve(strict=True), args.output.resolve())
