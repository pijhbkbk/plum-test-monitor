"""Read-only diagnostic for a complete private, historical M3 export.
This never starts a program, changes a ledger or grants scoring eligibility.
"""
from pathlib import Path
import argparse
import csv
import hashlib
import json

PINS = {"A": "30f6cf308f9a9ed3a8d89a677153684aa8fea7392a2cc2bafc90ae6da9adb0b9",
        "C": "08163721a1981c90423892923f78fafeaef87d4e6fe8b4fed983550d38182f77"}


def expected_error(side):
    return ("ERROR: `--main-pack` was specified on the command line, but this Godot binary "
            "was compiled without support for path overrides. Aborting.\n"
            "To be able to use it, use the `disable_path_overrides=no` SCons option when "
            "compiling Godot.\n\n   at: setup (main/main.cpp:%d)\n" %
            (1860 if side == "A" else 1867)).encode()


def digest(b):
    return hashlib.sha256(b).hexdigest()


def table(path):
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def diagnose(row, step, run, events, stderr, chunks, expected_plan):
    """Do not infer the cause from an exit code or an error substring."""
    point = row["point"]
    side = "C" if point == "C-service" else step.get("side")
    i = int(row["id"])
    markers = [e for e in events if e["attempt"] == i]
    by_kind = {e["kind"]: e for e in markers}
    required = ["launch", "waitpid", "bytes", "tail", "commit"]
    if (side not in PINS or point != step["id"] or step["stage"] != point or
            not (point == "C-service" or point.endswith("-" + side)) or
            any(sum(e["kind"] == k for e in markers) != 1 for k in required) or
            any(e["kind"] in ("gap", "signal.9", "first-loss", "first-draw-read") for e in markers)):
        return None
    if sorted(required, key=lambda k: by_kind[k]["seq"]) != required:
        return None
    launch = json.loads(by_kind["launch"]["detail"])
    status = json.loads(by_kind["waitpid"]["detail"])
    size = json.loads(by_kind["bytes"]["detail"])
    material = str(run / "attempts" / str(i))
    argv = [arg.replace("{attempt}", material) for arg in step["args"]]
    if (argv[:2] != ["--main-pack", material+"/PlumRTS.pck"] or
            digest(b"".join(arg.encode()+b"\0" for arg in argv)) != launch["argv_sha256"] or
            not (launch["sha"] == row["image_sha"] == step["sha256"] == PINS[side]) or
            row["input_hash"] != expected_plan or row["phase"] != "committed" or
            not (launch["parent"] == int(row["parent"]) == by_kind["launch"]["source"]
                 == by_kind["waitpid"]["source"]) or
            not (launch["pid"] == int(row["pid"]) and launch["birth_us"] == int(row["birth"])) or
            not (row["boot"] == by_kind["launch"]["boot"] == by_kind["waitpid"]["boot"]) or
            launch["confirmed"] != 1 or status != {"raw":256,"source":""} or
            row["raw"] != "256" or row["exit_code"] != "1" or row["exit_signal"] or
            row["cause"] or row["signal_origin"] or row["stream_ok"] != "1" or
            by_kind["tail"]["detail"] != "complete" or size["out"] != 0 or
            size["err"] != len(stderr) or stderr != expected_error(side)):
        return None
    end = 0
    for j, item in enumerate(chunks, 1):
        if (item["stream"] != "1" or int(item["seq"]) != j or item["stored"] != "1" or
                int(item["length"]) <= 0 or int(item["offset"]) != end or
                int(item["original_offset"]) != end):
            return None
        end += int(item["length"])
    if end != len(stderr):
        return None
    return dict(attempt=i, point=point, diagnostic="path_override_unsupported", offset=0,
                bytes=end, stderr_sha256=digest(stderr), launch=by_kind["launch"]["seq"])


def review(folder, run):
    manifest = json.loads((folder/"manifest.json").read_bytes())
    plan_file = (folder/"plan.json").read_bytes()
    plan = json.loads(plan_file)
    if (not run.is_absolute() or run.parent != Path(plan.get("bindings",{}).get("output",""))
            or manifest["scope"] != "all" or not manifest["private"]
            or manifest["adapter"] != "godot_metal_ac_v1" or plan["adapter"] != manifest["adapter"]
            or plan["profile"]["revision"] != "r10-ptm-1" or digest(plan_file) != manifest["plan_sha256"]
            or (run/"run.id").read_text().strip() != manifest["run_id"]
            or (run/"plan.json").read_bytes() != plan_file):
        raise ValueError("requires the complete matching M3 private export and its original run")
    from score_audit import check_export
    check_export(folder)
    events = [json.loads(s) for s in (folder/"events.jsonl").read_bytes().splitlines()]
    if [e["seq"] for e in events] != list(range(1,manifest["cutoff"]+1)):
        raise ValueError("incomplete ledger events")
    steps = {s["id"]:s for s in plan["steps"][5:]}
    result = []
    for a in table(folder/"attempts.csv"):
        if a["point"] not in steps or a["raw"] != "256":
            continue
        path = folder/"streams"/a["id"]
        err = (path/"stderr.log").read_bytes()
        if (path/"stdout.log").stat().st_size or err != (run/"attempts"/a["id"]/"stderr.log").read_bytes():
            continue
        match = diagnose(a,steps[a["point"]],run,events,err,table(path/"index.csv"),manifest["plan_sha256"])
        if match:
            result.append(match)
    return result


if __name__ == "__main__":
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("private_export", type=Path)
    parser.add_argument("original_run", type=Path)
    args = parser.parse_args()
    print(json.dumps(review(args.private_export, args.original_run), indent=2))
