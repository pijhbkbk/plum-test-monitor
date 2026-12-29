"""Launch only the signed, bundled C fixtures. Retain raw runs outside source."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import shutil
import subprocess
import sys
import tempfile
import time
from zipfile import ZipFile

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE / "tools"))
from replay_audit import audit, require, rows, unique, validate_plan  # noqa: E402


def write_json(path, obj):
    with path.open("x", encoding="utf-8") as dst:
        json.dump(obj, dst, ensure_ascii=False, indent=2, allow_nan=False)
        dst.write("\n")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_bundle(app):
    require(app.is_absolute() and app.resolve() == app, "canonical absolute .app path required")
    plist = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    require(plist["CFBundleExecutable"] == "PlumTestMonitor" and
            plist["CFBundleName"] == "Plum Test Monitor", "unexpected application")
    subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", app],
                   check=True, timeout=20)
    pins = {}
    for name in ("ptm", "ptm-fixture", "ptm-sampler"):
        path = app / "Contents/MacOS" / name
        require(path.resolve() == path and path.is_file() and os.access(path, os.X_OK),
                f"noncanonical helper {name}")
        header = path.read_bytes()[:16]
        require(header[:8] == bytes.fromhex("cffaedfe0c000001") and
                header[12:] == bytes.fromhex("02000000"), f"expected ARM64 executable {name}")
        pins[path] = digest(path)
    return pins


def unpack(archive, target):
    target.mkdir(mode=0o700)
    with ZipFile(archive) as z:
        names = z.namelist()
        require(len(names) == len(set(names)) and "SHA256SUMS" in names, "duplicate or missing ZIP entry")
        require(sum(i.file_size for i in z.infolist()) < 128 * 1024 * 1024, "oversize fixture export")
        checks = unique(line.split("  ", 1)[::-1] for line in
                        z.read("SHA256SUMS").decode().splitlines())
        require(set(checks) == set(names) - {"SHA256SUMS"}, "manifest coverage")
        for name in names:
            key = PurePosixPath(name)
            require(key.as_posix() == name and not key.is_absolute() and ".." not in key.parts,
                    "unsafe entry path")
            path = target / key
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as dst:
                dst.write(z.read(name))
            if name != "SHA256SUMS":
                require(digest(path) == checks[name], f"checksum {name}")
    return len(checks)


def run_case(app, out, pins, scenario):
    ptm = app / "Contents/MacOS/ptm"
    fixture = app / "Contents/MacOS/ptm-fixture"
    source = SOURCE / "plans" / f"{scenario}.json"
    plan = app / "Contents/Resources/plans" / f"{scenario}.json"
    require(plan == plan.resolve() and plan.read_bytes() == source.read_bytes(), "bundled plan changed")
    data = json.loads(plan.read_bytes(), object_pairs_hook=unique)
    require(data["scenario"] == scenario, "wrong plan")
    validate_plan(data)
    run = out / "private" / scenario
    archive = out / "private" / f"{scenario}.zip"

    def invoke(*args):
        require(all(path.resolve() == path and digest(path) == sha for path, sha in pins.items()),
                "helper image changed")
        subprocess.run([ptm, *args], check=True, timeout=30, cwd=out,
                       env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TMPDIR": str(out / "private")})

    try:
        invoke("start", plan, run)
        limit = time.monotonic() + 90
        while not (run / "done").exists():
            require(time.monotonic() < limit, f"{scenario} test timed out")
            time.sleep(.1)
    finally:
        if (run / "ledger.sqlite").is_file():
            invoke("shutdown", run)
    require(not (run / "pids.txt").exists(), "service did not stop")
    invoke("export", run, archive, "all")
    target = out / scenario
    count = unpack(archive, target)
    result = audit(target)
    require(result["run_id"] == (run / "run.id").read_text().strip(), "wrong export")
    require(result["plan_sha256"] == digest(source), "wrong plan digest")
    require({p["sha"] for p in rows(target / "processes.csv")} == {pins[fixture]},
            "unexpected target executable")
    expected = dict(nine=(9, 0, 0, 0, 0), full=(34, 24, 12, 12, 0), recover=(36, 26, 11, 12, 1))
    keys = ("launches", "arm_launches", "first_valid", "final_valid", "crashes")
    require(tuple(result[k] for k in keys) == expected[scenario], f"denominators {scenario}")
    write_json(out / f"{scenario}.json", result)
    print(scenario, {k: result[k] for k in keys}, "checked_files", count, "archive_sha256",
          digest(archive), flush=True)
    return result


def mutations(out, baseline):
    # Intentionally bypass the ZIP hash gate in these isolated copies. Require
    # the semantic verifier itself to detect each wrong value.
    detected = {}
    tests = {
        "cross_attempt_pair": "mixed pair eligibility",
        "drop_slowest_frame": "incomplete frame series",
        "previous_pack": "old PCK",
        "late_output": "stale receipt",
    }
    for name, expected in tests.items():
        with tempfile.TemporaryDirectory(dir=out / "private") as temp:
            root = Path(temp) / "variant"
            shutil.copytree(out / "recover", root)
            if name == "cross_attempt_pair":
                file = root / "attempts.csv"
                data = rows(file)
                data[10]["eligible"], data[12]["eligible"] = "1", "0"
                with file.open("w", newline="") as dst:
                    writer = csv.DictWriter(dst, fieldnames=list(data[0]))
                    writer.writeheader()
                    writer.writerows(data)
            elif name == "drop_slowest_frame":
                file = root / "streams/13/frames.csv"
                lines = file.read_text().splitlines()
                require(lines[17] == "17,199000000", "negative fixture did not hit slow frame")
                del lines[17]
                file.write_text("\n".join(lines) + "\n")
            elif name == "previous_pack":
                file = root / "streams/5/pack.txt"
                shutil.copyfile(out / "full/streams/5/pack.txt", file)
            else:
                file = root / "streams/13/receipt"
                shutil.copyfile(root / "streams/11/receipt", file)
            try:
                audit(root)
            except ValueError as error:
                require(expected in str(error), f"{name} unrelated failure {error}")
                detected[name] = dict(reason=str(error), file=file.relative_to(root).as_posix(),
                                      variant_sha256=digest(file))
            else:
                raise RuntimeError(f"undetected mutation {name}")
        require(audit(out / "recover") == baseline, "pristine replay changed")
    write_json(out / "mutations.json", detected)
    print("detected", list(detected))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    out = args.out.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not any(out.iterdir()) and not (out.stat().st_mode & 0o077), "empty private output required")
    (out / "private").mkdir(mode=0o700)
    pins = validate_bundle(args.app)
    for scenario in ("nine", "full", "recover"):
        result = run_case(args.app, out, pins, scenario)
    mutations(out, result)


if __name__ == "__main__":
    main()
