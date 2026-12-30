"""Compile and run non-signing boundary tests. No application entry is invoked."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
os.umask(0o077)
out = Path(sys.argv[1]).resolve(strict=True)
apple = sys.platform == "darwin"
flags = (["/usr/bin/clang", "-arch", "arm64", "-mmacosx-version-min=26.0", "-D_DARWIN_C_SOURCE"]
         if apple else ["cc", "-D_XOPEN_SOURCE=700"])
flags += ["-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-I" + str(root/"src")]
if "--san" in sys.argv[2:]:
    flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-fno-sanitize-recover=all"]
    if not apple:
        flags += ["-no-pie"]


def run(args):
    print("+", " ".join(map(str, args)), flush=True)
    subprocess.run(args, cwd=work, check=True, timeout=90)


with tempfile.TemporaryDirectory(prefix="scope-", dir=out) as wd:
    work = Path(wd)
    stage = root / "tests/pack_stage_test.c"
    for name, expected, options in (
            ("readonly", -1, []), ("fixture", 1, ["-DPTM_FIXTURE_PINS"]),
            ("lab", 1, ["-DPTM_FIXTURE_PINS", "-DPTM_ASSEMBLY_TEST"]),
            ("field", 0, ["-DPTM_FIELD_ONLY"])):
        libs = [root/"src/common.c", "-lsqlite3"] if apple else ["-lcrypto"]
        run(flags + options + ["-DEXPECTED_DOMAIN="+str(expected), stage, *libs, "-o", work/name])
        run([work/name])
    for flag in ("PTM_FIXTURE_PINS", "PTM_ASSEMBLY_TEST", "PTM_WATCH_TEST", "PTM_METRIC_TEST",
                 "PTM_FRONT_TEST", "PTM_METAL_UNIT"):
        result = subprocess.run(flags + ["-DPTM_FIELD_ONLY", "-D"+flag, "-DEXPECTED_DOMAIN=0",
                                         "-fsyntax-only", stage], capture_output=True, cwd=work,
                                timeout=30)
        if result.returncode == 0 or b"Field programs cannot include" not in result.stderr:
            raise RuntimeError("mixed configuration not explicitly rejected: " + flag)
        print("incompatible with field (expected compile rejection):", flag, flush=True)
    run([sys.executable, "-IB", root/"tests/fixture_case_test.py"])
    run([sys.executable, "-IB", root/"tests/test_fixture_build.py"])
