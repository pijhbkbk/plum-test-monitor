"""Check an extracted, de-identified phase with the local code only.

The tables must already have been acquired and bound by a separate trusted
reader. This command never imports Python from the phase directory.
"""
from pathlib import Path
import json
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import recompute
import verify


def main(path):
    if not path.is_dir() or path.is_symlink() or any(p.is_symlink() for p in path.rglob("*")):
        raise ValueError("expected an extracted phase directory without links")
    root=path.resolve()
    if verify.verify(root/"numbers"):
        return 2
    print(json.dumps(recompute.analyze(root),sort_keys=True))
    return 0


if __name__=="__main__":
    if len(sys.argv)!=2:
        raise SystemExit("usage: python3 -IB tools/lifecycle/check.py PHASE_DIRECTORY")
    try:
        raise SystemExit(main(Path(sys.argv[1])))
    except (OSError, ValueError, TypeError, ArithmeticError, LookupError) as e:
        print("unverified:", e, file=sys.stderr)
        raise SystemExit(2)
