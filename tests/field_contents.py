"""Read-only inspection of a public PTM field build. Does not launch the app."""
from pathlib import Path
import sys

app = Path(sys.argv[1]).absolute()
folder = app / "Contents"
tools = {"ptm", "ptm-watch", "ptm-sampler", "PlumTestMonitor"}
mac = folder / "MacOS"
required = {"MacOS/" + tool for tool in tools} | {"Info.plist", "_CodeSignature/CodeResources"}
entries = {str(p.relative_to(folder)) for p in folder.rglob("*") if not p.is_dir()}
if (app.name != "Plum Test Monitor.app" or app.parent.name != "Field" or
        app.resolve(strict=True) != app or entries != required or
        any(p.is_symlink() for p in app.rglob("*")) or (folder / "Helpers").exists()):
    raise ValueError("unexpected field contents")
core = (mac / "ptm").read_bytes()
for marker in (b"PTM_M31_FAULT", b"PTM_FAULT", b"PTM_INJECT", b"PTM_METAL_FAULT",
               b"PTM_ROLE_FAULT", b"PTM_TEST_WINDOW", b"fixture-injection"):
    if marker in core:
        raise ValueError("fixture hook in field program")
print("field inventory only: four expected names, no fixture file or listed core hook marker")
