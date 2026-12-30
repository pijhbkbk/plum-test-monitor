"""Disposable packages for the M3.1 static negative checks only.

No arguments from plans or the environment. The caller checks the sealed pair
with bundle-test. The fixed test directory is never used for a normal run.
"""
from pathlib import Path
import hashlib
import json
import os
import plistlib
import shutil
import stat
import subprocess
from fixture_apps import old_pack

CASES = ("A", "C", "AC", "symlink", "hardlink", "overlay", "project", "alternate",
         "trailer", "half", "signature", "code", "rights", "clock", "plist", "source",
         "source-link")
FILES = {"MacOS/PlumRTS": "launch_image_sha256",
         "Frameworks/libplum_clock.dylib": "clock_sha256",
         "Resources/PlumRTS.pck": "pck_sha256",
         "Info.plist": "plist_sha256",
         "_CodeSignature/CodeResources": "resources_sha256"}


def expect(value, label):
    if not value:
        raise ValueError("fixture boundary: " + label)


def _node(path, directory=False):
    st = path.lstat()
    expect(path.is_absolute() and path.resolve(strict=True) == path and
           st.st_uid == os.getuid() and not st.st_mode & 0o022 and
           (stat.S_ISDIR(st.st_mode) if directory else
            stat.S_ISREG(st.st_mode) and st.st_nlink == 1), "private local copy")
    return st.st_dev, st.st_ino


def _contents(root, side):
    return root / side / "PlumRTS.app" / "Contents"


def _snapshot(root, side):
    folder = _contents(root, side)
    for node in (root, folder.parent.parent, folder.parent, folder):
        _node(node, True)
    expect({p.name for p in folder.parent.iterdir()} == {"Contents"}, "bundle shape")
    expected = set(FILES) | {str(Path(k).parent) for k in FILES if "/" in k}
    expect({str(p.relative_to(folder)) for p in folder.rglob("*")} == expected, "contents")
    for p in expected - set(FILES):
        _node(folder / p, True)
    for p in FILES:
        _node(folder / p)
    info = plistlib.loads((folder / "Info.plist").read_bytes())
    expect(info.get("CFBundleIdentifier") == "org.plumlab.fixture." + side and
           info.get("CFBundleExecutable") == "PlumRTS" and
           info.get("CFBundlePackageType") == "APPL", "fixture bundle")
    return {name: hashlib.sha256((folder / name).read_bytes()).hexdigest() for name in FILES}


class FixtureCase:
    """Create once, then apply one fixed signed variation to that copy only."""

    def __init__(self, private, name):
        expect(name in CASES, "unknown case")
        _node(private, True)
        expect(private.name == "private" and not private.stat().st_mode & 0o077, "case root")
        sealed = private / "retry and publish" / "assembly"
        self.root = private / ("mutation-" + name)
        self.name = name
        _node(sealed, True)
        _node(sealed / "manifest.json")
        meta = json.loads((sealed / "manifest.json").read_bytes())
        expect(type(meta["fixture"]) is int and meta["fixture"] == 1 and
               meta["release_pack"] == "bundle_resources_v1", "synthetic manifest")
        self.original = {}
        for side in "AC":
            expected = meta[side]
            snap = _snapshot(sealed, side)
            expect(expected["role"] == side and
                   expected["identifier"] == "org.plumlab.fixture." + side and
                   all(snap[k] == expected[key] for k, key in FILES.items()) and
                   snap["Resources/PlumRTS.pck"] == meta["pck_sha256"], "sealed bytes")
            self.original[side] = snap
        shutil.copytree(sealed, self.root, symlinks=True)
        self.identity = _node(self.root, True)
        self.used = False

    def signed_variation(self):
        name = self.name
        expect(not self.used and name in ("A", "C", "AC", "rights", "clock", "code", "plist"),
               "unsigned or repeated case")
        self.used = True
        expect(_node(self.root, True) == self.identity, "changed root")
        for side in "AC":
            expect(_snapshot(self.root, side) == self.original[side], "copy drift")
        for side in name if name in ("A", "C", "AC") else "A":
            folder = _contents(self.root, side)
            app = folder.parent
            extra = []
            if name in ("A", "C", "AC"):
                (folder / "Resources/PlumRTS.pck").write_bytes(old_pack())
            elif name == "code":
                code = self.root / "tiny.c"
                with code.open("x") as out:
                    out.write("int main(void){return 42;}\n")
                subprocess.run(["/usr/bin/clang", "-arch", "arm64", code, "-o",
                                folder / "MacOS/PlumRTS"], check=True, timeout=60)
            elif name == "rights":
                rights = self.root / "test.plist"
                with rights.open("xb") as out:
                    out.write(plistlib.dumps({"org.plumlab.synthetic": True}))
                extra = ["--entitlements", rights]
            elif name == "clock":
                lib = folder / "Frameworks/libplum_clock.dylib"
                subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none",
                                "--identifier", "org.plumlab.synthetic-clock", lib],
                               capture_output=True, check=True, timeout=15)
                subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", lib],
                               capture_output=True, check=True, timeout=15)
            elif name == "plist":
                info = folder / "Info.plist"
                doc = plistlib.loads(info.read_bytes())
                doc["CFBundleName"] = "not the registered source"
                info.write_bytes(plistlib.dumps(doc))
            # Confirm the object is still the isolated, synthetic copy.
            expect(_node(self.root, True) == self.identity, "copy replaced")
            now = _snapshot(self.root, side)
            changed = {"clock": "Frameworks/libplum_clock.dylib", "plist": "Info.plist",
                       "code": "MacOS/PlumRTS", "rights": None}.get(name, "Resources/PlumRTS.pck")
            expect(all(now[k] == self.original[side][k] for k in FILES if k != changed),
                   "unrelated change")
            subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none",
                            *extra, app], capture_output=True, check=True, timeout=15)
            subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", app],
                           capture_output=True, check=True, timeout=15)
