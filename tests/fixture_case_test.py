"""Test the actual regression helper with inert data and a recording-only subprocess."""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fixture_case import CASES, FILES, FixtureCase


class Boundary(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.private = Path(temp.name).resolve() / "private"
        self.private.mkdir(mode=0o700)
        self.sealed = self.private / "retry and publish/assembly"
        self.manifest = self.sealed / "manifest.json"
        doc = dict(fixture=1, release_pack="bundle_resources_v1")
        for side in "AC":
            base = self.sealed / side / "PlumRTS.app/Contents"
            identifier = "org.plumlab.fixture." + side
            doc[side] = dict(role=side, identifier=identifier)
            for name, key in FILES.items():
                path = base / name
                path.parent.mkdir(parents=True, exist_ok=True)
                data = name.encode()
                if name == "Info.plist":
                    data = plistlib.dumps(dict(CFBundleIdentifier=identifier, CFBundleExecutable="PlumRTS",
                                               CFBundlePackageType="APPL"))
                path.write_bytes(data)
                doc[side][key] = hashlib.sha256(data).hexdigest()
        doc["pck_sha256"] = doc["A"]["pck_sha256"]
        self.manifest.write_text(json.dumps(doc))
        stub = patch("fixture_case.subprocess.run")
        self.calls = stub.start()
        self.addCleanup(stub.stop)

    def test_route(self):
        signed = {"A": 1, "C": 1, "AC": 2, "rights": 1, "code": 1, "clock": 2, "plist": 1}
        self.assertEqual(len(set(CASES)), 17)
        for key in CASES:
            with self.subTest(key=key):
                self.calls.reset_mock()
                target = FixtureCase(self.private, key)
                if key not in signed:
                    with self.assertRaises(ValueError):
                        target.signed_variation()
                    self.calls.assert_not_called()
                    continue
                target.signed_variation()
                expected = ["A", "C"] if key == "AC" else ["C"] if key == "C" else ["A"]
                paths = [target.root / side / "PlumRTS.app" for side in expected]
                if key == "clock":
                    paths.insert(0, paths[0] / "Contents/Frameworks/libplum_clock.dylib")
                args = [call.args[0] for call in self.calls.call_args_list]
                self.assertEqual(len(args), signed[key]*2 + (key == "code"))
                if key == "code":
                    cmd = args.pop(0)
                    self.assertEqual(cmd[0], "/usr/bin/clang")
                    self.assertEqual(cmd[-1], paths[0] / "Contents/MacOS/PlumRTS")
                for path, sign, check in zip(paths, args[::2], args[1::2], strict=True):
                    self.assertEqual(sign[:5], ["/usr/bin/codesign", "--force", "--sign", "-",
                                                "--timestamp=none"])
                    self.assertEqual(sign[-1], path)
                    self.assertEqual(check, ["/usr/bin/codesign", "--verify", "--deep", "--strict", path])
                with self.assertRaises(ValueError):
                    target.signed_variation()
                with self.assertRaises(FileExistsError):
                    FixtureCase(self.private, key)

    def test_wrong_domain(self):
        doc = json.loads(self.manifest.read_bytes())
        for bad in (0, True, "1", None):
            self.manifest.write_text(json.dumps(dict(doc, fixture=bad)))
            with self.assertRaises(ValueError):
                FixtureCase(self.private, "A")
        self.manifest.write_text(json.dumps(doc))
        with self.assertRaises(ValueError):
            FixtureCase(self.private, "../A")
        self.assertFalse((self.private / "mutation-A").exists())
        self.calls.assert_not_called()

    def test_wrong_id(self):
        p = self.sealed / "A/PlumRTS.app/Contents/Info.plist"
        doc = plistlib.loads(p.read_bytes())
        doc["CFBundleIdentifier"] = "local.plum.r4lab"
        p.write_bytes(plistlib.dumps(doc))
        with self.assertRaisesRegex(ValueError, "fixture bundle"):
            FixtureCase(self.private, "A")
        self.calls.assert_not_called()

    def test_drift(self):
        case = FixtureCase(self.private, "clock")
        (case.root / "A/PlumRTS.app/Contents/Resources/PlumRTS.pck").write_bytes(b"drift")
        with self.assertRaisesRegex(ValueError, "copy drift"):
            case.signed_variation()
        self.calls.assert_not_called()

    def test_root_replaced(self):
        case = FixtureCase(self.private, "code")
        case.root.rename(self.private / "held")
        case.root.mkdir()
        with self.assertRaisesRegex(ValueError, "changed root"):
            case.signed_variation()
        self.calls.assert_not_called()

    def test_links(self):
        for key in ("clock", "AC", "rights"):
            case = FixtureCase(self.private, key)
            leaf = case.root / "A/PlumRTS.app/Contents/MacOS/PlumRTS"
            original = self.sealed / "A/PlumRTS.app/Contents/MacOS/PlumRTS"
            if key == "rights":
                (case.root / "test.plist").symlink_to(original)
            else:
                leaf.unlink()
                if key == "clock":
                    leaf.symlink_to(original)
                else:
                    os.link(original, leaf)
            with self.assertRaises((ValueError, FileExistsError)):
                case.signed_variation()
            if key == "AC":
                leaf.unlink()
        self.calls.assert_not_called()


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
