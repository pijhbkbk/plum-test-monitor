"""Small, signer-free checks for the fixed fixture builder and field inventory."""
from pathlib import Path
from unittest.mock import patch
import unittest
import tempfile
import os
import sys
import runpy
sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixture_apps


class Build(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.out = self.base / "Release"
        self.contents = self.out / "Plum Test Monitor.app/Contents"
        self.fixture = self.contents / "MacOS/ptm-fixture"
        self.fixture.parent.mkdir(parents=True)
        self.fixture.write_bytes(b"synthetic source")
        self.lib = self.out / "libplum_clock.dylib"
        self.lib.write_bytes(b"fake clock")

    @patch("fixture_apps.subprocess.run")
    def test_factory(self, record):
        def fake(args, **_):
            target = args[-1]
            if "--sign" in args and target.is_dir():
                (target/"Contents/MacOS/PlumRTS").write_bytes(target.name.encode())
        record.side_effect = fake
        fixture_apps.main(self.out)
        targets = [c.args[0][-1] for c in record.call_args_list]
        self.assertEqual(targets, [self.lib]*2 +
                         [self.contents/"Helpers"/("PTM-"+s+".app") for s in "AACC"])
        with self.assertRaises(FileExistsError):
            fixture_apps.main(self.out)
        self.assertEqual(len(record.call_args_list), 6)
        self.assertEqual(self.fixture.read_bytes(), b"synthetic source")

    @patch("fixture_apps.subprocess.run")
    def test_reject_field(self, record):
        field = self.base / "Field"
        self.out.rename(field)
        with self.assertRaises(ValueError):
            fixture_apps.main(field)
        record.assert_not_called()

    @patch("fixture_apps.subprocess.run")
    def test_reject_link(self, record):
        os.link(self.lib, self.out/"alias")
        with self.assertRaises(ValueError):
            fixture_apps.main(self.out)
        record.assert_not_called()

    def test_inventory(self):
        app = self.base/"Field/Plum Test Monitor.app"
        files = app/"Contents"
        for entry in ("Info.plist", "_CodeSignature/CodeResources", "MacOS/ptm", "MacOS/ptm-sampler",
                      "MacOS/ptm-watch", "MacOS/PlumTestMonitor"):
            p = files/entry
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"inventory only")
        def inspect():
            with patch.object(sys, "argv", ["field_contents.py", str(app)]):
                runpy.run_path(str(Path(__file__).with_name("field_contents.py")))
        with patch("builtins.print"):
            inspect()
        extra = files/"MacOS/ptm-fixture"
        extra.write_bytes(b"extra")
        with self.assertRaises(ValueError):
            inspect()
        extra.unlink()
        (files/"MacOS/ptm").write_bytes(b"PTM_M31_FAULT")
        with self.assertRaises(ValueError):
            inspect()


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
