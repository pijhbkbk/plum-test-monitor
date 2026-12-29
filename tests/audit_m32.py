"""Deterministic replay-only tests. No running application or real export required."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
from unittest import TestCase, defaultTestLoader, TextTestRunner

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from score_audit import audit, check_windows, launches_at_cutoff, load, need, rows


def event(seq, kind, instant, detail):
    return dict(attempt=3, boot="session-1", source=71, seq=seq, mono_ns=instant,
                kind=kind, detail=json.dumps(detail) if isinstance(detail, dict) else detail)


class Replay(TestCase):
    def setUp(self):
        self.meta = dict(run_id="fixture-run", adapter="metal_fixture", scope="all",
                         plan_sha256="a"*64, private=0, front_schema=2)
        self.step = dict(unit="point", mode="pace", side="A", stage="smoke-pace-A")
        self.attempt = dict(id="3", point="smoke-pace-A", pid="73", boot="session-1",
                            parent="71", birth="91", image_sha="b"*64, input_hash="a"*64,
                            started_mono="95", raw="256", reaped_ns="900000137", phase="committed",
                            arm_ok="0", eligible="0", **self.step)
        self.process = dict(role="A", source_image_sha256="c"*64, pck_sha256="d"*64,
                            assembly_sha256="e"*64)
        self.link = dict(role="A", source_sha="c"*64, pck="d"*64, assembly_sha="e"*64,
                         launch_sha="b"*64, argv_sha="f"*64, clock_sha="1"*64)
        self.detail = dict(pid=73, parent=71, birth_us=91, argv_sha256="f"*64,
                           sha="b"*64, assembly_sha256="e"*64, confirmed=1)
        self.intent = event(1, "intent", 96, {"point": "smoke-pace-A"})
        self.claim = event(2, "claim", 97, "host")
        self.launch = event(3, "launch", 100, self.detail)
        self.wait = event(4, "waitpid", 900000139, {"raw": 256})
        self.draw = event(4, "first-draw-read", 500, "400")
        self.row = dict(run="fixture-run", attempt=3, fixture=1, pid=73, birth_us=91,
                        mono_ns=900000110, focused=1, permission=1, screen_ok=1, onscreen=1,
                        window_id=8, x=100, y=120, width=640, height=400, clock_match=1,
                        front_schema=2, front_seq=1, begin_ns=660000110, front_ns=660000110,
                        foreground=1, key_window=-1)

    def launches(self, **changes):
        launch = dict(self.launch, detail=json.dumps(dict(self.detail, **changes)))
        return launches_at_cutoff(self.meta, [self.attempt], {"smoke-pace-A": self.step},
                                  {"3": self.process}, {"3": self.link},
                                  [self.intent, self.claim, launch, self.wait])

    def windows(self, *records, good=False, clock=None):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "rows.jsonl"
            path.write_text("".join(json.dumps(x)+"\n" for x in records))
            return check_windows(path, self.meta, self.attempt, self.launch, self.draw,
                                 qualified=good, identity=clock)

    def test_unconfirmed(self):
        for image in ("", "9"*64):
            self.attempt["image_sha"] = image
            self.launches(confirmed=0, sha=image)
            with self.assertRaisesRegex(ValueError, "confirmed image binding"):
                self.launches(confirmed=1, sha=image)

    def test_unconfirmed_cannot_pass(self):
        self.attempt.update(arm_ok="1", eligible="1")
        with self.assertRaisesRegex(ValueError, "confirmed image binding"):
            self.launches(confirmed=0)

    def test_no_eligibility(self):
        self.attempt.update(eligible="1")
        with self.assertRaisesRegex(ValueError, "failed arm marked eligible"):
            self.launches()

    def test_host_disagreement(self):
        self.claim["source"] += 1
        with self.assertRaisesRegex(ValueError, "host"):
            self.launches()

    def test_wait_rebound(self):
        for field, value in (("boot", "new"), ("source", 75), ("mono_ns", 500)):
            previous = self.wait[field]
            self.wait[field] = value
            with self.assertRaisesRegex(ValueError, "wait identity"):
                self.launches()
            self.wait[field] = previous

    def test_launch_types_and_identity(self):
        self.launches()
        for k, v in (("confirmed", True), ("confirmed", 1.0), ("confirmed", 2),
                     ("birth_us", 92), ("birth_us", 91.), ("pid", 73.), ("parent", 71.),
                     ("parent", 70), ("argv_sha256", "1"*64), ("assembly_sha256", "2"*64)):
            with self.subTest(field=k, value=v), self.assertRaises(ValueError):
                self.launches(**{k:v})

    def test_projection(self):
        def project(events):
            return launches_at_cutoff(self.meta, [self.attempt], {"smoke-pace-A": self.step},
                                      {"3": self.process}, {"3": self.link}, events)
        self.meta["scope"] = "range:0:1"
        self.attempt.update(phase="live", raw="", reaped_ns="")
        project([self.intent, self.claim, self.launch])
        self.attempt.update(phase="reaped", raw="256", reaped_ns="900000137")
        # A lower bound can exclude the launch. Do not invent a missing event.
        self.assertEqual(project([self.wait])[0], {})
        self.meta["scope"] = "all"
        with self.assertRaisesRegex(ValueError, "launch"):
            project([self.intent, self.claim, self.wait])

    def test_no_observation_required_on_failure(self):
        self.assertEqual(self.windows(), [])
        self.windows(dict(self.row, clock_match=-1))
        with self.assertRaisesRegex(ValueError, "clock not observed"):
            self.windows(good=True)

    def test_historical_window(self):
        self.meta.pop("front_schema")
        old = self.row.copy()
        for field in ("front_schema", "front_seq", "begin_ns", "front_ns", "foreground", "key_window"):
            old.pop(field)
        self.windows(old, good=True)
        self.windows(dict(old, focused=0, permission=0))
        self.meta["front_schema"] = 2
        with self.assertRaises(ValueError):
            self.windows(old)

    def test_incomplete_window_row(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"partial.jsonl"
            path.write_text(json.dumps(self.row))
            with self.assertRaisesRegex(ValueError, "partial window row"):
                check_windows(path, self.meta, self.attempt, self.launch, None)

    def test_private_and_safe_clock(self):
        with self.assertRaisesRegex(ValueError, "redaction"):
            self.windows(dict(self.row, clock_dev=1, clock_ino=1))
        self.meta["private"] = 1
        clock = dict(clock_dev=21, clock_ino=987)
        raw = dict(self.row, **clock)
        raw.pop("clock_match")
        self.windows(raw, good=True, clock=clock)
        self.windows(dict(raw, clock_ino=0, clock_dev=0))
        with self.assertRaisesRegex(ValueError, "clock identity"):
            self.windows(dict(raw, clock_ino=988), good=True, clock=clock)
        with self.assertRaisesRegex(ValueError, "redaction"):
            self.windows(self.row)

    def test_window_types_and_owner(self):
        for k, v in (("run", "another"), ("birth_us", 92), ("pid", 74), ("attempt", 1),
                     ("mono_ns", 99), ("mono_ns", 900000138), ("fixture", True),
                     ("screen_ok", True), ("clock_match", True), ("permission", False),
                     ("birth_us", 91.), ("attempt", 3.), ("pid", 73.), ("focused", True),
                     ("mono_ns", 900000110.), ("foreground", True), ("front_seq", 1.),
                     ("front_ns", 660000110.), ("key_window", -1.), ("key_window", 1),
                     ("window_id", 2**31), ("x", -2**31-1), ("onscreen", 2**32)):
            with self.subTest(field=k, value=v), self.assertRaises(ValueError):
                self.windows(dict(self.row, **{k:v}))

    def test_deadline_and_missing_sample(self):
        for n in (239999999, 240000000):
            self.windows(dict(self.row, mono_ns=self.row["begin_ns"]+n), good=True)
        late = dict(self.row, mono_ns=self.row["mono_ns"]+1)
        with self.assertRaisesRegex(ValueError, "front observation"):
            self.windows(late)
        self.windows(dict(late, foreground=-2, focused=0))
        for value in (0, -1, -2):
            record = dict(late if value == -2 else self.row, foreground=value, focused=0)
            if value < 0:
                record["front_ns"] = 0
            self.windows(record)
            with self.assertRaisesRegex(ValueError, "unqualified"):
                self.windows(record, good=True)
            with self.assertRaisesRegex(ValueError, "front observation"):
                self.windows(dict(record, focused=1))
        for changes in (dict(front_ns=0), dict(front_ns=1), dict(begin_ns=99),
                        dict(front_ns=self.row["mono_ns"]+1), dict(foreground=-2, focused=0)):
            with self.assertRaisesRegex(ValueError, "front observation"):
                self.windows(dict(self.row, **changes))

    def test_continuity_and_geometry(self):
        first = dict(self.row, begin_ns=420000110, front_ns=420000110, mono_ns=660000110)
        second = dict(self.row, begin_ns=660000111, front_ns=660000111, front_seq=2)
        self.windows(first, second, good=True)
        for change in (dict(front_seq=1), dict(mono_ns=660000110), dict(x=102),
                       dict(permission=0), dict(onscreen=2), dict(mono_ns=900000111),
                       dict(begin_ns=660000110), dict(front_ns=420000000)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.windows(first, dict(second, **change), good=True)

    def test_window_timing_bounds(self):
        self.attempt["reaped_ns"] = "28000000100"
        self.draw.update(detail="20000000100", mono_ns=20000000100)
        last = dict(self.row, begin_ns=28000000097, front_ns=28000000098, mono_ns=28000000100)
        self.windows(last, good=True)
        self.draw["detail"] = "20000000101"
        with self.assertRaisesRegex(ValueError, "first draw"):
            self.windows(last, good=True)
        self.draw["detail"] = "20000000099"
        with self.assertRaisesRegex(ValueError, "late window"):
            self.windows(last, good=True)


def replay_control(directory):
    """Mutate exactly one v2 sequence number in a disposable failed fixture copy."""
    manifest = load(directory/"manifest.json")
    need(manifest.get("adapter") == "metal_fixture" and manifest.get("scope") == "all" and
         manifest.get("front_schema") == 2 and manifest.get("engine_scores") == 0,
         "requires an extracted full v2 fixture export")
    expected = audit(directory)
    for attempt in rows(directory/"attempts.csv"):
        window = Path("watch/windows", attempt["id"]+".jsonl")
        if attempt["arm_ok"] == "0" and (directory/window).is_file():
            original = (directory/window).read_bytes()
            if b'"front_seq":2,' in original:
                break
    else:
        raise ValueError("requires a failed attempt with at least two observed window rows")
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder)/"fixture"
        shutil.copytree(directory, copy)
        sample = original.replace(b'"front_seq":2,', b'"front_seq":1,', 1)
        need(len(sample) == len(original) and sum(x != y for x, y in zip(sample, original)) == 1,
             "single field control")
        (copy/window).write_bytes(sample)
        sums = copy/"SHA256SUMS"
        checks = sums.read_bytes()
        old = hashlib.sha256(original).hexdigest().encode()
        new = hashlib.sha256(sample).hexdigest().encode()
        need(checks.count(old) == 1, "ambiguous window digest")
        sums.write_bytes(checks.replace(old, new))
        try:
            audit(copy)
        except ValueError as e:
            if str(e) != "front observation":
                raise
        else:
            raise AssertionError("reused foreground request accepted")
        (copy/window).write_bytes(original)
        sums.write_bytes(checks)
        need(audit(copy) == expected and (directory/window).read_bytes() == original, "replay restored")
    print("v2 fixture: duplicate front_seq rejected, original results reproduced")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--replay":
        replay_control(Path(sys.argv[2]).resolve(strict=True))
        raise SystemExit(0)
    need(len(sys.argv) == 1, "audit_m32.py [--replay EXTRACTED_FIXTURE]")
    suite = defaultTestLoader.loadTestsFromTestCase(Replay)
    result = TextTestRunner(stream=sys.stdout, verbosity=2).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
