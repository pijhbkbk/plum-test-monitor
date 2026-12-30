"""Round trip generated C evidence. A mutation changes only an isolated fixture."""
from __future__ import annotations

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from reader_audit import audit, read, verify
from score_audit import check_windows


def reject(expected, operation):
    try:
        operation()
    except ValueError as error:
        if str(error) != expected:
            raise
        return
    raise AssertionError(f"accepted {expected}")


def projected(root):
    source = root / "window-data/projected.jsonl"
    rows = list(read(source))
    run = "11111111-1111-1111-1111-111111111111"
    manifest = dict(front_schema=2, observation_schema=1, private=0, run_id=run,
                    adapter="metal_fixture", scope="all")
    attempt = dict(id="1", pid="72", birth="91", reaped_ns="10065000000", parent="74", boot="mock")
    launch = dict(mono_ns=9_000_000_000)
    draw = dict(detail="10000000000", source=74, boot="mock")

    def check(data, meta=manifest, good=True):
        path = root / "projection-copy.jsonl"
        path.write_text("".join(json.dumps(row) + "\n" for row in data), encoding="utf-8")
        return check_windows(path, meta, attempt, launch, draw, qualified=good)

    if len(check(rows)) != 2:
        raise AssertionError("missing projected observations")
    for key, value, reason in (
        ("front_raw", 0, "foreground projection"),
        ("due_ns", rows[1]["due_ns"] - 1, "window phase"),
        ("arrived_ns", rows[1]["mono_ns"] - 1, "window phase"),
        ("cg_begin_ns", rows[1]["cg_end_ns"] + 1, "window query"),
        ("prior_id", 0, "original window identity"),
        ("level_zero", 2, "changed window"),
        ("permit_return_ns", rows[1]["permit_return_ns"] + 1, "replaced permission source"),
        ("permit_publish_ns", rows[1]["begin_ns"] + 1, "permission source"),
        ("surface", 2, "original window identity"),
    ):
        bad = [rows[0], dict(rows[1], **{key: value})]
        reject(reason, lambda: check(bad))
    old = dict(manifest)
    del old["observation_schema"]
    reject("failed window redaction", lambda: check(rows, old))
    reject("unknown observation schema", lambda: check(rows, dict(manifest, observation_schema=True)))
    late = dict(rows[0], foreground=-2, focused=0, mono_ns=10_240_000_002, arrived_ns=10_240_000_003)
    attempt["reaped_ns"] = "10250000000"
    check([late], good=False)
    reject("unqualified post-draw window", lambda: check([late]))
    print("observation projection, late target, schema selection and source conflicts PASS")


def readers(root):
    directory = root / "reader-data/watch"
    result = audit(directory)
    if result != dict(sessions=1, readers=3, rows=25, acknowledged=3):
        raise AssertionError("synthetic transport did not balance")
    records = list(read(directory / "retained.jsonl"))[:22]
    ack = list(read(directory / "generations.jsonl"))[:22]
    if verify(records, ack)["readers"] != 22:
        raise AssertionError("wrong generation count")
    reject("duplicate or mistyped reader", lambda: verify(records + records[-1:], ack))
    reject("missing acknowledgement", lambda: verify(records, ack[:-1]))
    reject("wrong or duplicate acknowledgement", lambda: verify(records, ack + ack[-1:]))
    reject("missing or reordered generation", lambda: verify(records[:11] + records[12:], ack))
    reject("metadata not conserved", lambda: verify([*records[:-1], dict(records[-1], consumed=1)], ack))
    reject("unverified source", lambda: verify([*records[:-1], dict(records[-1], valid=0)], ack))
    wrong = [*ack[:-1], dict(ack[-1], opened_ns=ack[-1]["opened_ns"] + 1)]
    reject("acknowledgement identity or time", lambda: verify(records, wrong))
    print("reader audit, unique ranges, sent/consumed counts and acknowledgement substitution PASS")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Supply the synthetic observation test output.")
    destination = Path(sys.argv[1])
    projected(destination)
    readers(destination)
