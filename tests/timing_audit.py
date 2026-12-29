"""Read-only check of new watch timing records, with explicit legacy handling."""
import collections
import json
from pathlib import Path
import sys


def check(value, why):
    if not value:
        raise ValueError(why)


def validate(row):
    def number(name, low=0):
        n = row[name]
        check(type(n) is int and low <= n <= (1 << 63)-1, name)
        return n

    kind = row["kind"]
    core = kind == "core"
    check(kind in ("table", "core") and number("timing_schema") == 1, "record type")
    generation = number("generation", 1)
    check(number("request_id", 1) == generation * 3 + int(not core), "request generation")
    sample = number("queued_ns" if core else "sample_ns", 1)
    health = number("health_base_ns")
    sent = number("sent_ns", sample)
    control_limit = sample + 320_000_000
    if health:
        control_limit = min(control_limit, health + 5_500_000_000)
    limit = min(control_limit, sent + (240_000_000 if core else 230_000_000))
    check(number("request_deadline_ns") == limit, "earliest request deadline")
    decision = number("decision_ns", sent)
    state = number("request_status")
    pickup, end, reply = (number(k) for k in ("worker_begin_ns", "worker_end_ns", "reply_ns"))
    check(not pickup or sent <= pickup <= decision, "pickup")
    check(not end or pickup and pickup <= end <= decision, "service end")
    check(not reply or sent <= reply <= decision and (not end or end <= reply), "matched reply")
    check(state in (1, 2, 4), "request status")
    if state == 1:
        check(reply and end and decision <= limit, "request accepted without proof")
    if state == 2:
        check(decision >= limit, "premature expiration")
    if core:
        check(number("deadline_ns") == control_limit, "commit deadline")
        commit = number("committed_ns", decision)
        check(not number("qualified") or number("status") == 1, "unqualified core")
        if number("status") == 1:
            check(state == 1 and commit <= control_limit, "stale core")
    else:
        check(number("end_ns") == decision and number("valid") == int(state == 1),
              "optional status")
        check((number("count", -1) >= 0) == (state == 1), "optional count")
    return (sample, generation, health)


def controls(row):
    variants = [("request_id", row["request_id"]+1), ("timing_schema", True),
                ("worker_begin_ns", row["sent_ns"]-1), ("worker_end_ns", row["decision_ns"]+1),
                ("reply_ns", row["decision_ns"]+1), ("decision_ns", row["sent_ns"]-1),
                ("request_deadline_ns", row["request_deadline_ns"]+1),
                ("worker_begin_ns", 0), ("worker_end_ns", 0), ("reply_ns", 0)]
    for name, value in variants:
        try:
            validate(dict(row, **{name: value}))
        except ValueError:
            continue
        raise AssertionError("accepted invalid timing: " + name)
    return len(variants)


def run(folder):
    manifest = json.loads((folder / "manifest.json").read_bytes())
    modern = manifest.get("timing_schema") == 1
    rows = [json.loads(line) for line in (folder / "watch/events.jsonl").read_bytes().splitlines()]
    counts, pending, seen = collections.Counter(), set(), set()
    for r in rows:
        kind = r.get("kind")
        if kind not in ("core", "table"):
            continue
        if not modern:
            check("timing_schema" not in r, "mixed legacy and current data")
            counts["legacy_unmeasured"] += 1
            continue
        key = validate(r)
        if kind == "core":
            check(key not in seen, "duplicate core")
            seen.add(key)
            pending.add(key)
        else:
            check(key in pending, "unpaired table")
            pending.remove(key)
        if not counts[kind] and r["request_status"] == 1:
            counts["counterexamples"] += controls(r)
        counts[kind] += 1
    if modern and manifest["adapter"] == "metal_fixture":
        check(counts["core"] and counts["table"] and not pending and counts["counterexamples"] == 20,
              "incomplete positive fixture telemetry")
    return dict(counts, missing_table=len(pending))


if __name__ == "__main__":
    for path in sys.argv[1:]:
        print(Path(path).name, json.dumps(run(Path(path)), sort_keys=True))
