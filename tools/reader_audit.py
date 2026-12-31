"""Read-only consistency check of a complete, closed watch directory."""
from __future__ import annotations

import json
from pathlib import Path
import sys


def need(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    record = {}
    for key, value in pairs:
        need(key not in record, "duplicate JSON field")
        record[key] = value
    return record


def read(file):
    need(file.is_file() and not file.is_symlink() and file.stat().st_size <= 16 << 20, "missing or oversized file")
    with file.open("rb") as stream:
        for line in stream:
            need(line.endswith(b"\n"), "partial line")
            value = json.loads(line, object_pairs_hook=unique)
            need(type(value) is dict, "object expected")
            yield value


def key(row):
    for field in ("worker", "generation", "schema", "lane", "fixture", "opened_ns", "valid"):
        need(type(row[field]) is int, "invalid source type")
    need(row["schema"] == 1 and row["lane"] in (0, 2, 4) and row["valid"] == 1 and
         row["worker"] > 1 and 0 < row["generation"] < 2**32 and row["fixture"] in (0, 1)
         and 0 < row["opened_ns"] < 2**63, "unverified source")
    for text in ("run", "session"):
        need(type(row[text]) is str and 0 < len(row[text]) <= 36, "invalid epoch")
    return tuple(row[k] for k in ("run", "session", "worker", "fixture", "lane", "generation"))


def verify(ends, acknowledgements):
    """Require one acknowledgement per independently persisted object."""
    records = {}
    lanes = {}
    total = 0
    for row in ends:
        identity = key(row)
        need(row["kind"] == "reader-end" and identity not in records, "duplicate or mistyped reader")
        for field in ("end_ns", "limit_ns", "rows", "ignored", "accepted", "sent", "consumed",
                      "eof", "footer", "raw", "from_s", "until_s"):
            need(type(row[field]) is int, "invalid reader field")
        need(0 <= row["ignored"] <= row["rows"] < 2**31 and
             row["rows"] - row["ignored"] == row["accepted"] == row["sent"] == row["consumed"],
             "metadata not conserved")
        need(row["opened_ns"] <= row["end_ns"] <= row["limit_ns"] < 2**63, "reader timing")
        prior = lanes.get(identity[:-1])
        need(row["generation"] == (1 if prior is None else prior["generation"] + 1),
             "missing or reordered generation")
        if row["lane"] == 4:
            need(row["eof"] == row["footer"] == 1, "incomplete archive")
            if not row["fixture"]:
                need(row["raw"] == 0 and 0 < row["from_s"] < row["until_s"], "archive source")
                need(prior is None or prior["until_s"] == row["from_s"], "archive range")
        else:
            need(not prior and row["footer"] == 0, "duplicate resident stream")
        lanes[identity[:-1]] = row
        records[identity] = row
        total += row["rows"]
    need(records and len({(r["run"], r["fixture"]) for r in records.values()}) == 1, "mixed runs")
    sessions = {identity[:-1] for identity in lanes}
    need(all({ident[-1] for ident in lanes if ident[:-1] == epoch} == {0, 2, 4} for epoch in sessions),
         "incomplete reader set")
    seen = set()
    for ack in acknowledgements:
        identity = key(ack)
        need(ack["kind"] == "reader-ack" and identity in records and identity not in seen,
             "wrong or duplicate acknowledgement")
        source = records[identity]
        need(ack["opened_ns"] == source["opened_ns"] and type(ack["mono_ns"]) is int and
             source["end_ns"] <= ack["mono_ns"] <= source["limit_ns"], "acknowledgement identity or time")
        seen.add(identity)
    need(len(seen) == len(records), "missing acknowledgement")
    return {"sessions": len(sessions), "readers": len(records), "rows": total, "acknowledged": len(seen)}


def audit(directory):
    return verify(read(directory / "readers.jsonl"),
                  (r for r in read(directory / "events.jsonl") if r.get("kind") == "reader-ack"))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Supply the watch directory of a single closed run.")
    try:
        print(json.dumps(audit(Path(sys.argv[1])), sort_keys=True))
    except (ValueError, KeyError, OSError) as error:
        print(f"Reader evidence is incomplete ({error})", file=sys.stderr)
        raise SystemExit(1)
