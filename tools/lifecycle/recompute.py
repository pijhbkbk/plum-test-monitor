"""Rebuild additional R4 review tables using redacted integers only.

Input layout: a phase folder with telemetry/, numbers/, focus/ and watch/.
No runtime imports, launch capability, device access or platform dependencies.
"""

from pathlib import Path
from collections import defaultdict
import csv, json, math, sys

MS = 10**6
NA = ("", "NA")


def need(value, why):
    if not value:
        raise ValueError(why)


def n(v):
    if v is None or v in NA:
        return None
    need(isinstance(v, str) and str(int(v)) == v, "canonical decimal")
    return int(v)


def dec(v):
    if v in NA:
        return None
    result = float(v)
    need(math.isfinite(result), "finite gauge")
    return result


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        it = csv.DictReader(f, strict=True)
        need(it.fieldnames and len(set(it.fieldnames)) == len(it.fieldnames), "ambiguous header")
        for d in it:
            need(None not in d and None not in d.values(), "truncated row")
            yield d


def exact(keys):
    d = dict(keys)
    need(len(keys) == len(d), "repeated key")
    return d


def read(path):
    return json.loads(
        path.read_bytes(), object_pairs_hook=exact, parse_constant=lambda v: need(False, "nonfinite")
    )


def times(record, names):
    return tuple(n(record.get(k)) for k in names.split())


def rank(values, p):
    return values[(p * len(values) + 99) // 100 - 1] if values else None


def gauges(src, fixture):
    groups = defaultdict(list)
    valid = 0
    points = 0
    last_mono = None
    for j, q in enumerate(rows(src / "gpu-samples.csv"), 1):
        points += 1
        need(n(q["tick"]) == j, "GPU ordinal")
        mono, begin, end, returned = times(q, "mono_ns start_ns returned_ns write_return_ns")
        need(last_mono is None or mono > last_mono, "GPU tick order")
        last_mono = mono
        value = dec(q["verified_pct"])
        if value is not None:
            valid += 1
            need(
                not fixture
                and q["status"] == "ok"
                and q["device"] == "default-metal-panel"
                and q["source"] == "IOAccelerator.PerformanceStatistics"
                and q["field"] == "Device Utilization %"
                and q["unit"] == "percent-sign"
                and n(q["matches"]) == 1
                and n(q["nodes"]) >= 1
                and n(q["type"]) > 0
                and n(q["rc"]) == 0
                and mono <= begin <= end <= returned
                and q["issue"] in NA,
                "GPU provenance",
            )
            need(
                0 <= value <= 100
                and value == float(q["raw"]) == float(q["converted"]) == float(q["csv_value"]),
                "GPU unit or rounding",
            )
        need(
            q["source_time"] == "NA"
            and q["source_sequence"] == "NA"
            and (q["fresh"] == "-1" or value is None),
            "invented device update clock",
        )
        groups["all"].append(value)
        groups[q["stage"]].append(value)
        if n(q["attempt"]):
            groups["a" + q["attempt"]].append(value)
    seen = set()
    for g in rows(src / "gpu-crosscheck.csv"):
        label = g["stage"]
        need(label not in seen, "duplicate GPU summary")
        seen.add(label)
        values = groups[label]
        reliable = sorted(v for v in values if v is not None)
        need(
            times(g, "n available missing") == (len(values), len(reliable), len(values) - len(reliable)),
            "GPU counts",
        )
        for key, percent in [("p50", 50), ("p95", 95), ("p99", 99), ("peak", 100)]:
            need(rank(reliable, percent) == dec(g[key]), "GPU rank")
        high = sum(x >= 98 for x in reliable)
        longest = length = 0
        prev = None
        for v in values:
            length = 0 if v is None else (length + 1 if prev == v else 1)
            longest = max(length, longest)
            prev = v
        need(
            n(g["ge98"]) == (high if reliable else None)
            and n(g["longest_equal"]) == (longest or None)
            and dec(g["ge98_pct"]) == (100 * high / len(reliable) if reliable else None)
            and g["independent"] == g["update_rate_hz"] == "NA",
            "GPU repetition or invented evidence",
        )
    need(seen == set(groups), "missing GPU summary")
    return points, valid


def faults(src):
    seen = set()
    refs = set()
    first = 0
    for item in rows(src / "direct-faults.csv"):
        event = (n(item["attempt"]), n(item["detected_ns"]), item["reason"])
        row, lock = times(item, "line latch_line")
        need(
            event not in seen and min(row, lock) > 0 and row != lock and row not in refs and lock not in refs,
            "duplicate fault",
        )
        seen.add(event)
        refs.update((row, lock))
        need(
            event[0] >= 0
            and event[2] not in NA
            and event[1] <= n(item["started_ns"]) <= n(item["completed_ns"])
            and n(item["priority"]) > 0
            and times(item, "first saved error") in ((1, 1, 0), (0, 0, 17)),
            "fault receipt",
        )
        first += n(item["first"])
    need(first == int(bool(seen)), "missing first-fault publication")
    return len(seen)


def service(src):
    total = aux = errors = 0
    keys = set()
    for r in rows(src / "service-intervals.csv"):
        total += 1
        key = times(r, "epoch generation request")
        need(key not in keys and r["channel"] in ("core", "table"), "duplicate service")
        keys.add(key)
        table = r["channel"] == "table"
        aux += table
        sample, sent, health, decision, cap = times(
            r, "sample_ns sent_ns health_origin_ns decision_ns effective_ns"
        )
        nominal = sample + 230 * MS if table else sent + 240 * MS
        core = min(sample + 320 * MS, health + 5500 * MS) if health is not None else sample + 320 * MS
        matched = sample <= sent <= decision and cap == min(core, nominal) and n(r["nominal_ns"]) == nominal
        need(times(r, "sample_cost_ns sent_cost_ns") == (decision - sample, decision - sent), "cost origin")
        if n(r["status"]) == 1:
            a, b, c, d = times(r, "worker_start_ns worker_end_ns reply_ns decoded_ns")
            matched = (
                matched
                and all(v is not None for v in (a, b, c, d))
                and sent <= a <= b <= c <= d <= decision <= cap
            )
        if not table:
            matched = (
                matched
                and n(r["core_limit_ns"]) == core
                and (n(r["core_status"]) != 1 or n(r["identity_ns"]) <= n(r["core_committed_ns"]) <= core)
            )
        need(n(r["match"]) == int(matched), "request timing differs from primary")
        errors += not matched
    p = late = 0
    for e in rows(src / "permission.csv"):
        p += 1
        a, b, c, d, t = times(e, "start_ns call_ns end_ns published_ns deadline_ns")
        need(
            a + 240 * MS == t
            and a <= b <= c <= d
            and c - b == n(e["call_elapsed_ns"])
            and d - a == n(e["total_ns"])
            and n(e["fresh"]) in (0, 1),
            "permission timings",
        )
        if n(e["fresh"]):
            need(d <= t, "late value reused")
        else:
            late += 1
    return total, aux, errors, p, late


def visual(r,panel=(0,0,1440,900)):
    left,top,width,height=panel
    x, y, w, h = [dec(r[v]) for v in ("x", "y", "w", "h")]
    if x is not None:
        checks = [
            (64, x >= left and y >= top and w > 0 and h > 0 and x + w <= left+width and y + h <= top+height),
            (2, w == 640),
            (4, 400 <= h <= 460),
            (8, x == int(x)),
            (16, y == int(y)),
            (32, h == int(h)),
        ]
        need(
            n(r["filter_mask"]) == 1 + sum(bit for bit, ok in checks if ok)
            and n(r["first_filter"]) == next((bit for bit, ok in checks if not ok), 0),
            "rect projection",
        )
    else:
        need(n(r["filter_mask"]) == 0 and y is w is h is None, "unknown rectangle")
    start, mono, identity, publish, arrival = times(r, "begin_ns mono_ns identity_ns publish_ns arrived_ns")
    need(
        start <= mono <= identity <= publish <= arrival and arrival - mono == n(r["writer_lag_ns"]),
        "window order",
    )
    need(
        n(r["front_value"]) in (-1, 0, 1)
        and n(r["foreground"]) in (-2, -1, 0, 1)
        and (n(r["foreground"]) == -2 or n(r["foreground"]) == n(r["front_value"])),
        "front projection",
    )
    good = (
        times(r, "foreground front_value permission screen_ok surface query filter_mask")
        == (1, 1, 1, 1, 1, 8, 127)
        and identity - start <= 240 * MS
    )
    need(n(r["qualified_sample"]) == int(good), "ineligible positive")
    return good


def ending(record, observations):
    """Rebuild the periodic finding and the later, non-scoring inspection independently."""
    draw, wait = times(record, "draw_receive_ns direct_reap_ns")
    appearance = "no_direct_disappearance"
    when = None
    for o in observations:
        t, confirmed, a, b, c = times(o, "mono_ns identity_ns lookup_begin_ns lookup_end_ns cg_end_ns")
        if (
            draw is None
            or wait is None
            or not draw <= t <= confirmed <= wait
            or n(o["query"]) != 4
            or n(o["prior"]) <= 0
            or not a
            or not b
            or not a <= b <= c
            or times(o, "permission screen_ok") != (1, 1)
        ):
            continue
        state = times(o, "surface prior_exists")
        if state in ((2, 1), (0, 0)):
            appearance = "present_offscreen" if state == (2, 1) else "absent"
            when = t
            break
    need(
        appearance == record["original_window_state"] and when == n(record["first_source_ns"]),
        "periodic window state",
    )
    event = record["supplemental"]
    value = n(record["supplemental_state"])
    if event in NA or event == "terminal-skip":
        need(
            value is None
            and n(record["supplemental_reported"]) is None
            and n(record["supplemental_start"]) is None
            and n(record["supplemental_end"]) is None,
            "invented follow-up",
        )
        if event == "terminal-skip":
            need(n(record["supplemental_skip"]) > 0, "unexplained skip")
        return
    need(event == "terminal-lookup" and n(record["supplemental_skip"]) is None, "unknown follow-up")
    seq, alias, linked = times(
        record, "supplemental_sequence supplemental_reference supplemental_prerequisite"
    )
    a, b, due, latest, existing = times(
        record,
        "supplemental_start supplemental_end supplemental_due_ns supplemental_limit_ns prior_still_present_ns",
    )
    actual, identity, cont, seen, reported = times(
        record,
        "supplemental_raw supplemental_identity supplemental_continuous supplemental_wait_ns supplemental_reported",
    )
    need(
        actual in (-1, 0, 1, 2)
        and linked in (0, 1)
        and identity in (0, 1)
        and cont in (0, 1)
        and reported in (-1, 0, 1)
        and existing < due < latest,
        "lookup domain",
    )
    measured = (
        actual
        if actual in (0, 1)
        and identity
        and cont
        and a is not None
        and b is not None
        and due <= a <= b < latest
        and (seen is None or b < seen)
        else -1
    )
    need(reported == measured, "diagnostic bounds")
    need(
        value == (measured if linked and wait is not None and b is not None and b < wait else -1),
        "follow-up chronology",
    )
    if not linked:
        return
    need(2 <= seq <= len(observations), "follow-up index")
    positive, last = observations[seq - 2 : seq]
    notice = n(record["supplemental_receipt_ns"])
    need(
        times(last, "sequence prior prior_exists surface query") == (seq, alias, 1, 2, 4)
        and n(last["scanned"]) > 0
        and n(last["lookup_end_ns"]) == existing
        and n(positive["window"]) == alias
        and alias > 0
        and times(positive, "surface query foreground front_value screen_ok permission") == (1, 8, 1, 1, 1, 1)
        and times(last, "screen_ok permission") == (1, 1)
        and notice == n(record["terminal_ns"])
        and notice < n(positive["begin_ns"]) <= n(last["lookup_begin_ns"])
        and latest == min(n(last["due_ns"]) + 50 * MS, n(last["begin_ns"]) + 240 * MS),
        "follow-up source",
    )
    need(not n(record["original_eligibility"]), "supplemental result gave credit")


def exchange(src, record, observations, ready):
    f = src / "handoff" / (record["attempt"] + ".csv")
    credited = n(record["original_eligibility"]) == 1
    if not f.exists():
        need(not credited, "no transcript")
        return False
    data = defaultdict(list)
    last = defaultdict(int)
    for m in rows(f):
        role = m["role"]
        need(
            role in ("host", "scene") and n(m["version"]) == 4304 and n(m["instance"]) == 1,
            "channel identity",
        )
        last[role] += 1
        need(n(m["seq"]) == last[role] and n(m["kind"]) in (1, 2, 3), "message order")
        data[role, n(m["kind"])].append(m)
        envelope = ("framing", "body_bytes", "release_bytes", "release_start_ns", "release_end_ns")
        if n(m["kind"]) == 2 and role == "host":
            need(
                times(m, "framing body_bytes release_bytes") == (2, 224, 32)
                and n(m["observed_ns"])
                <= n(m["release_start_ns"])
                <= n(m["release_end_ns"])
                <= n(record["direct_reap_ns"]),
                "publication envelope",
            )
        else:
            need(all(m.get(k) in NA for k in envelope), "foreign envelope")
        if n(m["kind"]) != 2:
            continue
        first, end = times(m, "first_sample sample")
        need(0 < first < end <= len(observations), "ticket extent")
        segment = observations[first - 1 : end]
        need(
            n(segment[-1]["cg_begin_ns"]) - n(segment[0]["cg_end_ns"]) >= 50 * MS
            and n(segment[0]["begin_ns"]) > n(m["origin_ns"]),
            "minimum CG span",
        )
        for j, v in enumerate(segment):
            need(
                n(v["qualified_sample"]) == 1
                and n(v["window"]) == n(m["window"]) > 0
                and tuple(2 * dec(v[z]) for z in ("x", "y", "w", "h")) == times(m, "x_px y_px w_px h_px")
                and n(v["permission_gen"]) == n(v["permit_gen_after"]) == n(m["permission_gen"]) > 0
                and n(v["access_epoch"]) == n(v["access_after"]) == n(m["access_epoch"])
                and n(v["topology_begin"]) == n(v["topology_end"]) == n(m["panel_epoch"])
                and n(v["due_ns"]) - n(segment[0]["due_ns"]) == j * 50 * MS
                and n(v["publish_ns"]) - n(v["begin_ns"]) <= 240 * MS,
                "issued without stable geometry",
            )
        need(
            n(segment[-1]["publish_ns"])
            <= n(m["issued_ns"])
            < n(m["expires_ns"])
            == n(segment[-1]["due_ns"]) + 50 * MS,
            "stale ticket",
        )
    need(
        n(record["delivery_frames"]) in (len(data["host", 2]), None)
        and (
            not credited
            or n(record["delivery_framing"]) == 2
            and n(record["delivery_frames"]) == len(data["host", 2])
        ),
        "delivery count",
    )
    if not credited and (not data["host", 3] or not data["scene", 3]):
        return False
    for code in (1, 2, 3):
        host, scene = data["host", code], data["scene", code]
        need(len(host) == len(scene) > 0 and (code != 3 or len(host) == 1), "exchange coverage")
        for x, y in zip(host, scene):
            need(
                all(x[k] == y[k] for k in x if k not in ("seq", "role", "observed_ns", *envelope)),
                "different wires",
            )
            if code == 1:
                need(n(y["observed_ns"]) < n(x["observed_ns"]), "request receipt")
            if code == 2:
                need(n(x["observed_ns"]) <= n(x["release_start_ns"]) < n(y["observed_ns"]), "ticket receipt")
                need(n(x["release_end_ns"]) < n(data["host", 3][-1]["observed_ns"]), "release completion")
    last = data["scene", 2][-1]
    ack = data["scene", 3][-1]
    context = (
        "candidate focus_epoch origin_ns window sample issued_ns expires_ns x_px y_px w_px h_px "
        "first_sample panel_epoch permission_gen access_epoch"
    )
    need(times(last, context) == times(ack, context), "commit refers to wrong credential")
    read, recheck, locked = times(ack, "consumed_ns rechecked_ns commit_ns")
    need(
        (read, recheck, locked) == times(record, "consumed_ns rechecked_ns lock_ns")
        and n(last["issued_ns"]) < read == n(last["observed_ns"]) < recheck < locked < n(last["expires_ns"])
        and n(ack["loop"]) - n(ack["candidate"]) >= 3
        and n(ready["stable_ns"]) >= 150 * MS,
        "consumption, recheck and lock",
    )
    return True


def mapping_slices(src, meta):
    missing = []
    sources = {}
    for v in rows(src / "clock-lookup.csv"):
        key = times(v, "attempt sequence")
        need(key not in sources and n(v["reference"]) > 0, "duplicate clock region report")
        sources[key] = v
    count = len(sources)
    for record in rows(src / "attempts.csv"):
        ident = n(record["attempt"])
        path = src / "windows" / (str(ident) + ".csv")
        if not path.exists():
            continue
        known = False
        offset = 0
        refreshed = False
        handoff = src / "handoff" / (str(ident) + ".csv")
        request = (
            next(
                (n(v["observed_ns"]) for v in rows(handoff) if v["role"] == "host" and v["kind"] == "1"), None
            )
            if handoff.exists()
            else None
        )
        for q in rows(path):
            seq = n(q["sequence"])
            m = n(q["mapped"])
            need(m in (0, 1) and (not known or m == 1), "lost clock identity")
            item = sources.pop((ident, seq), None)
            if not item:
                if not known:
                    missing.append([ident, seq])
                    offset = None
            else:
                prior, size, s, t, ns, code = times(
                    item, "prior regions start_ns returned_ns elapsed_ns code"
                )
                anchor, lost = times(item, "request_ns discarded")
                if anchor is not None:
                    need(
                        not refreshed
                        and not known
                        and prior == 0
                        and 0 < anchor <= s
                        and (request == anchor or (request is None and not n(record["original_eligibility"])))
                        and (offset is None or offset == lost),
                        "clock traversal restart",
                    )
                    refreshed = True
                    offset = 0
                else:
                    need(lost == 0, "unbound traversal restart")
                need(
                    not known
                    and (offset is None or prior == offset)
                    and 0 <= prior < 16384
                    and 0 <= size <= 16384 - prior
                    and times(item, "slot generation") == times(record, "slot generation"),
                    "mapping generation or accumulated work",
                )
                need(
                    n(q["begin_ns"]) <= s <= t <= n(q["mono_ns"])
                    and t - s == ns
                    and code in (-1, 0, 1, 2, 3, 4)
                    and n(item["mapped"]) == m == int(code == 1)
                    and (code != 1 or size > 0),
                    "mapping completion",
                )
                if code == 2:
                    need(ns >= 8000000 and size > 0 and prior + size < 16384, "premature mapping pause")
                if code == 3:
                    need(prior + size == 16384, "mapping search cap")
                offset = prior + size if code == 2 else 0
            known = bool(m)
    have = meta["windows"]
    need(
        not sources
        and count == have["clock_lookups"]
        and missing == have["clock_missing_lines"]
        and len(list(rows(src / "clock-orphans.csv"))) == have["clock_orphans"],
        "mapping evidence loss",
    )
    return count


def analyze(root):
    src = root / "telemetry"
    meta = read(src / "summary.json")
    need(type(meta.get("fixture")) is bool and meta["version"] == 4 and meta["phase"] in ("s", "f"), "scope")
    fixture = meta["fixture"]
    panel=(0,0,1440,900)
    if "display" in meta:
        d=meta["display"]
        need(not fixture and d["role"] in ("i","e") and set(d)==set("role index x y width height scale hz panels".split())
            and all(type(v)is int for k,v in d.items()if k!="role") and d["hz"]==60 and
            d["scale"]==d["panels"]==2,"target display descriptor")
        panel=tuple(d[k]for k in ("x","y","width","height"))
        x,y,w,h=panel
        need((d["index"]==1 and 0<=x<=8192 and 0<=y<=8192 and (x>=1920 or y>=1080) and (w,h)==(1440,900))
            if d["role"]=="i" else (d["index"]==0 and panel==(0,0,1920,1080)),"panel frame")
    summary = read(root / "numbers/summary.json")
    need(summary["domain"] == ("fixture" if fixture else "field"), "cross-domain data")
    focus = {r["attempt"]: r for r in rows(root / "focus/attempts.csv")}
    linked = {r["attempt"]: r for r in rows(root / "numbers/attempts.csv")}
    need(len(focus) == len(linked) == len(set(focus) & set(linked)), "attempt coverage")
    offsets = []
    for key, r in focus.items():
        x = linked[key]
        need(
            x["point"] == r["point"]
            and x["slot"] == r["slot"]
            and x["arm_ok"] == r["arm_ok"]
            and x["eligible"] == r["eligible"],
            "cross-reader eligibility",
        )
        a, b = times(r, "launch_rel_ns direct_reap_ns")
        if a is not None and b is not None:
            offsets += [a - n(x["launch_rel_ns"]), a + b - n(x["reaped_rel_ns"])]
    need(
        len(offsets) == meta["windows"]["anchors"]
        and all(x == meta["windows"]["offset_ns"] for x in offsets),
        "clock alignment",
    )
    interests = {r["attempt"]: r for r in rows(src / "attempts.csv")}
    needed = {k for k in focus if n(focus[k]["slot"]) > 5 and n(focus[k]["launch_rel_ns"]) is not None}
    need(needed == set(interests), "omitted attempts")
    credited = queries = 0
    for ident, record in interests.items():
        ready = focus[ident]
        slot = n(record["slot"])
        need(
            6 <= slot <= (9 if meta["phase"] == "s" else 34)
            and record["point"] == ready["point"]
            and n(record["original_eligibility"]) == n(ready["arm_ok"])
            and n(record["process_exit"]) == n(ready["wait_raw"])
            and n(record["scored"]) == int(not fixture and slot > 10 and n(ready["eligible"]) == 1),
            "qualification",
        )
        path = src / "windows" / (ident + ".csv")
        series = list(rows(path)) if path.exists() else []
        need(len(series) == n(record["window_rows"]), "sample denominator")
        draw = n(record["draw_receive_ns"])
        previous = last = None
        good = []
        gaps = []
        positive = []
        after, eligibility = [], []
        last_valid = None
        bad = n(record["first_ineligible_sequence"])
        for i, r in enumerate(series, 1):
            queries += 1
            need(n(r["sequence"]) == i, "query order")
            ok = visual(r,panel)
            t = n(r["mono_ns"])
            if previous is not None:
                gaps.append(t - previous)
            need(n(r["gap_ns"]) == (None if previous is None else t - previous), "adjacent interval")
            need(
                n(r["since_previous_good_ns"]) == (None if last is None else t - last),
                "eligibility interval",
            )
            if draw is not None and t >= draw:
                after.append(t)
                eligibility.append(t - (last_valid if last_valid is not None else draw))
                if (bad is None or i < bad) and ok:
                    last_valid = t
            if draw is not None and t >= draw and last is not None:
                positive.append(t - last)
            if ok:
                last = t
                if draw is not None and n(r["front_ns"]) >= draw and n(r["cg_begin_ns"]) >= draw:
                    good.append(t)
            previous = t
        need(
            n(record["max_adjacent_ns"]) == max(gaps, default=None)
            and n(record["max_since_good_ns"]) == max(positive, default=None),
            "separate gap maxima",
        )
        if n(record["max_adjacent_postdraw_ns"]) is not None:
            need(
                n(record["max_adjacent_postdraw_ns"])
                == max((b - a for a, b in zip(after, after[1:])), default=None),
                "post-draw adjacency",
            )
        if n(record["eligibility_interval_ns"]) is not None:
            need(
                n(record["eligibility_interval_ns"]) == max(eligibility, default=None)
                and n(record["last_qualified_ns"]) == last_valid,
                "last eligible sample",
            )
        ending(record, series)
        signoff = exchange(src, record, series, ready)
        if n(record["original_eligibility"]):
            credited += 1
            need(
                signoff
                and good
                and good[0] - draw <= 8 * 10**9
                and draw <= 20 * 10**9
                and n(record["terminal_ns"]) <= n(record["direct_reap_ns"])
                and n(record["drained"]) == 1
                and n(record["scene_complete"]) == 1
                and n(record["process_exit"]) == 0
                and n(record["controlled"]) == 0,
                "positive without complete evidence",
            )
            need(
                n(record["direct_reap_ns"]) - previous <= 240 * MS
                and n(record["joint_error"]) == 0
                and not n(record["overflow"]),
                "uncovered terminal",
            )
            if record["original_window_state"] == "present_offscreen":
                raise ValueError("earlier off-screen loss credited")
    need(queries == meta["windows"]["samples"], "query count")
    intervals = slow = frames = 0
    slow_table = []
    for entry in rows(src / "work-intervals.csv"):
        i = entry["attempt"]
        data = list(rows(root / f"numbers/frames/{i}.csv"))
        stamps = [n(r["t_us"]) for r in data]
        dt = [b - a for a, b in zip(stamps, stamps[1:])]
        need(
            len(data) == n(entry["rows"]) and len(dt) == n(entry["intervals"]) and all(t > 0 for t in dt),
            "frame prefix",
        )
        for index in (0, 60, 240):
            need(
                n(entry[f"after_{index}_us"]) == (dt[index] if index < len(dt) else None),
                "invented interval",
            )
        for idx, t in enumerate(dt):
            if t > 20000:
                slow_table.append(
                    (
                        int(i),
                        idx,
                        idx + 1,
                        idx % 240,
                        t,
                        int(t * 30 > 10**6),
                        int(t > 50000),
                        int(t > 100000),
                    )
                )
        frames += len(stamps)
        intervals += len(dt)
    need(
        [times(r, "attempt left right phase dt_us over30fps over50 over100") for r in rows(src / "slow.csv")]
        == slow_table,
        "changed slow sample",
    )
    slow = len(slow_table)
    need(
        [frames, intervals, slow] == [meta["windows"][k] for k in ("rows", "intervals", "over20")],
        "work totals",
    )
    mappings = mapping_slices(src, meta)
    gp = gauges(src, fixture)
    need(gp == (meta["gpu"]["ticks"], meta["gpu"]["comparable"]), "GPU denominator")
    spans = service(src)
    fault_count = faults(src)
    need(fault_count == meta["deadlines"]["urgent"], "unmatched direct fault count")
    need(
        spans
        == tuple(meta["deadlines"][k] for k in ("intervals", "table"))
        + (
            len(meta["deadlines"]["conflicts"]),
            meta["deadlines"]["permissions"],
            meta["deadlines"]["late_permissions"],
        ),
        "service totals",
    )
    need(not spans[2], "unresolved service-clock conflict")
    return dict(
        phase=meta["phase"],
        fixture=fixture,
        windows=len(interests),
        credited=credited,
        samples=queries,
        frames=frames,
        intervals=intervals,
        over20=slow,
        gpu=list(gp),
        service=list(spans),
        direct_faults=fault_count,
        clock_lookups=mappings,
        anchors=len(offsets),
    )


if __name__ == "__main__":
    print(
        json.dumps(
            analyze(Path(sys.argv[1]) if len(sys.argv) == 2 else Path(__file__).resolve().parent),
            sort_keys=True,
        )
    )
