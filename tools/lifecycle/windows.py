"""Read one sealed private window trace. No runtime or controller imports.

The caller authenticates the plan, launch/return, scene, clock image, export
and terminal bounds. This module independently checks the raw observations,
writer receipt and interval arithmetic. It can neither grant nor score.
"""
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import stat
from uuid import UUID

MS = 1_000_000
SECOND = 1000 * MS
QUERY = 240 * MS
PHASE = 50 * MS
GAP = 5500 * MS
I64 = (1 << 63) - 1
U64 = (1 << 64) - 1
BASE = """run attempt fixture pid birth_us mono_ns focused permission screen_ok onscreen
window_id x y width height front_schema front_seq begin_ns front_ns foreground key_window
cg_begin_ns cg_end_ns prior_id surface level_zero arrived_ns permission_gen slot generation
query scanned target_windows prior_exists access_state first_id first_x first_y first_width
first_height scene_focus scene_drawable scale front_value display_id birth_before birth_after
identity_ns front_call_ns front_return_ns panel_begin_ns panel_end_ns console_end_ns
list_return_ns lookup_begin_ns lookup_end_ns front_cpu_ns observer_cpu_ns due_ns wake_ns
located_ns""".split()
FRONT = """front_owner requested_ns permit_before permit_after permit_gen_after permit_stamp
permit_stamp_after access_epoch access_after topology_begin topology_end""".split()
FRONT += [f"display_{key}{i}" for key in ("t", "cpu") for i in range(7)]
PANELS = "window_owner_pid window_pixels_w window_pixels_h occlusion panels".split()
PANELS += [f"{group}{i}_{tag}" for group in ("mode", "identity")
           for i in range(2) for tag in ("begin", "end", "cpu")]
CLOCK = ["clock_dev", "clock_ino"]
DRAIN = """schema run fixture attempt pid birth_us launch_ns reaped_ns rows bytes last_ns
sha256 peak max_write_lag_ns flushed_ns""".split()
RECT = ("window_id", "x", "y", "width", "height")
FIRST = ("first_id", "first_x", "first_y", "first_width", "first_height")
NARROW = set("""attempt fixture pid focused permission screen_ok onscreen window_id x y width height
front_schema foreground key_window prior_id surface level_zero slot generation query scanned
target_windows prior_exists access_state first_id first_x first_y first_width first_height scene_focus
scene_drawable scale front_value front_owner permit_before permit_after window_owner_pid window_pixels_w
window_pixels_h occlusion panels""".split())


class InvalidEvidence(ValueError):
    pass


def check(test, cause):
    if not test:
        raise InvalidEvidence(cause)


def unique(pairs):
    row = dict(pairs)
    check(len(row) == len(pairs), "window.duplicate-key")
    return row


def object_line(line, shape):
    check(line.endswith(b"\n") and len(line) < 4096, "window.partial-record")
    row = json.loads(line, object_pairs_hook=unique)
    check(type(row) is dict and list(row) == shape, "window.wire-schema")
    check(json.dumps(row, separators=(",", ":"), ensure_ascii=True).encode() + b"\n" == line,
          "window.noncanonical")
    for key, value in row.items():
        if key not in ("run", "sha256"):
            low, high = (0, U64) if key in CLOCK else (-(1 << 63), I64)
            if key in NARROW:
                low, high = -(1 << 31), (1 << 31) - 1
            elif key == "front_seq":
                low, high = 1, (1 << 32) - 1
            check(type(value) is int and low <= value <= high, "window.noninteger")
    return row


def read_private(folder, name, limit):
    """Only bounded regular files via the already opened, non-followed directory."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not info.st_mode & 0o077 and
              info.st_uid == os.getuid() and 0 < info.st_size <= limit, "window.file-identity")
        raw = stream.read(info.st_size + 1)
        after = os.fstat(fd)
        check(len(raw) == info.st_size == after.st_size and info.st_mtime_ns == after.st_mtime_ns and
              info.st_ctime_ns == after.st_ctime_ns, "window.file-changed")
        return raw


def load(root, attempt):
    flag = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    fd = os.open(root, flag)
    try:
        for part in ("watch", "windows"):
            sub = os.open(part, flag, dir_fd=fd)
            os.close(fd)
            fd = sub
        raw = read_private(fd, f"{attempt}.jsonl", 32 * 1024 * 1024)
        try:
            receipt = read_private(fd, f"{attempt}.drain.json", 767)
        except FileNotFoundError:
            receipt = None
        return raw, receipt
    finally:
        os.close(fd)


def verify_metadata(m):
    scope = m["scope"]
    check(scope in ("legacy", "diagnostic", "formal"), "window.scope")
    for key in ("attempt", "slot", "ordinal", "generation", "pid", "birth_us",
                "launch_ns", "reaped_ns", "front_schema", "display_count"):
        check(type(m[key]) is int and 0 < m[key] <= I64, "window.meta-" + key)
    for key in ("draw_ns", "terminal_ns", "elo_ns", "raw", "display_target_id", *CLOCK):
        check(m.get(key) is None or (type(m[key]) is int and
              0 <= m[key] <= (U64 if key in CLOCK else I64)), "window.meta-" + key)
    for key in ("fixture", "scene_valid", "scene_focus", "scene_drawable"):
        check(type(m[key]) is bool, "window.meta-" + key)
    check(type(m["point"]) is str and m["point"] and type(m["run"]) is str and
          str(UUID(m["run"])) == m["run"], "window.owner")
    check(m["pid"] > 1 and m["launch_ns"] <= m["reaped_ns"] and m["display_count"] in (1, 2),
          "window.owner")
    if "target_box" in m:
        frame=m["target_box"]
        check(scope=="formal" and m["display_count"]==2 and not m["fixture"] and type(frame) is tuple
              and len(frame)==4 and all(type(n)is int for n in frame),"window.invalid-bound-target")
        x,y,w,h=frame
        check(frame==(0,0,1920,1080)or(0<=x<=8192 and 0<=y<=8192 and(x>=1920 or y>=1080)
             and (w,h)==(1440,900)),"window.invalid-bound-frame")
    if scope == "legacy":
        check(m["front_schema"] in (3, 4) and m["slot"] <= 7, "window.legacy-schema")
    else:
        check(m["front_schema"] == 5 and m["slot"] <= (16 if scope == "diagnostic" else 34),
              "window.scope-schema")
    if (m["display_count"] == 2 or scope == "formal") and not m["fixture"]:
        check(0 < (m.get("display_target_id") or 0) < 2**32, "window.target-unbound")


def check_drain(raw, receipt, m, out):
    if receipt is None:
        return "window.drain.missing"
    try:
        d = object_line(receipt, DRAIN)
        check(d["schema"] == 1 and all(d[k] == m[k] for k in
              ("run", "attempt", "pid", "birth_us", "launch_ns", "reaped_ns")) and
              d["fixture"] == int(m["fixture"]), "window.drain.identity")
        check(d["bytes"] == len(raw) and d["rows"] == raw.count(b"\n") > 0 and
              d["sha256"] == sha256(raw).hexdigest(), "window.drain.digest")
        check(0 < d["peak"] <= 128 and d["max_write_lag_ns"] >= 0 and
              m["launch_ns"] <= d["last_ns"] <= m["reaped_ns"] <= d["flushed_ns"] <=
              m["reaped_ns"] + (1 if m["fixture"] else 30) * SECOND, "window.drain.deadline")
    except InvalidEvidence as error:
        return str(error)
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
        return "window.drain.invalid"
    out.update(drain_ns=d["flushed_ns"], queue_peak=d["peak"], max_write_lag_ns=d["max_write_lag_ns"],
               last_ns=d["last_ns"], drain_ok=True)
    return None


def verify_display(row, m, schema):
    if row["screen_ok"]:
        target = m.get("display_target_id")
        check(row["scale"] == 2 and row["display_id"] > 0 and
              (not target or row["display_id"] == target), "window.display-identity")
    if schema < 4:
        return
    times = [row[f"display_t{i}"] for i in range(7)]
    known = [v for v in times if v]
    check(known == sorted(known) and all(row["panel_begin_ns"] <= t <= row["panel_end_ns"] for t in known)
          and all(row[f"display_cpu{i}"] >= -1 for i in range(7)), "window.display-interval")
    if row["screen_ok"]:
        check(row["topology_begin"] == row["topology_end"] >= (1 if schema == 5 else 0) and
              (m["fixture"] or len(known) == 7), "window.topology")
    if schema < 5:
        return
    if m["scope"] == "formal" and m["display_count"] == 1:
        check(0 <= row["panels"] <= 1 and (not row["screen_ok"] or row["panels"] == 1),
              "window.internal-panel")
    check(0 <= row["panels"] <= 2 and
          (not row["screen_ok"] or row["panels"] == m["display_count"] or
           (m["fixture"] and not row["panels"])), "window.panel-count")
    for group, start, end in (("mode", 3, 4), ("identity", 4, 5)):
        previous = times[start]
        for i in range(2):
            begin, stop, cpu = (row[f"{group}{i}_{k}"] for k in ("begin", "end", "cpu"))
            if begin or stop:
                check(i < row["panels"] and cpu >= -1 and
                      0 < previous <= begin <= stop <= times[end], "window.panel-interval")
                previous = stop
            else:
                check(not cpu and (not row["screen_ok"] or i >= row["panels"]), "window.omitted-probe")


def verify_window(row, m, schema):
    q = row["query"]
    scanned, target, zero, fits = (row[k] for k in ("scanned", "target_windows", "level_zero", "onscreen"))
    surface = row["surface"]
    prior = row["prior_exists"]
    check(1 <= q <= 9 and -1 <= surface <= 2 and prior in (-1, 0, 1) and
          min(scanned, target, zero, fits, row["prior_id"]) >= 0, "window.query")
    if schema == 5:
        check(row["window_owner_pid"] == (row["pid"] if target else 0) and
              row["window_pixels_w"] == (row["width"] * row["scale"] if row["window_id"] else 0) and
              row["window_pixels_h"] == (row["height"] * row["scale"] if row["window_id"] else 0) and
              -1 <= row["occlusion"] <= scanned, "window.owner-pixels")
    if q == 1:
        check(not any((scanned, target, zero, fits, row["cg_begin_ns"], row["cg_end_ns"],
                       row["window_id"])) and surface == prior == -1, "window.skipped")
        return
    check(row["console_end_ns"] <= row["cg_begin_ns"] <= row["list_return_ns"] <=
          row["cg_end_ns"] <= row["mono_ns"], "window.enumeration-time")
    if q == 2:
        check(not any((scanned, target, zero, fits, row["window_id"])) and surface == prior == -1,
              "window.null-list")
    elif q != 9:
        check(fits <= zero <= target <= scanned, "window.candidate-count")
        category = (3 if not scanned else 4 if not target else 5 if not zero else
                    7 if zero > 1 else 8 if fits == 1 else 6)
        check(q == category, "window.query-category")
    if prior >= 0:
        check(row["prior_id"] > 0 and
              row["list_return_ns"] <= row["lookup_begin_ns"] <= row["lookup_end_ns"] <=
              row["cg_end_ns"], "window.lookup-time")
    if surface == 0:
        check((q == 4 if schema == 5 else 3 <= q <= 5) and prior == 0 and
              not any((zero, fits, row["window_id"])), "window.absence-inconsistent")
    if surface == 2:
        check(prior == 1, "window.prior-unconfirmed")
    check((q == 8) == (surface == 1), "window.surface")
    if q == 8:
        rect = tuple(row[key] for key in RECT)
        left,top,width,height=m.get("target_box",(0,0,1920,1080) if m["display_count"] == 2 else (0,0,1440,900))
        check(rect == tuple(row[key] for key in FIRST) and rect[0] > 0 and
              rect[3] == 640 and 400 <= rect[4] <= 460 and
              0 <= rect[1]-left <= width - rect[3] and 0 <= rect[2]-top <= height - rect[4] and
              (schema < 5 or row["prior_id"] != rect[0] or prior != 0), "window.rectangle")


def verify_row(r, seq, m, last, arrival):
    schema = m["front_schema"]
    check(r["front_schema"] == schema and r["front_seq"] == seq and
          r["fixture"] == int(m["fixture"]) and all(r[k] == m[k] for k in
          ("run", "attempt", "slot", "generation", "pid", "birth_us")) and
          r["birth_before"] == r["birth_after"] == m["birth_us"], "window.owner")
    begin, t, front, fg = (r[k] for k in ("begin_ns", "mono_ns", "front_ns", "foreground"))
    check(m["launch_ns"] <= begin <= t <= m["reaped_ns"] and last < begin and
          t <= r["identity_ns"] <= r["arrived_ns"] and arrival <= r["arrived_ns"] and
          0 < r["wake_ns"] <= r["located_ns"] <= begin and r["due_ns"] > 0 and
          (schema < 5 or r["due_ns"] <= r["wake_ns"]), "window.time-order")
    check(r["front_value"] in (-2, -1, 0, 1) and fg in (-2, -1, 0, 1) and
          r["focused"] == int(fg == 1) and (fg == -2 or fg == r["front_value"]) and
          (fg == -2) == (t - begin > QUERY) and r["key_window"] == -1 and
          r["scene_focus"] == r["scene_drawable"] == -1, "window.foreground-projection")
    check(begin <= r["front_return_ns"] <= r["panel_begin_ns"] <= r["panel_end_ns"] <=
          r["console_end_ns"] <= t and
          (begin <= r["front_call_ns"] <= front <= r["front_return_ns"] if front else fg < 0),
          "window.front-time")
    check(r["permission"] in (0, 1) and r["screen_ok"] in (0, 1) and
          0 <= r["scale"] <= 2 and r["display_id"] >= 0 and
          r["access_state"] >= 0 and r["permission_gen"] >= 0 and
          (not r["permission"] or (r["permission_gen"] > 0 and r["access_state"] == 0)) and
          min(r["observer_cpu_ns"], r["front_cpu_ns"]) >= -1, "window.grant")
    check(min(r[k] for k in ("front_ns", "front_call_ns", "list_return_ns", "lookup_begin_ns",
               "lookup_end_ns", "first_id")) >= 0, "window.negative-bound")
    if schema >= 4:
        check(min(r["permit_stamp"], r["permit_stamp_after"], r["permit_gen_after"]) >= 0 and
              min(r["topology_begin"], r["topology_end"]) >= -1, "window.grant-history")
        check(0 <= r["front_owner"] <= 4 and (r["front_value"] == 1) == (r["front_owner"] == 1)
              and (r["front_value"] >= 0 or r["front_owner"] == 0)
              and begin <= r["requested_ns"] <= r["front_return_ns"], "window.foreground-owner")
        check(0 <= r["access_epoch"] <= r["access_after"] and
              0 <= r["permit_before"] <= 7 and 0 <= r["permit_after"] <= 7, "window.grant-history")
        if r["permission"]:
            check(r["permit_before"] == r["permit_after"] == 0 and
                  r["access_epoch"] == r["access_after"] and
                  0 <= r["permit_gen_after"] - r["permission_gen"] <= 1 and
                  0 < r["permit_stamp"] <= begin and begin - r["permit_stamp"] <= GAP and
                  r["permit_stamp"] <= r["permit_stamp_after"] <= r["identity_ns"] and
                  r["identity_ns"] - r["permit_stamp_after"] <= GAP, "window.grant-continuity")
    verify_display(r, m, schema)
    verify_window(r, m, schema)


def spans(r, schema):
    parts = [
        ("ledger", "wake_ns", "located_ns"), ("queue_to_sample", "located_ns", "begin_ns"),
        ("front_wait", "begin_ns", "front_return_ns"), ("front_api", "front_call_ns", "front_ns"),
        ("display", "panel_begin_ns", "panel_end_ns"), ("console", "panel_end_ns", "console_end_ns"),
        ("window_list", "cg_begin_ns", "list_return_ns"),
        ("original_lookup", "lookup_begin_ns", "lookup_end_ns"),
        ("sample", "begin_ns", "mono_ns"), ("birth_check", "mono_ns", "identity_ns"),
        ("writer_queue", "identity_ns", "arrived_ns"),
    ]
    if schema >= 4:
        parts += [("wake_delay", "due_ns", "wake_ns"), ("front_queue", "requested_ns", "front_call_ns"),
                  ("front_return", "front_ns", "front_return_ns")]
        parts += [(label, f"display_t{i}", f"display_t{i+1}")
                  for i, label in enumerate(("online", "roles", "bounds", "modes", "identities", "profile"))]
    if schema == 5:
        parts += [(f"{group}{i}", f"{group}{i}_begin", f"{group}{i}_end")
                  for group in ("mode", "identity") for i in range(2)]
    return {name: (r[a], r[b]) for name, a, b in parts if 0 < r[a] <= r[b]}


def summarize(samples):
    result = {}
    for key, values in samples.items():
        values.sort()
        n = len(values)
        result[key] = {"count": n, "p50_ns": values[(n - 1) // 2][0],
                       "p99_ns": values[(99 * n - 1) // 100][0],
                       "max_ns": values[-1][0], "max_seq": values[-1][1]}
    return result


def same_history(previous, r, rect, fixture):
    return (r["prior_id"] == rect[0] and r["topology_begin"] == previous["topology_end"] and
            r["access_epoch"] == previous["access_after"] and
            0 <= r["permission_gen"] - previous["permit_gen_after"] <= 1 and
            r["permit_stamp"] >= previous["permit_stamp_after"] and
            (fixture or r["permission_gen"] != previous["permit_gen_after"] or
             r["permit_stamp"] == previous["permit_stamp_after"]))


def problem(r, draw, timely, continuous):
    if r["foreground"] == -2:
        return "window.observation-late"
    if r["foreground"] == -1:
        return "window.foreground-unknown"
    if not r["permission"]:
        return "window.permission-unavailable"
    if not r["screen_ok"]:
        return "window.display"
    if r["onscreen"] != 1:
        return "window.visibility"
    if r["foreground"] == 0:
        return "window.foreground-before-draw" if r["front_ns"] < draw else "window.foreground"
    if timely and not continuous:
        return "window.source-changed"
    return "window.geometry-or-gap"


def scope_is_r4(m):
    # verify_metadata checks the bound, non-overlapping rectangle and target
    # identity before replay. An unbound dual-desktop trace is not R4.
    profile=((m["display_count"]==1 and "target_box" not in m) or
             (m["display_count"]==2 and m["fixture"] is False and
              "target_box" in m and type(m.get("display_target_id")) is int and
              0<m["display_target_id"]<2**32))
    return (m["scope"]=="formal" and m["front_schema"]==5 and profile and
            type(m["joint_version"]) is int and m["joint_version"]==4304 and
            m["phase"] in ("s","f") and 6<=m["slot"]<=(9 if m["phase"]=="s" else 34))

def replay(raw, m, out, drain_error):
    schema = m["front_schema"]
    extra=[]
    if m.get("joint_version")==4304:
        check(scope_is_r4(m),"window.r4-domain")
        extra="r4_schema publish_ns layer x_bits y_bits w_bits h_bits filter_mask first_filter".split()
    shape = BASE + (FRONT if schema >= 4 else []) + (PANELS if schema == 5 else []) + extra + CLOCK
    draw, upper, lower = m.get("draw_ns"), m.get("terminal_ns"), m.get("elo_ns")
    reap = m["reaped_ns"]
    previous = arrival = 0
    prior_due = None
    missed = 0 if schema >= 4 else None
    phase_valid = True
    identity = tuple(m.get(key) for key in CLOCK)
    mapping_seen = mapping_conflict = False
    initial = previous_row = last_good = proof = first_bad = None
    prior_after=None
    max_adjacent=age_since_eligible=max_all=None
    all_gone = True
    before = crossing = False
    first_absent = first_focus = first_other = None
    bad_reason = None
    samples = defaultdict(list)
    include = m.get("include_intervals") is True
    intervals = []
    for n, line in enumerate(BytesIO(raw), 1):
        out["source_line"] = n
        r = object_line(line, shape)
        if extra:
            check(r["r4_schema"]==1 and r["identity_ns"]<=r["publish_ns"]<=r["arrived_ns"],
                  "window.r4-publication")
        verify_row(r, n, m, previous, arrival)
        t, start = r["mono_ns"], r["begin_ns"]
        if prior_due and missed is not None:
            slots, remainder = divmod(r["due_ns"] - prior_due, PHASE)
            if slots < 1 or remainder:
                phase_valid = False
                missed = None
            else:
                missed += slots - 1
        prior_due = r["due_ns"]
        mapped = tuple(r[k] for k in CLOCK)
        check(min(mapped) >= 0, "window.mapping")
        if any(mapped):
            if mapped == identity and all(mapped):
                mapping_seen = True
            else:
                mapping_conflict = True
        times = spans(r, schema)
        for name, (a, b) in times.items():
            samples[name].append((b - a, n))
        if include:
            intervals.append(dict(seq=n, due_ns=r["due_ns"], begin_ns=start, end_ns=t,
                                  segments=times, foreground=r["foreground"], raw_front=r["front_value"],
                                  query=r["query"], prior_exists=r["prior_exists"]))
        if not out["first_visible_ns"] and r["onscreen"] == 1:
            out["first_visible_ns"] = t
        if not out["first_front_ns"] and r["foreground"] == 1:
            out["first_front_ns"] = r["front_ns"]
        if previous:
            max_all=max(max_all or 0,t-previous)
        if draw and t >= draw:
            if prior_after is not None:
                max_adjacent=max(max_adjacent or 0,t-prior_after)
            prior_after=t
            age_since_eligible=max(age_since_eligible or 0,t-(last_good["mono_ns"] if last_good else draw))
            # Retain the historical decision interval, distinct from cadence.
            gap = t - (previous if initial else draw)
            if out["max_gap_ns"] is None or gap > out["max_gap_ns"]:
                out.update(max_gap_ns=gap, max_gap_seq=n)
            timely = (0 <= gap <= QUERY and t - start <= QUERY and
                      (schema < 5 or r["identity_ns"] - start <= QUERY))
            continuous = (not initial or schema < 5 or
                          same_history(previous_row, r, initial, m["fixture"]))
            attention = (r["foreground"] == r["front_value"] == r["permission"] ==
                         r["screen_ok"] == 1 and continuous)
            rect = tuple(r[k] for k in RECT) + (r["display_id"],)
            same = not initial or rect == initial
            if r["front_value"] == r["foreground"] == 0 and r["front_ns"]:
                first_other = first_other or r["front_ns"]
                if timely and r["permission"] and r["front_ns"] >= draw:
                    first_focus = first_focus or r["front_ns"]
            positive = r["query"] == 8
            if not first_bad and timely and attention and positive and same:
                initial = initial or rect
                last_good = r
                if not proof and min(r["front_ns"], r["cg_begin_ns"]) >= draw and \
                        r["arrived_ns"] - draw <= 8 * SECOND:
                    proof = t
            else:
                # A valid, independently observed absence needs the original
                # ID, the original display and a second lookup in this query.
                gone = bool(initial and timely and attention and r["prior_id"] == initial[0] and
                            r["display_id"] == initial[-1] and r["surface"] == 0 and
                            r["prior_exists"] == 0 and r["lookup_begin_ns"] > 0)
                if not first_bad:
                    first_bad = r
                    bad_reason = problem(r, draw, timely, continuous)
                    loss_hi = r["lookup_end_ns"] if gone else t
                    if gone:
                        first_absent = loss_hi
                    conflict = timely and r["permission"] and (
                        (r["front_ns"] >= draw and r["front_value"] == 0) or
                        (r["cg_begin_ns"] >= draw and
                         (gone or r["surface"] == 2 or r["query"] in (6, 7) or
                          (positive and not same))))
                    before = bool(conflict and lower and loss_hi < lower)
                    crossing = bool(upper and start <= upper <= t)
                    out.update(first_bad_seq=n, loss_lower_ns=last_good["begin_ns"] if last_good else None,
                               loss_upper_ns=loss_hi, loss_begin_ns=start, loss_end_ns=t,
                               bad_query=r["query"], bad_prior_exists=r["prior_exists"],
                               bad_front=r["foreground"], bad_raw_front=r["front_value"])
                all_gone &= bool(gone and upper and start > upper and r["lookup_begin_ns"] > upper)
            previous_row = r
        arrival, previous = r["arrived_ns"], t
    out["source_line"] = None
    if out["drain_ok"] and out["last_ns"] != previous:
        out["drain_ok"] = False
        drain_error = "window.drain.last"
    tail = reap - previous if previous else None
    out.update(max_adjacent_postdraw_ns=max_adjacent,max_adjacent_all_ns=max_all,
               eligibility_interval_ns=age_since_eligible,
               clock_ok=bool(out["drain_ok"] and mapping_seen and not mapping_conflict),
               first_focus_loss_ns=first_focus, first_front_other_ns=first_other, missed_phases=missed,
               last_good_ns=last_good["mono_ns"] if last_good else None,
               positive_lower_ns=last_good["begin_ns"] if last_good else None,
               proof_ns=proof, confirmed_absence_ns=first_absent, definite_loss=before,
               straddled=crossing, tail_gap_ns=tail, timing=summarize(samples))
    if include:
        out["intervals"] = intervals
    if drain_error:
        out.update(window=drain_error, reason=drain_error, close_class="missing-drain")
        return
    if not draw:
        out.update(window="no-first-draw", reason="no-first-draw", close_class="no-first-draw")
        return
    if not m["launch_ns"] <= draw <= min(reap, m["launch_ns"] + 20 * SECOND):
        out.update(window="window.first-draw", reason="window.first-draw")
        return
    out["window"] = bad_reason or ("observed" if proof and 0 <= tail <= QUERY else "window.incomplete")
    if before:
        out["close_class"] = "loss-in-measurement"
    elif crossing:
        out["close_class"] = "straddled-boundary"
    elif first_absent:
        out["close_class"] = "absence-insufficient"
    if not out["clock_ok"]:
        out["reason"] = "clock.mismatch" if mapping_conflict else "clock.unobserved"
    elif not phase_valid and schema >= 5:
        out["reason"] = "window.phase-discontinuity"
    elif m.get("raw") is None:
        out["reason"] = "window.wait-missing"
    elif not upper or not draw <= upper <= reap or (lower and lower > upper) or \
            (schema == 5 and (not lower or lower < draw)):
        out["reason"] = "window.terminal-bounds"
    elif not (m["scene_valid"] and m["scene_focus"] and m["scene_drawable"]):
        out["reason"] = bad_reason or "window.scene-unproven"
    elif before:
        out.update(measurement="measurement-loss", reason=bad_reason)
    elif crossing:
        out["reason"] = "window.straddled-boundary"
    elif not proof or proof > upper or not 0 <= tail <= QUERY:
        out["reason"] = bad_reason or "window.incomplete"
    elif not first_bad and out["window"] == "observed":
        out.update(measurement="full", reason="observed", close_class="observed-through-wait")
    elif (m.get("raw") == 0 and first_absent and last_good and last_good["begin_ns"] > upper and
          all_gone and not (m["scope"] == "formal" and m["fixture"])):
        out.update(measurement="post-measurement-close", reason="window.original-gone",
                   close_class="post-measurement-close")
    else:
        out["reason"] = bad_reason or "window.incomplete"


def inspect(root: Path, meta: dict) -> dict:
    """Return a window verdict and evidence. Missing readings stay None.

    scope=diagnostic/formal requires schema 5. scope=legacy admits only
    original 3/4 records. Screen proof is separate from process success.
    No scene truth, timing, release or readiness is synthesized here.
    """
    result = dict(measurement="unproven", rows=0, drain_ok=False, clock_ok=False,
                  applicable=True, reason="window.unproven", window="unproven",
                  proof_ns=None, close_class="unproven", missed_phases=None,
                  first_focus_loss_ns=None, first_front_other_ns=None, first_bad_seq=None,
                  first_visible_ns=None, first_front_ns=None, last_good_ns=None, positive_lower_ns=None,
                  confirmed_absence_ns=None, loss_lower_ns=None, loss_upper_ns=None, loss_begin_ns=None,
                  loss_end_ns=None, max_gap_ns=None, max_gap_seq=None, tail_gap_ns=None,
                  definite_loss=False, straddled=False, drain_ns=None, queue_peak=None,
                  max_write_lag_ns=None, timing={}, source_line=None)
    try:
        verify_metadata(meta)
        result.update(elo_ns=meta.get("elo_ns"), terminal_ns=meta.get("terminal_ns"),
                      fixture=meta["fixture"], natural_exit=meta.get("raw") == 0)
        if meta["scope"] == "formal" and meta["slot"] <= 5:
            result.update(applicable=False, reason="window.nonvisual", close_class="not-applicable")
            return result
        raw, receipt = load(root, meta["attempt"])
        result["rows"] = raw.count(b"\n")
        error = check_drain(raw, receipt, meta, result)
        replay(raw, meta, result, error)
    except InvalidEvidence as error:
        result["reason"] = str(error)
    except FileNotFoundError:
        result.update(reason="window.missing", close_class="missing-drain")
    except OSError:
        result["reason"] = "window.file-identity"
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError, OverflowError, AttributeError):
        result["reason"] = "window.malformed"
    return result
