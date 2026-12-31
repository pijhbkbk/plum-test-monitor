#!/usr/bin/env python3
"""Recompute the redacted PTM R4 closed tables with Python's standard library.

No monitor code, machine paths, absolute system clocks or original process IDs.
The full private pass supplies eligibility, ownership and the input integrity seal.
"""
import csv
import hashlib
import io
from functools import lru_cache
import json
import math
from pathlib import Path
import random
import statistics
import sys

ORDERS = {"pace": ["AC", "CA", "CA", "AC", "AC", "CA"],
          "free": ["CA", "AC", "AC", "CA", "CA", "AC"]}
PREFIX = ["C-tests", "cold", "warm", "repeat", "C-export", "smoke-pace-A",
          "smoke-pace-C", "smoke-free-A", "smoke-free-C", "C-service"]
POINTS = PREFIX + [f"{mode}-{p}-{s}" for mode, orders in ORDERS.items()
                   for p, order in enumerate(orders, 1) for s in order]
GROUPS = ("first", "final", "replacement", "common")
HEADER = ("frame,t_us,phase,steps,units,bars,batches,visible,logic,draw_calls,"
          "objects,primitives,process_frame,draw_frame").split(",")
THRESHOLDS = (("gt20", 20000, 1), ("gt_1_30s", 1000000, 30),
              ("gt50", 50000, 1), ("gt100", 100000, 1))
SEED = 20261226


def require(test, message):
    if not test:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(obj):
    return (json.dumps(obj, ensure_ascii=False, allow_nan=False,
                       sort_keys=True, indent=2) + "\n").encode()


def csv_bytes(rows, keys=()):
    stream = io.StringIO(newline="")
    names = list(dict.fromkeys([*keys] + [k for r in rows for k in r]))
    writer = csv.DictWriter(stream, fieldnames=names, lineterminator="\n")
    writer.writeheader()
    for r in rows:
        writer.writerow({k: "NA" if r.get(k) is None else r[k] for k in names})
    return stream.getvalue().encode()


def sequence():
    # Keep the actual generator and fingerprint separate from confidence intervals.
    samples = random.Random(SEED).choices(range(6), k=60000)
    fnv = 14695981039346656037
    for index in samples:
        fnv = (fnv ^ index) * 1099511628211 % (1 << 64)
    require(fnv == 0x67A5F84731B954E1, "unexpected resampling sequence")
    return [samples[i:i+6] for i in range(0, len(samples), 6)], f"{fnv:016x}"


def stats(group, draws, observed):
    def median(data):
        return statistics.median(data) if data else None
    values = [p["improvement_pct"] for p in group]
    order = {o: median([p["improvement_pct"] for p in group if p["order"] == o])
             for o in ("AC", "CA")}
    n = len(values)
    center = median(values)
    plus, minus = sum(v > 0 for v in values), sum(v < 0 for v in values)
    r = dict(complete_pairs=n, median_effect_pct=center, improved=plus, worse=minus,
             tied=n-plus-minus, by_order_pct=order, interval95=None,
             signal="INSUFFICIENT" if observed else "NOT_RUN")
    if n == 6:
        trials = sorted(statistics.median(values[k] for k in pick) for pick in draws)
        lo, hi = trials[249], trials[9749]
        r["interval95"] = [lo, hi]
        if order["AC"] * order["CA"] < 0:
            signal = "ORDER_SENSITIVE"
        elif center >= 3 and lo > 0 and plus >= 5:
            signal = "GAIN_SIGNAL"
        elif center <= -3 and hi < 0 and minus >= 5:
            signal = "LOSS_SIGNAL"
        elif lo >= -3 and hi <= 3:
            signal = "WITHIN_BAND"
        else:
            signal = "UNCERTAIN"
        r["signal"] = signal
    return r


def cpu(meta, times, first):
    start, end = meta["cpu"]
    result = {"cpu_uncertainty_ns": None}
    kinds = ("main", "process")

    def issue(kind, why):
        result[kind+"_cpu_issue"] = why
        result[kind+"_cpu_ms_frame"] = result[kind+"_cpu_pct"] = None

    def missing(why):
        for kind in kinds:
            issue(kind, why)
        return result

    if not meta["clock"]:
        return missing("clock_missing")
    uncertainty = 4000
    for frame, data in ((first, start), (len(times)-1, end)):
        keys = ("ok", "error", "begin_ns", "end_ns", "event_us", "entry_us", "after_us", "frame")
        if not data.get("owner") or not all(type(data.get(k)) is int for k in keys):
            return missing("endpoint_invalid")
        t = times[frame]
        if not (data["ok"] == 1 and data["error"] == 0 and data["frame"] == frame
                and data["valid_origin"] and data["begin_ns"] <= data["end_ns"]
                and data["event_us"] == t <= data["entry_us"] <= data["after_us"] <= t+250):
            return missing("endpoint_invalid")
        uncertainty += (data["after_us"]-t)*1000
    n, total = len(times)-1-first, times[-1]-times[first]
    if (start["end_ns"] >= end["begin_ns"] or
            abs(end["end_ns"]-start["begin_ns"]-total*1000) > uncertainty):
        return missing("endpoint_invalid")
    result["cpu_uncertainty_ns"] = uncertainty
    deltas = {}
    for kind in kinds:
        x, y = (e.get(kind+"_cpu_ns") for e in (start, end))
        if type(x) is type(y) is int and 0 <= x < y < 2**63:
            deltas[kind] = y-x
    if meta["main_tid_ok"] and len(deltas) == 2 and deltas["main"] > deltas["process"]+uncertainty:
        return missing("counter_contradiction")
    for kind in kinds:
        delta = deltas.get(kind)
        if kind == "main" and not meta["main_tid_ok"]:
            issue(kind, "thread_identity")
        elif delta is None or delta < 500 or (kind == "main" and delta > total*1000):
            issue(kind, "counter_invalid")
        else:
            us = (delta+500)//1000
            result.update({"raw_"+kind+"_delta_ns": delta, kind+"_cpu_ms_frame": us/(n*1000),
                           kind+"_cpu_pct": us*100/total})
    return result


@lru_cache(maxsize=1)
def workload():
    """Independent 240-phase integer series from the registered unit layout."""
    def nearest(x):
        return math.floor(x+.5) if x >= 0 else math.ceil(x-.5)
    seed, base = SEED, 0
    # Sum index weights by team and phase. All units in a bucket share motion.
    buckets = [[0]*240 for _ in range(2)]
    for unit in range(4096):
        team, local = divmod(unit,2048)
        row, col = divmod(local,32)
        seed = (1664525*seed+1013904223) % 2**32
        buckets[team][(seed>>8)%240] += unit+1
        base += (unit+1)*64*(34+19*col+623*team+8191*(60+11*row))
    wave = [nearest(256*math.sin(math.tau*p/240)) for p in range(240)]
    totals = []
    for p in range(240):
        value = base+4*p+1009*nearest(9*wave[p]/256)+1013*nearest(5*wave[(p+60)%240]/256)
        for offset,(left,right) in enumerate(zip(*buckets)):
            q = (p+offset)%240
            dx = nearest(2.5*wave[p]+.375*wave[(q+60)%240])
            dy = nearest(.1875*wave[q])
            value += (left-right)*dx+(left+right)*(8191*dy+17*(5+q//40))
        totals.append(value)
    return totals


def prerequisite_frames(path, service, logic):
    with path.open(encoding="ascii",newline="") as stream:
        reader = csv.reader(stream, strict=True)
        require(next(reader)==HEADER,"prerequisite frame header")
        expected = 33 if service else 241
        previous = -1
        size = 0
        for i, parts in enumerate(reader):
            require(i<expected and len(parts)==14 and all(p.isdecimal() for p in parts), "prerequisite shape")
            v = list(map(int,parts))
            if i==0:
                counters = v[12:]
            require(v[0]==i and v[1]>previous and (i!=0 or v[1]==0)
                    and v[2:9]==[i%240,1,4096,4096,4,8192,logic[i%240]]
                    and (service or v[9:12]==[8,53,20578])
                    and v[12:]==[k+i for k in counters],"prerequisite work")
            previous = v[1]
            size += 1
        require(size==expected,"prerequisite length")


def metrics(path, meta, ident, mode, logic):
    times = []
    with path.open(encoding="ascii", newline="") as stream:
        reader = csv.reader(stream, strict=True)
        require(next(reader) == HEADER, "frame header")
        for i, fields in enumerate(reader):
            require(i < 65536 and len(fields) == 14 and all(x.isdecimal() for x in fields),
                    "frame shape")
            values = list(map(int, fields))
            require(all(x < 2**63 for x in values), "frame range")
            if i == 0:
                counters = values[-2:]
            require(values[0] == i and values[2:12] ==
                    [i % 240, 1, 4096, 4096, 4, 8192, logic[i % 240], 8, 53, 20578] and
                    values[12:14] == [x+i for x in counters] and
                    (values[1] == 0 if not times else times[-1] < values[1]), "frame sequence")
            times.append(values[1])
    first = next((i for i in range(0, len(times), 240) if times[i] >= 10_000_000), None)
    require(first is not None and first == meta["first"] and meta["last"] == len(times)-1 and
            first+1 < len(times), "first legal steady boundary")
    dt = [times[i+1]-times[i] for i in range(first, len(times)-1)]
    n, total = len(dt), sum(dt)
    require(total-dt[-1] < 120_000_000 <= total if mode == "pace" else n == 6000, "steady size")
    ordered = sorted(dt)
    fps = 1e6*n/total
    period = 1e6/60
    ratio = sum(x > period/2 and abs(x-round(x/period)*period) < period*.05 for x in dt)/n
    locked_fps = any(abs(fps-60/k) < 60/k*.02 for k in range(1, 5))
    locked = ratio >= .80 or locked_fps
    cadence = fps <= 61.2 if mode == "pace" else fps > 61.2 and not locked
    k = (n+99)//100
    r = dict(attempt_id=ident, intervals=n, boundary_frame=first, warmup_us=times[first],
             boundary_us=times[first], last_us=times[-1], total_us=total, elapsed_s=total/1e6,
             fps=fps, low1_fps=1e6*k/sum(ordered[-k:]), max_ms=ordered[-1]/1000,
             near_multiples_fraction=ratio)
    for p in (50, 95, 99):
        r[f"p{p}_ms"] = ordered[(n*p+99)//100-1]/1000
    for name, threshold, multiplier in THRESHOLDS:
        count = sum(t*multiplier > threshold for t in dt)
        r[name+"_count"] = count
        r[name+"_pct"] = 100*count/n
        r[name+"_per_min"] = 60e6*count/total
    r.update(cpu(meta, times, first))
    longest = first+dt.index(ordered[-1])
    extra = dict(event_rows=len(times), first_interval_us=times[1], last_interval_us=dt[-1],
                 max_left_frame=longest, max_right_frame=longest+1, tied_max=dt.count(ordered[-1]),
                 slowest_1pct_count=k, refresh_locked=int(locked), fps_near_divisor=int(locked_fps),
                 cadence_qualified=int(cadence), steady_no_image=int(meta["no_image"]),
                 first_steady_interval_us=dt[0], last_frame=len(times)-1,
                 open_delay_us=meta["open_delay_us"], close_delay_us=meta["close_delay_us"])
    slow = [dict(attempt=ident, left_frame=first+j, right_frame=first+j+1,
                 start_us=times[first+j], end_us=times[first+j+1], interval_us=d,
                 is_max=int(d == ordered[-1]), **{key: int(d*m > t) for key, t, m in THRESHOLDS})
            for j, d in enumerate(dt) if d > 20000 or d == ordered[-1]]
    return r, extra, slow


# macOS supplies SIGCONT=19 and SIGKILL=9. The current formal host never
# sends SIGTERM. Only a successful, recorded SIGKILL can match wait status 9.
ALERTS = ("ok","device.emergency","target.identity","gate.unavailable","operator.stop",
          "watch.unavailable","core.timeout","health.expired","transport.unavailable",
          "device.conditions","evidence.critical","permission.required","draw.timeout",
          "target.timeout")
SUSPENDED_REASONS = {"emergency","operator","protection","paused","image.mismatch"}


def classify_action(t):
    """Separate release, actual kill call, host observation and wait result."""
    if t["path"]=="NOT_LAUNCHED":
        require(set(t)=={"attempt","path"}, "non-launch with process action")
        return "NOT_LAUNCHED", None, None
    for k in ("attempt","launch_seq","release_seq","wait_seq","stream_seq","commit_seq","release_signal",
              "release_rc","release_errno","wait_raw","release_start_rel_ns","release_end_rel_ns",
              "wait_start_rel_ns","wait_end_rel_ns"):
        require(type(t[k]) is int,"action integer "+k)
    require(0<t["launch_seq"]<t["release_seq"]<t["wait_seq"]<t["stream_seq"]<t["commit_seq"] and
            0<t["release_start_rel_ns"]<=t["release_end_rel_ns"]<=t["wait_start_rel_ns"]<=t["wait_end_rel_ns"]
            and t["release_rc"]==t["release_errno"]==0, "release and direct wait")
    raw = t["wait_raw"]
    require(0<=raw<=65535, "wait raw range")
    signal = raw & 127
    if signal:
        require(signal<32 and raw<=255 and type(t["exit_signal"]) is int and
                signal==t["exit_signal"] and t["exit_code"] is None,"signal status")
    else:
        require(raw%256==0 and type(t["exit_code"]) is int and t["exit_code"]==raw//256 and
                t["exit_signal"] is None,"exit status")
    signalled = t["signal_seq"] is not None
    if signalled:
        require(type(t["signal_seq"]) is int and t["release_seq"]<t["signal_seq"]<t["wait_seq"] and
                type(t["signal_record_rel_ns"]) is int and t["signal_detail"],"signal event order")
    else:
        require(t["signal_detail"] is None and t["signal_record_rel_ns"] is None,"partial signal event")
    if t["path"]=="SUSPENDED":
        require(t["release_signal"]==9 and signalled and raw==9 and
                t["release_reason"] in SUSPENDED_REASONS and
                t["release_reason"]==t["signal_detail"]==t["wait_source"] and
                t["release_end_rel_ns"]<=t["signal_record_rel_ns"]<=t["wait_start_rel_ns"] and
                t["verdict_seq"] is None and t["reaction_seq"] is None and t["alert"] is None,
                "suspended cancellation evidence")
        return "SUSPENDED_KILL",1,1
    require(t["path"]=="RELEASED" and t["release_signal"]==19 and t["release_reason"]==""
            and t["alert"] in ALERTS, "unsupported release action")
    for k in ("verdict_seq","reaction_seq","host_sent","host_controlled","guard_rc","guard_errno",
              "guard_identity","guard_wait_rel_ns"):
        require(type(t[k]) is int,"guard integer "+k)
    require(t["release_seq"]<t["verdict_seq"]<t["wait_seq"]<t["stream_seq"]<t["reaction_seq"]<t["commit_seq"]
            and t["host_sent"] in (0,1) and t["host_controlled"] in (0,1)
            and t["wait_start_rel_ns"]<=t["guard_wait_rel_ns"]<=t["wait_end_rel_ns"],
            "guard verdict order")
    alert = t["alert"]
    sent = int(t["guard_rc"]==0)
    controlled = int(sent and raw==9)
    require(t["host_sent"]==sent==int(signalled) and t["host_controlled"]==controlled, "host signal flags")
    if alert=="ok":
        require((t["guard_identity"],t["guard_rc"],t["guard_errno"])==(0,-3,0)
                and not sent and t["wait_source"]==""
                and t["kill_begin_rel_ns"] is None and t["kill_end_rel_ns"] is None,
                "unexpected clean guard action")
        return ("SIGNAL_NO_HOST_SEND" if signal else "EXIT_NO_HOST_SEND"),0,0
    expected = {"device.emergency":"emergency","operator.stop":"operator",
                "draw.timeout":"draw.timeout","target.timeout":"timeout"}.get(alert,"protection")
    require(t["wait_source"]==(expected if controlled else ""), "post-release cause")
    if t["guard_identity"]==1:
        require(type(t["kill_begin_rel_ns"]) is type(t["kill_end_rel_ns"]) is int and
                t["release_start_rel_ns"]<=t["kill_begin_rel_ns"]<=t["kill_end_rel_ns"]<=t["wait_start_rel_ns"],
                "guard action interval")
    if sent:
        require(t["guard_identity"]==1 and t["guard_errno"]==0 and
                t["signal_seq"]<t["verdict_seq"] and t["signal_detail"]==alert and
                t["signal_record_rel_ns"]>=t["wait_end_rel_ns"],"guard kill evidence")
        return ("GUARD_KILL" if controlled else "SEND_WAIT_MISMATCH"),1,controlled
    if t["guard_identity"]==1:
        require(t["guard_rc"]==-1 and t["guard_errno"]>0,"guard failed call evidence")
        return "SEND_FAILED",0,0
    require(t["guard_identity"] in (-1,0) and t["guard_rc"]==-2 and t["guard_errno"]==0 and
            t["kill_begin_rel_ns"] is None and t["kill_end_rel_ns"] is None,"unconfirmed owner signal")
    return "NO_SEND_UNCONFIRMED_OWNER",0,0


def verify_action(row, trace):
    require(trace["attempt"]==row["attempt"] and type(trace["attempt"]) is int, "mixed action records")
    disposition,sent,controlled = classify_action(trace)
    require((type(row["sent"]) is type(row["controlled"]) is int) if row["launched"] else
            (row["sent"] is None and row["controlled"] is None),"action flag types")
    require((row["signal_status"],row["sent"],row["controlled"])==(disposition,sent,controlled)
            and row["launched"]==int(trace["path"]!="NOT_LAUNCHED") and
            row["wait_raw"]==trace.get("wait_raw") and row["exit_signal"]==trace.get("exit_signal") and
            row["exit_code"]==trace.get("exit_code") and row["reaped_rel_ns"]==trace.get("wait_end_rel_ns")
            and row["release_rel_ns"]==trace.get("release_start_rel_ns"),"action projection")
    if row["arm_ok"] or row["eligible"]:
        require(disposition=="EXIT_NO_HOST_SEND" and not row["wait_raw"], "ineligible action credited")
    if controlled:
        require(row["reason"]=="controlled-signal","controlled signal mislabeled")
    if disposition=="SIGNAL_NO_HOST_SEND":
        require(row["reason"]=="signal-no-host-send","signal without host send mislabeled")


SHORT_GAPS=("watch journal incomplete","failed route retained","missing stream retirement")


def calculate(root, data):
    # Seal and replay use identical key order even after a sorted JSON round trip.
    attempts = [dict(sorted(x.items())) for x in data["attempts"]]
    selection = [dict(sorted(x.items())) for x in data["pairs"]]
    draws, fnv = sequence()
    partial=data["state"]=="PARTIAL_OBSERVATION"
    known = data["state"]=="VERIFIED_PROJECTION" or partial
    if partial:
        require(data["domain"]=="field" and data["phase"]=="s" and not selection and
                data.get("audit_gaps") and set(data["audit_gaps"])<=set(SHORT_GAPS),
                "ineligible diagnostic reconstruction")
    else:
        require(not data.get("audit_gaps"),"cannot promote an incomplete watch record")
    phase=data.get("phase")
    require(not known or phase in ("s","f"),"phase not bound")
    short=phase=="s"
    require(not short or not selection,"short uses zero pairs")
    positions=POINTS[:9] if short else POINTS
    require(data["domain"] in ("fixture","field") and
            data["state"] in ("NOT_RUN","VERIFIED_PROJECTION","INCONCLUSIVE","PARTIAL_OBSERVATION"),"report domain")
    fixture = data["domain"] == "fixture"
    if data["logic"]:
        require(data["logic"]==workload() and all(type(x) is int for x in data["logic"]),
                "workload reconstruction")
    if not known:
        require(not attempts and not selection and not data["frames"], "unverified numeric claims")
    available = data["state"] != "INCONCLUSIVE"
    require([x["attempt"] for x in attempts] == list(range(1, len(attempts)+1)), "attempt order")
    arms, slow, values, pairs, cohorts = [], [], {}, [], []
    report = dict(schema="PTM-formal-review-1", phase=phase, signal_schema=2, domain=data["domain"], state=data["state"],
                  seed=SEED if known else None, resamples=10000 if known else None,
                  index_fnv64=fnv if known else None, ci_zero_based=[249, 9749] if known else None)
    if partial:
        report.update(audit_gaps=data["audit_gaps"],watch_assessment="INCONCLUSIVE")
    traces = data["actions"] if known else data.get("actions",[])
    require(len(traces)==len(attempts), "incomplete action record")
    stops = data["session_stops"] if known else []
    labels = set()
    last_seq = 0
    for receipt in stops:
        require(receipt["reason"] in ("watch.emergency","operator.stop","preflight-limit","tail-reserve")
                and receipt["reason"] not in labels and type(receipt["seq"]) is int and receipt["seq"]>last_seq
                and type(receipt["from_tail_ns"]) is int and
                receipt["after_tail"] in (0,1) and (receipt["from_tail_ns"]>=0 if receipt["after_tail"] else
                                                     receipt["from_tail_ns"]<=0),
                "invalid session stop receipt")
        labels.add(receipt["reason"])
        last_seq = receipt["seq"]
    report["operator_stops"] = int("operator.stop" in labels) if available else None
    report["session_emergencies"] = int("watch.emergency" in labels) if available else None
    completed = set()
    last_wait = 0
    last_commit = 0
    for row in attempts:
        point, ident = row["point"], row["attempt"]
        verify_action(row,traces[ident-1])
        require(1 <= row["slot"] <= len(positions) and positions[row["slot"]-1] == point, "step")
        require(row["eligible"] in (0,1) and row["arm_ok"] in (0,1)
                and row["eligible"] <= row["arm_ok"] <= row["launched"] <= 1,"eligibility")
        if row["launched"]:
            trace = traces[ident-1]
            require(last_commit<trace["launch_seq"]<trace["commit_seq"],"overlapping actions")
            last_commit = trace["commit_seq"]
            require(last_wait <= row["spawn_rel_ns"] <= row["launch_rel_ns"] <= row["reaped_rel_ns"]
                    and row["runtime_ns"]==row["reaped_rel_ns"]-row["launch_rel_ns"], "attempt lifetime")
            last_wait = row["reaped_rel_ns"]
        if row["arm_ok"]:
            require(row["natural_zero"] and row["wait_raw"]==row["exit_code"]==0 and
                    row["controlled"]==row["sent"]==0 and row["runtime_ns"]<=row["cap_s"]*10**9,
                    "qualified process status")
        if point in PREFIX:
            if row["eligible"]:
                needed=PREFIX[:5] if short and row["slot"]>5 else PREFIX[:row["slot"]-1]
                require(set(needed)<=completed,"prerequisite order")
                completed.add(point)
                if row["slot"]>=6:
                    require(data["logic"],"missing workload")
                    prerequisite_frames(root/f"frames/{ident}.csv",row["slot"]==10,data["logic"])
            continue
        require(set(PREFIX)<=completed,"measure tier opened before prerequisites")
        mode, number, side = point.split("-")
        status = ("PAIRED" if row["eligible"] else "RETIRED" if row["arm_ok"] else
                  "REJECTED" if row["launched"] else "NOT_STARTED")
        arm = dict(attempt=ident, slot=row["slot"], mode=mode, number=int(number),
                   side=side, generation=row["generation"], status=status, reason=row["reason"],
                   engine_eligible=int(known and not fixture and row["eligible"]))
        meta = data["frames"].get(str(ident))
        if meta:
            r, extra, records = metrics(root/f"frames/{ident}.csv", meta, ident, mode, data["logic"])
            if row["arm_ok"]:
                require(extra["cadence_qualified"] and extra["steady_no_image"], "admitted failed arm")
            arm.update(r)
            arm.update(extra)
            values[ident] = r
            slow.extend(records)
        else:
            require(not row["arm_ok"], "missing good arm")
        arms.append(arm)
    scored = 0
    for mode, orders in ORDERS.items():
        groupings = {name: [] for name in GROUPS}
        primary = "p99_ms" if mode == "pace" else "fps"
        observed = False
        for n, order in enumerate(orders, 1):
            key = f"{mode}-{n}"
            batch = [a for a in attempts if a["point"].rsplit("-", 1)[0] == key]
            observed |= bool(batch)
            picked = [a for a in batch if a["eligible"]]
            p = dict(mode=mode, number=n, order=order, primary=primary, attempts=len(batch) if available else None,
                     launches=sum(a["launched"] for a in batch) if available else None,
                     status=("INCOMPLETE" if batch else "NOT_RUN") if available else "INCONCLUSIVE")
            if not picked:
                pairs.append(p)
                continue
            require(known and len(picked) == 2 and all(a["arm_ok"] and a["natural_zero"] for a in picked)
                    and "".join(a["point"][-1] for a in picked) == order
                    and picked[0]["attempt"]+1 == picked[1]["attempt"]
                    and picked[0]["generation"] == picked[1]["generation"] > 0, "pair membership")
            generation = picked[0]["generation"]
            commits = [c for c in selection if c["unit"] == key and c["state"] == "accepted"]
            require(len(commits) == 1 and commits[0]["generation"] == generation
                    and [commits[0]["first"], commits[0]["second"]] ==
                    [a["attempt"] for a in picked], "pair receipt")
            ids = {a["point"][-1]: a["attempt"] for a in picked}
            x, y = (values[ids[side]][primary] for side in "AC")
            first = [a["reaped_rel_ns"] for a in batch
                     if a["generation"] == 1 and a["reaped_rel_ns"] is not None]
            elapsed = picked[-1]["reaped_rel_ns"]-first[-1] if generation > 1 and first else None
            require(elapsed is None or elapsed > 0, "recovery chronology")
            p.update(status="SIMULATED" if fixture else "ELIGIBLE", generation=generation,
                     A_attempt=ids["A"], C_attempt=ids["C"], A=x, C=y, C_minus_A=y-x,
                     improvement_pct=100*(x-y if mode=="pace" else y-x)/x, recovery_ns=elapsed)
            for name in GROUPS:
                included = (name == "final" or (name in ("first", "common") and generation == 1)
                            or (name == "replacement" and generation > 1))
                p[name] = int(included)
                if included:
                    groupings[name].append(p)
            scored += 1
            pairs.append(p)
        result = {label: stats(items, draws, observed) for label, items in groupings.items()}
        for label, items in groupings.items():
            record = result[label]
            if not available:
                record = result[label] = dict(complete_pairs=None, signal="INCONCLUSIVE",
                    improved=None, worse=None, tied=None, interval95=None, by_order_pct={"AC":None,"CA":None},
                    median_effect_pct=None)
            interval = record["interval95"] or [None, None]
            cohorts.append(dict(mode=mode, group=label, n=record["complete_pairs"],
                       members=" ".join(str(i["number"]) for i in items) or None,
                       median_pct=record["median_effect_pct"], AC=record["by_order_pct"]["AC"],
                       CA=record["by_order_pct"]["CA"], better=record["improved"],
                       worse=record["worse"], tied=record["tied"], lo=interval[0], hi=interval[1],
                       signal=record["signal"]))
        a, b = (result[label]["median_effect_pct"] for label in ("first", "final"))
        result["final_minus_first_pp"] = b-a if None not in (a,b) else None
        result["sensitivity"] = ("RETRY_SENSITIVE" if a*b < 0 else "NO_SIGN_FLIP") if None not in (a,b) else "UNKNOWN"
        report[mode] = result
    slots, prereqs = [], []
    for slot, point in enumerate(positions, 1):
        batch = [a for a in attempts if a["point"] == point]
        accepted = [a for a in batch if a["eligible"]]
        require(len(accepted) <= 1, "multiple accepted attempts")
        slots.append(dict(slot=slot, point=point, limit_s=180 if slot <= 5 else
                          95 if slot <= 10 else 210 if slot <= 22 else 300,
                          attempts=len(batch) if available else None,
                          launches=sum(a["launched"] for a in batch) if available else None,
                          chain=" ".join(str(a["attempt"]) for a in batch) or None,
                          qualified_attempt=accepted[0]["attempt"] if accepted else None,
                          state=("INCONCLUSIVE" if not available else
                                 ("SIMULATED" if fixture else "QUALIFIED") if accepted else
                                 "INCOMPLETE" if batch else "NOT_RUN")))
    for n, members in enumerate([[1], [2,3,4], [5], [6], [7], [8], [9], [10]], 1):
        if short and n>7:continue
        subset = [slots[s-1] for s in members]
        states = set(s["state"] for s in subset)
        prereqs.append(dict(logical=n, points=" ".join(s["point"] for s in subset),
                            slots=" ".join(map(str,members)),
                            launches=sum(s["launches"] for s in subset) if available else None,
                            state=next(iter(states)) if len(states)==1 else "INCOMPLETE"))
    report.update(physical_starts=sum(a["launched"] for a in attempts) if available else None,
                  attempts=len(attempts) if available else None,
                  prereqs=sum(x["state"] in ("QUALIFIED","SIMULATED") for x in prereqs) if available else None,
                  failed_attempts=sum(not a["arm_ok"] for a in attempts) if available else None,
                  attempted_measure=len(arms) if available else None,
                  launched_measure=sum(a["launched"] for a in attempts if a["slot"]>10) if available else None,
                  arm_ok=sum(a["arm_ok"] for a in attempts if a["slot"]>10) if available else None,
                  measured_arms=2*scored if available else None,
                  eligible_pairs=scored if available else None,
                  pre_release_kills=sum(a["signal_status"]=="SUSPENDED_KILL" for a in attempts) if available else None,
                  guard_kills=sum(a["signal_status"]=="GUARD_KILL" for a in attempts) if available else None,
                  signals_without_host_send=sum(a["signal_status"]=="SIGNAL_NO_HOST_SEND" for a in attempts)
                                            if available else None,
                  sent_wait_mismatches=sum(a["signal_status"]=="SEND_WAIT_MISMATCH" for a in attempts)
                                       if available else None,
                  engine_scores=(0 if fixture else scored) if available else None)
    tables = {"positions.csv":csv_bytes(slots), "prerequisites.csv":csv_bytes(prereqs),
              "arms.csv":csv_bytes(arms, ("attempt","slot","mode","number","side","generation","status")),
              "attempts.csv":csv_bytes(attempts, ("attempt","slot","point","generation","launched")),
              "session-stops.csv":csv_bytes(stops,("seq","reason","after_tail","from_tail_ns")),
              "signal-evidence.csv":csv_bytes([dict(signal_status=row["signal_status"],sent=row["sent"],
                                                   controlled=row["controlled"],**dict(sorted(t.items())))
                                               for row,t in zip(attempts,traces)],
                                    ("attempt","path","signal_status","sent","controlled",
                                     "release_signal","release_reason","signal_detail",
                                     "wait_raw","wait_source","exit_signal","exit_code")),
              "pair-history.csv":csv_bytes(selection, ("unit","generation","first","second","state")),
              "slow-intervals.csv":csv_bytes(slow, ("attempt","left_frame","right_frame","interval_us")),
              "pairs.csv":csv_bytes(pairs), "groups.csv":csv_bytes(cohorts),
              "summary.json":json_bytes(report)}
    return tables, report, values


def verify(root):
    files = {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and p != root/"SHA256SUMS"}
    require(not any(p.is_symlink() for p in root.rglob("*")), "links in review")
    listed = set()
    for line in (root/"SHA256SUMS").read_text().splitlines():
        expected, name = line.split("  ", 1)
        require(name in files and name not in listed and digest((root/name).read_bytes()) == expected,
                "manifest mismatch")
        listed.add(name)
    require(listed == files, "incomplete review manifest")
    def strict(items):
        d = dict(items)
        require(len(items)==len(d), "duplicate fields")
        return d
    evidence = json.loads((root/"inputs.json").read_bytes(), object_pairs_hook=strict)
    mandatory = {"inputs.json","verify.py","report.md","checks.json","findings.csv"}
    if evidence["state"] in ("VERIFIED_PROJECTION","PARTIAL_OBSERVATION"):
        mandatory.update({"cost.csv","cost-phases.csv","session-stops.csv","budget.csv","handoff.csv","windows.csv",
                          "routes.csv","watch-seals.csv","ages.csv","roles.csv","timeline.csv",
                          "smoke.csv","service-commands.csv","service-formats.csv","imports.csv",
                          "frame-index.csv"})
    require(mandatory<=files,"missing evidence tables")
    if evidence["state"] in ("PARTIAL_OBSERVATION","VERIFIED_PROJECTION"):
        proof=json.loads((root/"checks.json").read_bytes(),object_pairs_hook=strict)
        with (root/"watch-seals.csv").open(encoding="utf-8-sig",newline="") as s:
            sealed=list(csv.DictReader(s,strict=True))
        with (root/"routes.csv").open(encoding="utf-8-sig",newline="") as s:
            routes=list(csv.DictReader(s,strict=True))
        gaps=evidence.get("audit_gaps",[])
        require(bool(gaps)==(evidence["state"]=="PARTIAL_OBSERVATION") and
                gaps==proof.get("audit_gaps",[]) and
                proof["audit"]==("INCONCLUSIVE" if gaps else "VERIFIED_PROJECTION"),
                "inconsistent projection label")
        require(sum(row["ok"]=="0" or row["closed"]=="0" or row["receipt_sync"]=="0" or
                    row["event_sync"]=="0" for row in sealed)==gaps.count("watch journal incomplete")
                and sum(row["ok"]=="0" for row in routes)==gaps.count("failed route retained"),
                "journal or route gap differs from projection")
    tables, result, _ = calculate(root, evidence)
    for name, contents in tables.items():
        require((root/name).read_bytes() == contents, "numeric discrepancy in "+name)
    if result["state"]=="PARTIAL_OBSERVATION":
        checks=json.loads((root/"checks.json").read_bytes(),object_pairs_hook=strict)
        require(checks["audit"]=="INCONCLUSIVE" and evidence["audit_gaps"]==checks["audit_gaps"] and
                result["measured_arms"]==result["engine_scores"]==0,"incomplete diagnostic label")
        print("PARTIAL_OBSERVATION",result["attempts"],"attempts, watch coverage incomplete, zero scored arms")
        return 0
    if result["state"] != "VERIFIED_PROJECTION":
        print(result["state"], "no scores verified")
        return 2
    print(result["domain"], "attempts", result["attempts"], "qualified pairs",
          result["eligible_pairs"], "engine_scores", result["engine_scores"],
          "index_fnv64", result["index_fnv64"])
    return 0


if __name__ == "__main__":
    try:
        sys.exit(verify(Path(__file__).resolve().parent))
    except Exception as exc:
        print("INCONCLUSIVE", str(exc), file=sys.stderr)
        sys.exit(2)
