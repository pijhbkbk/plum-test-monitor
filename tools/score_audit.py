"""Read-only Metal score reconstruction. No app, engine or field authority."""
import csv
from functools import lru_cache
import hashlib
import json
import math
from pathlib import Path
import random
import statistics
import sys

ORDERS = {"pace": ["AC", "CA", "CA", "AC", "AC", "CA"],
          "free": ["CA", "AC", "AC", "CA", "CA", "AC"]}
HEADER = ("frame,t_us,phase,steps,units,bars,batches,visible,logic,draw_calls,"
          "objects,primitives,process_frame,draw_frame").split(",")


def need(test, why):
    if not test:
        raise ValueError(why)


def parse_object(items):
    result = dict(items)
    need(len(result) == len(items), "duplicate JSON key")
    return result


def decode_json(text):
    return json.loads(text, object_pairs_hook=parse_object,
                      parse_constant=lambda name: need(False, "invalid constant " + name))


def load(path):
    return decode_json(path.read_bytes())


def evidence(path, proof_path, attempt, manifest, unit_test):
    proof = load(proof_path)
    need(hashlib.sha256(proof_path.read_bytes()).hexdigest()==attempt["proof_sha"],
         "verification receipt changed")
    need(proof["attempt"]==int(attempt["id"]) and proof["pid"]==int(attempt["pid"]) and
         proof["point"]==attempt["point"] and proof["result"]==0, "receipt identity")
    if not unit_test:
        need(proof["run_id"]==manifest["run_id"] and proof["birth_us"]==int(attempt["birth"]) and
             proof["source"]==manifest["adapter"] and attempt["input_hash"]==manifest["plan_sha256"],
             "receipt generation")
    original=(path/"run.json").read_bytes()
    run=load(path/"run.json")
    if unit_test or manifest["private"]:
        need(hashlib.sha256(original).hexdigest()==proof["asset_sha256"], "raw endpoint evidence")
    keys=("schema","status","kind","mode","period","seed","first_frame","last_frame",
          "boundary_frame","events_saved","clock_present","score_source")
    canonical={k:run[k] for k in keys if k in run}
    for a,b in (("start_config","cpu_open"),("end_config","cpu_close")):
        canonical[a]={k:run[a][k] for k in ("pid","vsync","max_fps")}
        canonical[b]={k:run[b][k] for k in ("ok","error","pid","tid","is_main","begin_ns","end_ns",
                      "process_cpu_ns","main_cpu_ns","entry_us","after_us","event_us","frame")
                      if type(run.get(b,{}).get(k)) is int}
    canonical["cycle_logic"]=run["cycle_logic"]
    numeric=json.dumps(canonical,separators=(",",":")).encode()
    if not unit_test and not manifest["private"]:
        need(numeric==original, "noncanonical redacted score inputs")
    parts=(numeric,(path/"events.csv").read_bytes(),(path/"steady.csv").read_bytes())
    aggregate=hashlib.sha256(b"".join(hashlib.sha256(b).digest() for b in parts)).hexdigest()
    need(aggregate==proof["score_sha256"], "post-verification change to frame or clock evidence")


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        parser = csv.DictReader(f, strict=True)
        fields = parser.fieldnames
        need(fields and len(set(fields)) == len(fields), "empty or duplicate CSV columns")
        data = list(parser)
        need(all(None not in row and None not in row.values() for row in data), "invalid CSV row")
        return data


def compare(actual, expected, what="score"):
    if isinstance(expected, dict):
        need(isinstance(actual, dict) and set(actual) == set(expected), what + ": fields")
        for k, v in expected.items():
            compare(actual[k], v, what + "." + k)
    elif isinstance(expected, list):
        need(type(actual) is list and len(actual) == len(expected), what + ": extent")
        for i, v in enumerate(expected):
            compare(actual[i], v, f"{what}[{i}]")
    elif isinstance(expected, float):
        need(type(actual) in (int,float) and math.isclose(actual, expected, rel_tol=1e-12, abs_tol=1e-12),
             f"{what}: {actual} != {expected}")
    else:
        need(type(actual) is type(expected) and actual == expected, f"{what}: {actual} != {expected}")


def round_int(x):
    return math.floor(abs(x)+0.5) * (1 if x >= 0 else -1)


@lru_cache(maxsize=1)
def workload():
    # Collect coefficients by team and offset. The integer checksum is recomputed
    # independently of both the CSV and its claimed 240-entry reference array.
    seed = 20261226
    base = 0
    weights = {}
    for i in range(4096):
        team, slot = divmod(i, 2048)
        seed = (1664525*seed + 1013904223) & 0xffffffff
        key = (team, (seed >> 8) % 240)
        weights[key] = weights.get(key, 0) + i + 1
        base += (i+1)*64*(34+19*(slot%32)+623*team+8191*(60+11*(slot//32)))
    wave = [round_int(256*math.sin(math.tau*p/240)) for p in range(240)]
    values = []
    for p in range(240):
        total = base + 1009*round_int(9*wave[p]/256) + 1013*round_int(5*wave[(p+60)%240]/256) + 4*p
        for (team, offset), weight in weights.items():
            q = (offset+p)%240
            dx = round_int((640*wave[p]+96*wave[(q+60)%240])/256)
            total += weight*((1-2*team)*dx + 8191*round_int(48*wave[q]/256) + 17*(5+q//40))
        values.append(total)
    return values


def cpu(run, first, last, timestamps, pid):
    a,b = run.get("cpu_open", {}),run.get("cpu_close", {})
    n = last-first
    us = timestamps[-1] - timestamps[first]
    subjects = ("main", "process")
    out = {"cpu_uncertainty_ns": None}

    def missing(key, why):
        out[key+"_cpu_ms_frame"] = out[key+"_cpu_pct"] = None
        out[key+"_cpu_issue"] = why

    def unavailable(why):
        for k in subjects:
            missing(k, why)
        return out

    if run.get("clock_present") is not True:
        return unavailable("clock_missing")
    uncertainty = 4000
    for i,e in ((first,a), (last,b)):
        if not all(type(e.get(k)) is int for k in
                   ("ok","error","pid","begin_ns","end_ns","entry_us","after_us","frame","event_us")):
            return unavailable("endpoint_invalid")
        need(e["pid"] == pid, "clock identity")
        if not (e["ok"] == 1 and e["error"] == 0 and 0 < e["begin_ns"] <= e["end_ns"] and
                e["frame"] == i and e["event_us"] == timestamps[i] and
                timestamps[i] <= e["entry_us"] <= e["after_us"] <= timestamps[i]+250):
            return unavailable("endpoint_invalid")
        uncertainty += 1000*(e["after_us"]-timestamps[i])
    if a["end_ns"] >= b["begin_ns"] or abs(b["end_ns"] - a["begin_ns"] - 1000*us) > uncertainty:
        return unavailable("endpoint_invalid")
    out["cpu_uncertainty_ns"] = uncertainty
    tid_ok = all(int_fields(e, ("is_main", "tid")) and e["is_main"] == 1 and
                 0 < e["tid"] < 2**63 for e in (a,b)) and a["tid"] == b["tid"]
    delta = {}
    for k in subjects:
        x,y = [e.get(k+"_cpu_ns") for e in (a,b)]
        if type(x) is type(y) is int and 0 <= x < y <= 2**63-1:
            delta[k] = y-x
    if tid_ok and len(delta)==2 and delta["main"] > delta["process"]+uncertainty:
        return unavailable("counter_contradiction")
    for k in subjects:
        ns = delta.get(k,0)
        if k == "main" and not tid_ok:
            missing(k,"thread_identity")
        elif ns<500 or (k=="main" and ns>us*1000):
            missing(k,"counter_invalid")
        else:
            rounded_us = (ns+500)//1000
            out["raw_"+k+"_delta_ns"] = ns
            out[k+"_cpu_ms_frame"] = rounded_us/(n*1000)
            out[k+"_cpu_pct"] = rounded_us*100/us
    return out


def frame_score(path, attempt, fixture):
    run = load(path/"run.json")
    mode, pid = attempt["mode"],int(attempt["pid"])
    need(int_fields(run, ("seed", "period", "first_frame", "last_frame", "boundary_frame")) and
         type(run["cycle_logic"]) is list and all(type(x) is int for x in run["cycle_logic"]) and
         run["schema"]=="PlumRTS-1" and run["kind"]=="measure" and run["mode"] == mode and
         run["status"]=="complete" and run["events_saved"] is True and run["seed"]==20261226 and
         run["period"]==240 and run["cycle_logic"]==workload(), "workload binding")
    need(run.get("score_source") == ("PTM-ISOLATED-1" if fixture else None), "source boundary")
    for config in (run["start_config"],run["end_config"]):
        need(int_fields(config, ("pid", "vsync", "max_fps")) and
             config["pid"] == pid and config["vsync"]==int(mode=="pace") and
             config["max_fps"]==(60 if mode=="pace" else 0), "config identity")
    timestamps = []
    draws = {}
    with (path/"events.csv").open(encoding="ascii", newline="") as f:
        reader=csv.reader(f, strict=True)
        need(next(reader)==HEADER, "events schema")
        for i,row in enumerate(reader):
            need(i<65536 and len(row)==14 and all(x.isdecimal() for x in row), "event shape")
            v=list(map(int,row))
            need(all(x < 2**63 for x in v) and v[1] <= (2**63-1)//10000, "frame integer range")
            phase=i%240
            if not i:
                counters=v[12:14]
            need(v[0]==i and (not i or v[1]>timestamps[-1]) and
                 v[2:9]==[phase,1,4096,4096,4,8192,workload()[phase]] and
                 v[12:14]==[x+i for x in counters], f"clock, sequence or workload {i}")
            if i>=2:
                need(v[9]>=4 and v[10]>=4 and v[11]>=20480 and draws.setdefault(phase,v[9:12])==v[9:12],
                     "draw statistics")
            timestamps.append(v[1])
    start=next((i for i,x in enumerate(timestamps) if not i%240 and x>=timestamps[0]+10_000_000),None)
    need(start is not None and start==run["boundary_frame"] and run["first_frame"]==0 and
         run["last_frame"]==len(timestamps)-1 and len(timestamps)>start+1, "first legal phase boundary")
    with (path/"steady.csv").open(encoding="ascii",newline="") as f:
        expected=[["frame","t_us"]]+[[str(i),str(timestamps[i])] for i in range(start,len(timestamps))]
        need(list(csv.reader(f,strict=True))==expected, "steady projection")
    dt=[b-a for a,b in zip(timestamps[start:],timestamps[start+1:])]
    n=len(dt)
    total=sum(dt)
    if mode=="free":
        need(n==6000, "free interval count")
    else:
        need(total-dt[-1]<120_000_000<=total, "first complete pace window")
    if not fixture:
        need((timestamps[-1]-timestamps[0])*1000 <= int(attempt["reaped_ns"])-int(attempt["started_mono"]),
             "physical runtime")
    period=1e6/60
    ratio=sum(x>period*.5 and abs(x-round(x/period)*period)<period*.05 for x in dt)/n
    fps=1e6*n/total
    locked=ratio>=.8 or any(abs(fps-60/k)<(60/k)*.02 for k in range(1,5))
    need(fps<=61.2 if mode=="pace" else fps>61.2 and not locked, "cadence")
    if n>17 and dt[16]==199000:
        normal={16641,16642} if mode=="pace" else {8000}
        need(any(t not in normal for i,t in enumerate(dt) if i!=16), "historical fixture template")
    ordered=sorted(dt)
    k=math.ceil(n/100)
    result=dict(attempt_id=int(attempt["id"]),intervals=n,boundary_frame=start,
                warmup_us=timestamps[start]-timestamps[0],boundary_us=timestamps[start],
                last_us=timestamps[-1],total_us=total,elapsed_s=total/1e6,fps=fps,
                low1_fps=k*1e6/sum(ordered[-k:]),max_ms=ordered[-1]/1000,near_multiples_fraction=ratio)
    for percentile in (50,95,99):
        result[f"p{percentile}_ms"]=ordered[math.ceil(n*percentile/100)-1]/1000
    for key, threshold, multiplier in (("gt20",20000,1),("gt_1_30s",1000000,30),
                                         ("gt50",50000,1),("gt100",100000,1)):
        count=sum(t*multiplier>threshold for t in dt)
        result[key+"_count"]=count
        result[key+"_pct"]=100*count/n
        result[key+"_per_min"]=60e6*count/total
    result.update(cpu(run,start,len(timestamps)-1,timestamps,pid))
    return result,draws


def statistics_for(items,observed):
    values=[v for _,v in items]
    n=len(values)
    med=statistics.median
    center=med(values) if values else None
    directions={}
    for side in ("AC","CA"):
        subset=[v for order,v in items if order==side]
        directions[side]=med(subset) if subset else None
    positive=sum(v>0 for v in values)
    negative=sum(v<0 for v in values)
    result=dict(complete_pairs=n,improved=positive,worse=negative,tied=n-positive-negative,
                median_effect_pct=center,by_order_pct=directions,interval95=None,
                signal="INSUFFICIENT" if observed else "NOT_RUN")
    if n!=6:
        return result
    rng=random.Random(20261226)
    ordered=sorted(med(rng.choices(values,k=6)) for _ in range(10000))
    lo,hi=ordered[249],ordered[9749]
    result["interval95"]=[lo,hi]
    if directions["AC"]*directions["CA"]<0:
        signal="ORDER_SENSITIVE"
    elif center>=3 and lo>0 and positive>=5:
        signal="GAIN_SIGNAL"
    elif center<=-3 and hi<0 and negative>=5:
        signal="LOSS_SIGNAL"
    elif lo>=-3 and hi<=3:
        signal="WITHIN_BAND"
    else:
        signal="UNCERTAIN"
    return dict(result,signal=signal)


def check_export(directory):
    listed=set()
    for line in (directory/"SHA256SUMS").read_text().splitlines():
        h,name=line.split(maxsplit=1)
        source=directory/name
        need(name not in listed and source.is_file() and not source.is_symlink() and
             directory.resolve() in source.resolve().parents and hashlib.sha256(source.read_bytes()).hexdigest()==h,
             "artifact identity "+name)
        listed.add(name)
    need(listed=={str(p.relative_to(directory)) for p in directory.rglob("*")
                  if p.is_file() and p.name not in ("SHA256SUMS",".DS_Store")}, "incomplete file list")
    plan=load(directory/"plan.json")
    manifest=load(directory/"manifest.json")
    need(plan["adapter"]==manifest["adapter"] and plan["adapter"] in ("metal_fixture","godot_metal_ac_v1"),
         "unsupported adapter")
    fixture=plan["adapter"]=="metal_fixture"
    if fixture:
        need(manifest["engine_scores"]==0 and
             hashlib.sha256((directory/"plan.json").read_bytes()).hexdigest()==manifest["plan_sha256"],
             "fixture identity or score domain")
    return manifest, {s["id"]:s for s in plan["steps"]}


def int_fields(data, keys):
    # JSON booleans and integral doubles otherwise compare equal to 0 or 1.
    return all(type(data.get(key)) is int for key in keys)


def decimal(text):
    return isinstance(text, str) and text.isascii() and text.isdecimal() and str(int(text)) == text


def pin(v):
    return isinstance(v, str) and len(v) == 64 and set(v) <= set("0123456789abcdef")


def launches_at_cutoff(manifest, attempts, steps, processes, bindings, events):
    """Only a full projection is obliged to include the entire intent/claim/launch chain."""
    complete = manifest["scope"] == "all"
    visible = {}
    markers = {}
    for e in events:
        if e["kind"] in ("intent", "claim", "launch", "waitpid", "first-draw-read"):
            group = markers.setdefault(str(e["attempt"]), {})
            need(e["kind"] not in group, "duplicate launch or wait record")
            group[e["kind"]] = e

    for a in attempts:
        i = a["id"]
        ok = a["arm_ok"] == "1"
        need(decimal(i) and int(i) > 0 and a["arm_ok"] in ("0", "1") and
             a["eligible"] in ("0", "1"), "attempt flags")
        need(ok or a["eligible"] == "0", "failed arm marked eligible")
        need(a["input_hash"] == manifest["plan_sha256"] and a["point"] in steps and
             all(a[k] == (steps[a["point"]].get(k) or "") for k in ("side", "mode", "stage", "unit")),
             "attempt step binding")
        group = markers.get(i, {})
        intent = group.get("intent")
        launch = group.get("launch")
        if complete or intent:
            need(intent is not None and decode_json(intent["detail"])["point"] == a["point"],
                 "launch binding: point")
        if not a["pid"]:
            need(not ok and not launch and not group.get("waitpid") and
                 not group.get("first-draw-read"), "unlaunched attempt")
            continue
        need(all(decimal(a[k]) for k in ("pid", "parent", "birth", "started_mono")) and
             1 < int(a["pid"]) < 2**31 and 1 < int(a["parent"]) < 2**31 and
             a["parent"] != a["pid"] and int(a["birth"]) < 2**63 and
             0 < int(a["started_mono"]) < 2**63 and a["boot"], "process identity")
        p = processes[i]
        b = bindings.get(i)
        if b:
            role = "C" if a["point"] == "C-service" else a["point"][-1]
            need(p["role"] == b["role"] == role and
                 p["source_image_sha256"] == b["source_sha"] and
                 p["assembly_sha256"] == b["assembly_sha"] and p["pck_sha256"] == b["pck"] and
                 all(pin(b[k]) for k in ("launch_sha", "source_sha", "clock_sha", "pck",
                                         "assembly_sha", "argv_sha")), "release process binding")
        else:
            need(not (p["role"] or p["assembly_sha256"] or p["pck_sha256"]),
                 "unexpected editor binding")
        if complete or launch:
            need(launch is not None, "launch binding: missing launch")
            detail = decode_json(launch["detail"])
            need(int_fields(detail, ("pid", "birth_us", "parent")) and
                 launch["boot"] == a["boot"] and
                 launch["source"] == detail["parent"] == int(a["parent"]) and
                 detail["pid"] == int(a["pid"]) and detail["birth_us"] == int(a["birth"]) and
                 launch["mono_ns"] >= int(a["started_mono"]) and
                 detail["sha"] == a["image_sha"] and pin(detail["argv_sha256"]) and
                 detail["assembly_sha256"] == (b["assembly_sha"] if b else None) and
                 (not b or detail["argv_sha256"] == b["argv_sha"]), "launch binding")
            claim = group.get("claim")
            if complete or claim:
                need(claim is not None and claim["source"] == launch["source"] and
                     claim["boot"] == launch["boot"] and claim["seq"] < launch["seq"] and
                     (not intent or intent["seq"] < claim["seq"]), "launch binding: host")
            # A suspended process may fail identification. Its observed image may
            # differ or be unavailable; never substitute the expected image.
            expected = b["launch_sha"] if b else p["source_image_sha256"]
            need(type(detail.get("confirmed")) is int and detail["confirmed"] in (0, 1) and
                 (not detail["sha"] or pin(detail["sha"])) and
                 (not detail["confirmed"] or
                  (int(a["birth"]) > 0 and pin(expected) and detail["sha"] == expected)) and
                 (not ok or detail["confirmed"] == 1), "confirmed image binding")
            visible[i] = launch
        wait = group.get("waitpid")
        draw = group.get("first-draw-read")
        if draw:
            # A failed attempt need not have drawn. When a receipt exists it
            # must belong to this child even if the window stream is absent.
            # The reader may finish draining a failed child's pipe after
            # waitpid. Keep such late bytes only when the event order confirms
            # that drain, never as qualification for a successful arm.
            late_tail = (not ok and wait and wait["seq"] < draw["seq"] and
                         decimal(draw["detail"]) and wait["mono_ns"] <= int(draw["detail"]))
            need(b and decimal(draw["detail"]) and draw["boot"] == a["boot"] and
                 draw["source"] == int(a["parent"]) and
                 int(a["started_mono"]) <= int(draw["detail"]) <= draw["mono_ns"] and
                 (not launch or (detail["confirmed"] == 1 and launch["seq"] < draw["seq"] and
                                 launch["mono_ns"] <= int(draw["detail"]))) and
                 (not a["reaped_ns"] or int(draw["detail"]) <= int(a["reaped_ns"]) or late_tail),
                 "first draw generation")
        need(bool(a["raw"]) == bool(a["reaped_ns"]), "unpaired wait status")
        if complete or wait:
            need(bool(wait) == bool(a["reaped_ns"]), "missing wait event")
        if wait:
            status = decode_json(wait["detail"])
            # A reaped projection intentionally hides cause until the host's
            # return transaction. Do not promote an unknown origin to "".
            if a["phase"] in ("returned", "committed"):
                need(status.get("source") == a["cause"] == a["signal_origin"], "wait origin")
            need(wait["boot"] == a["boot"] and wait["source"] == int(a["parent"]) and
                 type(status["raw"]) is int and str(status["raw"]) == a["raw"] and
                 decimal(a["reaped_ns"]) and
                 int(a["started_mono"]) <= int(a["reaped_ns"]) <= wait["mono_ns"] and
                 (not launch or (launch["seq"] < wait["seq"] and
                                 launch["mono_ns"] <= int(a["reaped_ns"]))), "wait identity")
        if ok:
            need(a["phase"] == "committed" and a["raw"] == "0" and a["stream_ok"] == "1" and
                 not a["cause"] and not a["signal_origin"] and a["result"] == "已完成",
                 "successful launch status")
    if complete:
        need(set(markers) == {a["id"] for a in attempts}, "unbound attempt event")
        need(set(visible) == {i for i, group in markers.items() if "launch" in group},
             "unbound launch event")
    return visible, markers


WINDOW_FIELDS = {"attempt", "fixture", "pid", "birth_us", "mono_ns", "focused", "permission",
                 "screen_ok", "onscreen", "window_id", "x", "y", "width", "height"}
FRONT_FIELDS = {"front_schema", "front_seq", "begin_ns", "front_ns", "foreground", "key_window"}
OBSERVATION_FIELDS = {"observation_schema", "front_raw", "due_ns", "arrived_ns", "cg_begin_ns",
                      "cg_end_ns", "prior_id", "surface", "level_zero", "permission_generation",
                      "permit_start_ns", "permit_return_ns", "permit_publish_ns"}


def check_observation(w, previous_due, previous_arrival):
    """Recompute the effective projection from the original foreground and timing."""
    start, stop, due = w["begin_ns"], w["mono_ns"], w["due_ns"]
    raw = w["front_raw"]
    need(w["observation_schema"] == 1 and raw in (-1, 0, 1) and (w["front_ns"] or raw == -1)
         and w["foreground"] == (-2 if stop - start > 240_000_000 else raw), "foreground projection")
    need(0 < due <= start < due + 50_000_000 and stop <= w["arrived_ns"] < 2**63
         and previous_arrival <= w["arrived_ns"] and (not previous_due or
         (due > previous_due and (due - previous_due) % 50_000_000 == 0)), "window phase")
    generation = w["permission_generation"]
    requested, returned, published = (w[k] for k in ("permit_start_ns", "permit_return_ns", "permit_publish_ns"))
    if w["permission"] or any((generation, requested, returned, published)):
        need(0 < generation < 2**63 and 0 < requested <= returned <= published <= start and
             published - requested <= 240_000_000 and (not w["permission"] or
             stop - returned <= 5_500_000_000), "permission source")
    site, surface, count = w["onscreen"], w["surface"], w["level_zero"]
    prior, current = w["prior_id"], w["window_id"]
    need(0 <= prior < 2**31 and site <= count < 2**31 and surface in (-1, 0, 1, 2),
         "window candidates")
    lo, hi = w["cg_begin_ns"], w["cg_end_ns"]
    if not lo and not hi:
        need(surface == -1 and not (site or current or count), "missing window query")
    else:
        need(start <= lo <= hi <= stop, "window query")
        if surface == 0:
            need(prior > 0 and not (site or current or count), "unconfirmed disappearance")
        if surface == 1:
            need(site == count == 1 and current > 0 and prior in (0, current), "changed window")


def check_windows(path, manifest, a, launch, draw_event, *, qualified=False, identity=None):
    """Validate provenance even when no proof is expected. Missing data stays missing."""
    upgraded = manifest.get("front_schema") == 2
    detailed = "observation_schema" in manifest
    if detailed:
        need(upgraded and type(manifest["observation_schema"]) is int and
             manifest["observation_schema"] == 1, "unknown observation schema")
    private = manifest["private"]
    fields = WINDOW_FIELDS | (FRONT_FIELDS if upgraded else set()) | (OBSERVATION_FIELDS if detailed else set())
    previous_due = previous_arrival = 0
    permit = None
    clock_fields = {"clock_dev", "clock_ino"} if private else {"clock_match"}
    lower = launch["mono_ns"] if launch else int(a["started_mono"])
    upper = int(a["reaped_ns"] or 0)
    draw = None
    if qualified:
        if draw_event:
            need(decimal(draw_event["detail"]), "first draw clock")
            draw = int(draw_event["detail"])
            need(lower <= draw <= upper and
                 (not launch or draw - lower <= 20_000_000_000) and
                 draw_event["source"] == int(a["parent"]) and draw_event["boot"] == a["boot"],
                 "first draw identity")
        else:
            need(manifest["scope"] != "all" and not launch, "first draw missing")
    mapped = False
    previous = 0
    geometry = None
    proof_seen = False
    payload = path.read_bytes()
    need(not payload or payload.endswith(b"\n"), "partial window row")
    lines = payload.splitlines()
    for seq, line in enumerate(lines, 1):
        w = decode_json(line)
        need(int_fields(w, ("attempt", "fixture", "pid", "birth_us")) and
             w["run"] == manifest["run_id"] and w["attempt"] == int(a["id"]) and
             1 < w["pid"] == int(a["pid"]) < 2**31 and
             0 < w["birth_us"] == int(a["birth"]) < 2**63 and
             w["fixture"] == int(manifest["adapter"] == "metal_fixture"), "failed window owner")
        t = w["mono_ns"]
        need(type(t) is int and lower <= t < 2**63 and previous < t and (not upper or t <= upper),
             "failed window time")
        need(set(w) == fields | clock_fields | {"run"} and int_fields(w, clock_fields),
             "failed window redaction")
        if private:
            need(0 <= w["clock_dev"] < 2**64 and 0 <= w["clock_ino"] < 2**64, "clock storage")
            if qualified and (w["clock_dev"] or w["clock_ino"]):
                need(w["clock_dev"] == identity["clock_dev"] and w["clock_ino"] == identity["clock_ino"],
                     "clock identity")
                mapped = True
        else:
            # -1 is the redacted mismatch marker, never a clock proof.
            need(w["clock_match"] in ((0, 1) if qualified else (-1, 0, 1)), "failed window redaction")
            mapped |= w["clock_match"] == 1
        need(int_fields(w, fields) and w["focused"] in (0, 1) and w["screen_ok"] in (0, 1) and
             w["permission"] in (0, 1) and 0 <= w["onscreen"] < 2**31 and
             all(-2**31 <= w[k] < 2**31 for k in ("window_id", "x", "y", "width", "height")),
             "window status")
        if upgraded:
            begin, sample, front = w["begin_ns"], w["front_ns"], w["foreground"]
            need(w["front_schema"] == 2 and w["front_seq"] == seq and
                 previous < begin <= t and lower <= begin and (sample == 0 or begin <= sample <= t)
                 and front in (-2, -1, 0, 1) and (front < 0 or sample > 0) and
                 (front == -2) == (t - begin > 240_000_000) and
                 w["focused"] == int(front == 1) and w["key_window"] == -1, "front observation")
        if detailed:
            check_observation(w, previous_due, previous_arrival)
            previous_due, previous_arrival = w["due_ns"], w["arrived_ns"]
            if w["permission_generation"]:
                next_permit = tuple(w[k] for k in ("permission_generation", "permit_start_ns",
                                                   "permit_return_ns", "permit_publish_ns"))
                if permit:
                    need(next_permit == permit or (next_permit[0] > permit[0] and
                         next_permit[1] >= permit[3]), "replaced permission source")
                permit = next_permit
        if draw is not None and t >= draw:
            if detailed:
                need(w["surface"] == 1 and (geometry is None or w["prior_id"] == geometry[0]),
                     "original window identity")
            rect = tuple(w[k] for k in ("window_id", "x", "y", "width", "height"))
            need(w["focused"] == w["permission"] == w["screen_ok"] == w["onscreen"] == 1 and
                 w["window_id"] > 0 and w["width"] == 640 and 400 <= w["height"] <= 460,
                 "unqualified post-draw window")
            if geometry is None:
                need(t - draw <= 8_000_000_000, "late window proof")
                geometry = rect
            else:
                need(geometry == rect and t - previous <= 240_000_000, "window continuity")
            # A v2 query can straddle first draw. Keep all rejection and
            # continuity checks, but require a fresh foreground read too.
            if not proof_seen and (not upgraded or sample >= draw):
                need(t - draw <= 8_000_000_000, "late window proof")
                proof_seen = True
        previous = t
    if qualified:
        need(mapped, "clock not observed")
        if draw is not None:
            need(geometry is not None and upper - previous <= 240_000_000, "window tail")
            need(proof_seen, "no post-draw foreground sample")
    return lines


def verify_assembly(directory, manifest, steps, attempts, events):
    """Cross-check the publication and every visible derived identity, without resolving any path."""
    def sha(p):
        return hashlib.sha256(p.read_bytes()).hexdigest()

    def side(point):
        return "C" if point == "C-service" else point[-1]

    plan = load(directory/"plan.json")
    if manifest.get("protocol") != 3:
        need(plan.get("profile", {}).get("revision") != "r10-ptm-2", "missing M3.1 identity")
        return
    scope = manifest["scope"]
    need(scope in ("all", "recent") or scope.startswith(("attempt:", "range:")), "projection scope")
    need(int_fields(manifest, ("protocol", "private", "assembly_state", "engine_scores")) and
         ("window_queue" not in manifest or (type(manifest["window_queue"]) is int and
                                             manifest["window_queue"] in (0, 1))) and
         manifest["private"] in (0, 1) and
         ("observation_schema" not in manifest or
          (type(manifest["observation_schema"]) is int and manifest["observation_schema"] == 1
           and manifest.get("front_schema") == 2)) and
         ("front_schema" not in manifest or (type(manifest["front_schema"]) is int and
                                             manifest["front_schema"] == 2)), "projection schema")
    need(plan["profile"]["revision"] == "r10-ptm-2" and
         plan["profile"]["release_pack"] == "bundle_resources_v1", "unknown package policy")
    fixture = manifest["adapter"] == "metal_fixture"
    complete = manifest["scope"] == "all"
    if manifest["private"] or fixture:
        need(sha(directory/"plan.json") == manifest["plan_sha256"], "private plan identity")
    order = ["C-tests", "cold", "warm", "repeat", "C-export",
             "smoke-pace-A", "smoke-pace-C", "smoke-free-A", "smoke-free-C", "C-service"]
    order.extend(f"{mode}-{i}-{role}" for mode, orders in ORDERS.items()
                 for i, pair in enumerate(orders, 1) for role in pair)
    need([s["id"] for s in plan["steps"]] == order and len(steps) == 34, "frozen release order")
    release = [r for r in attempts if r["point"] in order[5:] and r["pid"]]
    active = [r for r in release if r["arm_ok"] == "1"]
    state = manifest["assembly_state"]
    folder = directory/"assembly"
    public = folder/"manifest.json"
    processes = rows(directory/"processes.csv")
    by_id = {p["id"]:p for p in processes}
    bindings = rows(directory/"bindings.csv")
    index = {b["attempt"]:b for b in bindings}
    need(len(processes) == len(by_id) and set(by_id) == {r["id"] for r in attempts if r["pid"]},
         "process coverage")
    need(len(index) == len(bindings) and set(index) == {r["id"] for r in release},
         "assembly link coverage")
    for r in attempts:
        if r["pid"]:
            p = by_id[r["id"]]
            need(p["sha"] == p["launch_image_sha256"] == r["image_sha"] and
                 all(p[k] == r[k] for k in ("pid","birth","boot","parent","raw","phase","reaped_ns")),
                 "actual process identity")
    launches, markers = launches_at_cutoff(manifest, attempts, steps, by_id, index, events)
    windows = directory/"watch/windows"
    # Editor processes can have observations too, but never need the
    # Release window/clock proof. A failed attempt may leave no window at all.
    candidates = {r["id"]:r for r in attempts if r["pid"]}
    for path in windows.glob("*.jsonl"):
        i = path.stem
        need(i in candidates, "orphan window")
        if i not in index or candidates[i]["arm_ok"] != "1":
            check_windows(path, manifest, candidates[i], launches.get(i), None)
    if state != 1:
        need(state in (-1, 0) and not active and not public.exists() and
             manifest["assembly_sha256"] is None and not manifest["engine_scores"] and
             (not release or state == -1), "score or receipt before valid publication")
        if state == -1:
            need(any(g["reason"] == "assembly-evidence-changed" for g in rows(directory/"gaps.csv")),
                 "missing evidence gap")
        return
    app = load(public)
    digest = sha(public)
    receipt = load(folder/"receipt.json")
    need(int_fields(app, ("schema", "export_attempt", "job", "fixture")) and
         type(receipt["schema"]) is int and app["schema"] == receipt["schema"] == 1 and
         app["release_pack"] == "bundle_resources_v1"
         and app["run_id"] == manifest["run_id"] and app["plan_sha256"] == manifest["plan_sha256"]
         and app["fixture"] == int(fixture) and app["job"] > 0 and
         manifest["assembly_sha256"] == digest == receipt["assembly_sha256"] and
         pin(receipt["identity_sha256"]), "assembly identity")
    if manifest["private"]:
        need(sha(folder/"identity.json") == receipt["identity_sha256"], "runtime paths changed")
        identities = load(folder/"identity.json")
        need(all(int_fields(identities[k], ("clock_dev", "clock_ino")) for k in "AC") and
             identities["A"]["clock_ino"] != identities["C"]["clock_ino"], "shared clock file")
    else:
        need(not (folder/"identity.json").exists(), "private identities in redacted export")
    publication, = rows(folder/"publication.csv")
    export_id = app["export_attempt"]
    proof = load(folder/"export-result.json")
    need(int_fields(proof, ("attempt", "pid", "birth_us", "result")) and
         publication["sha"] == digest and int(publication["wall_ns"]) <= manifest["until_ns"]
         and publication["pck"] == app["pck_sha256"] and pin(publication["pck"]) and
         int(publication["export_attempt"]) == export_id == proof["attempt"] and
         publication["export_proof"] == app["export_proof_sha256"] == sha(folder/"export-result.json")
         and proof["run_id"] == app["run_id"] and proof["point"] == "C-export" and
         proof["source"] == manifest["adapter"] and proof["result"] == 0
         and proof["asset_sha256"] == app["pck_sha256"], "committed export origin")
    if complete:
        record, = [r for r in attempts if int(r["id"]) == export_id]
        published, = [e for e in events if e["kind"] == "assembly-published"]
        seals = [e for e in events if e["attempt"] == export_id and e["kind"] == "metal-seal"]
        need(len(seals) == 1 and seals[0]["detail"] == record["proof_sha"] == app["export_proof_sha256"]
             and seals[0]["seq"] < published["seq"] == int(publication["seq"])
             and published["wall_ns"] == int(publication["wall_ns"]) and
             record["point"] == "C-export" and
             record["arm_ok"] == "1" and record["raw"] == "0" and record["stream_ok"] == "1"
             and int(record["pid"]) == proof["pid"] and int(record["birth"]) == proof["birth_us"]
             and sha(directory/"streams"/str(export_id)/"metal-result.json") == record["proof_sha"]
             and any(e["attempt"] == export_id and e["kind"] == "handoff" and
                     e["seq"] < published["seq"] for e in events), "export handoff or publication")
        compare(decode_json(published["detail"]), receipt, "publication receipt")
    expected = {"A":"30f6cf308f9a9ed3a8d89a677153684aa8fea7392a2cc2bafc90ae6da9adb0b9",
                "C":"08163721a1981c90423892923f78fafeaef87d4e6fe8b4fed983550d38182f77"}
    for role in "AC":
        obj = app[role]
        need(obj["role"] == role and obj["pck_sha256"] == app["pck_sha256"] and
             obj["arch"] == "arm64" and obj["entitlements"] is False and
             all(obj[k] is True for k in ("adhoc","strict_nested","same_code","unique_candidate"))
             and all(pin(obj[k]) for k in ("source_image_sha256","launch_image_sha256","clock_sha256",
                                           "code_sha256","plist_sha256","resources_sha256")),
             "unverified assembly role")
        if not fixture:
            need(obj["source_image_sha256"] == expected[role] and
                 obj["clock_sha256"] == "e241902e0cce57de37cf3cbd1c3f7c567a17dfde204b0a9c92324ac0239abfde"
                 and obj["identifier"] == "local.plum.r4lab", "unregistered source role")
    need(app["A"]["clock_sha256"] == app["C"]["clock_sha256"] and
         app["A"]["launch_image_sha256"] != app["C"]["launch_image_sha256"], "role separation")
    for r in release:
        i = r["id"]
        role = side(r["point"])
        p, b, obj = by_id[i], index[i], app[role]
        need(int(i) > export_id == int(b["export_attempt"]) and p["role"] == b["role"] == role and
             r["input_hash"] == app["plan_sha256"] and
             p["source_image_sha256"] == b["source_sha"] == obj["source_image_sha256"] and
             b["launch_sha"] == obj["launch_image_sha256"] and b["clock_sha"] == obj["clock_sha256"]
             and p["pck_sha256"] == b["pck"] == obj["pck_sha256"] and
             p["assembly_sha256"] == b["assembly_sha"] == digest and pin(b["argv_sha"]),
             "cross-run, role, clock or package drift")
        launch = launches.get(i)
        if launch:
            need(launch["seq"] > int(publication["seq"]), "launch before publication")
        if r["arm_ok"] != "1":
            continue
        proof_file = directory/"streams"/i/"metal-result.json"
        item = load(proof_file)
        need(int_fields(item, ("attempt", "pid", "birth_us", "result", "export_attempt")) and
             sha(proof_file) == r["proof_sha"] and p["launch_image_sha256"] == b["launch_sha"] and
             item["assembly_sha256"] == digest and item["role"] == role and
             item["point"] == r["point"] and item["attempt"] == int(i) and item["result"] == 0 and
             item["run_id"] == manifest["run_id"] and item["launch_image_sha256"] == b["launch_sha"] and
             item["export_attempt"] == export_id and item["pck_sha256"] == app["pck_sha256"] and
             item["pid"] == int(r["pid"]) and item["birth_us"] == int(r["birth"]) and
             item["source"] == manifest["adapter"] and item["pack_open_observed"] is False,
             "sealed role association")
        wf = directory/"watch/windows"/(i+".jsonl")
        need(sha(wf) == item["windows_sha256" if manifest["private"] else "public_windows_sha256"],
             "window evidence changed")
        draw = markers.get(i, {}).get("first-draw-read")
        window_lines = check_windows(wf, manifest, r, launch, draw, qualified=True,
                                     identity=identities[role] if manifest["private"] else None)
        if manifest.get("window_queue") or "drain_sha256" in item:
            label = directory/"watch/windows"/(i+".drain.json")
            drain = load(label)
            need(int_fields(drain, ("schema", "fixture", "attempt", "pid", "birth_us", "launch_ns",
                                    "reaped_ns", "rows", "bytes", "last_ns", "peak",
                                    "max_write_lag_ns", "flushed_ns")) and
                 sha(label) == item["drain_sha256"] and drain["schema"] == 1 and
                 drain["run"] == app["run_id"] and drain["fixture"] == int(fixture) and
                 drain["attempt"] == int(i) and drain["pid"] == int(r["pid"]) and
                 drain["birth_us"] == int(r["birth"]) and
                 drain["reaped_ns"] == int(r["reaped_ns"]) and
                 drain["sha256"] == item["windows_sha256"] and drain["rows"] == len(window_lines)
                 and 0 < drain["peak"] <= 128 and drain["max_write_lag_ns"] >= 0 and
                 0 <= drain["flushed_ns"] - drain["reaped_ns"] <= (1 if fixture else 30)*10**9,
                 "missing or invalid window drain")
            need(bool(window_lines) and json.loads(window_lines[-1])["mono_ns"] == drain["last_ns"]
                 and drain["last_ns"] <= drain["reaped_ns"] and
                 (not manifest["private"] or drain["bytes"] == wf.stat().st_size), "window tail")
            if launch:
                need(drain["launch_ns"] == launch["mono_ns"], "window launch identity")


def check_commit(commit, run_id, unit, mode, version, ids):
    fields = decode_json(commit["detail"])
    need(type(commit["attempt"]) is int and int_fields(fields, ("pair_attempt", "first", "second")) and
         fields["run"] == run_id and fields["pair_id"] == unit and fields["mode"] == mode and
         fields["state"] == "accepted" and fields["pair_attempt"] == version and
         [fields["first"], fields["second"]] == ids and commit["attempt"] == ids[1],
         "commit identity")


def audit(directory,unit_test=False):
    if unit_test:
        manifest,steps={"adapter":"metal_fixture"},{}
        pairs=[]
    else:
        manifest,steps=check_export(directory)
        pairs=rows(directory/"pairs.csv")
        events=[decode_json(line) for line in (directory/"events.jsonl").read_text().splitlines()]
        if manifest.get("protocol") == 3:
            need(int_fields(manifest, ("from_ns", "until_ns", "cutoff")) and
                 all(int_fields(e, ("seq", "mono_ns", "wall_ns", "attempt", "source", "offset_s"))
                     for e in events),
                 "launch binding: event fields")
        need(all(manifest["from_ns"]<=e["wall_ns"]<=manifest["until_ns"] for e in events),
             "events outside requested interval")
        need(len({e["seq"] for e in events})==len(events),"duplicate event")
        if manifest["scope"]=="all":
            need(manifest["cutoff"] == len(events) and
                 all(e["seq"] == i for i, e in enumerate(events, 1)), "event coverage")
    fixture=manifest["adapter"]=="metal_fixture"
    score=load(directory/"score.json")
    index_witness=14695981039346656037
    for x in random.Random(20261226).choices(range(6),k=60000):
        index_witness=(index_witness^x)*1099511628211%(2**64)
    expected=dict(schema="PTM-Metal-Score-1",source=manifest["adapter"],seed=20261226,
                  resamples=10000,index_fnv64=f"{index_witness:016x}")
    attempts=rows(directory/"attempts.csv")
    if not unit_test:
        verify_assembly(directory,manifest,steps,attempts,events)
    seen=set()
    grouped={}
    for r in attempts:
        need(r["id"] not in seen, "duplicate attempt")
        seen.add(r["id"])
        if r["unit"]=="point":
            continue
        if not unit_test:
            need(all(steps[r["point"]][k]==r[k] for k in ("side","mode","unit")) and
                 r["pair_id"]==r["unit"], "step binding")
        grouped.setdefault(r["unit"],[]).append(r)
    for mode,orders in ORDERS.items():
        key="p99_ms" if mode=="pace" else "fps"
        result={"primary":key,"pairs":[]}
        datasets={"first":[],"final":[],"replacement":[],"common":[]}
        observed=False
        for i,order in enumerate(orders,1):
            unit=f"{mode}-{i}"
            batch=grouped.pop(unit,[])
            observed|=bool(batch)
            item=dict(pair_id=i,order=order,attempts=len(batch))
            result["pairs"].append(item)
            selected=[r for r in batch if r["eligible"]=="1"]
            if len(selected)<2:
                need(not selected,"single arm cannot be independently eligible")
                changed=any(r.get("reason")=="score.evidence.changed" for r in batch)
                item.update(valid=False,reason="score.evidence.changed" if changed else
                            "incomplete" if batch else "not_run")
                if not unit_test:
                    for g in pairs:
                        if g["pair_id"]==unit and g["state"]=="accepted":
                            need(any(r.get("reason")=="score.evidence.changed" and
                                     r["pair_attempt"]==g["pair_attempt"] for r in batch) or
                                 not {g["first_id"],g["second_id"]}<=set(r["id"] for r in batch),
                                 "accepted pair missing eligibility")
                continue
            need(len(selected)==2 and "".join(r["side"] for r in selected)==order and
                 len({r["pair_attempt"] for r in selected})==1 and int(selected[0]["pair_attempt"])>0 and
                 int(selected[0]["id"])+1==int(selected[1]["id"]), "mixed or reordered pair")
            for r in selected:
                need(r["arm_ok"]=="1" and r["raw"]=="0" and r["result"]=="已完成" and
                     int(r["pid"])>0 and 0<int(r["started_mono"])<int(r["reaped_ns"]),"arm evidence")
            version=int(selected[0]["pair_attempt"])
            if not unit_test:
                group=[g for g in pairs if g["pair_id"]==unit and g["state"]=="accepted"]
                need(len(group)==1 and group[0]["run"]==manifest["run_id"] and group[0]["mode"]==mode and
                     int(group[0]["pair_attempt"])==version and group[0]["first_id"]==selected[0]["id"] and
                     group[0]["second_id"]==selected[1]["id"],"pair binding")
                closed=int(group[0]["closed_seq"])
                commit=[e for e in events if e["seq"]==closed and e["kind"]=="pair-commit"]
                need(len(commit)==1,"unconfirmed pair")
                check_commit(commit[0], manifest["run_id"], unit, mode, version,
                             [int(r["id"]) for r in selected])
                for r in selected:
                    attempt=int(r["id"])
                    markers=[e for e in events if e["attempt"]==attempt]
                    need([e["detail"] for e in markers if e["kind"]=="metal-seal"]==[r["proof_sha"]],
                         "missing or changed verification seal")
                    need(any(e["kind"]=="handoff" and e["seq"]<closed for e in markers), "missing handoff")
                    if manifest["scope"]=="all":
                        launch,=[e for e in markers if e["kind"]=="launch"]
                        wait,=[e for e in markers if e["kind"]=="waitpid"]
                        info=json.loads(launch["detail"])
                        need(info["pid"]==int(r["pid"]) and info["birth_us"]==int(r["birth"]) and
                             info["sha"]==r["image_sha"] and launch["source"]==wait["source"]==int(r["parent"])
                             and info["confirmed"]==1 and json.loads(wait["detail"])["raw"]==0, "process evidence")
            original=[int(r["reaped_ns"]) for r in batch if r["pair_attempt"]=="1" and r["reaped_ns"]]
            elapsed=int(selected[-1]["reaped_ns"])-original[-1] if version>1 and original else None
            item.update(valid=True,pair_attempt=version,recovery_ns=elapsed)
            draws=[]
            for r in selected:
                d=directory/("attempts" if unit_test else "streams")/r["id"]
                receipt=d/"metal-result.json"
                if (d/"raw").is_dir():
                    d=d/"raw"
                evidence(d,receipt,r,manifest,unit_test)
                item[r["side"]],stat=frame_score(d,r,fixture)
                draws.append(stat)
                if unit_test:
                    need(item[r["side"]]["gt50_count"]==2 and item[r["side"]]["max_ms"]==199, "strict 50 ms")
            need(draws[0]==draws[1],"workload drift")
            x,y=item["A"][key],item["C"][key]
            change=100*(x-y if mode=="pace" else y-x)/x
            item.update(C_minus_A=y-x,improvement_pct=change)
            for name,items in datasets.items():
                if name=="final" or (name in ("first","common") and version==1) or (name=="replacement" and version>1):
                    items.append((order,change))
        for name,items in datasets.items():
            result[name]=statistics_for(items,observed)
        first,last=[result[k]["median_effect_pct"] for k in ("first","final")]
        present=first is not None and last is not None
        result["final_minus_first_pp"]=last-first if present else None
        result["sensitivity"]=("RETRY_SENSITIVE" if first*last<0 else "NO_SIGN_FLIP") if present else "UNKNOWN"
        expected[mode]=result
    need(not grouped,"unknown pair")
    compare(score,expected)
    if not unit_test:
        need(manifest["engine_scores"] == (0 if fixture else
             sum(expected[m]["final"]["complete_pairs"] for m in ORDERS)), "score domain count")
    return expected


if __name__=="__main__":
    need(len(sys.argv) in (2,3) and (len(sys.argv)==2 or sys.argv[1]=="--unit"),
         "score_audit.py [--unit] <extracted directory>")
    print(json.dumps(audit(Path(sys.argv[-1]),len(sys.argv)==3),sort_keys=True,indent=2,allow_nan=False))
