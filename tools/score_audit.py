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


def load(path):
    return json.loads(path.read_bytes(), object_pairs_hook=parse_object,
                      parse_constant=lambda text: need(False, "invalid constant " + text))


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
        return list(csv.DictReader(f, strict=True))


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
    tid_ok = all(e.get("is_main")==1 and type(e.get("tid")) is int and e["tid"]>0 for e in (a,b)) and a["tid"]==b["tid"]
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
    need(run["schema"]=="PlumRTS-1" and run["kind"]=="measure" and run["mode"] == mode and
         run["status"]=="complete" and run["events_saved"] is True and run["seed"]==20261226 and
         run["period"]==240 and run["cycle_logic"]==workload(), "workload binding")
    need(run.get("score_source") == ("PTM-ISOLATED-1" if fixture else None), "source boundary")
    for config in (run["start_config"],run["end_config"]):
        need(config["pid"] == pid and config["vsync"]==int(mode=="pace") and
             config["max_fps"]==(60 if mode=="pace" else 0), "config identity")
    timestamps = []
    draws = {}
    with (path/"events.csv").open(encoding="ascii", newline="") as f:
        reader=csv.reader(f, strict=True)
        need(next(reader)==HEADER, "events schema")
        for i,row in enumerate(reader):
            need(i<65536 and len(row)==14 and all(x.isdecimal() for x in row), "event shape")
            v=list(map(int,row))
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


def verify_assembly(directory, manifest, steps, attempts, events):
    """Cross-check the publication and every visible derived identity, without resolving any path."""
    def sha(p):
        return hashlib.sha256(p.read_bytes()).hexdigest()

    def pin(v):
        return isinstance(v, str) and len(v) == 64 and set(v) <= set("0123456789abcdef")

    def side(point):
        return "C" if point == "C-service" else point[-1]

    plan = load(directory/"plan.json")
    if manifest.get("protocol") != 3:
        need(plan.get("profile", {}).get("revision") != "r10-ptm-2", "missing M3.1 identity")
        return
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
    need(app["schema"] == receipt["schema"] == 1 and app["release_pack"] == "bundle_resources_v1"
         and app["run_id"] == manifest["run_id"] and app["plan_sha256"] == manifest["plan_sha256"]
         and app["fixture"] == int(fixture) and app["job"] > 0 and
         manifest["assembly_sha256"] == digest == receipt["assembly_sha256"] and
         pin(receipt["identity_sha256"]), "assembly identity")
    if manifest["private"]:
        need(sha(folder/"identity.json") == receipt["identity_sha256"], "runtime paths changed")
        identities = load(folder/"identity.json")
        need(identities["A"]["clock_ino"] != identities["C"]["clock_ino"], "shared clock file")
    else:
        need(not (folder/"identity.json").exists(), "private identities in redacted export")
    publication, = rows(folder/"publication.csv")
    export_id = app["export_attempt"]
    proof = load(folder/"export-result.json")
    need(publication["sha"] == digest and int(publication["wall_ns"]) <= manifest["until_ns"]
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
             json.loads(published["detail"]) == receipt and record["point"] == "C-export" and
             record["arm_ok"] == "1" and record["raw"] == "0" and record["stream_ok"] == "1"
             and int(record["pid"]) == proof["pid"] and int(record["birth"]) == proof["birth_us"]
             and sha(directory/"streams"/str(export_id)/"metal-result.json") == record["proof_sha"]
             and any(e["attempt"] == export_id and e["kind"] == "handoff" and
                     e["seq"] < published["seq"] for e in events), "export handoff or publication")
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
        if complete:
            e, = [e for e in events if e["attempt"] == int(i) and e["kind"] == "launch"]
            detail = json.loads(e["detail"])
            need(e["seq"] > int(publication["seq"]) and detail["assembly_sha256"] == digest and
                 detail["argv_sha256"] == b["argv_sha"] and detail["sha"] == r["image_sha"],
                 "launch binding")
        if r["arm_ok"] != "1":
            continue
        proof_file = directory/"streams"/i/"metal-result.json"
        item = load(proof_file)
        need(sha(proof_file) == r["proof_sha"] and p["launch_image_sha256"] == b["launch_sha"] and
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
        mapped = False
        window_lines = wf.read_bytes().splitlines()
        if manifest.get("window_queue") or "drain_sha256" in item:
            label = directory/"watch/windows"/(i+".drain.json")
            drain = load(label)
            need(sha(label) == item["drain_sha256"] and drain["schema"] == 1 and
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
            if complete:
                need(drain["launch_ns"] == e["mono_ns"],"window launch identity")
        for line in window_lines:
            w = json.loads(line,object_pairs_hook=parse_object)
            need(w["pid"] == int(r["pid"]) and w["attempt"] == int(i) and
                 w["birth_us"] == int(r["birth"]) and w["run"] == app["run_id"] and
                 w["fixture"] == int(fixture), "window generation")
            if manifest["private"]:
                if w["clock_dev"] or w["clock_ino"]:
                    need(w["clock_dev"] == identities[role]["clock_dev"] and
                         w["clock_ino"] == identities[role]["clock_ino"], "clock identity")
                    mapped = True
            else:
                need("clock_ino" not in w and "clock_dev" not in w and w["clock_match"] in (0,1),
                     "clock status or redaction")
                mapped |= w["clock_match"] == 1
        need(mapped,"clock not observed")


def audit(directory,unit_test=False):
    if unit_test:
        manifest,steps={"adapter":"metal_fixture"},{}
        pairs=[]
    else:
        manifest,steps=check_export(directory)
        pairs=rows(directory/"pairs.csv")
        events=[json.loads(line) for line in (directory/"events.jsonl").read_text().splitlines()]
        need(all(manifest["from_ns"]<=e["wall_ns"]<=manifest["until_ns"] for e in events),
             "events outside requested interval")
        need(len({e["seq"] for e in events})==len(events),"duplicate event")
        if manifest["scope"]=="all":
            need([e["seq"] for e in events]==list(range(1,manifest["cutoff"]+1)),"event coverage")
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
                fields=json.loads(commit[0]["detail"])
                need(fields["run"]==manifest["run_id"] and fields["pair_id"]==unit and
                     fields["mode"]==mode and fields["pair_attempt"]==version and
                     [fields["first"],fields["second"]]==[int(r["id"]) for r in selected],"commit identity")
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
