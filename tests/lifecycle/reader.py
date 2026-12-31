"""Test one native producer/replay chain and two independent numerical readers."""
from pathlib import Path
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/lifecycle"))
import recompute
import verify


def check(ok, what):
    if not ok:
        raise ValueError(what)


def round_trip(program, original, scratch):
    run = "11111111-1111-4111-8111-111111111111"
    bounds = ("60154000000", "60230000000", "60250000000")
    count = 0

    def replay(case, expected, label, stamp=bounds, identity=run):
        nonlocal count
        result = subprocess.run([program, case, identity, *stamp], timeout=15, capture_output=True,
                                stdin=subprocess.DEVNULL, check=False)
        check(result.returncode == expected, label + " unexpected return")
        if expected in (0, 2):
            answer = "unproven" if expected else "consistent"
            check(result.stdout == f"synthetic handoff: {answer}, no score\n".encode()
                  and not result.stderr, label + " unexpected diagnostic")
        else:
            check(result.stderr.startswith(b"usage: "), label + " argument handling")
        count += 1

    replay(original, 0, "positive")
    replay(original, 2, "foreign UUID", identity=run[:-1]+"2")
    replay(original, 2, "after 20 seconds", stamp=("80000000000", "81000000000", "82000000000"))
    replay(original, 64, "timestamp range", stamp=("9223372036854775808", *bounds[1:]))
    replay(original, 64, "missing wait", stamp=(*bounds[:2], "0"))
    replay(original, 64, "out-of-order", stamp=(bounds[1], bounds[0], bounds[2]))

    def replace(data, before, after):
        check(before in data, "counterexample not applied")
        return data.replace(before, after, 1)

    windows = "watch/windows/19.jsonl"
    variants = [
        ("activation.csv", "field data", lambda b: replace(b, b"3,1,19,", b"3,0,19,")),
        ("activation.csv", "other process generation", lambda b: replace(b, b"234,999,", b"234,998,")),
        ("activation.csv", "other attempt", lambda b: replace(b, b",19,4,7,", b",20,4,7,")),
        ("activation.csv", "embedded null", lambda b: b[:30] + b"\0" + b[30:]),
        ("activation.csv", "missing end", lambda b: b.rsplit(b"\n", 2)[0]+b"\n"),
        ("handoff.csv", "truncated acknowledgment", lambda b: b[:-1]),
        ("handoff.csv", "different window", lambda b: replace(b, b",6,3,60103", b",7,3,60103")),
        ("handoff-host.csv", "ticket deadline", lambda b: b.replace(b"60150000000",b"60135000003")),
        ("handoff-host.csv", "wrong origin", lambda b: b.replace(b",0,0,1280,864,",b",0,2160,1280,864,")),
        ("handoff-host.csv", "repeated acknowledgement", lambda b: b+b.splitlines(True)[-1]),
        (windows, "missing row", lambda b: b"".join(b.splitlines(True)[1:])),
        (windows, "missing draw coverage", lambda b: b"".join(b.splitlines(True)[:-1])),
        (windows, "wrong generation", lambda b: replace(b,b'"generation":4',b'"generation":3')),
        (windows, "wrong display", lambda b: replace(b,b'"display_id":1',b'"display_id":8')),
        (windows, "no permission", lambda b: replace(b,b'"permission":1',b'"permission":0')),
        (windows, "invalid geometry mask", lambda b: replace(b,b'"filter_mask":127',b'"filter_mask":63')),
        (windows, "forged clock", lambda b: replace(b,b'"publish_ns":60',b'"publish_ns":10')),
    ]
    for file, label, change in variants:
        with tempfile.TemporaryDirectory(dir=scratch) as work:
            case = Path(work) / "input"
            shutil.copytree(original, case)
            path = case / file
            old = path.read_bytes()
            new = change(old)
            check(old != new, label + " mutation missing")
            path.write_bytes(new)
            replay(case, 2, label)
    replay(original, 0, "untouched original")
    print("native transcript controls", count)


def measures(out):
    logic = verify.workload()
    draws, fingerprint = verify.sequence()
    check(len(draws) == 10000 and fingerprint == "67a5f84731b954e1", "resampling witness")
    for changes, expected in [
        ([], "NOT_RUN"), ([6]*5, "INSUFFICIENT"), ([4]*6, "GAIN_SIGNAL"),
        ([-4]*6, "LOSS_SIGNAL"), ([0]*6, "WITHIN_BAND"),
        ([4, -4, -4, 4, 4, -4], "ORDER_SENSITIVE"), ([0, 0, 0, 0, 0, 9], "UNCERTAIN")]:
        group = [dict(order=order, improvement_pct=n) for order,n in zip(verify.ORDERS["pace"], changes)]
        result = verify.stats(group, draws, bool(group))
        check(result["signal"] == expected, "statistics "+expected)
        check((result["interval95"] is None) == (len(group) != 6), "premature interval")
    packet = {"seed": verify.SEED, "index": fingerprint}
    for name, dt in (("free", [20000,20001,33333,33334,50000,50001,100000,100001] + [5000]*5992),
                     ("pace", [20000]*6000)):
        samples = [i*50000 for i in range(241)]
        for delta in dt:
            samples.append(samples[-1]+delta)
        path = out / (name+".csv")
        with path.open("x",encoding="ascii",newline="") as stream:
            w = csv.writer(stream)
            w.writerow(verify.HEADER)
            for i,t in enumerate(samples):
                w.writerow([i,t,i%240,1,4096,4096,4,8192,logic[i%240],8,53,20578,i+5,i+7])
        meta = dict(first=240,last=len(samples)-1,clock=False,cpu=[{},{}],main_tid_ok=False,
                    no_image=True,open_delay_us=None,close_delay_us=None)
        result, other, slow = verify.metrics(path,meta,1,name,logic)
        check(result["intervals"] == 6000 and other["cadence_qualified"] == 1, name+" intervals")
        check(result["main_cpu_ms_frame"] is None and result["process_cpu_ms_frame"] is None,"CPU missing")
        counts = [result[key+"_count"] for key,_,_ in verify.THRESHOLDS]
        check(counts == ([7,5,3,1] if name=="free" else [0]*4), name+" boundaries")
        check(result["p99_ms"] == (5.0 if name=="free" else 20.0), "nearest rank")
        check(len(slow)==(7 if name=="free" else 6000), "tied maximum preservation")
        packet[name] = dict(measures=result, cadence=other, intervals=counts,
                            sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    print("two synthetic frame series",hashlib.sha256(verify.json_bytes(packet)).hexdigest())


def cpu_boundaries():
    def endpoint(frame, time_us, delta):
        return dict(frame=frame, event_us=time_us, entry_us=time_us, after_us=time_us+250, owner=True,
                    begin_ns=1+time_us*1000, end_ns=1+time_us*1000, ok=1, error=0,
                    valid_origin=True, process_cpu_ns=1+delta,main_cpu_ns=1+delta)
    for diff in (499,500,501):
        opened,closed = endpoint(0,0,0), endpoint(1,5000,diff)
        meta=dict(clock=True,main_tid_ok=True,cpu=[opened,closed])
        r=verify.cpu(meta,[0,5000],0)
        check((r["main_cpu_pct"] is None)==(diff<500), "CPU delta")
        closed["after_us"]+=1
        check(verify.cpu(meta,[0,5000],0)["main_cpu_issue"]=="endpoint_invalid","CPU delay")
    print("six CPU endpoint checks")


def geometry():
    source = dict(x=300,y=1150,w=640,h=432,filter_mask=127,first_filter=0,
                  begin_ns=100,mono_ns=150,identity_ns=160,publish_ns=170,arrived_ns=175,
                  writer_lag_ns=25,foreground=1,front_value=1,permission=1,screen_ok=1,
                  surface=1,query=8,qualified_sample=1)
    panel=(256,1080,1440,900)
    def read(row,panel=panel):
        return recompute.visual({k:str(v) for k,v in row.items()},panel)
    check(read(source), "positive geometry")
    for row,box in ((source,(0,0,1920,1080)), (dict(source,foreground=-2),panel),
                    (dict(source,identity_ns=176),panel), (dict(source,x=300.5),panel)):
        try:
            read(row,box)
        except ValueError:
            continue
        raise AssertionError("changed input not detected")
    print("five independent geometry controls")


if __name__=="__main__":
    if len(sys.argv)!=2 or os.environ.get("PTM_OFFLINE_ONLY")!="1":
        raise SystemExit(64)
    root=Path(sys.argv[1]).resolve()
    round_trip(root/"ptm-r4-review",root/"raw",root)
    measures(root)
    cpu_boundaries()
    geometry()
