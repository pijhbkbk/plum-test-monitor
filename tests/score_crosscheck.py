"""Optional private, offline arithmetic comparison with a separately held R10 kit.

This tool accepts only the already reviewed source digests. It selects pure
calculation functions and read-only CSV helpers. Module startup blocks,
controller code, system imports and other historical entry points are absent.
No historical asset or code is required to build or run the product.
"""
import ast
import csv
import hashlib
import json
import math
from pathlib import Path
import random
import statistics
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from score_audit import audit, compare, load, need, ORDERS

PINS = {
    "plan.json": "1c97eac52251928f08a51873c21b811b70ff5e91cd323460ecb7567cf53bf84d",
    "schedule.csv": "fd38694a374d5aea9ffdc62573e61ccca695d5d00b82ce0fa763f4ff6f552d9f",
    "replay_metrics.py": "33d1c6ee10b1ec6736ebf26ecce3197ad4fa2e3206fd7179bd8306713470f33c",
    "check_pairs.py": "2f9bd4d48a5ad41b97e95f030c3649365e7b846eb6ec55dbc350c06c65f1e5c1"
}


def crosscheck(reference, test):
    files = {k: (reference/k).read_bytes() for k in PINS}
    need(all(hashlib.sha256(b).hexdigest() == PINS[k] for k,b in files.items()),"unreviewed historical source")
    plan=json.loads(files["plan.json"])
    schedule=list(csv.DictReader(files["schedule.csv"].decode().splitlines()))
    ids=[f"{m}-{p:02}-{s}" for m in ORDERS for p,o in enumerate(ORDERS[m],1) for s in o]
    need([r["id"] for r in schedule[8:]]==ids and plan["order"]==ORDERS, "frozen order")
    schema="Plum-G0-2.2-PRIMARY-1"
    primary={"pace":"p99_ms","free":"fps"}
    scope=dict(csv=csv,math=math,random=random,statistics=statistics,median=statistics.median,
               P=plan,PRIMARY=primary,keys=primary,left="A",right="C",labels=ids,
               digest=PINS["plan.json"],schema=schema)
    for key,names in (("replay_metrics.py", {"rows","frame_metrics","summarize","need","same"}),
                      ("check_pairs.py", {"require","calculate"})):
        selected=[node for node in ast.parse(files[key]).body if type(node) is ast.FunctionDef and node.name in names]
        need({node.name for node in selected}==names,"arithmetic functions")
        exec(compile(ast.Module(body=selected,type_ignores=[]),key,"exec"),scope)
    score=audit(test,True)
    ledger=dict(batch="isolated",source_kind="SYNTHETIC",withdrawn=False,schema=schema,
                plan_sha256=PINS["plan.json"],runs=[])
    cells=0
    for mode,orders in ORDERS.items():
        items=[]
        for pair,order in zip(score[mode]["pairs"],orders):
            for side in order:
                record=pair[side]
                source=test/"attempts"/str(record["attempt_id"])/"raw"
                tag=f"{mode}-{pair['pair_id']:02}-{side}"
                ledger["runs"].append(dict(id=tag,batch=ledger["batch"],source_kind="SYNTHETIC",
                    eligible=True,reason="",**{primary[mode]:record[primary[mode]]}))
                eligible=[k for k in record if k.endswith(("_pct","_count","_per_min","_ms_frame")) or
                          k in {"fps","elapsed_s","max_ms","low1_fps","p50_ms","p95_ms","p99_ms"}]
                row=dict(record,id=tag,frame_valid="True",limit_verified="True",eligible="|".join(eligible))
                run=load(source/"run.json")
                clock={k:dict(run["cpu_"+k],owner_matches=run["cpu_"+k]["pid"]==run["start_config"]["pid"])
                       for k in ("open","close")}
                clock["same_thread"]=clock["open"]["tid"]==clock["close"]["tid"]
                clock["bounds"]={k:v for k,v in record.items() if k.startswith("raw_")}

                class ReadOnlyFixture:
                    def __truediv__(self,name):
                        need(name==tag,"frame alias")
                        return source

                cells+=scope["frame_metrics"](ReadOnlyFixture(),row,clock)
            items.append((order,pair["improvement_pct"]))
        compare(score[mode]["final"],scope["summarize"](mode,items,True,False),mode)
    oracle=scope["calculate"](ledger)
    for mode in ORDERS:
        expected=score[mode]["final"]
        compare(expected,{k:oracle[mode][k] for k in expected},mode)
    vectors=[]
    for line in (test/"effects.jsonl").read_text().splitlines():
        obj=json.loads(line)
        result=scope["summarize"]("pace",list(zip(ORDERS["pace"],obj["values"])),True,False)
        compare(obj["summary"],result)
        vectors.append(result["signal"])
    need(set(vectors)=={"GAIN_SIGNAL","LOSS_SIGNAL","UNCERTAIN","WITHIN_BAND","ORDER_SENSITIVE"},
         "decision branches")
    return {"source":"SYNTHETIC","sha256":PINS,"checked_arms":len(ledger["runs"]),"checked_metric_cells":cells,
            "decision_vectors":vectors,"index_fnv64":score["index_fnv64"],"draw_count":60000,
            "pace":score["pace"]["final"],"free":score["free"]["final"],"field_authority":False}


if __name__=="__main__":
    need(len(sys.argv)==3, "score_crosscheck.py <historical arithmetic directory> <score test directory>")
    print(json.dumps(crosscheck(*map(Path,sys.argv[1:])),indent=2,allow_nan=False))
