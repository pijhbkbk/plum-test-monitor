"""Pure metadata contracts for an independently replayed watch window."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"tools/lifecycle"))
import windows

def valid(m):
    try:windows.verify_metadata(m)
    except windows.InvalidEvidence:return False
    return windows.scope_is_r4(m)

def main():
    count=0
    for phase in "sf":
        for box in ((0,0,1920,1080),(72,1080,1440,900),(1920,16,1440,900)):
            meta=dict(scope="formal",display_count=2,target_box=box,display_target_id=8,fixture=False,
                front_schema=5,joint_version=4304,slot=9 if phase=="s" else 34,phase=phase,
                attempt=1,ordinal=1,generation=1,pid=15,birth_us=2,launch_ns=3,reaped_ns=11,
                scene_valid=False,scene_focus=False,scene_drawable=False,point="case",
                run="00000000-0000-4000-8000-000000000001")
            if not valid(meta):raise ValueError("eligible bounded dual trace refused")
            bad=[dict(meta,**change) for change in (
                dict(phase="unknown"),dict(slot=meta["slot"]+1),dict(display_count=1),dict(fixture=True),
                dict(display_target_id=0),dict(display_target_id=True),dict(display_target_id=2**32),
                dict(target_box=(1,0,1440,900)),dict(target_box=(0,0,1920.0,1080)),
                dict(target_box=(0,0,1440,900)),dict(target_box=(0,1080,1920,1080)),
                dict(target_box=(True,1080,1440,900)),dict(target_box=(8193,0,1440,900)),
                dict(joint_version=4304.0),dict(joint_version=4303),dict(front_schema=4),dict(scope="legacy"))]
            naked=meta.copy()
            naked.pop("target_box")
            bad.append(naked)
            single=dict(naked,display_count=1)
            if not valid(single) or not valid(dict(single,fixture=True)):raise ValueError("single replay regression")
            for b in bad:
                if valid(b):raise ValueError("unexpected admission")
            count+=3+len(bad)
    print("window domain controls",count)

if __name__=="__main__":main()
