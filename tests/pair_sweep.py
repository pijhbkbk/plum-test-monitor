"""Isolated physical fault injection. No executable path comes from the test plan."""
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import time

src=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(src/'tools'))
from pair_audit import audit, require, unpack, rebuild, schedule


def wait(fn,seconds=18):
    limit=time.monotonic()+seconds
    while time.monotonic()<limit:
        if fn():return
        time.sleep(.03)
    raise TimeoutError(fn.__code__.co_firstlineno)


def run(binary,root,first=11,last=34):
    root.mkdir(mode=0o700,parents=True)
    private=root/'private';private.mkdir()
    plan=src/'plans/full.json'
    data=json.loads(plan.read_bytes())
    require(data['adapter']=='replay' and all(x['image']=='fixture' for x in data['steps'])
            and [x['id'] for x in data['steps']]==schedule(),'fixture-only schedule')
    for name in ('ptm','ptm-fixture','ptm-sampler'):
        f=binary.with_name(name)
        require(f.resolve()==f and f.read_bytes()[:8]==bytes.fromhex("cffaedfe0c000001"),'arm64')
    env=dict(PATH='/nonexistent',HOME=str(private),TMPDIR=str(private))
    def cli(*args,extra=None):
        subprocess.run([binary,*args],env=env|(extra or {}),check=True,timeout=30,stdout=log,stderr=log)
    with (private/'run.log').open('xb') as log:
        for n in range(first,last+1):
            dest=root/str(n);dest.mkdir()
            run=private/str(n)
            cli('start',plan,run,extra={'PTM_FAULT':str(n)+':X'})
            try:
                wait(lambda:(run/'done').exists())
            finally:
                cli('shutdown',run)
            cli('export',run,dest/'all.zip','all')
            cli('export',run,dest/'range.zip','range:0:4102444800')
            a=unpack(dest/'all.zip')
            b=unpack(dest/'range.zip')
            require(rebuild(a,n)==rebuild(b,n) and a[1:3]==b[1:3],'pair mismatch')
            print('slot',n,len(a[1]),'launches, 24/24 eligible, 11 -> 12 pairs',flush=True)
    if first==11 and last==34:
        records=audit(root)
        with (root/'matrix.csv').open('x') as dst:
            writer=csv.DictWriter(dst,fieldnames=records[0])
            writer.writeheader()
            writer.writerows(records)


if __name__=='__main__':
    os.umask(0o077)
    run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve(),*map(int,sys.argv[3:]))
