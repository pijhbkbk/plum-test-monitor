"""Cut a finished run at its observed intent, launch, wait and commit boundaries."""
import csv
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import zipfile
from contextlib import closing


def require(ok, message):
    if not ok:
        raise ValueError(message)


def snapshot_checks(binary, run, output):
    output.mkdir(mode=0o700)
    with closing(sqlite3.connect((run/'ledger.sqlite').as_uri()+'?mode=ro',uri=True)) as db:
        point, aid = db.execute("select point,id from attempts order by id desc limit 1").fetchone()
        events = dict(db.execute("select kind,wall_ns from events where attempt=?", (aid,)))
        original = db.execute("select phase,raw,result from attempts where id=?",(aid,)).fetchone()
    require(original==('committed',0,'已完成'), 'fixture must be complete before slicing')
    expected = [('intent','claim','intent'),('launch','waitpid','live'),
                ('waitpid','tail','reaped'),('commit',None,'committed')]
    evidence=[]
    for left,right,phase in expected:
        end = (events[left]+events[right])//2 if right else events[left]+1000000
        archive = output/(phase+'.zip')
        subprocess.run([binary,'export',run,archive,f'range:0:{end/1e9:.9f}'],
                       env={'PATH':'/nonexistent','HOME':str(output),'TMPDIR':str(output)},
                       capture_output=True,check=True,timeout=12)
        with zipfile.ZipFile(archive) as z:
            require(z.testzip() is None,'invalid range archive')
            def rows(path):
                return list(csv.DictReader(io.StringIO(z.read(path).decode())))
            def one(path):
                return [a for a in rows(path) if int(a['id'])==aid]
            a,=one('attempts.csv')
            procs=one('processes.csv')
            meta=json.loads(z.read('manifest.json'))
            records=[json.loads(e) for e in z.read('events.jsonl').splitlines()]
            require(a['phase']==phase, f'#{aid} expected {phase}, got '+a['phase'])
            require(all(e['wall_ns']<=meta['until_ns'] for e in records), 'event after cutoff')
            require(meta['cutoff']==max(e['seq'] for e in records),'sequence after cutoff')
            require(bool(procs)==(phase!='intent') and bool(a['pid'])==bool(procs),'future PID')
            require(all(p['phase']==phase for p in procs),'process phase')
            if phase!='committed':
                require(not a['result'] and not a['reason'] and a['eligible']=='0' and
                        not a['end_ns'], 'future result')
                require(f'streams/{aid}/receipt' not in z.namelist(),'future proof')
            if phase in ('intent','live'):
                require(not a['raw'] and not a['reaped_ns'] and
                        all(not p['raw'] and not p['reaped_ns'] for p in procs),'future exit')
            else:
                require(a['raw']=='0' and int(a['reaped_ns'])>0,'missing wait')
            if phase=='committed':
                require(a['result']=='已完成' and a['eligible']=='1','missing handoff')
            evidence.append(dict(phase=phase,attempt=aid,point=point,until_ns=meta['until_ns'],
                                 cutoff=meta['cutoff'],raw=a['raw'],result=a['result']))
    return evidence


if __name__=='__main__':
    os.umask(0o077)
    print(json.dumps(snapshot_checks(*(Path(v).resolve() for v in sys.argv[1:4])),
                     ensure_ascii=False,indent=2))
