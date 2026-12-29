"""Independent read-only M3 reconstruction from native exports. No application launch."""
from pathlib import Path
import csv
import json
import hashlib
import sys
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
from pair_audit import audit as sweep, unpack, require
from score_audit import audit as score


def read(path):
    return json.loads(path.read_bytes())


def commands(events):
    return [json.loads(e['detail']) for e in events if e['kind']=='decision']


def recheck(root):
    matrix=sweep(root/'sweep')
    data=root/'m3'
    expected={'shape':(34,12),'first-arm':(35,11),'arm-invalid':(35,11)}
    summary={}
    revisions={x['build'] for x in matrix}
    runs=set()
    for name,(launches,initial) in expected.items():
        path=data/name
        item=score(path)
        m=read(path/'manifest.json')
        revisions.add(m['build'])
        require(m['engine_scores']==0 and m['adapter']=='metal_fixture' and
                m['run_id'] not in runs and m['gaps']==0,name+' domain')
        runs.add(m['run_id'])
        with (path/'attempts.csv').open() as f:
            a=list(csv.DictReader(f))
        require(len(a)==launches and sum(int(x['arm_ok']) for x in a)==34 and
                sum(int(x['eligible']) for x in a[10:])==24,'counts')
        events=[json.loads(s) for s in (path/'events.jsonl').read_text().splitlines()]
        require(sum(e['kind']=='launch' for e in events)==launches==sum(e['kind']=='waitpid' for e in events),'reap')
        for row in a:
            i=int(row['id'])
            ev=[e for e in events if e['attempt']==i]
            launch,=[json.loads(e['detail']) for e in ev if e['kind']=='launch']
            require(str(launch['birth_us'])==row['birth'] and str(launch['pid'])==row['pid']
                    and launch['sha']==row['image_sha'] and launch['confirmed']==1 and
                    int(row['parent'])==launch['parent'] and len(launch['argv_sha256'])==64,'process')
            folder=path/'streams'/str(i)
            require(not (folder/'receipt').exists(),'receipt is not evidence')
            if row['arm_ok']=='1':
                proof=folder/'metal-result.json'
                seal,=[e for e in ev if e['kind']=='metal-seal']
                require(hashlib.sha256(proof.read_bytes()).hexdigest()==row['proof_sha']==seal['detail'],'seal')
                result=read(proof)
                require(result['run_id']==m['run_id'] and result['attempt']==i and
                        result['source']=='metal_fixture' and result['pid']==int(row['pid']),'stage source')
                if i>=6:
                    proof=path/'watch'/'windows'/(str(i)+'.jsonl')
                    windows=[json.loads(s) for s in proof.read_text().splitlines()]
                    require(windows and all(x['attempt']==i and x['pid']==int(row['pid']) and
                            x['run']==m['run_id'] and x['fixture']==1 for x in windows),'windows')
        require(sum(item[k]['first']['complete_pairs'] for k in ('pace','free'))==initial and
                sum(item[k]['final']['complete_pairs'] for k in ('pace','free'))==12,'score')
        receipt=set()
        for source in ('markers-a.jsonl','markers-b.jsonl','archive.jsonl'):
            for line in (path/'watch'/source).read_text().splitlines():
                v=json.loads(line)
                require(v['fixture']==1 and v['run']==m['run_id'] and v['raw_ns']<=v['ack_ns'],'watch')
                key=(v['route'],v['number'])
                require(key not in receipt, 'duplicate marker')
                receipt.add(key)
        require(len(receipt)==40,'delivery')
        watch=[json.loads(line) for line in (path/'watch/events.jsonl').read_text().splitlines()]
        idle=[v for v in watch if v['kind']=='fixture-simulated-idle']
        require(len(idle)>=43 and idle[-1]['qualified'] and
                idle[-1]['simulated_ns']-idle[4]['simulated_ns']>=180*10**9,'G0')
        summary[name]={'run':m['run_id'],'launches':launches,'initial':initial,'final':12,
                       'marks':len(receipt),'idle_points':len(idle),'physical_engine':0}
    require(len(revisions)==1,'different revisions')
    symptoms={}
    for key in ('pair-end','hard-end','blocked','negative-pair','role','restart','signature',
                'gap','cuts','half','retire','replacement','recent','only','negative',
                'bad-xml','bad-cache','bad-pck','backend','focus','no-draw','free-lock','changed'):
        m,a,p,e=unpack(data/(key+'.zip'),False)
        require(m['build'] in revisions and m['engine_scores']==0 and m['adapter'] in ('fixture','metal_fixture'),key)
        eligible=sum(int(r['eligible']) for r in a)
        if key=='gap':
            require(a[0]['exit_signal']=='9' and a[0]['stream_ok']=='0' and a[0]['reason']=='target.signal.9',key)
        if key=='signature':
            require([v['attempt'] for v in e if v['kind']=='pending']==[4],key)
        if key=='role':
            require([json.loads(v['detail'])['count'] for v in e if v['kind']=='role-pending']==[3,4],key)
        if key in ('half','retire','replacement','only'):
            require(eligible==0,key)
        if key in ('recent','cuts','negative-pair','pair-end'):
            require(eligible==2,key)
        if key in ('pair-end','hard-end'):
            require(len(a)==(8 if key=='pair-end' else 6) and sum(c['action']=='end' for c in commands(e))==1,key)
        if key=='restart':
            require([r['verification'] for r in a]==['2','1','1'] and eligible==2,key)
        if key=='blocked':
            require([r['point'] for r in a]==['p0','p2'] and a[0]['result']=='功能失败',key)
        if key=='negative':
            require(len(a)==1 and a[0]['raw']=='256' and a[0]['result']=='功能失败',key)
        slot={'bad-xml':1,'bad-cache':3,'bad-pck':5,'backend':6,'focus':6,'no-draw':6,'free-lock':23}.get(key)
        if slot:
            bad=a[slot-1]
            require(bad['reason']=='proof.invalid' and bad['eligible']=='0' and
                    any(r['previous']==str(slot) and r['arm_ok']=='1' for r in a), key)
        if key=='changed':
            require(a[10]['reason']=='score.evidence.changed' and eligible==32 and m['gaps']>=1,key)
        symptoms[key]={'run':m['run_id'],'attempts':len(a),'eligible_including_preflight':eligible}
    return {'build':next(iter(revisions)),'sweep_cases':len(matrix),
            'sweep_launches':sum(r['launches'] for r in matrix),
            'full':summary,'controls':symptoms,'engine_result':'NOT_RUN'}


if __name__=='__main__':
    print(json.dumps(recheck(Path(sys.argv[1])),indent=2,sort_keys=True))
