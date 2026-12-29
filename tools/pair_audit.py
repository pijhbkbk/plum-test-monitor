"""Read-only reconstruction of the 24 interrupted schedules from native exports."""
import csv
import hashlib
import io
import json
from pathlib import Path
import sys
import zipfile


def require(value, label):
    if not value:
        raise ValueError(label)


def rows(data):
    return list(csv.DictReader(io.StringIO(data.decode())))


def unpack(path, payload=True):
    with zipfile.ZipFile(path) as archive:
        paths = archive.namelist()
        require(len(paths)==len(set(paths)), 'duplicate ZIP member')
        hashes = dict((name, hexdigest) for hexdigest,name in
                      (s.split('  ',1) for s in archive.read('SHA256SUMS').decode().splitlines()))
        require(set(paths)==set(hashes)|{'SHA256SUMS'}, 'unlisted ZIP member')
        for name,expected in hashes.items():
            require(hashlib.sha256(archive.read(name)).hexdigest()==expected, name)
        m = json.loads(archive.read('manifest.json'))
        a = rows(archive.read('attempts.csv'))
        pairs = rows(archive.read('pairs.csv'))
        events = [json.loads(s) for s in archive.read('events.jsonl').splitlines()]
        require(all(m['from_ns']<=e['wall_ns']<=m['until_ns'] for e in events), 'bounds')
        require(m['cutoff']==max((e['seq'] for e in events),default=0), 'sequence')
        if payload:
            plan = archive.read('plan.json')
            require(hashlib.sha256(plan).hexdigest()==m['plan_sha256'], 'plan hash')
            for arm in a:
                if arm['arm_ok']=='1':
                    key='streams/'+arm['id']+'/receipt'
                    proof=archive.read(key)
                    require(hashlib.sha256(proof).hexdigest()==arm['proof_sha'] and
                            proof.decode()==f"{m['run_id']} {arm['id']} {arm['point']} OK",'receipt')
                    if arm['pair_id']:
                        raw=archive.read('streams/'+arm['id']+'/frames.csv')
                        side=dict(s.split('=',1) for s in archive.read(
                            'streams/'+arm['id']+'/replay.txt').decode().splitlines())
                        require(side['run']==m['run_id'] and side['attempt']==arm['id'] and
                                side['step']==arm['point'] and side['engine_eligible']=='0' and
                                hashlib.sha256(raw).hexdigest()==side['frames_sha256'],'frame source')
        return m,a,pairs,events


def schedule():
    items=['C-tests','cold','warm','repeat','C-export','smoke-pace-A','smoke-pace-C',
           'smoke-free-A','smoke-free-C','C-service']
    for mode,orders in [('pace','AC CA CA AC AC CA'),('free','CA AC AC CA CA AC')]:
        for n,order in enumerate(orders.split(),1):
            items += [f'{mode}-{n}-{side}' for side in order]
    return items


def rebuild(records, slot):
    m,attempts,pairs,events = records
    expected=schedule()
    first=slot%2==1
    before=slot-1 if first else slot-2
    require([a['point'] for a in attempts]==expected[:slot]+expected[before:],'schedule')
    require(len(attempts)==(35 if first else 36) and len(pairs)==13,'generation count')
    require(sum(e['kind']=='launch' for e in events)==len(attempts),'physical launches')
    require(sum(e['kind']=='waitpid' for e in events)==len(attempts),'wait count')
    require(m['engine_scores']==0 and m['adapter']=='replay','wrong domain')
    prior={}; grouped={}; seen=set()
    for i,a in enumerate(attempts,1):
        same=prior.setdefault(a['point'],[])
        require(int(a['id'])==i and int(a['previous'])==(same[-1] if same else 0)
                and int(a['ordinal'])==len(same)+1,'per-point history')
        same.append(i)
        identity=(a['boot'],a['pid'],a['birth'])
        require(identity not in seen and int(a['birth'])>0 and int(a['parent'])>0,'instance')
        seen.add(identity)
        ev=[v for v in events if v['attempt']==i]
        launch,=[v for v in ev if v['kind']=='launch']
        wait,=[v for v in ev if v['kind']=='waitpid']
        identity=json.loads(launch['detail'])
        require(identity['pid']==int(a['pid']) and identity['confirmed']==1 and
                identity['sha']==a['image_sha'] and a['input_hash']==m['plan_sha256'] and
                launch['source']==wait['source']==int(a['parent']),'launch binding')
        require(int(a['raw'])==json.loads(wait['detail'])['raw']==(9 if i==slot else 0) and
                int(a['arm_ok'])==int(i!=slot) and a['stream_ok']=='1','wait classification')
        if i<=10:
            require(not a['pair_id'] and a['eligible']=='1','preflight')
            continue
        pair,side=a['point'].rsplit('-',1)
        gen=2 if pair==expected[before].rsplit('-',1)[0] and i>slot else 1
        require(pair==a['pair_id']==a['unit'] and a['side']==side and
                a['mode']==pair.split('-')[0] and int(a['pair_attempt'])==gen,'mixed generation')
        grouped.setdefault((pair,gen),[]).append(a)
    good=initial=0
    for pair in pairs:
        key=(pair['pair_id'],int(pair['pair_attempt']))
        group=grouped.pop(key)
        ids=[int(a['id']) for a in group]
        require(pair['run']==m['run_id'] and pair['mode']==group[0]['mode'] and
                int(pair['first_id'])==ids[0] and int(pair['second_id'] or 0)==(ids[1] if len(ids)>1 else 0),'binding')
        valid=len(group)==2 and all(a['raw']=='0' for a in group)
        closure,=[e for e in events if e['seq']==int(pair['closed_seq'])]
        require(closure['kind']==('pair-commit' if valid else 'pair-retire'),'closure')
        require(all(int(a['eligible'])==int(valid) for a in group) and
                (pair['state']=='accepted')==valid,'incorrect pair eligibility')
        good+=valid
        initial+=valid and key[1]==1
    require(not grouped and (initial,good)==(11,12),'denominators')
    return [int(a['id']) for a in attempts[10:] if a['eligible']=='1']


def audit(root):
    output=[]; ids=set()
    for i in range(11,35):
        folder=root/str(i)
        a=unpack(folder/'all.zip')
        b=unpack(folder/'range.zip')
        for index in (0,1,2):
            if index==0:
                require(a[0]['run_id']==b[0]['run_id'] and a[0]['run_id'] not in ids,'run identity')
                ids.add(a[0]['run_id'])
            else:
                require(a[index]==b[index], 'projections disagree')
        good=rebuild(a,i)
        require(good==rebuild(b,i) and len(good)==24,'arm cardinality')
        output.append(dict(slot=i,point=a[1][i-1]['point'],position='first' if i%2 else 'second',
                           launches=len(a[1]),initial=11,final=12,all_arms=len(good),
                           range_arms=len(good),run_id=a[0]['run_id'],build=a[0]['build']))
    return output

if __name__=='__main__':
    print(json.dumps(audit(Path(sys.argv[1])),indent=2))
