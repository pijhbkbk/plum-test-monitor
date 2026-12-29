"""Offline, read-only checks for complete native fixture exports. No subprocesses."""
import csv
import hashlib
import json
import sys
from pathlib import Path


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def rows(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def verify(root):
    files = {}
    for line in (root / 'SHA256SUMS').read_text().splitlines():
        digest, name = line.split('  ', 1)
        path = root / name
        require(name not in files and path.is_file() and not path.is_symlink() and
                root.resolve() in path.resolve().parents, 'invalid entry '+name)
        require(hashlib.sha256(path.read_bytes()).hexdigest() == digest, 'digest '+name)
        files[name] = digest
    require(set(files) == {str(p.relative_to(root)) for p in root.rglob('*')
                           if p.is_file() and p.name != 'SHA256SUMS'}, 'manifest coverage')
    return files


def audit(root, check_hash=True):
    if check_hash:
        verify(root)
    m = json.loads((root/'manifest.json').read_text())
    require(m['scope'] == 'all', 'requires complete run')
    plan = json.loads((root/'plan.json').read_text())
    require(hashlib.sha256((root/'plan.json').read_bytes()).hexdigest() == m['plan_sha256'], 'input')
    require(plan['adapter'] == 'fixture' and all(s['image'] == 'fixture' for s in plan['steps']),
            'unexpected executable')
    attempts = rows(root/'attempts.csv')
    processes = rows(root/'processes.csv')
    events = [json.loads(s) for s in (root/'events.jsonl').read_text().splitlines()]
    decisions = [json.loads(s) for s in (root/'decisions.jsonl').read_text().splitlines()]
    require([e['seq'] for e in events] == list(range(1, m['cutoff']+1)), 'event coverage')
    require(decisions == [e for e in events if e['kind'] in (
        'decision','pending','reproduced','unconfirmed','handoff','protection')], 'decisions')
    require(len(attempts) == len(processes) == sum(e['kind']=='launch' for e in events)>0, 'launch count')
    require(len(set((p['pid'],p['boot'],p['birth']) for p in processes)) == len(processes), 'pid identity')
    history, signatures, pending, approved = {}, {}, {}, set()
    handoffs, failures, signals, gaps, stream_bytes = [], [], [], [], []
    active = set()
    for e in events:
        key = e['kind']
        if key == 'decision':
            decision = json.loads(e['detail'])
            if decision['ack'] == 'accepted' and decision['action'] == 'retry':
                token = (decision['point'],decision['version'])
                require(token not in approved and token[0] in active, 'approval replay')
                approved.add(token)
                active.remove(token[0])
        if key == 'intent':
            require(json.loads(e['detail'])['point'] not in active, 'automatic fourth start')
        if key == 'pending':
            active.add(attempts[e['attempt']-1]['point'])
        if key == 'gap':
            gaps.append(e['seq'])
    for i,(a,p) in enumerate(zip(attempts, processes),1):
        point = a['point']
        chain = history.setdefault(point, [])
        require(int(a['id']) == i and all(p[k]==a[k] for k in p if k!='sha'), 'attempt/process')
        require(int(a['previous']) == (chain[-1] if chain else 0) and
                int(a['ordinal']) == len(chain)+1, 'predecessor')
        chain.append(i)
        ev = [e for e in events if e['attempt']==i]
        def one(k):
            hit = [e for e in ev if e['kind']==k]
            require(len(hit)==1, f'expected one {k} #{i}')
            return hit[0]
        launch = one('launch')
        require(one('intent')['seq']<one('claim')['seq']<launch['seq'], 'intent ordering')
        identity = json.loads(launch['detail'])
        require(str(identity['pid'])==p['pid'] and str(identity['birth_us'])==p['birth']
                and identity['sha']==p['sha'] and int(p['birth'])>0, 'launch identity')
        if a['phase']=='unknown':
            require(not a['raw'] and not a['reaped_ns'] and one('gap'), 'unknown return')
            continue
        wait = one('waitpid')
        raw = json.loads(wait['detail'])['raw']
        require(raw==int(a['raw']) and launch['seq'] < wait['seq'] < one('tail')['seq'] <
                one('commit')['seq'], 'wait status')
        folder = root/'streams'/str(i)
        index = rows(folder/'index.csv')
        volumes = json.loads(one('bytes')['detail'])
        totals = []
        for stream,name in enumerate(('stdout','stderr')):
            data = (folder/(name+'.log')).read_bytes()
            offset = 0
            for c in index:
                if int(c['stream'])==stream:
                    require(int(c['offset'])==offset and int(c['length'])>0,'stream offset')
                    offset += int(c['length'])
            require(offset==len(data), 'tail cut')
            if not any(e['kind']=='gap' for e in ev):
                require(offset==volumes[('out','err')[stream]], 'missing bytes')
            totals.append(offset)
        stream_bytes.append(totals)
        if any(e['kind']=='signal.9' for e in ev):
            require(raw==9 and a['cause'] in ('operator','timeout','stalled','protection','paused'), 'control origin')
            signals.append(i)
        if not raw and a['result'] in ('已完成','功能失败'):
            expected = 'OK' if a['result']=='已完成' else 'FAIL'
            require((folder/'receipt').read_text()==f"{m['run_id']} {i} {point} {expected}",'artifact')
            if expected=='OK':
                require(one('handoff')['seq']<one('commit')['seq'], 'handoff')
                handoffs.append(i)
                signatures[point] = {}
        elif a['result']=='中断':
            failures.append(i)
            reason = a['reason']
            if raw and not a['cause']:
                require(reason==f'target.signal.{raw & 127}', 'signal')
            counts = signatures.setdefault(point,{})
            counts[reason] = n = counts.get(reason,0)+1
            event = one('unconfirmed' if n==1 else 'reproduced' if n==2 else 'pending')
            require(json.loads(event['detail'])['count']==n, 'counter reset')
            if n>=3:
                pending.setdefault(point,[]).append(i)
    return dict(run=m['run_id'], build=m['build'], cutoff=m['cutoff'], launches=len(processes),
                history=history, handoffs=handoffs, failures=failures, controlled=signals,
                first_error=failures[0] if failures else None, pending=pending,
                accepted_retries=len(approved), gaps=gaps, stream_bytes=stream_bytes,
                engine_launches=0, qualifications=0)


if __name__ == '__main__':
    print(json.dumps(audit(Path(sys.argv[1])),ensure_ascii=False,indent=2))
