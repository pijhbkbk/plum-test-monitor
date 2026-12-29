"""Recompute the independent counts from a completed set of exported fixtures."""
from pathlib import Path
import json
import sys
import hashlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
from audit import audit, verify, require, rows
from replay_audit import audit as replay_audit
from overhead import replay


def read(path):
    return json.loads(path.read_bytes())


def check(root, *, offline=False):
    output = {'native':{},'replay':{}}
    native = root / 'native'
    for case in ('ordinary','twice','alternating','separate','negative','missing','decide',
                 'end','stop','intent','pre-commit','post-commit','lost','stall','bytes',
                 'short','slow-writer','live','protected','menu','offline'):
        directory = native / case
        actual = audit(directory)
        require(actual == read(native/(case+'.json')), 'native comparison '+case)
        output['native'][case] = actual
    cuts = read(native/'cuts.json')
    require([c['phase'] for c in cuts]==['intent','live','reaped','committed'],'missing cutoff')
    source = [json.loads(e) for e in (native/'menu/events.jsonl').read_text().splitlines()]
    for cut in cuts:
        path = native/('cut-'+cut['phase'])
        verify(path)
        manifest = read(path/'manifest.json')
        expected = [e for e in source if e['wall_ns']<=manifest['until_ns']]
        actual = [json.loads(e) for e in (path/'events.jsonl').read_text().splitlines()]
        require(actual==expected and cut['cutoff']==manifest['cutoff']==expected[-1]['seq'],'cutoff prefix')
        a = rows(path/'attempts.csv')[-1]
        hits = {e['kind'] for e in expected if e['attempt']==cut['attempt']}
        require(a['phase']==cut['phase'] and int(a['id'])==cut['attempt'],'range status')
        require(bool(a['raw'])==('waitpid' in hits) and bool(a['pid'])==('launch' in hits)
                and bool(a['result'])==('commit' in hits),'range future result')
    output['time_slices']=len(cuts)
    ui_exports = () if offline else ('ui-all','ui-process','ui-range','ui-recent')
    for key in ('process','recent','whole','range','binary-safe',*ui_exports):
        folder = native/key
        verify(folder)
        manifest = read(folder/'manifest.json')
        events = [json.loads(v) for v in (folder/'events.jsonl').read_text().splitlines()]
        lo,hi = manifest['from_ns'],manifest['until_ns']
        require(all(lo<=e['wall_ns']<=hi for e in events),'event outside range '+key)
        require(manifest['cutoff']==max((e['seq'] for e in events),default=0),'range sequence '+key)
        for a in rows(folder/'attempts.csv'):
            require(not a['end_ns'] or int(a['end_ns'])<=hi,'future end '+key)
        for index in folder.glob('streams/*/index.csv'):
            require(all(lo<=int(c['wall_ns'])<=hi for c in rows(index)),'stream bounds '+key)
    for key in ('nine','full','recover'):
        directory = root/'replay'/key
        verify(directory)
        actual = replay_audit(directory)
        expected = read(root/'replay'/(key+'.json'))
        require(all(actual[k]==expected[k] for k in actual),'replay comparison '+key)
        output['replay'][key] = {k:v for k,v in actual.items() if k!='pairs'}
    if offline:
        from headless_load import recheck
        output['not_run'] = ['UI lifecycle', 'UI-driven export', 'panel capture', 'panel load']
        data = recheck(root/'overhead')
    else:
        data = replay(root/'overhead')
    require(data == read(root/'overhead'/'summary.json'),'load comparison')
    output['load_sha256'] = hashlib.sha256(json.dumps(data,sort_keys=True).encode()).hexdigest()
    revisions = {v['build'] for batch in ('native','replay') for v in output[batch].values()}
    require(len(revisions)==1, 'mixed builds')
    output['build'] = revisions.pop()
    return output


if __name__=='__main__':
    require(sys.argv[2:] in ([], ['--headless']), 'options')
    print(json.dumps(check(Path(sys.argv[1]), offline=bool(sys.argv[2:])),ensure_ascii=False,sort_keys=True,indent=2))
