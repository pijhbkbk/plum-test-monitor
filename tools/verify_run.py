"""Recompute the independent counts from a completed set of exported fixtures."""
from pathlib import Path
import json
import sys
import hashlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
from audit import audit, verify, require
from replay_audit import audit as replay_audit
from overhead import replay


def read(path):
    return json.loads(path.read_bytes())


def check(root):
    output = {'native':{},'replay':{}}
    native = root / 'native'
    for case in ('ordinary','twice','alternating','separate','negative','missing','decide',
                 'end','stop','intent','pre-commit','post-commit','lost','stall','bytes',
                 'short','slow-writer','live','protected','menu','offline'):
        directory = native / case
        actual = audit(directory)
        require(actual == read(native/(case+'.json')), 'native comparison '+case)
        output['native'][case] = actual
    for key in ('process','recent','whole','range','binary-safe','ui-all','ui-process',
                'ui-range','ui-recent'):
        verify(native/key)
    for key in ('nine','full','recover'):
        directory = root/'replay'/key
        verify(directory)
        actual = replay_audit(directory)
        expected = read(root/'replay'/(key+'.json'))
        require(all(actual[k]==expected[k] for k in actual),'replay comparison '+key)
        output['replay'][key] = {k:v for k,v in actual.items() if k!='pairs'}
    data = replay(root/'overhead')
    require(data == read(root/'overhead'/'summary.json'),'load comparison')
    output['load_sha256'] = hashlib.sha256(json.dumps(data,sort_keys=True).encode()).hexdigest()
    revisions = {v['build'] for batch in ('native','replay') for v in output[batch].values()}
    require(len(revisions)==1, 'mixed builds')
    output['build'] = revisions.pop()
    return output


if __name__=='__main__':
    print(json.dumps(check(Path(sys.argv[1])),ensure_ascii=False,sort_keys=True,indent=2))
