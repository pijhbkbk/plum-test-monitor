"""Headless subset of the load test. A separate report avoids claiming panel coverage."""
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from overhead import (FRAMES, ORDER, PERIOD, analyze_run, measure, negative_controls,
                      parse_frames, require, write_json)

RUNS = [[mode for mode in block if mode != "panel"] for block in ORDER]


def recheck(folder):
    raw = folder / 'raw'
    inputs = json.loads((raw / 'inputs.json').read_bytes())
    require(inputs['rounds'] == RUNS and inputs['period_ns'] == PERIOD, 'unexpected offline design')
    expected = [r['checksum'] for r in parse_frames(raw / '1-fixture' / 'load.csv')]
    runs = [analyze_run(raw / f'{i}-{mode}', i, mode, expected)
            for i, modes in enumerate(RUNS, 1) for mode in modes]
    require(len(runs) == 9 and len({r['run'] for r in runs if 'run' in r}) == 6,
            'missing fixture or reused run')
    return {'case': 'headless-load', 'runs': runs, 'panel': 'NOT_RUN',
            'negative_controls': negative_controls(raw)}


if __name__ == '__main__':
    os.umask(0o077)
    app, out = [Path(p).resolve() for p in sys.argv[1:]]
    plan = Path(__file__).resolve().parents[1] / 'plans/load.json'
    measure(app, out, plan, order=RUNS)
    result = recheck(out)
    write_json(out / 'summary.json', result)
    require(recheck(out) == json.loads((out / 'summary.json').read_bytes()), 'replay mismatch')
    print(f'headless load: 9 runs, {9*FRAMES} intervals, panel NOT_RUN')
