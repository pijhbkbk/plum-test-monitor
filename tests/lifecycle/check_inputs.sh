#!/bin/bash
# Run only locally built isolated readers in the named fresh output directory.
set -eu -o pipefail
umask 077
ulimit -c 0
[[ "$#" = 1 && "$1" = /* && -d "$1" && ! -e "$1/raw" ]] || exit 64
export PTM_OFFLINE_ONLY=1
out=$1
for name in ptm-r4-review vectors gpu ordinary projection waiter panel-i-s panel-i-f panel-e-s panel-e-f;do
    test "$(/usr/bin/lipo -archs "$out/$name")" = arm64
    /usr/bin/nm -u "$out/$name" > "$out/$name.imports"
    if grep -Eq '(_kill$|_execv|_system$|_connect$|_proc_pidinfo$|CGPreflight|CGWindowList|CGGetOnlineDisplay|CGGetActiveDisplay|NSWorkspace)' "$out/$name.imports";then
        echo "unexpected runtime dependency in $name" >&2
        exit 73
    fi
    if [[ "$name" != waiter ]] && grep -q _posix_spawn "$out/$name.imports";then
        exit 74
    fi
done
"$out/gpu"
"$out/vectors" "$out/raw"
"$out/ordinary"
"$out/projection"
"$out/waiter"
for role in i e;do
    for phase in s f;do "$out/panel-$role-$phase";done
done
python3 -IB tests/lifecycle/window_domain.py
python3 -IB tests/lifecycle/terminal.py "$out/terminal.csv"
python3 -IB tests/lifecycle/reader.py "$out"
