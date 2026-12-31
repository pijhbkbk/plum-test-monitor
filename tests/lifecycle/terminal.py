"""Isolated review of R4's off-screen diagnostics. Never contacts a device."""

import os, sys, csv
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/lifecycle"))
from recompute import ending


def normalized(d):
    return {k: str(v) if v is not None else "NA" for k, v in d.items()}


def run(dest):
    if not __debug__ or os.environ.get("PTM_OFFLINE_ONLY") != "1" or not dest.is_absolute():
        raise RuntimeError("isolated review only")
    # The known window survived the first off-screen observation. Regardless
    # of later evidence the original interval can no longer be made valid.
    first = dict(
        sequence=1,
        prior=0,
        window=1,
        lookup_begin_ns=None,
        lookup_end_ns=None,
        begin_ns=49000000,
        foreground=1,
        front_value=1,
        permission=1,
        screen_ok=1,
        surface=1,
        prior_exists=-1,
        query=8,
        cg_end_ns=50000000,
        mono_ns=50000100,
        identity_ns=50000200,
    )
    second = dict(
        sequence=2,
        prior=1,
        window=0,
        lookup_begin_ns=101000000,
        lookup_end_ns=101200000,
        begin_ns=100000000,
        foreground=1,
        front_value=1,
        permission=1,
        screen_ok=1,
        surface=2,
        prior_exists=1,
        query=4,
        cg_end_ns=101300000,
        mono_ns=101300100,
        identity_ns=101300200,
        due_ns=100000000,
        scanned=3,
    )
    base = dict(
        supplemental="terminal-lookup",
        supplemental_sequence=2,
        supplemental_reference=1,
        supplemental_prerequisite=1,
        draw_receive_ns=1,
        direct_reap_ns=135000000,
        original_window_state="present_offscreen",
        first_source_ns=101300100,
        supplemental_receipt_ns=40000000,
        terminal_ns=40000000,
        supplemental_start=126000000,
        supplemental_end=127000000,
        supplemental_due_ns=125750000,
        supplemental_limit_ns=150000000,
        prior_still_present_ns=101200000,
        supplemental_raw=0,
        supplemental_identity=1,
        supplemental_continuous=1,
        supplemental_wait_ns=None,
        supplemental_state=0,
        supplemental_reported=0,
        supplemental_skip=None,
        original_eligibility=0,
    )
    result = []

    def check(label, change, why="", row=None):
        reason = ""
        try:
            ending(normalized(base | change), [normalized(first), normalized(second | (row or {}))])
        except ValueError as err:
            reason = str(err)
        if why != reason:
            raise ValueError((label, why, reason))
        result.append([label, why or "observed", reason or "observed"])

    check("no-later-id", {})
    check("still-there", dict(supplemental_raw=1, supplemental_state=1, supplemental_reported=1))
    check(
        "not-scheduled",
        dict(
            supplemental="terminal-skip",
            supplemental_start=None,
            supplemental_end=None,
            supplemental_state=None,
            supplemental_reported=None,
            supplemental_skip=35,
        ),
    )
    for label, changes in [
        ("nil", dict(supplemental_raw=-1)),
        ("new-owner", dict(supplemental_raw=2)),
        ("wrong-grant", dict(supplemental_continuous=0)),
        ("identity-lost", dict(supplemental_identity=0)),
        ("not-due", dict(supplemental_start=125749999)),
        ("reap-happened", dict(supplemental_wait_ns=127000000)),
        ("next-phase", dict(supplemental_end=150000000)),
        ("never-completed", dict(supplemental_end=None)),
    ]:
        check(label + "-reject", changes, "diagnostic bounds")
        check(label + "-unknown", changes | dict(supplemental_state=-1, supplemental_reported=-1))
    for dt in (-1, 0, 1):
        claim = dict(direct_reap_ns=127000000 + dt)
        check("return-relative-to-reap" + str(dt), claim, "" if dt > 0 else "follow-up chronology")
        if dt <= 0:
            check("bounded" + str(dt), claim | dict(supplemental_state=-1))
    check("late-known", dict(supplemental_prerequisite=0), "follow-up chronology")
    check("no-source-credit", dict(original_eligibility=1), "supplemental result gave credit")
    check("false-absence", dict(original_window_state="absent"), "periodic window state")
    check("wrong-marker", dict(supplemental_receipt_ns=40000001), "follow-up source")
    check("wrong-window", dict(supplemental_reference=2), "follow-up source")
    check("no-list", {}, "follow-up source", dict(scanned=0))
    check("skip-masquerade", dict(supplemental="terminal-skip"), "invented follow-up")
    with dest.open("x", encoding="utf8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["case", "expected", "observed"])
        w.writerows(result)
    print(len(result), "independent window closure controls")


if __name__ == "__main__":
    run(Path(sys.argv[1]))
