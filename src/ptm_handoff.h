#ifndef PTM_HANDOFF_H
#define PTM_HANDOFF_H
#include "adapter.h"
/* Explicit user clicks own panel navigation. A launch in progress must never
 * make this panel key. The diagnostic binary has no UI link or GUI process. */
static inline bool ptm_panel_may_key(bool launching, bool panel_mode, bool testing, bool reconnect) {
    return !launching && !panel_mode && !testing && !reconnect;
}
// Advisory launch selection only. No signed health time is changed. Both
// original source stamps are required. Prefer the interval immediately after
// both expensive calls. If they drift apart, adapt the preferred opportunity
// to the shorter separation rather than holding a healthy point indefinitely.
static inline bool ptm_handoff_now(long long now, long long committed, long long access,
                                   long long previous_end, bool drained) {
    if (!drained || now < committed || now < access || now < previous_end || committed <= 0 ||
        access <= 0)
        return false;
    long long diff = committed >= access ? committed - access : access - committed;
    long long max_age = PTM_HEALTH_PERIOD_NS / 2 + 250 * PTM_MS;
    return diff <= max_age && now - committed <= max_age && now - access <= max_age &&
           (now - committed < 650 * PTM_MS || now - access < 650 * PTM_MS);
}
#endif
