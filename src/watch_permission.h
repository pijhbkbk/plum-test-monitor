#ifndef PTM_WATCH_PERMISSION_H
#define PTM_WATCH_PERMISSION_H
#include "adapter.h"
#include <stdatomic.h>

/* Exactly one permission thread publishes; all consumers are read-only. Values
 * have no borrowed storage. The epoch is even only for a committed snapshot.
 * An in-flight call cannot extend the old lifetime, or retain an old grant
 * past the new deadline. A rejected or late result supersedes the old one. */
typedef struct {
    atomic_ullong epoch, requested, completed;
    atomic_llong stamp_ns, start_ns, planned_ns;
    atomic_int access, fresh;
} ptm_permission_slot;
typedef struct {
    unsigned long long requested, completed;
    long long stamp_ns, start_ns, planned_ns;
    int access, fresh;
} ptm_permission_view;
typedef enum {
    PTM_ACCESS_OK,
    PTM_ACCESS_EMPTY,
    PTM_ACCESS_UNSTABLE,
    PTM_ACCESS_STALE,
    PTM_ACCESS_LATE,
    PTM_ACCESS_DENIED,
    PTM_ACCESS_MISSING,
    PTM_ACCESS_OVERDUE
} ptm_access_reason;

static inline bool ptm_access_start(ptm_permission_slot *p, unsigned long long seq, long long planned,
                                    long long start) {
    if (!seq || planned <= 0 || start < planned || seq != atomic_load(&p->requested) + 1 ||
        atomic_load(&p->requested) != atomic_load(&p->completed) || start < atomic_load(&p->stamp_ns))
        return false;
    atomic_fetch_add(&p->epoch, 1);
    atomic_store(&p->requested, seq);
    atomic_store(&p->start_ns, start);
    atomic_store(&p->planned_ns, planned);
    atomic_fetch_add(&p->epoch, 1);
    return true;
}
static inline bool ptm_access_finish(ptm_permission_slot *p, unsigned long long seq, long long end,
                                     int granted, int accepted) {
    if (seq != atomic_load(&p->requested) || seq <= atomic_load(&p->completed) ||
        end < atomic_load(&p->start_ns) || granted < -1 || granted > 1 ||
        (accepted && end - atomic_load(&p->start_ns) > 240 * PTM_MS))
        return false;
    atomic_fetch_add(&p->epoch, 1);
    atomic_store(&p->completed, seq);
    atomic_store(&p->access, granted);
    atomic_store(&p->fresh, accepted == 1);
    atomic_store(&p->stamp_ns, end);
    atomic_fetch_add(&p->epoch, 1);
    return true;
}
static inline ptm_access_reason ptm_access_read(const ptm_permission_slot *p, long long now,
                                                ptm_permission_view *out) {
    *out = (ptm_permission_view){.access = -1};
    for (int n = 0; n < 8; n++) {
        unsigned long long before = atomic_load(&p->epoch);
        if (before & 1)
            continue;
        ptm_permission_view v = {atomic_load(&p->requested),  atomic_load(&p->completed),
                                 atomic_load(&p->stamp_ns),   atomic_load(&p->start_ns),
                                 atomic_load(&p->planned_ns), atomic_load(&p->access),
                                 atomic_load(&p->fresh)};
        if (before != atomic_load(&p->epoch))
            continue;
        *out = v;
        if (!v.requested)
            return PTM_ACCESS_EMPTY;
        if (v.requested != v.completed && now - v.start_ns >= 240 * PTM_MS)
            return PTM_ACCESS_OVERDUE;
        if (!v.completed)
            return PTM_ACCESS_EMPTY;
        if (v.stamp_ns <= 0 || v.stamp_ns > now || now - v.stamp_ns > PTM_HEALTH_LIMIT_NS)
            return PTM_ACCESS_STALE;
        if (!v.fresh)
            return PTM_ACCESS_LATE;
        if (v.access < 0)
            return PTM_ACCESS_MISSING;
        return v.access == 1 ? PTM_ACCESS_OK : PTM_ACCESS_DENIED;
    }
    return PTM_ACCESS_UNSTABLE;
}
static inline const char *ptm_access_label(ptm_access_reason reason) {
    switch (reason) {
    case PTM_ACCESS_OK:
        return "timely";
    case PTM_ACCESS_EMPTY:
        return "not-yet-observed";
    case PTM_ACCESS_UNSTABLE:
        return "snapshot-unavailable";
    case PTM_ACCESS_STALE:
        return "expired-or-clock";
    case PTM_ACCESS_LATE:
        return "late";
    case PTM_ACCESS_DENIED:
        return "access-zero";
    case PTM_ACCESS_OVERDUE:
        return "in-flight-expired";
    default:
        return "missing";
    }
}
#endif
