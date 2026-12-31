#ifndef PTM_WATCH_PERMISSION_H
#define PTM_WATCH_PERMISSION_H
#include "adapter.h"
#include <stdatomic.h>

/* One service writes observations. Other threads can only expire a pending
 * generation, never publish a value. The epoch is even for stable snapshots.
 * The low two resolution bits differentiate pending, published and expired.
 * An in-flight call does not refresh a previous permission's lifetime. */
enum { PTM_ACCESS_PUBLISHED = 1, PTM_ACCESS_EXPIRED = 2 };
typedef struct {
    atomic_ullong epoch, requested, completed, resolution;
    atomic_llong stamp_ns, start_ns, planned_ns, source_start_ns, published_ns;
    atomic_int access, fresh;
} ptm_permission_slot;
typedef struct {
    unsigned long long requested, completed;
    long long stamp_ns, start_ns, planned_ns, source_start_ns, published_ns;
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

/* Advance from the scheduled phase, never from an OS return or disk write. */
static inline long long ptm_next_sample(long long due, long long now, long long *missed) {
    *missed = 0;
    if (due <= 0 || now < due || now > INT64_MAX - PTM_HEALTH_PERIOD_NS)
        return 0;
    *missed = (now - due) / PTM_HEALTH_PERIOD_NS;
    return due + (*missed + 1) * PTM_HEALTH_PERIOD_NS;
}

static inline bool ptm_access_start(ptm_permission_slot *p, unsigned long long seq, long long planned,
                                    long long start) {
    if (!seq || seq > UINT64_MAX / 4 || planned <= 0 || start < planned ||
        start > INT64_MAX - PTM_HEALTH_LIMIT_NS - 240 * PTM_MS ||
        seq != atomic_load(&p->requested) + 1 ||
        atomic_load(&p->requested) != atomic_load(&p->completed) || start < atomic_load(&p->stamp_ns) ||
        start < atomic_load(&p->published_ns))
        return false;
    atomic_fetch_add(&p->epoch, 1);
    /* Publish requested last. An expiry observer must never pair the
     * next generation with the previous request's start. */
    atomic_store(&p->start_ns, start);
    atomic_store(&p->planned_ns, planned);
    atomic_store(&p->resolution, seq << 2);
    atomic_store(&p->requested, seq);
    atomic_fetch_add(&p->epoch, 1);
    return true;
}
/* Expiration and publication race on a single generation-tagged word. At
 * the deadline an already published result stands. Pending work cannot be
 * revived by an older native return value, even if the boolean matches. */
static inline bool ptm_access_expire(ptm_permission_slot *p, unsigned long long seq, long long now) {
    if (!seq || seq != atomic_load(&p->requested))
        return false;
    long long start = atomic_load(&p->start_ns);
    if (start <= 0 || now < start || now - start < 240 * PTM_MS)
        return false;
    unsigned long long pending = seq << 2;
    return atomic_compare_exchange_strong(&p->resolution, &pending, pending | PTM_ACCESS_EXPIRED);
}

/* Single writer. A successful stage must be followed immediately by commit.
 * Native return and publication are separate samples in the same timebase. */
static inline bool ptm_access_stage(ptm_permission_slot *p, unsigned long long seq, long long end,
                                    int granted, int accepted) {
    long long start = atomic_load(&p->start_ns);
    if (!seq || seq != atomic_load(&p->requested) || seq <= atomic_load(&p->completed) ||
        end < start || granted < -1 || granted > 1 || (accepted != 0 && accepted != 1) ||
        (accepted && end - start > 240 * PTM_MS))
        return false;
    atomic_fetch_add(&p->epoch, 1);
    atomic_store(&p->completed, seq);
    atomic_store(&p->source_start_ns, start);
    atomic_store(&p->stamp_ns, end);
    atomic_store(&p->access, granted);
    atomic_store(&p->fresh, accepted);
    return true;
}

static inline bool ptm_access_commit(ptm_permission_slot *p, unsigned long long seq,
                                     long long published) {
    if (!(atomic_load(&p->epoch) & 1) || seq != atomic_load(&p->completed))
        return false;
    long long start = atomic_load(&p->source_start_ns);
    bool timely = atomic_load(&p->fresh) && published >= atomic_load(&p->stamp_ns) &&
                  published - start <= 240 * PTM_MS;
    atomic_store(&p->published_ns, published);
    unsigned long long pending = seq << 2;
    unsigned long long outcome = pending | (timely ? PTM_ACCESS_PUBLISHED : PTM_ACCESS_EXPIRED);
    bool won = atomic_compare_exchange_strong(&p->resolution, &pending, outcome);
    atomic_store(&p->fresh, timely && won);
    atomic_fetch_add(&p->epoch, 1);
    return true;
}

/* Compatibility for sources whose publication is part of the return. */
static inline bool ptm_access_finish(ptm_permission_slot *p, unsigned long long seq, long long end,
                                     int granted, int accepted) {
    return ptm_access_stage(p, seq, end, granted, accepted) && ptm_access_commit(p, seq, end);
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
                                 atomic_load(&p->planned_ns), atomic_load(&p->source_start_ns),
                                 atomic_load(&p->published_ns), atomic_load(&p->access),
                                 atomic_load(&p->fresh)};
        unsigned long long resolution = atomic_load(&p->resolution);
        if (before != atomic_load(&p->epoch))
            continue;
        *out = v;
        if (!v.requested)
            return PTM_ACCESS_EMPTY;
        if (now < v.start_ns)
            return PTM_ACCESS_STALE;
        if (v.requested != v.completed &&
            (now - v.start_ns >= 240 * PTM_MS || (resolution & PTM_ACCESS_EXPIRED)))
            return PTM_ACCESS_OVERDUE;
        if (!v.completed)
            return PTM_ACCESS_EMPTY;
        if (v.stamp_ns <= 0 || v.stamp_ns > now || now - v.stamp_ns > PTM_HEALTH_LIMIT_NS)
            return PTM_ACCESS_STALE;
        if (v.published_ns > now)
            return PTM_ACCESS_UNSTABLE;
        if (!v.fresh || v.source_start_ns <= 0 || v.stamp_ns < v.source_start_ns ||
            v.published_ns < v.stamp_ns || v.published_ns - v.source_start_ns > 240 * PTM_MS ||
            (v.completed == v.requested && resolution != ((v.completed << 2) | PTM_ACCESS_PUBLISHED)))
            return PTM_ACCESS_LATE;
        if (v.access < 0)
            return PTM_ACCESS_MISSING;
        return v.access == 1 ? PTM_ACCESS_OK : PTM_ACCESS_DENIED;
    }
    return PTM_ACCESS_UNSTABLE;
}
static inline ptm_access_reason ptm_access_observe(ptm_permission_slot *p, long long now,
                                                   ptm_permission_view *view) {
    ptm_access_expire(p, atomic_load(&p->requested), now);
    return ptm_access_read(p, now, view);
}

static inline bool ptm_access_same(ptm_permission_slot *p, long long now,
                                   const ptm_permission_view *source) {
    ptm_permission_view current;
    return source->access == 1 && source->fresh &&
           ptm_access_observe(p, now, &current) == PTM_ACCESS_OK &&
           current.completed == source->completed && current.stamp_ns == source->stamp_ns &&
           current.published_ns == source->published_ns && current.source_start_ns == source->source_start_ns;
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
