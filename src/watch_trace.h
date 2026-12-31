#ifndef PTM_WATCH_TRACE_H
#define PTM_WATCH_TRACE_H

#include "adapter.h"
#include <stdatomic.h>

/* One writer per service. A request is copied through the datagram channel;
 * never publish the address of a worker's stack. Generation zero means the
 * slot is being replaced. No generation is recycled within a worker lifetime. */
typedef struct {
    atomic_ullong generation, request;
    atomic_llong sent_ns, begin_ns, end_ns;
} ptm_service_trace;

typedef struct {
    long long begin_ns, end_ns, reply_ns;
} ptm_service_times;

static inline void ptm_trace_begin(ptm_service_trace *slot, uint64_t generation,
                                   uint64_t request, long long sent, long long begin) {
    atomic_store(&slot->generation, 0);
    atomic_store(&slot->request, request);
    atomic_store(&slot->sent_ns, sent);
    atomic_store(&slot->begin_ns, begin);
    atomic_store(&slot->end_ns, 0);
    atomic_store(&slot->generation, generation);
}

static inline void ptm_trace_end(ptm_service_trace *slot, long long end) {
    atomic_store(&slot->end_ns, end);
}

static inline bool ptm_trace_matches(const ptm_gate *g, const ptm_reply *r) {
    return g->request && g->generation && r->request == g->request &&
           r->generation == g->generation && r->queued_ns == g->queued_ns;
}

/* A closed request is the cutoff, not the time the JSON writer runs.
 * Zero timestamps denote missing observations. Never repair an expired gate
 * using a later reply, or report a stale predecessor as a current reply. */
static inline ptm_service_times ptm_trace_get(const ptm_service_trace *slot,
                                             const ptm_gate *g, const ptm_reply *r) {
    ptm_service_times t = {0};
    if (!g->generation || !g->request || g->status == PTM_WAIT || !g->terminal_ns)
        return t;
    if (ptm_trace_matches(g, r) && r->last_ns >= g->queued_ns && r->last_ns <= g->terminal_ns)
        t.reply_ns = r->last_ns;
    if (atomic_load(&slot->generation) != g->generation ||
        atomic_load(&slot->request) != g->request || atomic_load(&slot->sent_ns) != g->queued_ns)
        return t;
    long long begin = atomic_load(&slot->begin_ns), end = atomic_load(&slot->end_ns);
    if (atomic_load(&slot->generation) != g->generation || begin < g->queued_ns ||
        begin > g->terminal_ns || (t.reply_ns && begin > t.reply_ns))
        return t;
    t.begin_ns = begin;
    if (end >= begin && end <= g->terminal_ns && (!t.reply_ns || end <= t.reply_ns))
        t.end_ns = end;
    return t;
}

#endif
