#ifndef PTM_WATCH_OBSERVATION_H
#define PTM_WATCH_OBSERVATION_H
#include "front_sample.h"
#include "watch_internal.h"

#define PTM_WINDOW_PERIOD_NS (50 * PTM_MS)

/* Anchor every query to the original phase. Gaps remain observable in the
 * difference of due timestamps. Never issue queued work in a burst. */
static inline long long ptm_window_phase(long long previous, long long now) {
    if (previous < 0 || now < 1 || now < previous)
        return 0;
    if (!previous)
        return now;
    long long distance = now - previous;
    return distance < PTM_WINDOW_PERIOD_NS ? 0 : now - distance % PTM_WINDOW_PERIOD_NS;
}

static inline bool ptm_observation_valid(const ptm_observation *r) {
    if (r->observation_schema != 1 || r->front_schema != 2 ||
        r->begin_ns <= 0 || r->due_ns <= 0 || r->due_ns > r->begin_ns ||
        r->begin_ns - r->due_ns >= PTM_WINDOW_PERIOD_NS ||
        r->mono_ns < r->begin_ns || r->arrived_ns < r->mono_ns ||
        r->front_raw < PTM_FRONT_UNKNOWN || r->front_raw > PTM_FRONT_TARGET ||
        (r->front_ns ? r->front_ns < r->begin_ns || r->front_ns > r->mono_ns
                     : r->front_raw != PTM_FRONT_UNKNOWN))
        return false;
    int effective = r->mono_ns - r->begin_ns > 240 * PTM_MS ? PTM_FRONT_LATE : r->front_raw;
    if (r->foreground != effective || r->focused != (effective == PTM_FRONT_TARGET) ||
        r->key_window != PTM_FRONT_UNKNOWN || r->prior_id < 0 || r->level_zero < 0 ||
        r->onsite < 0 || r->onsite > r->level_zero || r->surface < -1 || r->surface > 2 ||
        (r->permission != 0 && r->permission != 1) || (r->display != 0 && r->display != 1))
        return false;
    bool source = r->permission_generation > 0 && r->permit_start_ns > 0 &&
                  r->permit_return_ns >= r->permit_start_ns && r->permit_publish_ns >= r->permit_return_ns &&
                  r->permit_publish_ns <= r->begin_ns &&
                  r->permit_publish_ns - r->permit_start_ns <= 240 * PTM_MS;
    if (r->permission) {
        if (!source || r->mono_ns - r->permit_return_ns > PTM_HEALTH_LIMIT_NS)
            return false;
    } else if (!source && (r->permission_generation || r->permit_start_ns ||
                           r->permit_return_ns || r->permit_publish_ns))
        return false;
    if (!r->cg_begin_ns && !r->cg_end_ns)
        return r->surface == -1 && !r->onsite && !r->window_id && !r->level_zero;
    if (r->cg_begin_ns < r->begin_ns || r->cg_end_ns < r->cg_begin_ns || r->cg_end_ns > r->mono_ns)
        return false;
    if (r->surface == 0)
        return r->prior_id > 0 && !r->onsite && !r->window_id && !r->level_zero;
    if (r->surface == 1)
        return r->onsite == 1 && r->level_zero == 1 && r->window_id > 0 &&
               (!r->prior_id || r->prior_id == r->window_id);
    return true;
}

static inline bool ptm_permission_follows(const ptm_observation *prior, const ptm_observation *next) {
    if (!prior->permission_generation || !next->permission_generation)
        return true;
    if (next->permission_generation == prior->permission_generation)
        return next->permit_start_ns == prior->permit_start_ns &&
               next->permit_return_ns == prior->permit_return_ns &&
               next->permit_publish_ns == prior->permit_publish_ns;
    return next->permission_generation > prior->permission_generation &&
           next->permit_start_ns >= prior->permit_publish_ns;
}

static inline bool ptm_observation_visible(const ptm_observation *r) {
    return r->surface == 1 && r->level_zero == 1 && r->onsite == 1 && r->window_id > 0 &&
           (!r->prior_id || r->prior_id == r->window_id);
}
#endif
