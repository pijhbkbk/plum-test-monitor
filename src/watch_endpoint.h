#ifndef PTM_WATCH_ENDPOINT_H
#define PTM_WATCH_ENDPOINT_H
#include "front_sample.h"
#include "watch_internal.h"
#include "watch_observation.h"
#include <string.h>

/* All values are on the same CLOCK_MONOTONIC_RAW timeline. receipt_ns
 * is only an upper bound on completion of the required frame and readback.
 * A CG poll brackets a transition; the last POSITIVE snapshot must itself
 * start after that upper bound. Onscreen==0 alone is insufficient. */
typedef struct {
    long long draw_ns, receipt_ns, reap_ns;
    long long proof_ns, previous_ns, good_ns, positive_lower_ns;
    long long bad_begin_ns, bad_end_ns, absent_ns, writer_ns;
    unsigned count, bad_sequence;
    int id, x, y, width, height;
    bool invalid, before, crossed, candidate, different, evidence, abnormal;
    // Only set by an independent reader of the versioned endpoint evidence.
    int observation_schema, scene_focused, scene_drawable;
    long long endpoint_lower_ns, last_due_ns;
    ptm_observation permission_source;
    ptm_instance owner;
} ptm_segment;
static inline void ptm_segment_sample(ptm_segment *s, const ptm_observation *a) {
    const long long t = a->mono_ns;
    if (s->observation_schema != a->observation_schema)
        s->invalid = true;
    if (s->observation_schema) {
        if (!s->count)
            s->owner = a->owner;
        if (s->draw_ns <= 0 || !ptm_observation_valid(a) || a->owner.pid <= 1 || a->owner.attempt <= 0 ||
            a->owner.birth_us <= 0 || a->owner.launch_ns <= 0 || a->begin_ns < a->owner.launch_ns ||
            s->owner.pid != a->owner.pid || s->owner.birth_us != a->owner.birth_us ||
            s->owner.launch_ns != a->owner.launch_ns || s->owner.attempt != a->owner.attempt ||
            s->owner.fixture != a->owner.fixture || !a->owner.run[0] ||
            strncmp(s->owner.run, a->owner.run, sizeof s->owner.run) ||
            (s->last_due_ns && (a->due_ns <= s->last_due_ns ||
                                (a->due_ns - s->last_due_ns) % PTM_WINDOW_PERIOD_NS)))
            s->invalid = true;
        if (s->invalid)
            return;
        s->last_due_ns = a->due_ns;
        if (!ptm_permission_follows(&s->permission_source, a) ||
            (t >= s->draw_ns && s->id && a->prior_id != s->id))
            s->invalid = true;
        if (a->permission_generation)
            s->permission_source = *a;
    }
    const bool qualified = a->foreground == PTM_FRONT_TARGET && a->focused == 1 && a->permission == 1 &&
                           a->display == 1 && a->key_window == PTM_FRONT_UNKNOWN;
    const bool interval = a->begin_ns > 0 && t >= a->begin_ns && t - a->begin_ns <= 240 * PTM_MS;
    if (a->front_seq != ++s->count || a->begin_ns <= s->previous_ns || t > s->reap_ns ||
        a->arrived_ns < t || a->arrived_ns < s->writer_ns)
        s->invalid = true;
    s->writer_ns = a->arrived_ns;
    if (t < s->draw_ns) {
        s->previous_ns = t;
        return;
    }
    bool contiguous = s->id ? t - s->previous_ns <= 240 * PTM_MS : t - s->draw_ns <= 240 * PTM_MS;
    s->previous_ns = t;
    bool present = a->onsite == 1 && a->window_id > 0 && a->width == 640 && a->height >= 400 &&
                   a->height <= 460 && a->surface == 1 && a->cg_begin_ns >= a->begin_ns &&
                   a->cg_end_ns >= a->cg_begin_ns && a->cg_end_ns <= t;
    bool same = !s->id || (s->id == a->window_id && s->x == a->x && s->y == a->y &&
                           s->width == a->width && s->height == a->height);
    bool active = qualified && interval && contiguous && present && same;
    if (active && !s->bad_sequence) {
        s->id = a->window_id;
        s->x = a->x;
        s->y = a->y;
        s->width = a->width;
        s->height = a->height;
        if (!s->proof_ns && a->front_ns >= s->draw_ns && t - s->draw_ns <= 8 * PTM_SECOND)
            s->proof_ns = t;
        s->positive_lower_ns = a->cg_begin_ns;
        s->good_ns = t;
        return;
    }
    bool gone = qualified && interval && contiguous && a->onsite == 0 && a->window_id == 0 &&
                s->id > 0 && a->prior_id == s->id && a->surface == 0 && a->level_zero == 0 &&
                a->cg_begin_ns >= a->begin_ns && a->cg_end_ns >= a->cg_begin_ns && a->cg_end_ns <= t;
    if (!s->bad_sequence) {
        s->bad_sequence = a->front_seq;
        s->bad_begin_ns = a->begin_ns;
        s->bad_end_ns = t;
        long long lower = s->observation_schema ? s->endpoint_lower_ns : s->receipt_ns;
        s->before = t < lower;
        s->crossed = a->begin_ns <= s->receipt_ns && t >= lower;
        s->candidate = gone && s->positive_lower_ns > s->receipt_ns && a->begin_ns > s->receipt_ns;
        if (gone)
            s->absent_ns = a->cg_end_ns;
    }
    if (!gone)
        s->different = true;
}
static inline const char *ptm_segment_class(const ptm_segment *s, bool full) {
    if (s->observation_schema &&
        (s->invalid || s->draw_ns <= 0 || s->owner.launch_ns <= 0 ||
         s->observation_schema != 1 || s->scene_focused != 1 || s->scene_drawable != 1 ||
         s->endpoint_lower_ns < s->draw_ns || s->endpoint_lower_ns > s->receipt_ns ||
         s->owner.launch_ns > s->draw_ns || s->draw_ns - s->owner.launch_ns > 20 * PTM_SECOND))
        return "unproven";
    if (!s->evidence || s->invalid || s->draw_ns <= 0 || s->receipt_ns < s->draw_ns ||
        s->receipt_ns > s->reap_ns || s->reap_ns < s->previous_ns)
        return "unproven";
    if (s->before)
        return "measurement-loss";
    if (s->crossed || !s->proof_ns || s->proof_ns > s->receipt_ns ||
        s->reap_ns - s->previous_ns > 240 * PTM_MS)
        return "unproven";
    if (!s->bad_sequence && full)
        return "full";
    if (!full && !s->abnormal && s->candidate && !s->different && s->good_ns > s->receipt_ns &&
        s->absent_ns >= s->bad_begin_ns && s->bad_begin_ns > s->receipt_ns)
        return "post-measurement-close";
    return "unproven";
}
#endif
