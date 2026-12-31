#ifndef PTM_FRONT_SAMPLE_H
#define PTM_FRONT_SAMPLE_H

#include <stdbool.h>
#include <stdint.h>
#include "adapter.h"

/* One slot per watch process. All access under the bridge lock. No pointers
 * into a window row survive a timeout. Never recycle a sequence on wrap. */
enum { PTM_FRONT_LATE = -2, PTM_FRONT_UNKNOWN = -1, PTM_FRONT_OTHER = 0, PTM_FRONT_TARGET = 1 };
typedef struct {
    uint64_t sequence;
    int attempt, target_pid, answer;
    int64_t birth_us, start_ns, sampled_ns;
    bool pending, answered;
} ptm_front_slot;

static inline bool ptm_front_begin(ptm_front_slot *s, int attempt, int pid, int64_t birth_us,
                                   int64_t start_ns) {
    if (s->pending || s->sequence == UINT64_MAX || attempt <= 0 || pid <= 1 || birth_us <= 0 ||
        start_ns <= 0)
        return false;
    *s = (ptm_front_slot){.sequence = s->sequence + 1, .attempt = attempt, .target_pid = pid,
                          .birth_us = birth_us, .start_ns = start_ns, .pending = true,
                          .answer = PTM_FRONT_UNKNOWN};
    return true;
}

/* The bridge keeps only target/other/unavailable. It never stores an
 * unrelated application's identity. Caller separately rechecks process birth. */
static inline bool ptm_front_reply(ptm_front_slot *s, uint64_t sequence, int pid, int64_t now_ns) {
    if (!s->pending || s->answered || sequence != s->sequence || now_ns < s->start_ns)
        return false;
    s->answered = true;
    s->sampled_ns = now_ns;
    s->answer = pid <= 1 ? PTM_FRONT_UNKNOWN : (pid == s->target_pid);
    return true;
}

/* Capture the raw main-thread answer while the slot is still locked. The
 * effective result below can be late even when a target was observed. */
static inline int ptm_front_raw(const ptm_front_slot *s, int attempt, int pid, int64_t birth_us,
                                int64_t now_ns) {
    if (!s->pending || !s->answered || s->attempt != attempt || s->target_pid != pid ||
        s->birth_us != birth_us || s->sampled_ns < s->start_ns || now_ns < s->sampled_ns)
        return PTM_FRONT_UNKNOWN;
    return s->answer;
}

static inline int ptm_front_take(ptm_front_slot *s, int attempt, int pid, int64_t birth_us,
                                 int64_t now_ns) {
    if (!s->pending)
        return PTM_FRONT_UNKNOWN;
    s->pending = false;
    if (attempt != s->attempt || pid != s->target_pid || birth_us != s->birth_us ||
        now_ns < s->start_ns || now_ns < s->sampled_ns)
        return PTM_FRONT_UNKNOWN;
    if (now_ns - s->start_ns > 240 * PTM_MS)
        return PTM_FRONT_LATE;
    return s->answered ? s->answer : PTM_FRONT_UNKNOWN;
}
#endif
