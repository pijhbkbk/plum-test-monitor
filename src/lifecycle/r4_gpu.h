
#pragma once
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* A source ID identifies a counter family, not a consumer. Registry numbers
 * are compared in memory only. A read tick is never a device timestamp. */
enum r4_unit { R4_UNKNOWN, R4_PERCENT, R4_FRACTION, R4_BUSY_NS };
enum r4_quality { R4_OK, R4_ABSENT, R4_TYPE, R4_RANGE, R4_AMBIGUOUS, R4_WRONG,
                  R4_UNSUPPORTED, R4_RESET, R4_STALE, R4_DENIED, R4_SOURCE_ERROR };
typedef struct {
    enum r4_unit unit;
    enum r4_quality status;
    uint64_t source, device, epoch, stamp, counter;
    double number;
    bool stamped;
} r4_gpu_point;

typedef struct {
    enum r4_quality status;
    double percent;
    bool comparable, repeated;
    int freshness; /* -1 unavailable, 0 unchanged/out of order, 1 advanced */
} r4_gpu_value;

static inline const char *r4_gpu_reason(enum r4_quality q) {
    static const char *const reason[] = {"ok","no_field","type","range","ambiguous",
        "wrong_device","no_unit","discontinuity","stale","denied","source_error"};
    return (unsigned)q < sizeof reason / sizeof reason[0] ? reason[q] : "unknown";
}

static inline enum r4_quality r4_match_device(size_t nodes, size_t matches,
                                                uint64_t display, uint64_t renderer) {
    if (!nodes) return R4_ABSENT;
    if (!display || renderer != display || !matches) return R4_WRONG;
    if (matches != 1 || matches > nodes) return R4_AMBIGUOUS;
    return R4_OK;
}

static inline r4_gpu_value r4_gpu_convert(const r4_gpu_point *prev, const r4_gpu_point *p,
                                          bool continuous) {
    r4_gpu_value r = {.status=p->status,.percent=NAN,.freshness=-1};
    if (p->status != R4_OK) return r;
    if (!p->source || !p->device || !p->epoch) { r.status=R4_WRONG; return r; }
    r.comparable = continuous && prev && prev->status == R4_OK &&
        prev->unit == p->unit && prev->source == p->source &&
        prev->epoch == p->epoch && prev->device == p->device;
    if (r.comparable) {
        r.repeated = p->unit == R4_BUSY_NS ? p->counter == prev->counter :
            p->number == prev->number;
        if (prev->stamped && p->stamped) {
            r.freshness = p->stamp > prev->stamp;
            if (!r.freshness) { r.status=R4_STALE; return r; }
        }
    }
    if (p->unit == R4_BUSY_NS) {
        if (r.freshness != 1 || p->counter < prev->counter) { r.status=R4_RESET; return r; }
        uint64_t elapsed=p->stamp-prev->stamp, busy=p->counter-prev->counter;
        if (busy > elapsed) { r.status=R4_RANGE; return r; }
        r.percent = 100.0*(double)busy/(double)elapsed;
    } else if (p->unit == R4_PERCENT || p->unit == R4_FRACTION) {
        if (!isfinite(p->number) || p->number < 0 || p->number > (p->unit==R4_PERCENT?100:1)) {
            r.status=R4_RANGE; return r;
        }
        r.percent = p->unit == R4_PERCENT ? p->number : p->number*100.0;
    } else r.status=R4_UNSUPPORTED;
    return r;
}

/* Only a second, independently scoped source with coincident device
 * intervals can corroborate a reading. */
static inline bool r4_gpu_cross(const r4_gpu_point *a, const r4_gpu_point *b,
                                 uint64_t start_a, uint64_t start_b) {
    return a->source && b->source && a->source != b->source && a->device &&
        a->device == b->device && a->epoch && a->epoch == b->epoch &&
        a->stamped && b->stamped && a->stamp == b->stamp &&
        start_a == start_b && start_a < a->stamp &&
        a->status == R4_OK && b->status == R4_OK &&
        a->unit != R4_UNKNOWN && b->unit != R4_UNKNOWN;
}
