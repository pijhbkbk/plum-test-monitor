#include "watch_trace.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#define REQUIRE(expr) do { if (!(expr)) { fprintf(stderr, "trace:%d %s\n", __LINE__, #expr); exit(1); } } while (0)

static const int64_t sample = 8 * PTM_SECOND;
static unsigned tests;

static void trace_case(const char *name, ptm_channel role, int64_t pickup, int64_t completed,
                       int64_t read, int64_t decided, ptm_status expected) {
    ptm_service_trace trace = {0};
    uint64_t id = role == PTM_TABLE ? 7 : 6;
    ptm_gate gate = ptm_gate_new(role, id, 2, sample, 0, sample, 0);
    if (pickup)
        ptm_trace_begin(&trace, 2, id, sample, sample + pickup);
    if (completed)
        ptm_trace_end(&trace, sample + completed);
    ptm_reply r = {.generation = 2, .request = id, .queued_ns = sample, .created_ns = sample,
                   .first_ns = sample + read, .last_ns = read ? sample + read : 0,
                   .decoded_ns = sample + read, .identity_ns = sample + read,
                   .committed_ns = sample + decided, .valid = true, .complete = true};
    REQUIRE(ptm_gate_update(&gate, sample + decided, read ? &r : NULL, PTM_WAIT) == expected);
    ptm_service_times t = ptm_trace_get(&trace, &gate, &r);
    REQUIRE(t.begin_ns == (pickup && pickup <= decided ? sample + pickup : 0));
    REQUIRE(t.end_ns == (completed && completed <= decided ? sample + completed : 0));
    REQUIRE(t.reply_ns == (read ? sample + read : 0));
    /* A post-terminal completion cannot retroactively fill a blind interval. */
    ptm_trace_end(&trace, sample + decided + 1);
    REQUIRE(!ptm_trace_get(&trace, &gate, &r).end_ns);
    ++r.generation;
    REQUIRE(!ptm_trace_get(&trace, &gate, &r).reply_ns);
    ptm_trace_begin(&trace, 3, id + 3, sample + decided + 1, sample + decided + 2);
    t = ptm_trace_get(&trace, &gate, &r);
    REQUIRE(!t.reply_ns && !t.begin_ns && !t.end_ns);
    printf("%s role=%d verdict=%d decision_ns=%" PRId64 " request_deadline_ns=%" PRId64 "\n",
           name, role, expected, gate.terminal_ns, gate.deadline_ns);
    ++tests;
}

int main(void) {
    const int64_t ms = PTM_MS;
    for (int role = PTM_REQUEST; role <= PTM_TABLE; ++role) {
        int64_t d = (role == PTM_TABLE ? 230 : 240) * ms;
        trace_case("pickup-after-verdict", role, d+10, d+20, 0, d, PTM_EXPIRED);
        trace_case("slow-call", role, ms, d+5, 0, d, PTM_EXPIRED);
        trace_case("done-no-reply", role, ms, 2*ms, 0, d, PTM_EXPIRED);
        trace_case("controller-late", role, ms, 2*ms, d+1, d+1, PTM_EXPIRED);
        trace_case("late-reply", role, ms, d+1, d+2, d+3, PTM_EXPIRED);
        trace_case("edge-minus-one", role, ms, 2*ms, d-1, d-1, PTM_ACCEPT);
        trace_case("edge", role, ms, 2*ms, d, d, PTM_ACCEPT);
        trace_case("read-on-time-commit-late", role, ms, 2*ms, d, d+1, PTM_EXPIRED);
    }
    ptm_watch health = {.last_ns = sample-1, .generation = 1};
    ptm_gate core = ptm_gate_new(PTM_CORE, 6, 2, sample, 0, sample, 0);
    REQUIRE(core.deadline_ns == sample + 320 * ms);
    REQUIRE(ptm_gate_update(&core, sample + 240*ms, NULL, PTM_LOST) == PTM_LOST);
    REQUIRE(!ptm_watch_update(&health, &core, false) && health.held);
    ptm_gate aux = ptm_gate_new(PTM_TABLE, 7, 2, sample, 0, sample, 0);
    REQUIRE(ptm_gate_update(&aux, sample + 457185500, NULL, PTM_WAIT) == PTM_EXPIRED);
    REQUIRE(ptm_gate_impact(&aux) == PTM_TABLE_GAP);
    REQUIRE(!ptm_watch_update(&health, &aux, true) && health.last_ns == sample-1 && health.held);
    ptm_gate overlap = ptm_gate_new(PTM_REQUEST, 9, 3, sample, 0, sample,
                                    sample - PTM_HEALTH_LIMIT_NS + 12);
    REQUIRE(overlap.deadline_ns == sample+12);
    ptm_service_trace slot = {0};
    ptm_trace_begin(&slot, 3, 9, sample, sample+2);
    ptm_reply old = {.generation = 2, .request = 6, .queued_ns = sample-1, .last_ns = sample+4};
    REQUIRE(ptm_gate_update(&overlap, sample+12, &old, PTM_WAIT) == PTM_EXPIRED);
    ptm_service_times t = ptm_trace_get(&slot, &overlap, &old);
    REQUIRE(t.begin_ns == sample+2 && t.end_ns == 0 && t.reply_ns == 0);
    ptm_trace_begin(&slot, 3, 10, sample, sample+1);
    REQUIRE(!ptm_trace_get(&slot, &overlap, &old).begin_ns);
    ptm_trace_begin(&slot, 3, 9, sample+1, sample+1);
    REQUIRE(!ptm_trace_get(&slot, &overlap, &old).begin_ns);
    printf("timing cases=%u plus core-before-table, earliest-health, stale-generation, wrong-key\n",
           tests);
    return 0;
}
