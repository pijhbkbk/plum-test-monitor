#include "ptm_handoff.h"
#include "watch_endpoint.h"
#include "watch_journal.h"
#include "watch_permission.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <unistd.h>
#define TEST(n, expr)                                                                                  \
    do {                                                                                               \
        if (!(expr)) {                                                                                 \
            fprintf(stderr, "FAIL %s L%d %s\n", n, __LINE__, #expr);                                   \
            exit(1);                                                                                   \
        }                                                                                              \
    } while (0)
static void endpoints(void) {
    // Distinct logical epochs. A copy of a good record can never attest a different request.
    long long t = PTM_SECOND;
    ptm_segment s = {.draw_ns = t - 1000, .receipt_ns = t, .reap_ns = t + 1000, .evidence = true};
    ptm_observation a = {.begin_ns = t - 990,
                         .mono_ns = t - 950,
                         .front_ns = t - 975,
                         .arrived_ns = t - 945,
                         .foreground = 1,
                         .focused = 1,
                         .permission = 1,
                         .display = 1,
                         .key_window = -1,
                         .front_seq = 1,
                         .window_id = 6,
                         .onsite = 1,
                         .width = 640,
                         .height = 428,
                         .cg_begin_ns = t - 970,
                         .cg_end_ns = t - 956,
                         .surface = 1};
    ptm_segment_sample(&s, &a);
    TEST("E01", !strcmp(ptm_segment_class(&s, true), "full"));
    ptm_observation loss = a;
    loss.front_seq = 2;
    loss.window_id = 0;
    loss.onsite = 0;
    loss.surface = 0;
    loss.prior_id = 6;
    loss.arrived_ns = t + 600;
    for (int delta = -1; delta <= 1; delta++) {
        ptm_segment c = s;
        loss.begin_ns = loss.mono_ns = loss.front_ns = loss.cg_begin_ns = loss.cg_end_ns = t + delta;
        ptm_segment_sample(&c, &loss);
        TEST("E02/E03/E05",
             !strcmp(ptm_segment_class(&c, false), delta < 0 ? "measurement-loss" : "unproven"));
    }
    loss.begin_ns = t - 1;
    loss.mono_ns = loss.cg_end_ns = t + 1;
    loss.cg_begin_ns = t;
    ptm_segment c = s;
    ptm_segment_sample(&c, &loss);
    TEST("E03", !strcmp(ptm_segment_class(&c, false), "unproven"));
    ptm_segment prior = s;
    a.front_seq = 2;
    a.front_ns = a.begin_ns = a.cg_begin_ns = t + 1;
    a.mono_ns = a.cg_end_ns = t + 2;
    a.arrived_ns = t + 5;
    ptm_segment_sample(&s, &a);
    loss.front_seq = 3;
    loss.begin_ns = loss.front_ns = loss.cg_begin_ns = t + 10;
    loss.cg_end_ns = loss.mono_ns = t + 11;
    // A positive poll can finish after the endpoint but have sampled the old side.
    for (int delta = -1; delta <= 0; delta++) {
        ptm_segment q = prior;
        ptm_observation crossing = a;
        crossing.begin_ns = crossing.front_ns = crossing.cg_begin_ns = t + delta;
        ptm_segment_sample(&q, &crossing);
        ptm_segment_sample(&q, &loss);
        TEST("E02/E03 lower bound", !strcmp(ptm_segment_class(&q, false), "unproven"));
    }
    c = s;
    ptm_segment_sample(&c, &loss);
    TEST("E04", !strcmp(ptm_segment_class(&c, false), "post-measurement-close"));
    TEST("E04", !strcmp(ptm_segment_class(&c, true), "unproven"));
    c.abnormal = true;
    TEST("E07", !strcmp(ptm_segment_class(&c, false), "unproven"));
    c.evidence = false;
    TEST("E06/E07/E11", !strcmp(ptm_segment_class(&c, false), "unproven"));
    for (int i = 0; i < 14; i++) {
        ptm_observation b = loss;
        switch (i) {
        case 0:
            b.prior_id++;
            break;
        case 1:
            b.surface = -1;
            break;
        case 2:
            b.surface = 2;
            break;
        case 3:
            b.foreground = -1;
            break;
        case 4:
            b.permission = 0;
            break;
        case 5:
            b.display = 0;
            break;
        case 6:
            b.front_seq = 1;
            break;
        case 7:
            b.arrived_ns = b.mono_ns - 1;
            break;
        case 8:
            b.level_zero = 1;
            break;
        case 9:
            b.foreground = -2;
            break;
        case 10:
            b.key_window = 0;
            break;
        case 11:
            b.cg_end_ns = 0;
            break;
        case 12:
            b.focused = 0;
            break;
        default:
            b.mono_ns = t + 3 * PTM_SECOND;
        }
        c = s;
        ptm_segment_sample(&c, &b);
        TEST("E08/W03", !strcmp(ptm_segment_class(&c, false), "unproven"));
    }
    c = s;
    c.receipt_ns = t + 200;
    loss.foreground = 0;
    loss.focused = 0;
    ptm_segment_sample(&c, &loss);
    a.front_seq = 4;
    a.front_ns = a.begin_ns = a.cg_begin_ns = t + 30;
    a.mono_ns = a.cg_end_ns = t + 40;
    a.arrived_ns = t + 700;
    ptm_segment_sample(&c, &a);
    TEST("W07", !strcmp(ptm_segment_class(&c, false), "measurement-loss"));
    TEST("W02", !ptm_panel_may_key(true, false, false, false) &&
                    ptm_panel_may_key(false, false, false, false));
    TEST("W01", ptm_handoff_now(t * 8, t * 8, t * 8 - 300 * PTM_MS, t * 7, true));
    TEST("W01", !ptm_handoff_now(t * 8, t * 7, t * 5, t * 7, true) &&
                    !ptm_handoff_now(t * 8, t * 8, t * 8, t * 7, false));
    puts("W01 W02 W03 W07 E01 E02 E03 E04 E05 E06 E07 E08 E11 PASS independent full, bracket, no "
         "fallback");
}
static ptm_permission_slot bank;
static atomic_int done;
static void *publish(void *unused) {
    (void)unused;
    for (unsigned long long i = 1; i <= 200000; i++) {
        TEST("T08", ptm_access_start(&bank, i, i * 2, i * 2));
        TEST("T08", ptm_access_finish(&bank, i, i * 2 + 1, (int)(i & 1), 1));
    }
    atomic_store(&done, 1);
    return NULL;
}
static void permission(void) {
    ptm_permission_slot slot = {0};
    ptm_permission_view v;
    long long t = PTM_SECOND;
    TEST("T06", ptm_access_read(&slot, t, &v) == PTM_ACCESS_EMPTY);
    for (int delta = -1; delta <= 1; delta++) {
        unsigned n = (unsigned)(delta + 2);
        t += PTM_SECOND;
        long long end = t + 240 * PTM_MS + delta;
        TEST("T06",
             ptm_access_start(&slot, n, t, t) && ptm_access_finish(&slot, n, end, 1, delta <= 0));
        TEST("T06", ptm_access_read(&slot, end, &v) == (delta <= 0 ? PTM_ACCESS_OK : PTM_ACCESS_LATE));
        TEST("T06", v.access == 1 && v.fresh == (delta <= 0));
    }
    t += PTM_SECOND;
    TEST("T07", ptm_access_start(&slot, 4, t, t) && ptm_access_finish(&slot, 4, t + 1, 1, 1));
    TEST("T07", ptm_access_read(&slot, t + 1 + PTM_HEALTH_LIMIT_NS, &v) == PTM_ACCESS_OK);
    TEST("T07", ptm_access_read(&slot, t + 2 + PTM_HEALTH_LIMIT_NS, &v) == PTM_ACCESS_STALE);
    TEST("T07", ptm_access_start(&slot, 5, t + PTM_SECOND, t + PTM_SECOND));
    TEST("T07", ptm_access_read(&slot, t + PTM_SECOND + 240 * PTM_MS, &v) == PTM_ACCESS_OVERDUE);
    TEST("T07", ptm_access_finish(&slot, 5, t + PTM_SECOND + 1, 0, 1));
    TEST("T07", !ptm_access_finish(&slot, 4, t + PTM_SECOND + 2, 1, 1));
    TEST("T07", ptm_access_read(&slot, t + PTM_SECOND + 3, &v) == PTM_ACCESS_DENIED);
    pthread_t writer;
    TEST("T08", !pthread_create(&writer, NULL, publish, NULL));
    unsigned reads = 0;
    do {
        ptm_access_reason why = ptm_access_read(&bank, PTM_SECOND, &v);
        if (why == PTM_ACCESS_UNSTABLE || !v.completed)
            continue;
        TEST("T08", v.stamp_ns == (long long)v.completed * 2 + 1 &&
                        v.access == (int)(v.completed & 1) &&
                        v.start_ns == (long long)v.requested * 2 &&
                        (v.requested == v.completed || v.requested == v.completed + 1));
        reads++;
    } while (!atomic_load(&done));
    TEST("T08", !pthread_join(writer, NULL) && reads > 0);
    printf("T06 T07 T08 PASS 200000 publications %u coherent reads\n", reads);
}
static void gates(void) {
    const int channels[] = {PTM_HANDSHAKE, PTM_REQUEST, PTM_TABLE, PTM_CORE, PTM_HEALTH};
    const int limits[] = {240, 240, 230, 320, 5500};
    long long t = 9 * PTM_SECOND;
    for (int k = 0; k < 5; k++)
        for (int d = -1; d <= 1; d++) {
            ptm_gate g = ptm_gate_new(channels[k], 2, 1, t, 0, t * (k == 3), t * (k == 4));
            long long u = t + limits[k] * PTM_MS + d;
            ptm_reply r = {2, 1, t, t, t, u, u, u, u, true, true};
            TEST("T01-T04", g.deadline_ns == u - d && ptm_gate_update(&g, u, &r, PTM_WAIT) ==
                                                          (d > 0 ? PTM_EXPIRED : PTM_ACCEPT));
            TEST("T01-T04",
                 ptm_gate_update(&g, u + 100, &r, PTM_WAIT) == (d > 0 ? PTM_EXPIRED : PTM_ACCEPT));
        }
    ptm_gate g = ptm_gate_new(PTM_REQUEST, 7, 3, t, 0, t - 201 * PTM_MS, t - 5450 * PTM_MS);
    TEST("T05", g.deadline_ns == t + 50 * PTM_MS);
    TEST("T05", ptm_gate_update(&g, g.deadline_ns, NULL, PTM_WAIT) == PTM_EXPIRED);
    puts("T01 T02 T03 T04 T05 PASS 15 boundary instants and earliest absolute cap");
}
int main(void) {
    permission();
    gates();
    endpoints();
    return 0;
}
