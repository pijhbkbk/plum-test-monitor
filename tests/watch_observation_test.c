/* All instants and input rows are synthetic. This test calls no GUI, worker,
 * application, or system-permission API. */
#include "watch_endpoint.h"
#include "watch_permission.h"
#include "watch.h"
#include "window_io.h"
#ifdef NDEBUG
#error "Observation tests must retain assertions"
#endif
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static const long long start = 10 * PTM_SECOND;

static ptm_observation sample(unsigned n) {
    long long due = start + (n - 1) * PTM_WINDOW_PERIOD_NS;
    ptm_observation r = {
        .owner = {.run = "11111111-1111-1111-1111-111111111111", .attempt = 1, .fixture = 1,
                  .pid = 72, .birth_us = 91, .launch_ns = start - PTM_SECOND,
                  .front_schema = 2, .observation_schema = 1},
        .front_schema = 2, .observation_schema = 1, .front_seq = n,
        .due_ns = due, .begin_ns = due + 1, .front_ns = due + 2,
        .cg_begin_ns = due + 3, .cg_end_ns = due + 4, .mono_ns = due + 5, .arrived_ns = due + 6,
        .front_raw = 1, .foreground = 1, .focused = 1, .key_window = -1, .permission = 1,
        .permission_generation = 7, .permit_start_ns = start - 10,
        .permit_return_ns = start - 8, .permit_publish_ns = start - 7,
        .display = 1, .surface = 1, .onsite = 1, .level_zero = 1, .window_id = 99,
        .prior_id = n == 1 ? 0 : 99, .x = -640, .y = -77, .width = 640, .height = 420,
        .clock_device = 1, .clock_inode = 1};
    assert(ptm_observation_valid(&r));
    return r;
}

static void publication(void) {
    long long missed = -1;
    assert(ptm_next_sample(start, start + 30 * PTM_MS, &missed) == start + PTM_HEALTH_PERIOD_NS);
    assert(missed == 0);
    assert(ptm_next_sample(start, start + 2 * PTM_HEALTH_PERIOD_NS + 1, &missed) ==
           start + 3 * PTM_HEALTH_PERIOD_NS && missed == 2);
    assert(!ptm_next_sample(start, INT64_MAX, &missed));
    for (long long delta = -1; delta <= 1; ++delta) {
        ptm_permission_slot slot = {0};
        ptm_permission_view view;
        long long published = start + 240 * PTM_MS + delta;
        assert(ptm_access_start(&slot, 1, start - 4, start));
        assert(ptm_access_stage(&slot, 1, start + 1, 1, 1));
        assert(ptm_access_read(&slot, published, &view) == PTM_ACCESS_UNSTABLE);
        assert(ptm_access_commit(&slot, 1, published));
        assert(ptm_access_observe(&slot, published, &view) ==
               (delta > 0 ? PTM_ACCESS_LATE : PTM_ACCESS_OK));
        assert(view.access == 1 && view.stamp_ns == start + 1 && view.published_ns == published);
        assert(view.source_start_ns == start && !ptm_access_expire(&slot, 1, published));
    }
    ptm_permission_slot slot = {0};
    ptm_permission_view prior, current;
    assert(ptm_access_start(&slot, 1, start, start));
    assert(ptm_access_stage(&slot, 1, start + 1, 1, 1));
    assert(!ptm_access_expire(&slot, 1, start + 240 * PTM_MS - 1));
    assert(ptm_access_expire(&slot, 1, start + 240 * PTM_MS));
    assert(ptm_access_commit(&slot, 1, start + 240 * PTM_MS));
    assert(ptm_access_read(&slot, start + 240 * PTM_MS, &current) == PTM_ACCESS_LATE);
    assert(current.access == 1 && current.fresh == 0);
    assert(!ptm_access_commit(&slot, 1, start + 240 * PTM_MS));
    assert(ptm_access_start(&slot, 2, start, start + PTM_SECOND));
    assert(ptm_access_finish(&slot, 2, start + PTM_SECOND, 1, 1));
    assert(ptm_access_read(&slot, start + PTM_SECOND, &prior) == PTM_ACCESS_OK);
    assert(ptm_access_start(&slot, 3, start, start + PTM_SECOND));
    assert(ptm_access_same(&slot, start + PTM_SECOND, &prior));
    assert(ptm_access_finish(&slot, 3, start + PTM_SECOND, 1, 1));
    assert(!ptm_access_same(&slot, start + PTM_SECOND, &prior));
    assert(!ptm_access_expire(&slot, 2, start + 2 * PTM_SECOND));
    assert(ptm_access_start(&slot, 4, start, start + 2 * PTM_SECOND));
    assert(ptm_access_observe(&slot, start + 2 * PTM_SECOND + 240 * PTM_MS, &current) ==
           PTM_ACCESS_OVERDUE);
    assert(ptm_access_finish(&slot, 4, start + 2 * PTM_SECOND + 242 * PTM_MS, 1, 0));
    assert(!ptm_access_same(&slot, start + 3 * PTM_SECOND, &prior));
    puts("permission native return, publication, expiry, equal-valued replacement and replay PASS");
}

static void foreground(void) {
    ptm_front_slot slot = {0};
    assert(ptm_front_begin(&slot, 1, 72, 91, start));
    assert(ptm_front_reply(&slot, slot.sequence, 72, start + 1));
    long long late = start + 240 * PTM_MS + 1;
    assert(ptm_front_raw(&slot, 1, 72, 92, late) == PTM_FRONT_UNKNOWN);
    assert(ptm_front_raw(&slot, 1, 72, 91, late) == PTM_FRONT_TARGET);
    assert(ptm_front_take(&slot, 1, 72, 91, late) == PTM_FRONT_LATE);
    assert(ptm_front_raw(&slot, 1, 72, 91, late) == PTM_FRONT_UNKNOWN);
    assert(ptm_window_phase(start, start + 49 * PTM_MS) == 0);
    assert(ptm_window_phase(start, start + 50 * PTM_MS) == start + 50 * PTM_MS);
    assert(ptm_window_phase(start, start + 186 * PTM_MS) == start + 150 * PTM_MS);
    char buf[1280];
    ptm_observation r = sample(1);
    r.mono_ns = r.begin_ns + 240 * PTM_MS;
    r.arrived_ns = r.mono_ns;
    assert(ptm_window_line(&r, buf, sizeof buf) > 0);
    ++r.mono_ns;
    ++r.arrived_ns;
    assert(ptm_window_line(&r, buf, sizeof buf) < 0);
    r.foreground = PTM_FRONT_LATE;
    r.focused = 0;
    assert(ptm_window_line(&r, buf, sizeof buf) > 0 &&
           strstr(buf, "\"foreground\":-2,") && strstr(buf, "\"front_raw\":1,"));
    r.front_ns = 0;
    assert(ptm_window_line(&r, buf, sizeof buf) < 0);
    puts("raw foreground, timeout, phase skipping and exact 240 ms PASS");
}

static void endpoint(void) {
    ptm_segment s = {.observation_schema = 1, .draw_ns = start,
                     .endpoint_lower_ns = start + 75 * PTM_MS,
                     .receipt_ns = start + 85 * PTM_MS, .reap_ns = start + 200 * PTM_MS,
                     .scene_focused = 1, .scene_drawable = 1, .evidence = true};
    for (unsigned n = 1; n <= 3; n++) {
        ptm_observation r = sample(n);
        ptm_segment_sample(&s, &r);
    }
    ptm_observation gone = sample(4);
    gone.surface = gone.window_id = gone.onsite = gone.level_zero = 0;
    ptm_segment complete = s;
    ptm_segment_sample(&complete, &gone);
    assert(!strcmp(ptm_segment_class(&complete, false), "post-measurement-close"));
    assert(!strcmp(ptm_segment_class(&complete, true), "unproven"));
    for (int fault = 0; fault < 15; fault++) {
        ptm_segment c = s;
        ptm_observation row = gone;
        switch (fault) {
            case 0: row.surface = 2; break;
            case 1: row.surface = -1; break;
            case 2: row.owner.birth_us++; break;
            case 3: row.prior_id++; break;
            case 4: row.level_zero = 1; break;
            case 5: row.cg_begin_ns = row.cg_end_ns = 0; break;
            case 6: row.front_raw = 0; break;
            case 7: row.permission = 0; break;
            case 8: row.permission_generation--; break;
            case 9: row.permit_return_ns++; break;
            case 10: c.scene_drawable = 0; break;
            case 11: c.endpoint_lower_ns = 0; break;
            case 12: c.receipt_ns = row.begin_ns; break;
            case 13: c.abnormal = true; break;
            case 14: row.due_ns--; break;
        }
        ptm_segment_sample(&c, &row);
        assert(!strcmp(ptm_segment_class(&c, false), "unproven"));
    }
    puts("post-receipt disappearance, original number and 15 conflicting endpoints PASS");
}

static void roundtrip(const char *dir) {
    char path[4096], why[128];
    assert(!mkdir(dir, 0700));
    snprintf(path, sizeof path, "%s/watch", dir);
    assert(!mkdir(path, 0700));
    snprintf(path, sizeof path, "%s/watch/windows", dir);
    assert(!mkdir(path, 0700));
    ptm_observation r = sample(1);
    assert(!ptm_write_window(dir, &r));
    r = sample(2);
    assert(!ptm_write_window(dir, &r));
    ptm_instance owner = r.owner;
    owner.end_ns = start + 65 * PTM_MS;
    assert(!ptm_verify_windows(dir, &owner, start, NULL, why, sizeof why));
    owner.observation_schema = 0;
    assert(ptm_verify_windows(dir, &owner, start, NULL, why, sizeof why));
    size_t n = 0;
    char *rows = ptm_public_windows(dir, 1, 1, 1, &n);
    assert(rows && n && !strstr(rows, "clock_ino") && !strstr(rows, "clock_dev"));
    snprintf(path, sizeof path, "%s/projected.jsonl", dir);
    FILE *file = fopen(path, "wx");
    assert(file && fwrite(rows, 1, n, file) == n && !fclose(file));
    free(rows);
    sqlite3 *db = NULL;
    assert(!sqlite3_open(":memory:", &db));
    assert(ptm_observation_schema(db) == 0);
    assert(!sqlite3_exec(db, "create table run_facts(key,value)", NULL, NULL, NULL));
    assert(ptm_observation_schema(db) == 0);
    assert(!sqlite3_exec(db, "insert into run_facts values('observation_schema','1')", NULL, NULL, NULL));
    assert(ptm_observation_schema(db) == 1);
    assert(!sqlite3_exec(db, "insert into run_facts values('observation_schema','1')", NULL, NULL, NULL));
    assert(ptm_observation_schema(db) < 0 && !sqlite3_close(db));
    puts("version-selected C round trip and redacted projection PASS");
}

int main(int argc, char **argv) {
    assert(argc == 2);
    publication();
    foreground();
    endpoint();
    roundtrip(argv[1]);
    return 0;
}
