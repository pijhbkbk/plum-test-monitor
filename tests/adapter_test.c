#include "adapter.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <uuid/uuid.h>

static int assertions;

static void fail(const char *check, int line)
{
    fprintf(stderr, "adapter:%d FAILED %s\n", line, check);
    exit(EXIT_FAILURE);
}

#define REQUIRE(cond) do { if (!(cond)) fail(#cond, __LINE__); } while (0)
#define CHECK(id, label, cond) do { REQUIRE(cond); assertions++; \
    printf("PTM-%d OK %s\n", id, label); } while (0)

static ptm_reply response(ptm_gate g, int64_t done)
{
    return (ptm_reply){g.request, g.generation, g.queued_ns, g.queued_ns,
                       done - 4, done - 3, done - 2, done - 1, done, true, true};
}

static void boundaries(void)
{
    static const char *names[] = {"handshake", "request", "resident_table", "R10_table", "core", "health"};
    const int64_t ms[] = {240, 240, 230, 230, 320, 5500};
    for (int c = PTM_HANDSHAKE; c <= PTM_HEALTH; ++c) {
        const int64_t t = PTM_SECOND, created = t + 10 * PTM_MS;
        int64_t end = (c == PTM_R10_TABLE ? created : t) + ms[c] * PTM_MS;
        for (int d = -1; d < 3; ++d) {
            int64_t when = end + (d == 2 ? 0 : d);
            ptm_gate g = ptm_gate_new((ptm_channel)c, 8, 3, t, created,
                                       c == PTM_CORE ? t : 0, c == PTM_HEALTH ? t : 0);
            REQUIRE(g.deadline_ns == end);
            ptm_reply r = response(g, when);
            r.created_ns = created;
            r.complete = d != 2;
            ptm_status expected = d <= 0 ? PTM_ACCEPT : PTM_EXPIRED;
            REQUIRE(ptm_gate_update(&g, when, &r, PTM_WAIT) == expected);
            REQUIRE(g.terminal_ns == when);
            r.complete = true;
            REQUIRE(ptm_gate_update(&g, when + 1, &r, PTM_WAIT) == expected);
            REQUIRE(g.terminal_ns == when);
            assertions++;
            printf("PTM-25 OK %s queued_ns=%" PRId64 " created_ns=%" PRId64
                   " deadline_ns=%" PRId64 " observed_ns=%" PRId64 " complete=%d status=%s\n",
                   names[c], t, created, end, when, d != 2, g.status == PTM_ACCEPT ? "accepted" : "expired");
        }
    }
    int64_t t = 10 * PTM_SECOND;
    ptm_gate g = ptm_gate_new(PTM_REQUEST, 2, 1, t, 0, t - 200 * PTM_MS, t - 5400 * PTM_MS);
    CHECK(25, "absolute earliest 100ms", g.deadline_ns == t + 100 * PTM_MS);
    g = ptm_gate_new(PTM_REQUEST, 2, 1, t, 0, t - 200 * PTM_MS, 0);
    CHECK(25, "sample cap 120ms", g.deadline_ns == t + 120 * PTM_MS);
    g = ptm_gate_new(PTM_REQUEST, 2, 1, INT64_MAX - 1, 0, 0, 0);
    CHECK(25, "overflow cannot extend deadline", g.status == PTM_LOST);
}

static int64_t now_ns(void)
{
    struct timespec t;
    REQUIRE(!clock_gettime(CLOCK_MONOTONIC, &t));
    return t.tv_sec * PTM_SECOND + t.tv_nsec;
}

static void handshake(void)
{
    int64_t t = PTM_SECOND, end = t + 240 * PTM_MS;
    ptm_gate g = ptm_gate_new(PTM_HANDSHAKE, 7, 3, t, 0, 0, 0);
    ptm_reply r = response(g, end + 1);
    r.last_ns = end;
    r.decoded_ns = r.identity_ns = end + 1;
    CHECK(26, "last byte T, decode T+1", ptm_gate_update(&g, end + 1, &r, PTM_WAIT) == PTM_EXPIRED);
    CHECK(26, "late decode remains terminal", ptm_gate_update(&g, end + 2, &r, PTM_WAIT) == PTM_EXPIRED);
    g = ptm_gate_new(PTM_HANDSHAKE, 7, 4, t, 0, 0, 0);
    CHECK(26, "creation pending at T", ptm_gate_update(&g, end, NULL, PTM_WAIT) == PTM_EXPIRED);
    r = response(g, end + 10);
    r.created_ns = end + 1;
    CHECK(26, "late creation cannot reopen", ptm_gate_update(&g, end + 10, &r, PTM_WAIT) == PTM_EXPIRED);
    CHECK(26, "late creation cleanup exactly once",
          ptm_gate_cleanup(&g, &r, end + 50) && !ptm_gate_cleanup(&g, &r, end + 70) &&
          g.cleanup_ns == end + 50 && g.terminal_ns == end);
    printf("PTM-26 terminal_ns=%" PRId64 " creation_ns=%" PRId64 " cleanup_ns=%" PRId64 "\n",
           g.terminal_ns, r.created_ns, g.cleanup_ns);
    g = ptm_gate_new(PTM_REQUEST, 8, 4, t, 0, 0, 0);
    r = response(g, end - 1);
    --r.request;
    CHECK(26, "old request cannot commit", ptm_gate_update(&g, end - 1, &r, PTM_WAIT) == PTM_WAIT);
    r = response(g, end - 5);
    --r.generation;
    CHECK(26, "wrong generation", ptm_gate_update(&g, end - 1, &r, PTM_WAIT) == PTM_WAIT);
    ++r.generation;
    r.complete = false;
    CHECK(26, "half reply", ptm_gate_update(&g, end - 1, &r, PTM_WAIT) == PTM_WAIT);
    CHECK(26, "cancellation wins at T", ptm_gate_update(&g, end, NULL, PTM_CANCELLED) == PTM_CANCELLED);
    r.complete = true;
    CHECK(26, "late evidence at T cannot revive", ptm_gate_update(&g, end, &r, PTM_WAIT) == PTM_CANCELLED);
    g = ptm_gate_new(PTM_REQUEST, 9, 4, t, 0, 0, 0);
    CHECK(26, "reader loss", ptm_gate_update(&g, end - 1, NULL, PTM_LOST) == PTM_LOST);
    g = ptm_gate_new(PTM_HANDSHAKE, 10, 4, t, 0, 0, 0);
    CHECK(26, "host loss", ptm_gate_update(&g, end - 1, NULL, PTM_LOST) == PTM_LOST);
    t = now_ns();
    g = ptm_gate_new(PTM_HANDSHAKE, 11, 1, t, 0, 0, 0);
    struct timespec delay = {.tv_nsec = 245000000};
    while (nanosleep(&delay, &delay) < 0) REQUIRE(errno == EINTR);
    int64_t observed = now_ns();
    r = response(g, observed);
    CHECK(26, "monotonic real-time smoke", ptm_gate_update(&g, observed, &r, PTM_WAIT) == PTM_EXPIRED);
    printf("PTM-26 live elapsed_ns=%" PRId64 " budget_ns=240000000\n", observed - t);
}

static void protection(void)
{
    int64_t t = 10 * PTM_SECOND;
    ptm_watch w = {.last_ns = t - PTM_HEALTH_PERIOD_NS};
    ptm_gate g = ptm_gate_new(PTM_TABLE, 2, 2, t, 0, t, w.last_ns);
    ptm_reply r = response(g, t + 231 * PTM_MS);
    REQUIRE(ptm_gate_update(&g, r.committed_ns, &r, PTM_WAIT) == PTM_EXPIRED);
    CHECK(27, "optional missing, no target action", ptm_gate_impact(&g) == PTM_TABLE_GAP &&
          !ptm_watch_update(&w, &g, true) && !w.held && w.last_ns == t - PTM_HEALTH_PERIOD_NS);
    g = ptm_gate_new(PTM_R10_TABLE, 2, 2, t, t + 10 * PTM_MS, t, w.last_ns);
    r = response(g, t + 231 * PTM_MS);
    r.created_ns = t + 10 * PTM_MS;
    CHECK(27, "legacy creation origin", ptm_gate_update(&g, r.committed_ns, &r, PTM_WAIT) == PTM_ACCEPT);
    g = ptm_gate_new(PTM_R10_TABLE, 2, 2, t, t + 10 * PTM_MS, t, w.last_ns);
    r.created_ns = t + 20 * PTM_MS;
    CHECK(27, "creation origin cannot move", ptm_gate_update(&g, g.deadline_ns, &r, PTM_WAIT) == PTM_EXPIRED);
    g = ptm_gate_new(PTM_R10_TABLE, 3, 2, t, t + 10 * PTM_MS, t, w.last_ns);
    CHECK(27, "legacy late table separate stop semantics",
          ptm_gate_update(&g, g.deadline_ns, NULL, PTM_WAIT) == PTM_EXPIRED &&
          ptm_gate_impact(&g) == PTM_R10_STOP);
    g = ptm_gate_new(PTM_CORE, 4, 2, t, 0, t, w.last_ns);
    r = response(g, t + 240 * PTM_MS);
    CHECK(27, "independent core commit",
          ptm_gate_update(&g, r.committed_ns, &r, PTM_WAIT) == PTM_ACCEPT &&
          ptm_watch_update(&w, &g, true) && !w.held && w.last_ns == r.committed_ns);
    CHECK(27, "duplicate commit rejected", !ptm_watch_update(&w, &g, true));
    int64_t last = w.last_ns;
    t = last + PTM_HEALTH_PERIOD_NS;
    g = ptm_gate_new(PTM_CORE, 5, 3, t, 0, t, last);
    CHECK(28, "missed core holds affected work",
          ptm_gate_update(&g, g.deadline_ns, NULL, PTM_WAIT) == PTM_EXPIRED &&
          ptm_gate_impact(&g) == PTM_PROTECTION_GAP && !ptm_watch_update(&w, &g, true) && w.held);
    t += PTM_SECOND;
    g = ptm_gate_new(PTM_CORE, 6, 4, t, 0, t, 0);
    r = response(g, t + PTM_MS);
    CHECK(28, "timely core alone cannot hide missing protection",
          ptm_gate_update(&g, r.committed_ns, &r, PTM_WAIT) == PTM_ACCEPT &&
          !ptm_watch_update(&w, &g, false) && w.held && w.last_ns == last);
    CHECK(28, "stale generation cannot recover", !ptm_watch_update(&w, &g, true) && w.held);
    t += PTM_SECOND;
    g = ptm_gate_new(PTM_CORE, 7, 5, t, 0, t, 0);
    r = response(g, t + PTM_MS);
    CHECK(28, "fresh qualified sample resumes",
          ptm_gate_update(&g, r.committed_ns, &r, PTM_WAIT) == PTM_ACCEPT &&
          ptm_watch_update(&w, &g, true) && !w.held &&
          w.blind_from_ns == last && w.blind_until_ns == t + PTM_MS);
    printf("PTM-28 simulated blind_ns=[%" PRId64 ",%" PRId64 "]\n", w.blind_from_ns, w.blind_until_ns);
    t = w.last_ns + PTM_HEALTH_LIMIT_NS;
    g = ptm_gate_new(PTM_CORE, 8, 6, t, 0, t, 0);
    r = response(g, t + 5);
    CHECK(28, "late heartbeat beyond 5.5s", ptm_gate_update(&g, r.committed_ns, &r, PTM_WAIT) == PTM_ACCEPT &&
          !ptm_watch_update(&w, &g, true) && w.held);
    w = (ptm_watch){.last_ns = t, .generation = 8};
    g = ptm_gate_new(PTM_HEALTH, 9, 9, t + PTM_HEALTH_PERIOD_NS, 0, 0, t);
    CHECK(28, "watchdog expires independently of late callback",
          ptm_gate_update(&g, g.deadline_ns, NULL, PTM_WAIT) == PTM_EXPIRED &&
          !ptm_watch_update(&w, &g, true) && w.held && w.blind_from_ns == t);
    ptm_gate late = ptm_gate_new(PTM_CORE, 10, 10, g.deadline_ns - 1, 0, g.deadline_ns - 1, 0);
    r = response(late, g.deadline_ns + 10);
    CHECK(28, "queued before hold cannot release protection",
          ptm_gate_update(&late, r.committed_ns, &r, PTM_WAIT) == PTM_ACCEPT &&
          !ptm_watch_update(&w, &late, true) && w.held);
    ptm_gate fresh = ptm_gate_new(PTM_CORE, 11, 11, g.deadline_ns + 20, 0, g.deadline_ns + 20, 0);
    r = response(fresh, g.deadline_ns + 30);
    CHECK(28, "old watchdog cannot reclose a fresh interval",
          ptm_gate_update(&fresh, r.committed_ns, &r, PTM_WAIT) == PTM_ACCEPT &&
          ptm_watch_update(&w, &fresh, true) && !ptm_watch_update(&w, &g, true) && !w.held);
}

static void focus(void)
{
    int64_t t = PTM_SECOND, d = t + 20 * PTM_SECOND, p = d + 8 * PTM_SECOND;
    ptm_window w = {.launch_ns = t};
    CHECK(31, "unfocused startup blocks progress",
          ptm_window_update(&w, t + 10, false, true, true) == PTM_WAIT && !w.draw_ns && !w.proof_ns);
    CHECK(31, "focused draw at original T",
          ptm_window_update(&w, d, true, true, false) == PTM_WAIT && w.draw_ns == d);
    CHECK(31, "complete window proof at T", ptm_window_update(&w, p, true, false, true) == PTM_ACCEPT);
    CHECK(31, "lost focus after proof", ptm_window_update(&w, p + 1, false, false, false) == PTM_EXPIRED &&
          w.lost_ns == p + 1 && ptm_window_update(&w, p + 2, true, true, true) == PTM_EXPIRED);
    w = (ptm_window){.launch_ns = t};
    CHECK(31, "persistent loss expires at original T",
          ptm_window_update(&w, d, false, true, false) == PTM_EXPIRED &&
          ptm_window_update(&w, d + 1, true, true, true) == PTM_EXPIRED && !w.draw_ns);
    w = (ptm_window){.launch_ns = t};
    CHECK(31, "proof T+1 expires",
          ptm_window_update(&w, d - 1, true, true, false) == PTM_WAIT &&
          ptm_window_update(&w, p, true, false, true) == PTM_EXPIRED);
    w = (ptm_window){.launch_ns = t};
    CHECK(31, "lost focus before proof",
          ptm_window_update(&w, d, true, true, false) == PTM_WAIT &&
          ptm_window_update(&w, d + 1, false, false, false) == PTM_EXPIRED);
}

static char *load(const char *file)
{
    FILE *f = fopen(file, "rb");
    REQUIRE(f && !fseek(f, 0, SEEK_END));
    long size = ftell(f);
    REQUIRE(size > 0 && size <= 1024 * 1024 && !fseek(f, 0, SEEK_SET));
    char *text = malloc((size_t)size + 1);
    REQUIRE(text && fread(text, 1, (size_t)size, f) == (size_t)size && !fclose(f));
    text[size] = 0;
    return text;
}

static void write_text(const char *path, const char *data)
{
    FILE *f = fopen(path, "wx");
    REQUIRE(f && fputs(data, f) >= 0 && !fclose(f));
}

static void path_for(char path[PATH_MAX], const char *root, const char *name)
{
    REQUIRE(snprintf(path, PATH_MAX, "%s/%s", root, name) < PATH_MAX);
}

static void corrupt(int id, const char *plan, const char *step, const char *dir,
                    const char *file, const char *from, const char *to)
{
    char path[PATH_MAX], original[PATH_MAX];
    path_for(path, dir, file);
    REQUIRE(snprintf(original, sizeof(original), "%s.pristine", path) < PATH_MAX);
    char *s = load(path);
    char *pos = strstr(s, from);
    REQUIRE(pos && strlen(from) == strlen(to));
    memcpy(pos, to, strlen(to));
    REQUIRE(!rename(path, original));
    write_text(path, s);
    free(s);
    REQUIRE(ptm_adapter_verify(plan, step, dir) != 0);
    REQUIRE(!unlink(path) && !rename(original, path));
    REQUIRE(!ptm_adapter_verify(plan, step, dir));
    ++assertions;
    printf("PTM-%d OK rejected variant, pristine rechecked %s/%s %s -> %s\n",
           id, step, file, from, to);
}

static void files(const char *plans, const char *root)
{
    char path[PATH_MAX], plan[PATH_MAX], attempts[PATH_MAX], dir[PATH_MAX];
    path_for(path, plans, "unbound.json");
    char *json = load(path);
    CHECK(32, "unbound template rejected", ptm_adapter_plan(json) != 0);
    free(json);
    path_for(path, plans, "nine.json");
    json = load(path);
    CHECK(33, "nine replay order frozen", ptm_adapter_plan(json) == 0);
    char *wrong = strstr(json, "smoke-pace-C2");
    REQUIRE(wrong);
    wrong[11] = 'A';
    CHECK(33, "wrong nine order rejected", ptm_adapter_plan(json) != 0);
    free(json);
    path_for(path, plans, "recover.json");
    json = load(path);
    CHECK(35, "second-arm crash definition", ptm_adapter_plan(json) == 0);
    wrong = strstr(json, "X.");
    REQUIRE(wrong);
    memcpy(wrong, "ok", 2);
    CHECK(35, "missing crash injection rejected", ptm_adapter_plan(json) != 0);
    free(json);
    path_for(path, plans, "full.json");
    json = load(path);
    CHECK(34, "34 stages exact ordered definitions", ptm_adapter_plan(json) == 0);
    wrong = strstr(json, "20261226");
    REQUIRE(wrong);
    wrong[7] = '7';
    CHECK(34, "seed drift rejected", ptm_adapter_plan(json) != 0);
    wrong[7] = '6';
    wrong = strstr(json, "pace-3-C");
    REQUIRE(wrong);
    wrong[7] = 'A';
    CHECK(34, "wrong full order rejected", ptm_adapter_plan(json) != 0);
    wrong[7] = 'C';
    path_for(plan, root, "plan.json");
    write_text(plan, json);
    path_for(attempts, root, "attempts");
    REQUIRE(!mkdir(attempts, 0700));
    uuid_t id;
    char run[37];
    uuid_generate(id);
    uuid_unparse_lower(id, run);
    path_for(path, root, "run.id");
    write_text(path, run);
    sqlite3 *db = NULL;
    sqlite3_stmt *steps = NULL;
    REQUIRE(sqlite3_open(":memory:", &db) == SQLITE_OK);
    REQUIRE(sqlite3_prepare_v2(db, "SELECT value->>'id' FROM json_each(?1,'$.steps') ORDER BY key",
                               -1, &steps, NULL) == SQLITE_OK);
    REQUIRE(sqlite3_bind_text(steps, 1, json, -1, SQLITE_STATIC) == SQLITE_OK);
    for (int n = 1; n <= 34; ++n) {
        REQUIRE(sqlite3_step(steps) == SQLITE_ROW);
        const char *step = (const char *)sqlite3_column_text(steps, 0);
        REQUIRE(step && snprintf(dir, sizeof(dir), "%s/%d", attempts, n) < PATH_MAX);
        REQUIRE(!mkdir(dir, 0700));
        REQUIRE(!ptm_adapter_emit(plan, step, dir));
        REQUIRE(!ptm_adapter_verify(plan, step, dir));
        printf("PTM-34 OK in-process evidence stage=%s attempt=%d simulated=1\n", step, n);
        ++assertions;
        if (n == 1) {
            corrupt(32, plan, step, dir, "tests.xml", "synthetic-import", "synthetic-missed");
            corrupt(32, plan, step, dir, "health-a.csv", ",40,", ",39,");
            corrupt(32, plan, step, dir, "health-b.csv", ",40,", ",39,");
            corrupt(32, plan, step, dir, "archive.csv", ",40,", ",39,");
        }
        if (n >= 2 && n <= 4) {
            char birth[64];
            snprintf(birth, sizeof(birth), "registered_birth=%d", n + 100);
            corrupt(32, plan, step, dir, "replay.txt", birth, "registered_birth=999");
            corrupt(32, plan, step, dir, "replay.txt", "confirm_ns=49999999", "confirm_ns=50000000");
            corrupt(32, plan, step, dir, "replay.txt", "confirm_ns=49999999", "confirm_ns=50000001");
            corrupt(32, plan, step, dir, "replay.txt", "exit_race=ESRCH", "exit_race=OTHER");
            char attempt[64];
            snprintf(attempt, sizeof(attempt), "artifact_attempt=%d", n);
            corrupt(32, plan, step, dir, "replay.txt", attempt, "artifact_attempt=1");
            if (n == 2) corrupt(32, plan, step, dir, "replay.txt", "cache_hit=0", "cache_hit=1");
            else corrupt(32, plan, step, dir, "replay.txt", "cache_hit=1", "cache_hit=0");
        }
        if (n == 5) {
            corrupt(32, plan, step, dir, "pack.txt", "mock-pck", "prev-pck");
            corrupt(32, plan, step, dir, "../3/replay.txt", "cache_hit=1", "cache_hit=0");
            corrupt(32, plan, step, dir, "../4/replay.txt", "confirm_ns=49999999", "confirm_ns=50000000");
            corrupt(32, plan, step, dir, "replay.txt", "export_attempt=5", "export_attempt=4");
            corrupt(32, plan, step, dir, "replay.txt", "clock_sha256=", "other_sha256=");
        }
        if (n == 6) {
            corrupt(31, plan, step, dir, "replay.txt", "Metal/Mobile", "Other/Mobile");
            corrupt(31, plan, step, dir, "replay.txt", "continuous_focus=1", "continuous_focus=0");
            corrupt(31, plan, step, dir, "replay.txt", "focused_at_draw=1", "focused_at_draw=0");
        }
        if (n == 11 || n == 23) {
            path_for(path, dir, "replay.txt");
            char *summary = load(path);
            CHECK(29, "80% process, 20% index, 199ms included",
                  strstr(summary, "process_cpu_pct=80\nindex_cpu_pct=20") &&
                  strstr(summary, "max_ns=199000000\nlong_count=1") &&
                  strstr(summary, n == 11 ? "count=7200\nduration_ns=120000000000" : "count=6000\n"));
            printf("PTM-29 simulated %s %s", step, strstr(summary, "count="));
            free(summary);
            corrupt(29, plan, step, dir, "frames.csv", "17,199000000", "17,010000000");
            corrupt(29, plan, step, dir, "replay.txt", "long_count=1", "long_count=0");
        }
    }
    REQUIRE(sqlite3_step(steps) == SQLITE_DONE);
    REQUIRE(sqlite3_finalize(steps) == SQLITE_OK && sqlite3_close(db) == SQLITE_OK);
    free(json);
}

int main(int argc, char **argv)
{
    REQUIRE(argc == 3);
    umask(077);
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (mkdir(argv[2], 0700) < 0) REQUIRE(errno == EEXIST);
    boundaries();
    handshake();
    protection();
    focus();
    files(argv[1], argv[2]);
    printf("adapter assertions=%d engine_started=0 real_engine_score=NOT_RUN\n", assertions);
    return 0;
}
