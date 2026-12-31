// Real main CFRunLoop and watch threads. Only the AppKit data source, clock
// boundary inputs and fault injections are synthetic. No desktop interaction.
#include "watch_internal.h"
#include "watch.h"
#include "window_io.h"
#include "front_sample.h"
#include <CoreFoundation/CoreFoundation.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <uuid/uuid.h>

static atomic_uint checks;
#define CHECK_FRONT(test)                                                         \
    do {                                                                          \
        if (!(test)) {                                                            \
            fprintf(stderr, "front:%d: %s failed\n", __LINE__, #test);            \
            exit(1);                                                              \
        }                                                                         \
        atomic_fetch_add(&checks, 1);                                              \
    } while (0)
static void boundaries(void) {
    ptm_front_slot s = {0};
    int64_t t = PTM_SECOND, end = t + 240 * PTM_MS;
    CHECK_FRONT(!ptm_front_begin(&s, 0, 42, 1, t));
    CHECK_FRONT(!ptm_front_begin(&s, 1, 1, 1, t));
    CHECK_FRONT(!ptm_front_begin(&s, 1, 42, 0, t));
    CHECK_FRONT(!ptm_front_begin(&s, 1, 42, 1, 0));
    CHECK_FRONT(!ptm_front_reply(&s, 0, 42, t));
    CHECK_FRONT(ptm_front_begin(&s, 1, 42, 1001, t));
    CHECK_FRONT(!ptm_front_begin(&s, 1, 42, 1001, t));
    CHECK_FRONT(!ptm_front_reply(&s, s.sequence, 42, t-1));
    CHECK_FRONT(!ptm_front_reply(&s, s.sequence+1, 42, t));
    CHECK_FRONT(ptm_front_reply(&s, s.sequence, 42, end));
    CHECK_FRONT(!ptm_front_reply(&s, s.sequence, 8, end));
    CHECK_FRONT(ptm_front_take(&s, 1, 42, 1001, end) == PTM_FRONT_TARGET);
    CHECK_FRONT(ptm_front_take(&s, 1, 42, 1001, end) == PTM_FRONT_UNKNOWN);
    CHECK_FRONT(ptm_front_begin(&s, 1, 42, 1001, t));
    uint64_t stale = s.sequence;
    CHECK_FRONT(ptm_front_take(&s, 1, 42, 1001, end+1) == PTM_FRONT_LATE);
    CHECK_FRONT(ptm_front_begin(&s, 2, 42, 1002, t));
    CHECK_FRONT(!ptm_front_reply(&s, stale, 42, t+1));
    CHECK_FRONT(ptm_front_reply(&s, s.sequence, 99, t+2));
    CHECK_FRONT(ptm_front_take(&s, 2, 42, 1002, t+3) == PTM_FRONT_OTHER);
    for (int i=0;i<7;i++) {
        CHECK_FRONT(ptm_front_begin(&s, 1, 42, 1001, t));
        if (i != 5)
            CHECK_FRONT(ptm_front_reply(&s, s.sequence, i == 0 ? -1 : 42, t + 1));
        int r = ptm_front_take(&s, i==1?2:1, i==2?99:42, i==3?1002:1001,
                               i==4?t:(i==6?end+1:t+2));
        CHECK_FRONT(r == (i==6 ? PTM_FRONT_LATE : PTM_FRONT_UNKNOWN));
    }
    s.sequence = UINT64_MAX;
    CHECK_FRONT(!ptm_front_begin(&s, 1, 42, 1001, t));

    s = (ptm_front_slot){0};
    for (int i = -1; i <= 1; ++i) {
        CHECK_FRONT(ptm_front_begin(&s, 3, 42, 1001, t));
        CHECK_FRONT(ptm_front_reply(&s, s.sequence, 42, end + i));
        CHECK_FRONT(ptm_front_take(&s, 3, 42, 1001, end + i) ==
                    (i > 0 ? PTM_FRONT_LATE : PTM_FRONT_TARGET));
    }
    puts("front.slot transfer, nil, stale, PID reuse, wrap, deadline -1 / exact / +1 ns");
}

enum { NORMAL = -1, EMERGENCY = -2, STOP_LOOP = -3 };
static int scenario;
static pid_t target;
static atomic_int calls, child_done, failure_hit;
static int child_input;
static atomic_int fake_target_key, fake_sibling_key;
static char root[PATH_MAX], self[PATH_MAX];
static ptm_instance owner;
static const long long allowance = 6 * PTM_SECOND;

#define AWAIT(test)                                                               \
    do {                                                                          \
        long long stop_ns = ptm_watch_time() + allowance;                          \
        while (!(test) && ptm_watch_time() < stop_ns)                              \
            usleep(1000);                                                         \
        CHECK_FRONT(test);                                                        \
    } while (0)

int ptm_front_test_fail(int stage) {
    if (stage != scenario)
        return 0;
    atomic_store(&failure_hit, 1);
    return 1;
}

int ptm_front_test_delivery(void) {
    if (scenario == NORMAL || scenario == EMERGENCY)
        AWAIT(atomic_load(&calls) > 0);
    return scenario == EMERGENCY;
}

int front_test_read(void) {
    int n = atomic_fetch_add(&calls, 1) + 1;
    uint64_t seq = ptm_front_test_pending();
    CHECK_FRONT(seq > 0);
    if (scenario == STOP_LOOP)
        CFRunLoopStop(CFRunLoopGetMain());
    if (scenario == EMERGENCY && n == 1) {
        AWAIT(!access("watch/emergency", F_OK));
        puts("front.blocked emergency processed during getter");
    }
    if (scenario == NORMAL) {
        if (n == 1) {
            // Hold the getter until a subsequent request has replaced this one.
            char why[128];
            AWAIT(!ptm_watch_ready(root, 1, why, sizeof why));
            AWAIT(ptm_front_test_pending() > seq);
            puts("front.blocked 40 receipts, healthy commit, replacement during getter");
        }
        if (n == 2)
            return getpid(); // Other application, not the target.
        if (n == 3)
            return -1; // nil.
        if (n == 4)
            for (int i = 0; i < 32; ++i)
                ptm_front_test_wake();
        if (n == 7)
            AWAIT(atomic_load(&child_done));
    }
    return target;
}

void ptm_front_test_window(ptm_observation *r) {
    // Row five represents a different key window of the same application.
    // The foreign app's key state is never provided to the watch.
    int n = atomic_load(&calls);
    if (scenario == NORMAL && (n == 4 || n == 5)) {
        const int simulated_key = n == 4 ? 10 : 11;
        // Both are windows of target. A foreign key selection is not
        // observed by the watch even when the owner PID is known.
        CHECK_FRONT(r->foreground == PTM_FRONT_TARGET && r->key_window == PTM_FRONT_UNKNOWN);
        if (simulated_key == 10)
            atomic_store(&fake_target_key, 1);
        else
            atomic_store(&fake_sibling_key, 1);
    }
    r->display = 1;
    if (n == 6) {
        r->permission = 0;
        return;
    }
    r->window_id = 10;
    r->width = 640;
    r->height = 432;
    r->onsite = 1;
}

static void launch_owner(void) {
    int p[2];
    CHECK_FRONT(!pipe(p));
    posix_spawn_file_actions_t a;
    CHECK_FRONT(!posix_spawn_file_actions_init(&a));
    CHECK_FRONT(!posix_spawn_file_actions_adddup2(&a, p[0], 0));
    CHECK_FRONT(!posix_spawn_file_actions_addclose(&a, p[1]));
    char *args[] = {self, "--owner", NULL};
    char *env[] = {"PATH=/usr/bin:/bin", NULL};
    CHECK_FRONT(!posix_spawn(&target, self, &a, NULL, args, env));
    CHECK_FRONT(!posix_spawn_file_actions_destroy(&a));
    close(p[0]);
    child_input = p[1];
}

static void setup(const char *out) {
    atomic_store(&calls, 0);
    atomic_store(&failure_hit, 0);
    CHECK_FRONT(snprintf(root, sizeof root, "%s/front-XXXXXX", out) < PATH_MAX && mkdtemp(root));
    CHECK_FRONT(!chdir(root));
    target = getpid();
    if (scenario == NORMAL)
        launch_owner();
    owner = (ptm_instance){.pid=target, .attempt=1, .fixture=1, .front_schema=2,
                           .birth_us=ptm_watch_birth(target), .launch_ns=ptm_watch_time()};
    uuid_t u;
    uuid_generate(u);
    uuid_unparse_lower(u, owner.run);
    CHECK_FRONT(owner.birth_us > 0);
    FILE *f = fopen("run.id", "wx");
    CHECK_FRONT(f && fputs(owner.run, f) >= 0 && !fclose(f));
    sqlite3 *db;
    CHECK_FRONT(!sqlite3_open("ledger.sqlite", &db));
    char *query = sqlite3_mprintf(
        "create table control(run,boot,mode);insert into control values(%Q,'a','running');"
        "create table plan(body);insert into plan values('{\"adapter\":\"metal_fixture\"}');"
        "create table run_facts(key,value);insert into run_facts values('front_schema','2');"
        "create table attempts(id,pid,birth,boot,phase,reaped_ns);"
        "insert into attempts values(1,%d,%lld,'a','live',0);"
        "create table events(attempt,kind,mono_ns,boot,detail);"
        "insert into events values(1,'launch',%lld,'a',json_object('pid',%d,'birth_us',%lld));",
        owner.run, target, owner.birth_us, owner.launch_ns, target, owner.birth_us);
    CHECK_FRONT(query && !sqlite3_exec(db, query, NULL, NULL, NULL));
    sqlite3_free(query);
    CHECK_FRONT(!sqlite3_close(db));
}

static void *reap(void *arg) {
    (void)arg;
    AWAIT(atomic_load(&calls) == 7);
    int raw = 0;
    CHECK_FRONT(!close(child_input));
    CHECK_FRONT(waitpid(target, &raw, 0) == target && raw == 0);
    owner.end_ns = ptm_watch_time();
    atomic_store(&child_done, 1);
    sqlite3 *db;
    CHECK_FRONT(!sqlite3_open("ledger.sqlite", &db));
    sqlite3_busy_timeout(db, 500);
    char *query = sqlite3_mprintf("update attempts set phase='done', reaped_ns=%lld", owner.end_ns);
    CHECK_FRONT(query && !sqlite3_exec(db, query, NULL, NULL, NULL));
    sqlite3_free(query);
    CHECK_FRONT(!sqlite3_close(db));
    AWAIT(!access("watch/windows/1.drain.json", F_OK));
    FILE *f = fopen("finish", "wx");
    CHECK_FRONT(f && !fclose(f));
    return NULL;
}

static void check_replay(void) {
    char why[128];
    CHECK_FRONT(!ptm_window_drained(root, &owner, 0, why, sizeof why));
    CHECK_FRONT(ptm_watch_window(root, 1, 1, owner.launch_ns, why, sizeof why));
    CHECK_FRONT(!strcmp(why, "window.observation-late"));
    size_t size = 0;
    char *safe = ptm_public_windows(root, 1, 0, 0, &size);
    CHECK_FRONT(safe && strlen(safe) == size && !strstr(safe, "clock_dev") &&
                !strstr(safe, "clock_ino"));
    char *first = safe, *end = NULL;
    int seen = 0;
    while ((end = strchr(first, '\n'))) {
        *end = 0;
        CHECK_FRONT(strstr(first, "\"key_window\":-1,") && strstr(first, "\"front_schema\":2,"));
        if (!seen && strstr(first, "\"foreground\":-2,")) {
            CHECK_FRONT(strstr(first, "\"focused\":0,\"permission\":1,"));
        } else {
            const char *expected[] = {"\"foreground\":0,", "\"foreground\":-1,",
                                      "\"foreground\":1,", "\"foreground\":1,", "\"foreground\":1,"};
            CHECK_FRONT(seen < 5 && strstr(first, expected[seen]));
            CHECK_FRONT(strstr(first, seen < 2 ? "\"focused\":0," : "\"focused\":1,"));
            CHECK_FRONT(strstr(first, seen == 4 ? "\"permission\":0," : "\"permission\":1,"));
            ++seen;
        }
        first = end + 1;
    }
    CHECK_FRONT(!*first && seen == 5 && atomic_load(&calls) == 7);
    CHECK_FRONT(atomic_load(&fake_target_key) && atomic_load(&fake_sibling_key));
    free(safe);
    puts("front.replay late getter discarded, other application, nil, same app distinct key "
         "unattested, permission, repeated wake, reaped owner, redaction and drain");
}

static void schema_tests(void) {
    long long draw = PTM_SECOND * 2;
    ptm_observation r = {
        .owner = {.attempt = 10, .fixture = 1, .pid = 101, .front_schema = 2,
                  .birth_us = 11, .launch_ns = PTM_SECOND, .end_ns = draw + 250 * PTM_MS},
        .mono_ns = draw + 240 * PTM_MS, .begin_ns = draw, .front_ns = draw,
        .front_schema = 2, .front_seq = 1, .foreground = 1, .key_window = -1,
        .focused = 1, .permission = 1, .display = 1, .onsite = 1, .window_id = 10,
        .width = 640, .height = 432, .clock_device = 1, .clock_inode = 1};
    strlcpy(r.owner.run, owner.run, sizeof r.owner.run);
    char why[128], buf[640];
    // The early marker must reject a getter sampled one nanosecond
    // before first draw, but must accept the exact boundary.
    for (int i = 0; i < 2; ++i) {
        ptm_observation e = r;
        e.owner.attempt = 40 + i;
        long long at = ptm_watch_time() - PTM_MS;
        e.owner.launch_ns = at - 100;
        e.owner.end_ns = 0;
        e.begin_ns = at - 5;
        e.front_ns = at - 1 + i;
        e.mono_ns = at + 1;
        sqlite3 *db;
        CHECK_FRONT(!sqlite3_open("ledger.sqlite", &db));
        char *sql = sqlite3_mprintf(
            "insert into events(attempt,kind,detail) values(%d,'first-draw-read',%lld)",
            e.owner.attempt, at);
        CHECK_FRONT(sql && !sqlite3_exec(db, sql, NULL, NULL, NULL));
        sqlite3_free(sql);
        CHECK_FRONT(!sqlite3_close(db));
        atomic_int failed = 0;
        ptm_window_writer *writer = ptm_window_start(root, &failed);
        CHECK_FRONT(writer && !ptm_window_offer(writer, &e, 1));
        e.owner.end_ns = at + 2;
        CHECK_FRONT(!ptm_window_end(writer, &e.owner, 1));
        CHECK_FRONT(!ptm_window_stop(writer) && !atomic_load(&failed));
        snprintf(buf, sizeof buf, "watch/window-ready-%d", e.owner.attempt);
        CHECK_FRONT((access(buf, F_OK) == 0) == i);
    }
    // An interval straddling first draw may constrain geometry, but
    // pre-draw foreground data alone cannot be its post-draw proof.
    ptm_observation cross = r;
    cross.owner.attempt = 30;
    cross.begin_ns = draw - 2;
    cross.front_ns = draw - 1;
    cross.mono_ns = draw + 50 * PTM_MS;
    CHECK_FRONT(!ptm_write_window(root, &cross));
    CHECK_FRONT(ptm_verify_windows(root, &cross.owner, draw, NULL, why, sizeof why) == 1);
    CHECK_FRONT(!strcmp(why, "window.incomplete"));
    cross.front_seq = 2;
    cross.begin_ns = cross.front_ns = draw + 60 * PTM_MS;
    cross.mono_ns = draw + 100 * PTM_MS;
    CHECK_FRONT(!ptm_write_window(root, &cross));
    CHECK_FRONT(!ptm_verify_windows(root, &cross.owner, draw, NULL, why, sizeof why));
    const char *cases[] = {"observed", "window.foreground", "window.foreground-unknown",
                           "window.observation-late", "window.stale-or-partial",
                           "window.stale-or-partial", "window.visibility",
                           "window.permission-unavailable", "window.display"};
    for (unsigned i=0; i<sizeof cases/sizeof *cases; ++i) {
        ptm_observation t = r;
        t.owner.attempt += i;
        if (i == 1 || i == 2 || i == 3) {
            t.foreground = 1 - (int)i;
            t.focused = 0;
        }
        if (i == 3)
            ++t.mono_ns;
        if (i == 4)
            t.front_schema = 0; // Entire v2 extension stripped.
        if (i == 5)
            t.front_seq++;
        if (i == 6)
            t.onsite++;
        if (i == 7)
            t.permission = 0;
        if (i == 8)
            t.display = 0;
        CHECK_FRONT(!ptm_write_window(root, &t));
        CHECK_FRONT(ptm_verify_windows(root, &t.owner, draw, NULL, why, sizeof why) == (i != 0));
        CHECK_FRONT(!strcmp(why, cases[i]));
        if (i == 4) {
            t.owner.front_schema = 0;
            CHECK_FRONT(!ptm_verify_windows(root, &t.owner, draw, NULL, why, sizeof why));
        }
    }
    for (int i = 0; i < 7; ++i) {
        ptm_observation t = r;
        switch (i) {
        case 0: t.foreground = -1; break;
        case 1: t.foreground = -2; break;
        case 2: t.front_ns = 0; break;
        case 3: t.key_window = 1; break;
        case 4: ++t.mono_ns; break;
        case 5: t.front_ns = t.begin_ns-1; break;
        case 6: t.front_ns = t.mono_ns+1; break;
        }
        CHECK_FRONT(ptm_window_line(&t, buf, sizeof buf) < 0);
    }
    puts("front.schema v2 strict replay, historical read, negative states never true, "
         "deadline, projection consistency and sequence guards");
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--owner")) {
        char buffer;
        return read(0, &buffer, 1) == 0 ? 0 : 1;
    }
    umask(077);
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(20);
    char raw[PATH_MAX];
    uint32_t size = sizeof raw;
    CHECK_FRONT(argc == 2 && argv[1][0] == '/' && !_NSGetExecutablePath(raw, &size) &&
                realpath(raw, self));
    boundaries();
    for (scenario = 0; scenario <= 6; ++scenario) {
        setup(argv[1]);
        int rc = ptm_watch_main(root);
        CHECK_FRONT((rc == 70 || rc == 74) && atomic_load(&failure_hit));
    }
    puts("front.partial-start seven controlled failures, workers released");
    scenario = NORMAL;
    setup(argv[1]);
    pthread_t thread;
    CHECK_FRONT(!pthread_create(&thread, NULL, reap, NULL));
    CHECK_FRONT(!ptm_watch_main(root));
    CHECK_FRONT(!pthread_join(thread, NULL));
    check_replay();
    schema_tests();
    scenario = EMERGENCY;
    setup(argv[1]);
    CHECK_FRONT(ptm_watch_main(root) == 74 && !access("watch/emergency", F_OK));
    scenario = STOP_LOOP;
    setup(argv[1]);
    CHECK_FRONT(ptm_watch_main(root) == 70);
    printf("front checks=%u main_loop=real workspace=fixture desktop=NOT_RUN\n",atomic_load(&checks));
    return 0;
}
