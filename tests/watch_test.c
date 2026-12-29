#include "watch.h"
#include "watch_internal.h"
#include "window_io.h"
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <uuid/uuid.h>

static int checks;
#define REQUIRE(test)                                                                                  \
    do {                                                                                               \
        if (!(test)) {                                                                                 \
            fprintf(stderr, "watch %s:%d rejected %s errno=%d\n", __FILE__, __LINE__, #test, errno);   \
            exit(1);                                                                                   \
        }                                                                                              \
        ++checks;                                                                                      \
    } while (0)

static ptm_gate core(ptm_readiness *state, long long now, int generation, bool valid) {
    long long previous = state->health.held ? 0 : state->health.last_ns;
    ptm_gate g = ptm_gate_new(PTM_CORE, generation, generation, now, 0, now, previous);
    ptm_reply reply = {.request = generation,
                       .generation = generation,
                       .queued_ns = now,
                       .created_ns = now,
                       .first_ns = now,
                       .last_ns = now,
                       .decoded_ns = now,
                       .identity_ns = now,
                       .committed_ns = now,
                       .valid = true,
                       .complete = true};
    ptm_gate_update(&g, now, &reply, valid ? PTM_WAIT : PTM_LOST);
    return g;
}

static void readiness(void) {
    ptm_readiness state = {0};
    for (int i = 0; i < PTM_LANES; i++)
        for (int j = 0; j < PTM_MARKS; j++) {
            if (i == 4 && j == 7) {
                REQUIRE(ptm_received(&state.delivery) == 39);
                ptm_gate g = core(&state, PTM_SECOND, 1, true);
                REQUIRE(!ptm_ready_update(&state, &g, true, true) && state.points == 0);
            }
            REQUIRE(!ptm_record_marker(&state.delivery, i, j));
        }
    REQUIRE(ptm_received(&state.delivery) == 40);
    ptm_delivery copy = state.delivery;
    REQUIRE(ptm_record_marker(&copy, 2, 0) && ptm_received(&copy) < 0);
    copy = (ptm_delivery){0};
    REQUIRE(ptm_record_marker(&copy, 1, 4) != 0);
    long long t = PTM_SECOND;
    for (int i = 2; i <= 44; i++) {
        t += PTM_HEALTH_PERIOD_NS;
        ptm_gate g = core(&state, t, i, true);
        int ok = ptm_ready_update(&state, &g, true, true);
        REQUIRE(ok == (i == 44));
    }
    REQUIRE(state.stable_ns && t - state.stable_ns == 182400 * PTM_MS);
    ptm_gate table = ptm_gate_new(PTM_TABLE, 50, 45, t, 0, t, t);
    ptm_gate_update(&table, table.deadline_ns, NULL, PTM_WAIT);
    REQUIRE(!ptm_ready_update(&state, &table, false, false) && state.health.last_ns == t &&
            state.qualified);
    ptm_gate timeout = ptm_gate_new(PTM_HEALTH, 46, 46, t + PTM_HEALTH_PERIOD_NS, 0, 0, t);
    ptm_gate_update(&timeout, t + PTM_HEALTH_LIMIT_NS, NULL, PTM_WAIT);
    REQUIRE(!ptm_ready_update(&state, &timeout, false, false) && state.health.held &&
            !state.qualified && state.health.blind_from_ns == t);
    ptm_gate stale = core(&state, t + 4400 * PTM_MS, 47, true);
    REQUIRE(!ptm_ready_update(&state, &stale, true, true) && state.health.held);
    ptm_gate fresh = core(&state, t + 5600 * PTM_MS, 48, true);
    REQUIRE(!ptm_ready_update(&state, &fresh, true, true) && !state.health.held &&
            state.health.blind_until_ns == t + 5600 * PTM_MS && state.points == 1);
    ptm_gate loss = core(&state, t + 6000 * PTM_MS, 49, false);
    REQUIRE(!ptm_ready_update(&state, &loss, true, true) && state.health.held && state.points == 0);
    puts("watch.markers 39 held / 40 complete, duplicate and skipped raw rejected; "
         "controlled 5-point + 182400 ms stable; table isolated, health late, lost and fresh reset");
}

static void windows(const char *root, const char *run) {
    char why[128];
    long long draw = 21 * PTM_SECOND;
    ptm_instance instance = {.attempt = 1,
                             .fixture = 1,
                             .pid = 101,
                             .birth_us = 42,
                             .launch_ns = PTM_SECOND,
                             .end_ns = draw + PTM_MS};
    strlcpy(instance.run, run, sizeof instance.run);
    ptm_observation sample = {.owner = instance,
                              .mono_ns = draw - 10,
                              .permission = 1,
                              .display = 1,
                              .onsite = 1,
                              .window_id = 14,
                              .width = 640,
                              .height = 445,
                              .clock_device = 1,
                              .clock_inode = 1};
    REQUIRE(!ptm_write_window(root, &sample));
    sample.mono_ns = draw;
    sample.focused = 1;
    REQUIRE(!ptm_write_window(root, &sample));
    REQUIRE(!ptm_verify_windows(root, &instance, draw, NULL, why, sizeof why));
    REQUIRE(ptm_verify_windows(root, &instance, draw + 1, NULL, why, sizeof why));
    REQUIRE(!ptm_verify_windows(root, &instance, 0, "fixture", why, sizeof why));
    instance.fixture = 0;
    REQUIRE(ptm_verify_windows(root, &instance, draw, NULL, why, sizeof why));
    instance.fixture = 1;
    sample.focused = 0;
    ++sample.mono_ns;
    REQUIRE(!ptm_write_window(root, &sample));
    sample.focused = 1;
    ++sample.mono_ns;
    REQUIRE(!ptm_write_window(root, &sample));
    REQUIRE(ptm_verify_windows(root, &instance, draw, NULL, why, sizeof why));
    sample.owner.attempt = instance.attempt = 2;
    sample.mono_ns = draw + 8 * PTM_SECOND;
    instance.end_ns = sample.mono_ns + 1000;
    REQUIRE(!ptm_write_window(root, &sample));
    REQUIRE(!ptm_verify_windows(root, &instance, draw, NULL, why, sizeof why));
    sample.owner.attempt = instance.attempt = 3;
    ++sample.mono_ns;
    REQUIRE(!ptm_write_window(root, &sample));
    REQUIRE(ptm_verify_windows(root, &instance, draw, NULL, why, sizeof why));
    sample.owner.attempt = instance.attempt = 4;
    sample.owner.birth_us++;
    REQUIRE(!ptm_write_window(root, &sample));
    REQUIRE(ptm_verify_windows(root, &instance, draw, NULL, why, sizeof why));
    sample.owner = instance;
    sample.owner.attempt = instance.attempt = 5;
    sample.mono_ns = draw;
    REQUIRE(!ptm_write_window(root, &sample));
    ++sample.window_id;
    ++sample.mono_ns;
    REQUIRE(!ptm_write_window(root, &sample));
    REQUIRE(ptm_verify_windows(root, &instance, draw, NULL, why, sizeof why));
    char old[PATH_MAX], current[PATH_MAX];
    snprintf(old,sizeof old,"%s/source.clock",root);
    snprintf(current,sizeof current,"%s/runtime.clock",root);
    for (int k=0;k<2;k++) {
        int fd=open(k ? current : old,O_WRONLY|O_CREAT|O_EXCL,0600);
        REQUIRE(fd>=0 && write(fd,"clock",5)==5 && !close(fd));
    }
    struct stat st;
    REQUIRE(!stat(current,&st));
    sample.owner.attempt = instance.attempt = 6;
    sample.clock_device = (uint32_t)st.st_dev;
    sample.clock_inode = st.st_ino;
    REQUIRE(!ptm_write_window(root,&sample));
    REQUIRE(!ptm_verify_windows(root,&instance,0,current,why,sizeof why));
    REQUIRE(ptm_verify_windows(root, &instance, 0, old, why, sizeof why) &&
            !strcmp(why, "clock.mismatch"));
    sample.owner.attempt = instance.attempt = 7;
    sample.clock_inode = sample.clock_device = 0;
    REQUIRE(!ptm_write_window(root, &sample));
    REQUIRE(ptm_verify_windows(root, &instance, 0, current, why, sizeof why) &&
            !strcmp(why, "clock.unobserved"));
    puts(
        "I02 identical clock bytes: runtime inode accepted, source inode and missing mapping rejected");
    puts("watch.window pre-focus wait, 20s + 8s inclusive, +1ns rejected, late focus and owner "
         "mismatch rejected");
}

static void log_cases(void) {
    const char *cases[] = {
        "{\"eventType\":\"logEvent\",\"processID\":99,\"eventMessage\":\"gpuRole / Default\"}",
        "{\"eventType\":\"logEvent\",\"processID\":99,\"messageType\":\"error\",\"eventMessage\":\"GPU "
        "fault\"}",
        "{\"eventType\":\"logEvent\",\"processID\":0,\"messageType\":\"fault\",\"eventMessage\":\"GPU "
        "reset\"}",
        "{\"eventType\":\"lossEvent\"}",
        "{\"eventType\":\"logEvent\",\"processID\":11,\"subsystem\":\"org.plumlab.TestMonitor.watch\","
        "\"eventMessage\":\"PTMW1-wrong-1\"}",
        "{\"eventType\":\"logEvent\",\"processID\":11,\"subsystem\":\"org.plumlab.TestMonitor.watch\","
        "\"eventMessage\":\"PTMW1-right-1\"}"};
    const int expected[] = {PTM_LOG_IGNORE,  PTM_LOG_WARNING, PTM_LOG_FAULT,
                            PTM_LOG_INVALID, PTM_LOG_IGNORE,  PTM_LOG_MARKER};
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        ptm_log_row r = ptm_watch_parse(cases[i], strlen(cases[i]), "right", 11, 12);
        REQUIRE(r.kind == expected[i]);
    }
}

static void worker(const char *self, const char *root, const char *run) {
    char file[PATH_MAX], why[128];
    REQUIRE(!chdir(root));
    FILE *id = fopen("run.id", "wx");
    REQUIRE(id && fputs(run, id) >= 0 && !fclose(id));
    sqlite3 *db;
    REQUIRE(!sqlite3_open("ledger.sqlite", &db));
    char *sql = sqlite3_mprintf(
        "create table control(run,boot,mode);insert into control values(%Q,'a','running');"
        "create table plan(body);insert into plan values('{\"adapter\":\"metal_fixture\"}');"
        "create table attempts(id,pid,birth,boot,phase,reaped_ns);"
        "insert into attempts values(1,%d,%lld,'a','live',0);"
        "create table events(attempt,kind,mono_ns,boot,detail);"
        "insert into events values(1,'launch',%lld,'a',json_object('pid',%d,'birth_us',%lld));",
        run, getpid(), ptm_watch_birth(getpid()), ptm_watch_time(), getpid(),
        ptm_watch_birth(getpid()));
    REQUIRE(!sqlite3_exec(db, sql, NULL, NULL, NULL));
    sqlite3_free(sql);
    REQUIRE(!sqlite3_close(db));
    char *args[] = {(char *)self, "--isolated", (char *)root, NULL};
    // Keep interpreter lookup disabled. The sanitizer runtimes in this
    // isolated child can use the system symbolizer by absolute path.
    char *environment[] = {"PATH=/nonexistent", "ASAN_OPTIONS=external_symbolizer_path=/usr/bin/atos",
                           "UBSAN_OPTIONS=external_symbolizer_path=/usr/bin/atos",
                           "TSAN_OPTIONS=external_symbolizer_path=/usr/bin/atos", NULL};
    pid_t pid;
    REQUIRE(!posix_spawn(&pid, self, NULL, NULL, args, environment));
    long long limit = ptm_watch_time() + 5 * PTM_SECOND;
    while (ptm_watch_ready(root, 1, why, sizeof why) && ptm_watch_time() < limit)
        usleep(20000);
    int ok =
        !ptm_watch_ready(root, 1, why, sizeof why) && ptm_watch_ready(root, 0, why, sizeof why) != 0;
    usleep(160000);
    snprintf(file, sizeof file, "%s/watch/windows/1.jsonl", root);
    struct stat st;
    int observed = !stat(file, &st) && st.st_size > 0;
    int status = 0;
    struct proc_bsdinfo info;
    REQUIRE(proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof info) == sizeof info &&
            info.pbi_ppid == (unsigned)getpid() && !kill(pid, SIGKILL));
    REQUIRE(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status));
    REQUIRE(ok && observed && ptm_watch_ready(root, 1, why, sizeof why) == 1 &&
            !strcmp(why, "watch.stale"));
    ptm_snapshot s = {.fixture = 1,
                      .birth = ptm_watch_birth(getpid()),
                      .worker = getpid(),
                      .generation = 2,
                      .committed = ptm_watch_time() - PTM_HEALTH_LIMIT_NS - 1,
                      .reason = "old"};
    strlcpy(s.run, run, sizeof s.run);
    REQUIRE(!ptm_write_status(root, &s));
    REQUIRE(ptm_watch_check(root, 1, 1, why, sizeof why) == 1);
    puts("watch.worker isolated only, 40 receipts, PID/birth window sampled, dead writer and stale "
         "health held");
}

static void queue_cases(const char *root, const char *run) {
    char path[PATH_MAX], why[160];
    sqlite3 *db = NULL;
    REQUIRE(snprintf(path, sizeof path, "%s/ledger.sqlite", root) < PATH_MAX);
    REQUIRE(sqlite3_open(path, &db) == SQLITE_OK);
    REQUIRE(sqlite3_exec(db, "create table if not exists events(attempt integer,kind text,detail text)",
                         NULL, NULL, NULL) == SQLITE_OK);
    REQUIRE(!sqlite3_close(db));
    atomic_int failed = 0;
    ptm_observation sample = {.owner = {.attempt = 51,
                                        .fixture = 1,
                                        .pid = 401,
                                        .birth_us = 411,
                                        .launch_ns = ptm_watch_time()},
                              .permission = 1,
                              .display = 1,
                              .onsite = 1,
                              .focused = 1,
                              .window_id = 11,
                              .width = 640,
                              .height = 400,
                              .clock_device = 1,
                              .clock_inode = 1};
    strlcpy(sample.owner.run, run, sizeof sample.owner.run);
    // Synchronous control: a blocking persistence call in the observer
    // puts the 420ms stall on the cadence path and must fail the old gate.
    sample.owner.attempt = 50;
    sample.mono_ns = sample.owner.launch_ns;
    REQUIRE(!ptm_write_window(root, &sample));
    usleep(420000);
    sample.mono_ns=ptm_watch_time();
    REQUIRE(!ptm_write_window(root,&sample));
    sample.owner.end_ns=ptm_watch_time();
    REQUIRE(ptm_verify_windows(root,&sample.owner,sample.owner.launch_ns,NULL,why,sizeof why));
    sample.owner.attempt=51;
    sample.owner.launch_ns=ptm_watch_time();
    sample.owner.end_ns=0;
    ptm_window_writer *w=ptm_window_start(root,&failed);
    REQUIRE(w);
    ptm_window_test_delay(w,420000);
    long long draw=sample.owner.launch_ns;
    for(int i=1;i<=9;i++){
        sample.mono_ns=ptm_watch_time();
        REQUIRE(!ptm_window_offer(w,&sample,i));
        usleep(50000);
    }
    sample.owner.end_ns=ptm_watch_time();
    REQUIRE(!ptm_window_end(w,&sample.owner,9));
    REQUIRE(!ptm_window_drained(root,&sample.owner,1,why,sizeof why));
    REQUIRE(!ptm_window_stop(w) && !atomic_load(&failed));
    REQUIRE(!ptm_verify_windows(root,&sample.owner,draw,NULL,why,sizeof why));
    REQUIRE(snprintf(path,sizeof path,"%s/watch/windows/51.drain.json",root)<PATH_MAX);
    FILE *f=fopen(path,"r");char receipt[800];
    REQUIRE(f && fgets(receipt,sizeof receipt,f) && !fclose(f));
    const char *peak=strstr(receipt,"\"peak\":");
    const char *delay=strstr(receipt,"\"max_write_lag_ns\":");
    REQUIRE(peak && delay && atoi(peak+7)>1 && atoll(delay+19)>=400000000);
    printf("window-queue delayed writer: %s",receipt);
    sample.owner.birth_us++;
    REQUIRE(ptm_window_drained(root,&sample.owner,0,why,sizeof why));
    sample.owner.birth_us--;
    REQUIRE(snprintf(path,sizeof path,"%s/watch/windows/51.jsonl",root)<PATH_MAX && !truncate(path,20));
    REQUIRE(ptm_window_drained(root,&sample.owner,0,why,sizeof why));

    // Honest late observation: async persistence cannot cure a real cadence gap.
    sample.owner.attempt=52;
    sample.owner.end_ns=0;
    sample.owner.launch_ns=ptm_watch_time();
    w=ptm_window_start(root,&failed);
    REQUIRE(w);
    sample.mono_ns=ptm_watch_time();
    REQUIRE(!ptm_window_offer(w,&sample,1));
    usleep(270000);
    sample.mono_ns=ptm_watch_time();
    REQUIRE(!ptm_window_offer(w,&sample,2));
    sample.owner.end_ns=ptm_watch_time();
    REQUIRE(!ptm_window_end(w,&sample.owner,2));
    REQUIRE(!ptm_window_stop(w));
    REQUIRE(!ptm_window_drained(root,&sample.owner,0,why,sizeof why));
    REQUIRE(ptm_verify_windows(root,&sample.owner,sample.owner.launch_ns,NULL,why,sizeof why));

    // An occupied path, queue exhaustion, torn channel, missing packet,
    // end marker from a different instance and late flush can never publish.
    for(int fault=0;fault<6;fault++){
        atomic_store(&failed,0);
        sample.owner.attempt=53+fault;
        sample.owner.end_ns=0;
        sample.owner.launch_ns=ptm_watch_time()-(fault==5?2000000000LL:0);
        sample.mono_ns=sample.owner.launch_ns+1;
        if(!fault){
            REQUIRE(snprintf(path,sizeof path,"%s/watch/windows/53.jsonl",root)<PATH_MAX);
            int owned=open(path,O_CREAT|O_EXCL|O_WRONLY,0600);
            REQUIRE(owned>=0 && !close(owned));
        }
        w=ptm_window_start(root,&failed);
        REQUIRE(w);
        if(fault==1)ptm_window_test_delay(w,250000);
        REQUIRE(!ptm_window_offer(w,&sample,1));
        if(fault==1){
            unsigned i=2;
            for(;i<PTM_WINDOW_SLOTS+4;i++){
                ++sample.mono_ns;
                if(ptm_window_offer(w,&sample,i))break;
            }
            REQUIRE(i>=PTM_WINDOW_SLOTS+1 && i<=PTM_WINDOW_SLOTS+2);
        }
        if(fault==4)sample.owner.birth_us++;
        sample.owner.end_ns=sample.mono_ns+1000;
        if(fault!=1 && fault!=2) {
            int rc=ptm_window_end(w,&sample.owner,fault==3?2:1);
            REQUIRE(!rc||atomic_load(&failed));
        }
        REQUIRE(ptm_window_stop(w) && atomic_load(&failed));
        REQUIRE(ptm_window_drained(root,&sample.owner,0,why,sizeof why));
    }
    puts("window-queue: overflow, I/O failure, partial close, dropped row, wrong owner, "
         "late flush, altered file, late observation and stale generation all rejected");
}

int main(int argc, char **argv) {
    umask(077);
    if (argc == 3 && !strcmp(argv[1], "--isolated"))
        return ptm_watch_main(argv[2]);
    REQUIRE(argc == 2 && argv[1][0] == '/');
    char root[PATH_MAX], second[PATH_MAX], run[37], self[PATH_MAX], raw[PATH_MAX];
    uint32_t size = sizeof raw;
    REQUIRE(!_NSGetExecutablePath(raw, &size) && realpath(raw, self));
    REQUIRE(snprintf(root, sizeof root, "%s/watch-XXXXXX", argv[1]) < PATH_MAX);
    REQUIRE(snprintf(second, sizeof second, "%s/worker-XXXXXX", argv[1]) < PATH_MAX);
    REQUIRE(mkdtemp(root) && mkdtemp(second));
    uuid_t id;
    uuid_generate(id);
    uuid_unparse_lower(id, run);
    worker(self, second, run);
    readiness();
    log_cases();
    REQUIRE(!ptm_watch_channel_test(root));
    REQUIRE(!mkdir("watch/windows", 0700));
    windows(root, run);
    queue_cases(root,run);
    const char *offline = getenv("PTM_OFFLINE_ONLY");
    if (offline && !strcmp(offline, "1")) {
        puts("watch.native host read and permission query NOT_RUN (offline only)");
    } else {
        ptm_conditions host;
        ptm_watch_environment(&host);
        REQUIRE(host.ws > 1 && host.ws_birth > 0 && host.swapouts >= 0);
        printf("watch.native single read only: internal_60hz_2x=%d ac=%d console=%d pressure=%d "
               "thermal=%d window_permission=%d\n",
               host.screen, host.ac, host.unlocked, host.pressure, host.thermal, ptm_screen_permission());
    }
    unsigned long long dev = 0, ino = 0;
    struct stat st;
    int mapped = ptm_watch_mapping(getpid(), strrchr(self, '/') + 1, &dev, &ino);
    REQUIRE(!stat(self, &st));
    REQUIRE(mapped && (uint32_t)st.st_dev == dev && st.st_ino == ino);
    printf("watch checks=%d self_mapping=%d live_log=NOT_RUN real_G0=NOT_RUN engine_started=0\n",
           checks, mapped);
    return 0;
}
