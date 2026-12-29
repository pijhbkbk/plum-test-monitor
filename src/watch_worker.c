#include "watch.h"
#include "front_sample.h"
#include "watch_internal.h"
#include "window_io.h"
#include "watch_trace.h"
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <mach/vm_prot.h>
#include <os/log.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <uuid/uuid.h>

typedef struct {
    char root[PATH_MAX], output[PATH_MAX], run[37], nonce[37];
    int fixture, ws;
    long long ws_birth, until_s;
    atomic_int stopping, failed, emergency, delivered, permission, attempt;
    atomic_llong primary_ns, ws_ns, archive_ns, permission_ns;
    ptm_delivery markers;
#ifdef PTM_WATCH_TEST
    unsigned preflight_delay_us;
    int test_next_attempt;
    atomic_llong test_request_start;
#endif
} watch_run;

_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal-safe stop flag required");
static atomic_int interrupted, loop_failure;
void ptm_watch_cancel(void) {
    atomic_store(&loop_failure, 1);
    atomic_store(&interrupted, 1);
}

// Stage numbers are used only to inject partial starts in the isolated helper.
static int start_thread(int stage, pthread_t *thread, void *(*job)(void *), void *arg) {
#ifdef PTM_FRONT_TEST
    if (ptm_front_test_fail(stage))
        return EAGAIN;
#else
    (void)stage;
#endif
    return pthread_create(thread, NULL, job, arg);
}

static void join_thread(pthread_t thread) {
    if (pthread_join(thread, NULL))
        abort(); // Do not return while a worker could still borrow stack storage.
}

static void stop(int sig) {
    (void)sig;
    interrupted = 1;
}
static long long wall(void) { return (long long)clock_gettime_nsec_np(CLOCK_REALTIME); }

static int append_record(const char *name, const char *format, ...) {
    char line[1536];
    va_list ap;
    va_start(ap, format);
    int len = vsnprintf(line, sizeof line, format, ap);
    va_end(ap);
    if (len < 1 || len >= (int)sizeof line)
        return -1;
    int fd = open(name, O_APPEND | O_CREAT | O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0)
        return -1;
    int ok = write(fd, line, (size_t)len) == len;
    return close(fd) || !ok ? -1 : 0;
}

/* Publish the first fault before changing the intervention snapshot. The
 * supervisor never waits on log readers, archive queries, UI or the helper. */
static void fault(watch_run *run, const char *reason, int emergency) {
    // Keep the invalidation and its event bound to one owner even when
    // durable first-error publication spans an attempt handoff.
    const int id = atomic_load(&run->attempt);
    char line[384];
    int n =
        snprintf(line, sizeof line,
                 "{\"run\":\"%s\",\"fixture\":%d,\"attempt\":%d,\"mono_ns\":%lld,\"reason\":\"%s\"}\n",
                 run->run, run->fixture, id, ptm_watch_time(), reason);
    int fd = open("watch/first-error.json", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd >= 0) {
        if (n <= 0 || n >= (int)sizeof line || write(fd, line, (size_t)n) != n || fsync(fd))
            atomic_store(&run->failed, 1);
        close(fd);
    }
    if (append_record("watch/events.jsonl", "%s", line))
        atomic_store(&run->failed, 1);
#ifdef PTM_WATCH_TEST
    if (run->test_next_attempt)
        atomic_store(&run->attempt, run->test_next_attempt);
#endif
    if (id > 0) {
        char file[96];
        snprintf(file, sizeof file, "watch/invalid-%d", id);
        if (append_record(file, "%s", line))
            atomic_store(&run->failed, 1);
    }
    if (emergency) {
        if (append_record("watch/emergency", "%s", line))
            atomic_store(&run->failed, 1);
        atomic_store(&run->emergency, 1);
    }
}

/* A flock on the directory itself has no stale lockfile to remove. It
 * serializes cooperating PTM runs in the selected output domain only. */
static int output_lock(const char *expected) {
    char path[PATH_MAX];
    if (!expected || *expected != '/' || !realpath("..", path) || strcmp(expected, path))
        return -1;
    int fd = open("..", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat current, bound;
    if (fd < 0)
        return -1;
    if (fstat(fd, &current) || lstat(path, &bound) || !S_ISDIR(bound.st_mode) ||
        current.st_ino != bound.st_ino || current.st_dev != bound.st_dev ||
        current.st_uid != getuid() || (current.st_mode & 077) || flock(fd, LOCK_EX | LOCK_NB)) {
        close(fd);
        return -1;
    }
    return fd;
}

static int authorized(watch_run *run, sqlite3 *reader) {
    sqlite3_stmt *q = NULL;
    const char *sql =
        "select c.run, p.body->>'adapter',p.body->>'$.bindings.output' from control c,plan p";
    if (sqlite3_prepare_v2(reader, sql, -1, &q, NULL) != SQLITE_OK)
        return 0;
    int valid = 0;
    if (sqlite3_step(q) == SQLITE_ROW) {
        const char *id = (const char *)sqlite3_column_text(q, 0);
        const char *domain = (const char *)sqlite3_column_text(q, 1);
        uuid_t uuid;
        if (id && !uuid_parse(id, uuid) && domain) {
            run->fixture = !strcmp(domain, "metal_fixture");
            valid = run->fixture || !strcmp(domain, "godot_metal_ac_v1");
            strlcpy(run->run, id, sizeof run->run);
            const char *output = (const char *)sqlite3_column_text(q, 2);
            if (!run->fixture &&
                (!output || strlcpy(run->output, output, sizeof run->output) >= sizeof run->output))
                valid = 0;
        }
    }
    sqlite3_finalize(q);
    if (!valid || run->fixture)
        return valid;
#ifdef PTM_WATCH_TEST
    return 0;
#endif
    char boot[128], parent[PROC_PIDPATHINFO_MAXSIZE], self[PATH_MAX], path[PATH_MAX],
        expected[PATH_MAX];
    size_t boot_size = sizeof boot;
    uint32_t size = sizeof self;
    int pid = getppid();
    if (pid <= 1 || sysctlbyname("kern.bootsessionuuid", boot, &boot_size, NULL, 0) ||
        _NSGetExecutablePath(self, &size) || !realpath(self, path) ||
        proc_pidpath(pid, parent, sizeof parent) <= 0)
        return 0;
    *strrchr(path, '/') = 0;
    if (snprintf(expected, sizeof expected, "%s/ptm", path) >= PATH_MAX || strcmp(parent, expected))
        return 0;
    long long birth = ptm_watch_birth(pid);
    sql = "select l.until_s from live_gate l,control c where l.run=c.run and l.plan_hash=c.hash "
          "and l.boot=c.boot and c.boot=? and l.supervisor=? and l.birth=? and c.mode='running'";
    if (!birth || sqlite3_prepare_v2(reader, sql, -1, &q, NULL) != SQLITE_OK)
        return 0;
    sqlite3_bind_text(q, 1, boot, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(q, 2, pid);
    sqlite3_bind_int64(q, 3, birth);
    if (sqlite3_step(q) == SQLITE_ROW)
        run->until_s = sqlite3_column_int64(q, 0);
    sqlite3_finalize(q);
    return run->until_s > time(NULL);
}

int ptm_watch_mapping(pid_t pid, const char *name, unsigned long long *dev, unsigned long long *ino) {
    uint64_t address = 0;
    for (int i = 0; i < 16384; ++i) {
        struct proc_regionwithpathinfo info;
        if (proc_pidinfo(pid, PROC_PIDREGIONPATHINFO, address, &info, sizeof info) != sizeof info)
            break;
        const struct proc_regioninfo *region = &info.prp_prinfo;
        uint64_t next = region->pri_address + region->pri_size;
        if (!region->pri_size || next <= address || next < region->pri_address)
            break;
        address = next;
        const char *path = info.prp_vip.vip_path;
        if (!(region->pri_protection & VM_PROT_EXECUTE) ||
            !memchr(path, 0, sizeof info.prp_vip.vip_path) || !*path)
            continue;
        const char *base = strrchr(path, '/');
        if (!base || strcmp(base + 1, name))
            continue;
        *dev = info.prp_vip.vip_vi.vi_stat.vst_dev;
        *ino = info.prp_vip.vip_vi.vi_stat.vst_ino;
        return !!(*dev && *ino);
    }
    return 0;
}

static int permission_current(const watch_run *run, long long now);

static void *observe_windows(void *context) {
    watch_run *run = context;
    sqlite3 *reader = NULL;
    if (sqlite3_open_v2("ledger.sqlite", &reader, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW, NULL)) {
        sqlite3_close(reader);
        atomic_store(&run->failed, 1);
        return NULL;
    }
    sqlite3_busy_timeout(reader, 30);
    ptm_window_writer *writer = ptm_window_start(run->root, &run->failed);
    if (!writer) {
        sqlite3_close(reader);
        atomic_store(&run->failed, 1);
        return NULL;
    }
    ptm_instance active = {0};
    unsigned count = 0;
    unsigned long long dev = 0, ino = 0;
    while (!atomic_load(&run->stopping) && !atomic_load(&run->failed)) {
        ptm_observation row = {0};
        bool live = !ptm_instance_lookup(reader, 0, &row.owner) && !row.owner.end_ns &&
                    ptm_watch_birth(row.owner.pid) == row.owner.birth_us;
        // Losing a lookup is not an EOF. Only the direct parent's recorded
        // reap for the same owner lets the single producer enqueue the seal.
        if (active.attempt && (!live || active.attempt != row.owner.attempt)) {
            ptm_instance finished = {0};
            if (!ptm_instance_lookup(reader, active.attempt, &finished) && finished.end_ns) {
                if (ptm_window_end(writer, &finished, count))
                    break;
                active = (ptm_instance){0};
                count = 0;
            } else if (live) {
                atomic_store(&run->failed, 1);
                break;
            }
        }
        if (live) {
            atomic_store(&run->attempt, row.owner.attempt);
            if (!active.attempt)
                dev = ino = 0;
            row.front_schema = 2;
            row.front_seq = count + 1;
            row.key_window = PTM_FRONT_UNKNOWN; // Only the target can attest its own key window.
            row.begin_ns = ptm_watch_time();
            if (run->fixture) {
#ifdef PTM_FRONT_TEST
                row.permission = 1;
                ptm_watch_desktop(&row); // Isolated source, no system or window API.
#else
                row.front_ns = row.begin_ns;
                row.foreground = PTM_FRONT_TARGET;
                row.permission = row.display = row.onsite = 1;
                row.window_id = row.owner.attempt;
                row.width = 640;
                row.height = 400;
#endif
            } else {
                row.permission = permission_current(run, row.begin_ns);
                ptm_watch_desktop(&row);
            }
            if (!ino)
                ptm_watch_mapping(row.owner.pid, "libplum_clock.dylib", &dev, &ino);
            row.clock_device = dev;
            row.clock_inode = ino;
            // Timestamp before the second birth check so the sample cannot
            // postdate the same child's actual reap. Never clear permission
            // on timeout or publish a late reply under a reused PID.
            row.mono_ns = ptm_watch_time();
            if (ptm_watch_birth(row.owner.pid) == row.owner.birth_us) {
                if (row.mono_ns - row.begin_ns > 240 * PTM_MS)
                    row.foreground = PTM_FRONT_LATE;
                row.focused = row.foreground == PTM_FRONT_TARGET;
                if (!active.attempt)
                    active = row.owner;
                if (ptm_window_offer(writer, &row, ++count))
                    break;
            }
        } else
            atomic_store(&run->attempt, 0);
        usleep(50000);
    }
    if (ptm_window_stop(writer))
        fault(run, "watch.window-write-or-drain", 0);
    sqlite3_close(reader);
    return NULL;
}

/* Three resident services use datagram socket pairs. Each input, reply and
 * correlation value is copied, no borrowed storage crosses thread boundaries. */
enum { CORE, TABLE, PERMISSION, SERVICES };
typedef struct {
    unsigned long long request, generation;
    long long sent_ns;
    ptm_conditions conditions;
    int count;
} exchange;
typedef struct {
    int role, sockets[2];
    ptm_service_trace trace;
    watch_run *run;
    pthread_t thread;
    bool started;
} service;

static int channels(int pair[2]) {
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair))
        return -1;
    for (int i = 0; i < 2; i++) {
        if (fcntl(pair[i], F_SETFD, FD_CLOEXEC) || fcntl(pair[i], F_SETFL, O_NONBLOCK)) {
            close(pair[0]);
            close(pair[1]);
            return -1;
        }
    }
    return 0;
}

/* Preflight runs independently. An expired query cannot retain or renew
 * permission. A health commit never waits for the preflight API. */
static int permission_current(const watch_run *run, long long now) {
    long long stamp = atomic_load(&run->permission_ns);
    return stamp > 0 && now >= stamp && now - stamp <= PTM_HEALTH_LIMIT_NS &&
           atomic_load(&run->permission) == 1;
}

static void preflight(watch_run *run) {
    unsigned long long gen = 0;
    long long due = 0;
    while (!atomic_load(&run->stopping)) {
        long long start = ptm_watch_time();
        if (start < due) {
            usleep(20000);
            continue;
        }
        ++gen;
        ptm_gate gate = ptm_gate_new(PTM_REQUEST, gen, gen, start, 0, 0, 0);
#ifdef PTM_WATCH_TEST
        if (run->fixture && run->preflight_delay_us) {
            atomic_store(&run->test_request_start, start);
            usleep(run->preflight_delay_us);
        }
#endif
        int granted = run->fixture ? 1 : ptm_screen_permission();
        long long end = ptm_watch_time();
        ptm_reply reply = {.request = gen,
                           .generation = gen,
                           .queued_ns = start,
                           .created_ns = start,
                           .first_ns = end,
                           .last_ns = end,
                           .decoded_ns = end,
                           .identity_ns = end,
                           .committed_ns = end,
                           .valid = true,
                           .complete = true};
        int accepted = ptm_gate_update(&gate, end, &reply, PTM_WAIT) == PTM_ACCEPT;
        atomic_store(&run->permission, accepted && granted);
        atomic_store(&run->permission_ns, end);
        if (append_record("watch/events.jsonl",
                          "{\"kind\":\"permission\",\"fixture\":%d,\"start_ns\":%lld,\"end_ns\":%lld,"
                          "\"fresh\":%d,\"access\":%d}\n",
                          run->fixture, start, end, accepted, granted))
            atomic_store(&run->failed, 1);
        due = end + PTM_HEALTH_PERIOD_NS;
    }
}

static void *observe(void *context) {
    service *s = context;
    struct pollfd p = {.fd = s->sockets[1], .events = POLLIN};
    while (!atomic_load(&s->run->stopping)) {
        if (poll(&p, 1, 50) <= 0)
            continue;
        exchange row = {0};
        if (recv(p.fd, &row, sizeof row, 0) != sizeof row)
            continue;
        if (row.request != 1) {
            ptm_trace_begin(&s->trace, row.generation, row.request, row.sent_ns, ptm_watch_time());
            if (s->role == TABLE) {
                pid_t pids[8192];
                int bytes = proc_listpids(PROC_ALL_PIDS, 0, pids, sizeof pids);
                row.count = bytes > 0 && bytes < (int)sizeof pids ? bytes / (int)sizeof(pid_t) : -1;
            } else if (s->run->fixture) {
                row.conditions = (ptm_conditions){.screen = 1,
                                                  .ac = 1,
                                                  .lid = 1,
                                                  .unlocked = 1,
                                                  .pressure = 1,
                                                  .idle_ms = 120000,
                                                  .ws = s->run->ws,
                                                  .ws_birth = s->run->ws_birth};
            } else {
                ptm_watch_environment(&row.conditions);
            }
            ptm_trace_end(&s->trace, ptm_watch_time());
        }
        if (send(p.fd, &row, sizeof row, 0) != sizeof row)
            atomic_store(&s->run->failed, 1);
        if (s->role == PERMISSION) {
            preflight(s->run);
            break;
        }
    }
    return NULL;
}

static ptm_gate submit(service *s, exchange *row, long long sample, long long health) {
    row->sent_ns = ptm_watch_time();
    ptm_channel channel = row->request == 1  ? PTM_HANDSHAKE
                          : s->role == TABLE ? PTM_TABLE
                                             : PTM_REQUEST;
    ptm_gate gate =
        ptm_gate_new(channel, row->request, row->generation, row->sent_ns, 0, sample, health);
    if (send(s->sockets[0], row, sizeof *row, 0) != sizeof *row)
        ptm_gate_update(&gate, ptm_watch_time(), NULL, PTM_LOST);
    return gate;
}

static int receive_reply(service *s, ptm_gate *gate, exchange *row, ptm_reply *r) {
    struct pollfd p = {.fd = s->sockets[0], .events = POLLIN};
    while (gate->status == PTM_WAIT) {
        long long left = gate->deadline_ns - ptm_watch_time();
        if (left > 0 && poll(&p, 1, (int)((left + PTM_MS - 1) / PTM_MS)) < 0 && errno != EINTR) {
            ptm_gate_update(gate, ptm_watch_time(), NULL, PTM_LOST);
            break;
        }
        exchange incoming = {0};
        ssize_t n = recv(p.fd, &incoming, sizeof incoming, 0);
        long long received = ptm_watch_time();
        if (n == sizeof incoming) {
            ptm_reply received_reply = {.request = incoming.request,
                             .generation = incoming.generation,
                             .queued_ns = incoming.sent_ns,
                             .created_ns = gate->created_ns ? gate->created_ns : incoming.sent_ns,
                             .first_ns = received,
                             .last_ns = received,
                             .decoded_ns = ptm_watch_time(),
                             .complete = true};
            bool matched = ptm_trace_matches(gate, &received_reply);
            received_reply.valid = matched && (s->role != TABLE || incoming.count >= 0);
            received_reply.identity_ns = ptm_watch_time();
            received_reply.committed_ns = ptm_watch_time();
            ptm_gate_update(gate, received_reply.committed_ns, &received_reply, PTM_WAIT);
            if (matched)
                *r = received_reply;
            if (gate->status == PTM_ACCEPT)
                *row = incoming;
        } else {
            ptm_gate_update(gate, received, NULL, PTM_WAIT);
        }
    }
    return gate->status == PTM_ACCEPT;
}

static int start_service(service *s, watch_run *run, int role) {
    *s = (service){.role = role, .run = run};
    if (channels(s->sockets))
        return -1;
    long long queued = ptm_watch_time();
    if (start_thread(1 + role, &s->thread, observe, s)) {
        close(s->sockets[0]);
        close(s->sockets[1]);
        return -1;
    }
    s->started = true;
    long long created = ptm_watch_time();
    exchange row = {.request = 1, .generation = 1, .sent_ns = queued};
    ptm_gate gate = ptm_gate_new(PTM_HANDSHAKE, 1, 1, queued, created, 0, 0);
    if (send(s->sockets[0], &row, sizeof row, 0) != sizeof row)
        return -1;
    ptm_reply reply = {0};
    int accepted = receive_reply(s, &gate, &row, &reply);
    if (append_record("watch/events.jsonl",
                      "{\"kind\":\"handshake\",\"role\":%d,\"queued\":%lld,\"created\":%lld,\"done\":%"
                      "lld,\"ok\":%d}\n",
                      role, queued, created, (long long)gate.terminal_ns, accepted))
        return -1;
    return accepted ? 0 : -1;
}

/* Only metadata crosses to the consumer. The two stream readers have distinct
 * descriptors. Archive rows come from an independent query after delivery. */
typedef struct {
    ptm_log_row log;
    int lane, seq;
    long long raw_ns;
} observation;

typedef struct {
    watch_run *run;
    int endpoint;
    int lane, fd;
    pid_t child;
    int rows, footer, ws;
    bool intro_seen;
    char *line;
    size_t used;
} reader;

// macOS 27.3.1 writes the normalized predicate to stdout before NDJSON.
// Accept that exact preamble once on each matching live pipe. Never treat
// it as a log event, heartbeat, receipt, archive row or proof of readiness.
static bool stream_intro(const reader *lane, const char *line, size_t size) {
    if (lane->run->fixture || lane->intro_seen || lane->rows || lane->footer ||
        (lane->lane != 0 && lane->lane != 2) || !size || line[0] != 'F')
        return false;
    char expected[384];
    const char *faults = "((processIdentifier == 0 OR process == \"WindowServer\") AND "
                         "(logType == 16 OR logType == 17))";
    int n = snprintf(expected, sizeof expected,
                     "Filtering the log data using \"(subsystem == \"org.plumlab.TestMonitor.watch\" "
                     "AND processIdentifier == %d) OR %s OR processIdentifier == %d\"",
                     getpid(), lane->lane == 0 ? faults : "FALSEPREDICATE",
                     lane->lane == 0 ? -1 : lane->run->ws);
    return n > 0 && (size_t)n < sizeof expected && size == (size_t)n &&
           !memcmp(line, expected, size);
}

static int emit_row(reader *lane, const char *line, size_t size) {
    watch_run *run = lane->run;
    if (stream_intro(lane, line, size)) {
        lane->intro_seen = true;
        return 0;
    }
    ptm_log_row item = ptm_watch_parse(line, size, run->nonce, getpid(), run->ws);
    if (item.kind == PTM_LOG_INVALID || lane->footer)
        return -1;
    if (item.kind == PTM_LOG_FOOTER) {
        if (lane->lane != 4 || item.count != lane->rows || !lane->rows)
            return -1;
        lane->footer = 1;
        return 0;
    }
    lane->rows++;
    lane->ws += item.ws;
    if (item.kind == PTM_LOG_IGNORE)
        return 0;
    if (!run->fixture && lane->lane != 4 && (item.ws || item.kind == PTM_LOG_HEARTBEAT)) {
        long long age = wall() - item.wall_ns;
        if (age < -PTM_SECOND || age >= (item.ws ? 9 : 5) * PTM_SECOND)
            return -1;
    }
    observation receipt = {
        .log = item, .lane = lane->lane, .seq = lane->rows, .raw_ns = ptm_watch_time()};
    if (item.kind == PTM_LOG_MARKER && lane->lane < 4 &&
        append_record(lane->lane == 0 ? "watch/markers-a.jsonl" : "watch/markers-b.jsonl",
                      "{\"run\":\"%s\",\"fixture\":%d,\"session\":\"%s\",\"pid\":%d,"
                      "\"route\":%d,\"number\":%d,\"seq\":%d,\"raw_ns\":%lld,\"ack_ns\":%lld}\n",
                      run->run, run->fixture, run->nonce, item.pid, lane->lane, item.number, lane->rows,
                      receipt.raw_ns, receipt.raw_ns))
        return -1;
    return send(lane->endpoint, &receipt, sizeof receipt, 0) == sizeof receipt ? 0 : -1;
}

static int drain(reader *lane) {
    char buf[16384];
    ssize_t n = read(lane->fd, buf, sizeof buf);
    if (n < 0)
        return errno == EAGAIN || errno == EINTR ? 0 : -1;
    if (!n) {
        if (lane->used && emit_row(lane, lane->line, lane->used))
            return -1;
        lane->used = 0;
        return 1;
    }
    for (ssize_t i = 0; i < n; i++) {
        if (buf[i] == '\n') {
            if (lane->used && emit_row(lane, lane->line, lane->used))
                return -1;
            lane->used = 0;
        } else {
            if (lane->used >= 1U << 20)
                return -1;
            lane->line[lane->used++] = buf[i];
        }
    }
    return 0;
}

typedef struct {
    watch_run *run;
    int input;
    atomic_int done;
} consumer;

static void *consume(void *context) {
    consumer *c = context;
    watch_run *run = c->run;
    struct pollfd p = {.fd = c->input, .events = POLLIN};
    long long kernel = 0, server = 0;
    while (1) {
        int ready = poll(&p, 1, 40);
        if (ready <= 0) {
            if (atomic_load(&c->done))
                break;
            continue;
        }
        observation r;
        if (recv(p.fd, &r, sizeof r, 0) != sizeof r) {
            atomic_store(&run->failed, 1);
            break;
        }
        long long now = ptm_watch_time();
        int lane = r.lane;
        if (r.log.kind == PTM_LOG_MARKER) {
            const char *file = lane == 0   ? "watch/markers-a.jsonl"
                               : lane == 2 ? "watch/markers-b.jsonl"
                                           : "watch/archive.jsonl";
            for (int k = lane; k <= lane + (lane < 4); k++) {
                if (ptm_record_marker(&run->markers, k, r.log.number) ||
                    ((k != lane || lane == 4) &&
                     append_record(
                         file,
                         "{\"run\":\"%s\",\"fixture\":%d,\"session\":\"%s\",\"pid\":%d,"
                         "\"route\":%d,\"number\":%d,\"seq\":%d,\"raw_ns\":%lld,\"ack_ns\":%lld}\n",
                         run->run, run->fixture, run->nonce, r.log.pid, k, r.log.number, r.seq,
                         r.raw_ns, now))) {
                    atomic_store(&run->failed, 1);
                    break;
                }
            }
            atomic_store(&run->delivered, ptm_received(&run->markers));
        }
        if (lane == 0 && r.log.kind == PTM_LOG_HEARTBEAT)
            atomic_store(&run->primary_ns, r.raw_ns);
        if (lane == 2 && r.log.ws)
            atomic_store(&run->ws_ns, r.raw_ns);
        if (r.log.kind == PTM_LOG_WARNING || r.log.kind == PTM_LOG_FAULT) {
            if (append_record("watch/events.jsonl",
                              "{\"kind\":\"graphics-observation\",\"source\":%d,\"class\":%d,"
                              "\"lane\":%d,\"raw_ns\":%lld,\"consumed_ns\":%lld}\n",
                              r.log.pid, r.log.kind, lane, r.raw_ns, now))
                atomic_store(&run->failed, 1);
            if (r.log.kind == PTM_LOG_FAULT) {
                long long at = r.log.wall_ns;
                if (r.log.ws)
                    server = at;
                else if (r.log.pid == 0)
                    kernel = at;
                if (kernel && server && llabs(server - kernel) <= 2 * PTM_SECOND &&
                    !atomic_load(&run->emergency))
                    fault(run, "corroborated-gpu-failure", 1);
            }
        }
    }
    return NULL;
}

static int start_reader(reader *r, watch_run *run, int endpoint, int lane) {
    *r = (reader){.run = run, .endpoint = endpoint, .lane = lane, .fd = -1, .line = malloc(1U << 20)};
    return r->line ? 0 : -1;
}

static int close_reader(reader *r, int expected) {
    if (r->fd >= 0)
        close(r->fd);
    int status = 0;
    if (r->child > 0) {
        pid_t pid = 0;
        for (int i = 0; i < 100; i++) {
            pid = waitpid(r->child, &status, WNOHANG);
            if (pid == r->child || (pid < 0 && errno != EINTR))
                break;
            /* A child that has not been reaped cannot have its PID reused.
             * Confirm kernel parenthood too. No other process is signalled. */
            if ((i == 0 && !expected) || i == 50) {
                struct proc_bsdinfo info;
                if (proc_pidinfo(r->child, PROC_PIDTBSDINFO, 0, &info, sizeof info) == sizeof info &&
                    info.pbi_ppid == (unsigned)getpid())
                    kill(r->child, i ? SIGKILL : SIGTERM);
            }
            usleep(10000);
        }
        if (pid != r->child || (expected && status))
            status = -1;
    }
    free(r->line);
    r->line = NULL;
    r->fd = -1;
    r->child = 0;
    return expected && (status || !r->footer || !r->ws) ? -1 : 0;
}

/* In the fixture domain use two kernel pipes and a separately opened
 * archive file. No live log reader, pulse or clock extension is called. */
static int fixture_delivery(watch_run *run, int endpoint) {
#ifdef PTM_FRONT_TEST
    // The isolated data source can hold the main callback open while the
    // normal transport path delivers its markers or an emergency control.
    if (ptm_front_test_delivery()) {
        for (int i = 0; i < 2; ++i) {
            observation o = {.lane = i * 2, .raw_ns = ptm_watch_time(),
                             .log = {.kind = PTM_LOG_FAULT, .ws = i, .pid = i ? 123 : 0,
                                     .wall_ns = wall()}};
            if (send(endpoint, &o, sizeof o, 0) != sizeof o)
                return -1;
        }
        return 0;
    }
#endif
    reader lanes[3] = {0};
    int write_ends[2] = {-1, -1}, file = -1, rc = -1;
    char archive[160];
    snprintf(archive, sizeof archive, "watch/fixture-%s.ndjson", run->nonce);
    for (int i = 0; i < 3; i++)
        lanes[i].fd = -1;
    for (int i = 0; i < 3; i++) {
        if (start_reader(&lanes[i], run, endpoint, 2 * i))
            goto end;
        if (i < 2) {
            int pair[2];
            if (pipe(pair))
                goto end;
            lanes[i].fd = pair[0];
            write_ends[i] = pair[1];
        }
    }
    file = open(archive, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (file < 0)
        goto end;
    for (int i = 0; i < PTM_MARKS; i++) {
        char line[512];
        int n = snprintf(line, sizeof line,
                         "{\"eventType\":\"logEvent\",\"subsystem\":\"org.plumlab.TestMonitor.watch\","
                         "\"processID\":%d,\"eventMessage\":\"PTMW1-%s-%d\"}\n",
                         getpid(), run->nonce, i);
        if (append_record("watch/events.jsonl",
                          "{\"kind\":\"marker-send\",\"fixture\":1,\"number\":%d,\"mono_ns\":%lld}\n",
                          i, ptm_watch_time()) ||
            write(write_ends[0], line, (size_t)n) != n || write(write_ends[1], line, (size_t)n) != n ||
            write(file, line, (size_t)n) != n)
            goto end;
    }
    if (dprintf(file,
                "{\"eventType\":\"logEvent\",\"processID\":%d}\n"
                "{\"finished\":1,\"count\":9}\n",
                run->ws) < 0 ||
        fsync(file))
        goto end;
    close(file);
    file = -1;
    lanes[2].fd = open(archive, O_RDONLY | O_NOFOLLOW);
    if (lanes[2].fd < 0)
        goto end;
    for (int i = 0; i < 3; i++) {
        if (i < 2) {
            close(write_ends[i]);
            write_ends[i] = -1;
        }
        int status = 0;
        while (!(status = drain(&lanes[i]))) {
        }
        if (status != 1)
            goto end;
    }
    rc = 0;
end:
    for (int i = 0; i < 2; i++)
        if (write_ends[i] >= 0)
            close(write_ends[i]);
    if (file >= 0)
        close(file);
    for (int i = 0; i < 3; i++)
        if (close_reader(&lanes[i], i == 2))
            rc = -1;
    return rc;
}

static int log_reader(reader *r, watch_run *run, int endpoint, int lane, time_t first, time_t last) {
    if (run->fixture || !run->until_s || time(NULL) >= run->until_s ||
        start_reader(r, run, endpoint, lane))
        return -1;
    char predicate[1024], start[48], end[48];
    const char *faults = "(processIdentifier == 0 OR process == \"WindowServer\") AND "
                         "(messageType == error OR messageType == fault)";
    snprintf(predicate, sizeof predicate,
             "(subsystem == \"org.plumlab.TestMonitor.watch\" AND processIdentifier == %d) OR "
             "(%s) OR (processIdentifier == %d)",
             getpid(), lane == 2 ? "FALSEPREDICATE" : faults, lane == 0 ? -1 : run->ws);
    char *stream[] = {"/usr/bin/log", "stream",      "--level", "info", "--style",
                      "ndjson",       "--predicate", predicate, NULL};
    char *show[] = {"/usr/bin/log", "show",  "--style", "ndjson",      "--info",  "--loss", "--start",
                    start,          "--end", end,       "--predicate", predicate, NULL};
    if (lane == 4) {
        struct tm t;
        localtime_r(&first, &t);
        strftime(start, sizeof start, "%Y-%m-%d %H:%M:%S", &t);
        localtime_r(&last, &t);
        strftime(end, sizeof end, "%Y-%m-%d %H:%M:%S", &t);
    }
    int pair[2];
    if (pipe(pair))
        return -1;
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    int rc = posix_spawn_file_actions_init(&actions);
    if (!rc) {
        rc = posix_spawnattr_init(&attr);
        if (!rc) {
            char *env[] = {"LANG=en_US.UTF-8", "PATH=/usr/bin:/bin", NULL};
            rc = posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT) ||
                 posix_spawn_file_actions_adddup2(&actions, pair[1], 1) ||
                 posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0) ||
                 posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0) ||
                 posix_spawn(&r->child, stream[0], &actions, &attr, lane == 4 ? show : stream, env);
            posix_spawnattr_destroy(&attr);
        }
        posix_spawn_file_actions_destroy(&actions);
    }
    close(pair[1]);
    r->fd = pair[0];
    return rc || fcntl(r->fd, F_SETFL, O_NONBLOCK) < 0 ? -1 : 0;
}

static int live_delivery(watch_run *run, int endpoint) {
    reader lanes[3] = {{.fd = -1}, {.fd = -1}, {.fd = -1}};
    int rc = -1;
    time_t begin = time(NULL), archive_end = 0;
    long long pulse_ns = 0, marker_ns = 0, query_ns = 0, stop_ns = 0;
    int sent = 0;
    if (log_reader(&lanes[0], run, endpoint, 0, 0, 0) || log_reader(&lanes[1], run, endpoint, 2, 0, 0))
        goto end;
    os_log_t publisher = os_log_create("org.plumlab.TestMonitor.watch", "Delivery");
    while (time(NULL) < run->until_s) {
        long long now = ptm_watch_time();
        if (atomic_load(&run->stopping) && !stop_ns)
            stop_ns = now;
        if (stop_ns && now - stop_ns > 12 * PTM_SECOND)
            goto end;
        if (!pulse_ns || now - pulse_ns >= PTM_SECOND) {
            os_log_with_type(publisher, OS_LOG_TYPE_DEFAULT, "PTMW1-%{public}s-pulse", run->nonce);
            pulse_ns = now;
        }
        if (sent < PTM_MARKS && atomic_load(&run->primary_ns) && atomic_load(&run->ws_ns) &&
            (!marker_ns || now - marker_ns >= 50 * PTM_MS)) {
            marker_ns = now;
            if (append_record(
                    "watch/events.jsonl",
                    "{\"kind\":\"marker-send\",\"fixture\":0,\"number\":%d,\"mono_ns\":%lld}\n", sent,
                    now))
                goto end;
            os_log_with_type(publisher, OS_LOG_TYPE_DEFAULT, "PTMW1-%{public}s-%{public}d", run->nonce,
                             sent);
            sent++;
        }
        if (lanes[2].fd < 0 &&
            ((sent == PTM_MARKS && !archive_end && now - marker_ns >= 3 * PTM_SECOND) ||
             (archive_end && time(NULL) - archive_end >= 30) ||
             (stop_ns && now - stop_ns >= 2 * PTM_SECOND))) {
            time_t from = archive_end ? archive_end : begin;
            archive_end = time(NULL);
            if (archive_end <= from || log_reader(&lanes[2], run, endpoint, 4, from, archive_end))
                goto end;
            query_ns = now;
        }
        if (lanes[2].fd >= 0 && now - query_ns > 12 * PTM_SECOND)
            goto end;
        struct pollfd p[3];
        for (int i = 0; i < 3; i++)
            p[i] = (struct pollfd){.fd = lanes[i].fd, .events = POLLIN};
        int count = poll(p, 3, 20);
        if (count < 0 && errno != EINTR)
            goto end;
        for (int i = 0; i < 3 && count > 0; i++) {
            if (!p[i].revents)
                continue;
            int drained = drain(&lanes[i]);
            if (!drained)
                continue;
            if (i != 2 || drained < 0 || close_reader(&lanes[2], 1))
                goto end;
            if (append_record(
                    "watch/events.jsonl",
                    "{\"kind\":\"archive\",\"end_s\":%lld,\"rows\":%d,\"ws\":%d,\"mono_ns\":%lld}\n",
                    (long long)archive_end, lanes[2].rows, lanes[2].ws, ptm_watch_time()))
                goto end;
            atomic_store(&run->archive_ns, ptm_watch_time());
            if (stop_ns && query_ns > stop_ns) {
                rc = 0;
                goto end;
            }
        }
    }
end:
    for (int i = 0; i < 3; i++)
        close_reader(&lanes[i], 0);
    return rc;
}

static void *observations(void *context) {
    watch_run *run = context;
    int pair[2];
    if (channels(pair)) {
        atomic_store(&run->failed, 1);
        return NULL;
    }
    consumer c = {.run = run, .input = pair[0]};
    pthread_t thread;
    int rc = start_thread(6, &thread, consume, &c);
    if (!rc) {
        rc = run->fixture ? fixture_delivery(run, pair[1]) : live_delivery(run, pair[1]);
        atomic_store(&c.done, 1);
        join_thread(thread);
    }
    close(pair[0]);
    close(pair[1]);
    if (rc || atomic_load(&run->delivered) != 40) {
        fault(run, "watch.delivery-or-tail", 0);
        atomic_store(&run->failed, 1);
    } else if (run->fixture)
        atomic_store(&run->archive_ns, ptm_watch_time());
    return NULL;
}

static int complete_markers(watch_run *run, ptm_readiness *state) {
    /* A consumer publishes the count only after the corresponding disk write.
     * No unacknowledged marker, table or pulse can advance core health. */
    if (atomic_load(&run->delivered) != 40 || !atomic_load(&run->archive_ns))
        return 0;
    /* The consumer published its masks before the release-store of 40.
       Mutations after this point, including duplicates, invalidate the session. */
    for (int i = 0; i < PTM_LANES; i++)
        state->delivery.masks[i] = (1U << PTM_MARKS) - 1;
    return 1;
}

static int simulated_idle(ptm_readiness *state) {
    for (int i = 1; i <= 43; i++) {
        long long now = PTM_SECOND + (i - 1) * PTM_HEALTH_PERIOD_NS;
        ptm_gate gate = ptm_gate_new(PTM_CORE, i, i, now, 0, now, state->health.last_ns);
        ptm_reply reply = {.request = i,
                           .generation = i,
                           .queued_ns = now,
                           .created_ns = now,
                           .first_ns = now,
                           .last_ns = now,
                           .decoded_ns = now,
                           .identity_ns = now,
                           .committed_ns = now,
                           .valid = true,
                           .complete = true};
        ptm_gate_update(&gate, now, &reply, PTM_WAIT);
        ptm_ready_update(state, &gate, true, true);
        if (append_record("watch/events.jsonl",
                          "{\"kind\":\"fixture-simulated-idle\",\"clock\":\"controlled\",\"n\":%d,"
                          "\"simulated_ns\":%lld,\"qualified\":%d}\n",
                          i, now, state->qualified))
            return -1;
    }
    if (!state->qualified)
        return -1;
    /* Do not let a synthetic timestamp become a real health timestamp. */
    state->health = (ptm_watch){0};
    return 0;
}

static int fresh_transport(watch_run *run, long long now) {
    if (!permission_current(run, now))
        return 0;
    if (run->fixture)
        return !atomic_load(&run->failed);
    long long a = atomic_load(&run->primary_ns), b = atomic_load(&run->ws_ns);
    long long disk = atomic_load(&run->archive_ns);
    return a && b && disk && now - a < 7 * PTM_SECOND && now - b < 9 * PTM_SECOND &&
           now - disk <= 45 * PTM_SECOND && !atomic_load(&run->failed);
}

static int commit(watch_run *run, service services[], ptm_readiness *state, ptm_snapshot *snap,
                  ptm_conditions *previous, unsigned long long generation) {
    long long begin = ptm_watch_time(), last = state->health.held ? 0 : state->health.last_ns;
    exchange rows[SERVICES] = {0};
    ptm_gate gates[SERVICES];
    ptm_reply replies[SERVICES] = {0};
    for (int i = 0; i < PERMISSION; i++) {
        rows[i].generation = generation;
        rows[i].request = generation * SERVICES + i;
        gates[i] = submit(&services[i], &rows[i], begin, last);
    }
    int core_ok = receive_reply(&services[CORE], &gates[CORE], &rows[CORE], &replies[CORE]);
    int permission = permission_current(run, ptm_watch_time());
    ptm_conditions *sample = &rows[CORE].conditions;
    long long valid_at = ptm_watch_time();
    bool complete = core_ok && permission && sample->ac && sample->screen && sample->unlocked &&
                    sample->lid && !sample->low_power && sample->ws == run->ws &&
                    sample->ws_birth == run->ws_birth && sample->swapouts >= 0 &&
                    sample->swap_bytes >= 0 && (sample->pressure == 1 || sample->pressure == 2) &&
                    sample->thermal == 0 && sample->idle_ms >= 30000 && fresh_transport(run, valid_at);
    bool paging = previous->swapouts >= 0 &&
                  (sample->swapouts != previous->swapouts || sample->swap_bytes > previous->swap_bytes);
    if (core_ok)
        *previous = *sample;
    ptm_gate core = ptm_gate_new(PTM_CORE, rows[CORE].request, generation, begin, 0, begin, last);
    ptm_reply done = replies[CORE];
    done.queued_ns = done.created_ns = begin;
    done.identity_ns = valid_at;
    done.committed_ns = ptm_watch_time();
    ptm_gate_update(&core, done.committed_ns, &done, complete ? PTM_WAIT : PTM_LOST);
    if (core.status == PTM_WAIT)
        ptm_gate_update(&core, ptm_watch_time(), NULL, PTM_LOST);
    bool was_held = state->health.held;
    bool ready = ptm_ready_update(state, &core, complete, !paging);
    const char *reason = !core_ok                                           ? "watch.core-timeout"
                         : !permission                                      ? "watch.permission"
                         : !sample->screen                                  ? "watch.screen"
                         : !sample->unlocked                                ? "watch.console"
                         : !sample->ac || !sample->lid || sample->low_power ? "watch.power"
                         : sample->ws != run->ws || sample->ws_birth != run->ws_birth
                             ? "watch.ws-identity"
                         : sample->thermal != 0            ? "watch.thermal"
                         : sample->idle_ms < 30000         ? "watch.active-input"
                         : !fresh_transport(run, valid_at) ? "watch.route-stale"
                                                           : "watch.core-blind";
    if (state->health.held && !was_held)
        fault(run, reason, 0);
    if (atomic_load(&run->emergency))
        return -1;
    ptm_service_times ct = ptm_trace_get(&services[CORE].trace, &gates[CORE], &replies[CORE]);
    if (append_record(
            "watch/events.jsonl",
            "{\"kind\":\"core\",\"fixture\":%d,\"generation\":%llu,\"queued_ns\":%lld,"
            "\"reply_ns\":%lld,\"decoded_ns\":%lld,\"identity_ns\":%lld,\"committed_ns\":%lld,"
            "\"deadline_ns\":%lld,\"status\":%d,\"held\":%d,\"blind_from\":%lld,"
            "\"blind_until\":%lld,\"permission\":%d,\"screen\":%d,\"console\":%d,\"ac\":%d,"
            "\"lid\":%d,\"low_power\":%d,\"idle_ms\":%lld,\"thermal\":%d,\"pressure\":%d,"
            "\"swapouts\":%lld,\"swap_bytes\":%lld,\"qualified\":%d,"
            "\"timing_schema\":1,\"request_id\":%llu,\"sent_ns\":%lld,\"health_base_ns\":%lld,"
            "\"request_deadline_ns\":%lld,\"decision_ns\":%lld,\"request_status\":%d,"
            "\"worker_begin_ns\":%lld,\"worker_end_ns\":%lld}\n",
            run->fixture, generation, begin, ct.reply_ns,
            (long long)done.decoded_ns, valid_at, (long long)core.terminal_ns,
            (long long)core.deadline_ns, core.status, state->health.held,
            (long long)state->health.blind_from_ns, (long long)state->health.blind_until_ns, permission,
            sample->screen, sample->unlocked, sample->ac, sample->lid, sample->low_power,
            sample->idle_ms, sample->thermal, sample->pressure, sample->swapouts, sample->swap_bytes,
            ready, rows[CORE].request, rows[CORE].sent_ns, last,
            (long long)gates[CORE].deadline_ns, (long long)gates[CORE].terminal_ns,
            gates[CORE].status, ct.begin_ns, ct.end_ns))
        return -1;
    snap->committed = state->health.last_ns;
    snap->generation = (long long)generation;
    snap->condition = ready ? 0 : PTM_WAITING;
    strlcpy(snap->reason,
            ready                ? "ok"
            : state->health.held ? reason
                                 : "watch.stabilizing",
            sizeof snap->reason);
    if (ptm_write_status(run->root, snap))
        return -1;
    /* Optional table is checked after core commit. A timeout can never
       refresh the heartbeat or cancel a healthy target. */
    int table = receive_reply(&services[TABLE], &gates[TABLE], &rows[TABLE], &replies[TABLE]);
    ptm_service_times tt = ptm_trace_get(&services[TABLE].trace, &gates[TABLE], &replies[TABLE]);
    if (append_record("watch/events.jsonl",
                      "{\"kind\":\"table\",\"generation\":%llu,\"sent_ns\":%lld,\"end_ns\":%lld,"
                      "\"valid\":%d,\"count\":%d,\"timing_schema\":1,\"request_id\":%llu,"
                      "\"sample_ns\":%lld,\"health_base_ns\":%lld,\"request_deadline_ns\":%lld,"
                      "\"decision_ns\":%lld,\"request_status\":%d,\"reply_ns\":%lld,"
                      "\"worker_begin_ns\":%lld,\"worker_end_ns\":%lld}\n",
                      generation, rows[TABLE].sent_ns, (long long)gates[TABLE].terminal_ns, table,
                      table ? rows[TABLE].count : -1, rows[TABLE].request, begin, last,
                      (long long)gates[TABLE].deadline_ns, (long long)gates[TABLE].terminal_ns,
                      gates[TABLE].status, tt.reply_ns, tt.begin_ns, tt.end_ns))
        return -1;
    return 0;
}

int ptm_watch_worker(const char *root) {
    struct stat st;
    char canonical[PATH_MAX];
    if (!root || *root != '/' || !realpath(root, canonical) || strcmp(root, canonical) ||
        lstat(root, &st) || !S_ISDIR(st.st_mode) || st.st_uid != getuid() || (st.st_mode & 077) ||
        chdir(root))
        return 64;
    umask(077);
    watch_run run = {0};
    strlcpy(run.root, root, sizeof run.root);
    sqlite3 *reader = NULL;
    int valid =
        !sqlite3_open_v2("ledger.sqlite", &reader, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW, NULL) &&
        authorized(&run, reader);
    sqlite3_close(reader);
    if (!valid)
        return 77;
    uuid_t uuid;
    uuid_generate(uuid);
    uuid_unparse_lower(uuid, run.nonce);
    if ((mkdir("watch", 0700) && errno != EEXIST) || lstat("watch", &st) || !S_ISDIR(st.st_mode) ||
        (st.st_mode & 077) || st.st_uid != getuid() ||
        (mkdir("watch/windows", 0700) && errno != EEXIST) || lstat("watch/windows", &st) ||
        !S_ISDIR(st.st_mode) || (st.st_mode & 077) || st.st_uid != getuid())
        return 73;
    int lock = open("watch/worker.lock", O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lock < 0)
        return 73;
    if (flock(lock, LOCK_EX | LOCK_NB)) {
        close(lock);
        return 73;
    }
    signal(SIGTERM, stop);
    signal(SIGINT, stop);
    signal(SIGPIPE, SIG_IGN);
    ptm_snapshot snap = {.worker = getpid(),
                         .birth = ptm_watch_birth(getpid()),
                         .fixture = run.fixture,
                         .condition = PTM_WAITING,
                         .reason = "watch.starting"};
    strlcpy(snap.run, run.run, sizeof snap.run);
    if (ptm_write_status(root, &snap)) {
        close(lock);
        return 74;
    }
    int exclusive = -1;
    if (run.fixture) {
        run.ws = getpid() + 1;
        run.ws_birth = 1;
    } else {
        while ((exclusive = output_lock(run.output)) < 0) {
            if (strcmp(snap.reason, "watch.output-busy")) {
                fault(&run, "watch.output-busy", 0);
                strlcpy(snap.reason, "watch.output-busy", sizeof snap.reason);
                if (ptm_write_status(root, &snap)) {
                    close(lock);
                    return 74;
                }
            }
            if (interrupted || !access("finish", F_OK) || time(NULL) >= run.until_s || getppid() == 1) {
                close(lock);
                return 75;
            }
            usleep(250000);
        }
        ptm_conditions initial;
        ptm_watch_environment(&initial);
        run.ws = initial.ws;
        run.ws_birth = initial.ws_birth;
        if (!initial.ws || !initial.ws_birth) {
            fault(&run, "watch.ws-missing", 0);
            close(exclusive);
            close(lock);
            return 77;
        }
    }
    service helpers[SERVICES] = {0};
    int rc = 0;
    pid_t parent = getppid();
    pthread_t transport, windows;
    bool have_transport = false, have_windows = false;
    for (int i = 0; i < SERVICES; i++) {
        if (start_service(&helpers[i], &run, i)) {
            fault(&run, "watch.handshake", 0);
            rc = 70;
            goto cleanup;
        }
    }
    have_transport = !start_thread(4, &transport, observations, &run);
    have_windows = have_transport && !start_thread(5, &windows, observe_windows, &run);
    if (!have_windows) {
        fault(&run, "watch.thread-start", 0);
        rc = 70;
        goto cleanup;
    }
    ptm_readiness state = {0};
    ptm_conditions previous = {.swapouts = -1};
    long long started = ptm_watch_time(), next = started;
    unsigned long long generation = 1;
    bool markers = false;
    while (!interrupted && access("finish", F_OK) && getppid() == parent &&
           (run.fixture || time(NULL) < run.until_s)) {
        long long now = ptm_watch_time();
        if (atomic_load(&run.emergency) || atomic_load(&run.failed)) {
            rc = 74;
            break;
        }
        if (!markers) {
            markers = complete_markers(&run, &state);
            if (!markers) {
                if (now - started > 45 * PTM_SECOND) {
                    fault(&run, "watch.delivery-timeout", 0);
                    rc = 75;
                    break;
                }
                usleep(10000);
                continue;
            }
            if (append_record(
                    "watch/events.jsonl",
                    "{\"kind\":\"delivery\",\"fixture\":%d,\"receipts\":40,\"mono_ns\":%lld}\n",
                    run.fixture, now) ||
                (run.fixture && simulated_idle(&state))) {
                rc = 74;
                break;
            }
        }
        if (state.health.last_ns && !state.health.held &&
            now - state.health.last_ns > PTM_HEALTH_LIMIT_NS) {
            ptm_gate gate =
                ptm_gate_new(PTM_HEALTH, generation, generation, next, 0, 0, state.health.last_ns);
            ptm_gate_update(&gate, now, NULL, PTM_WAIT);
            ptm_ready_update(&state, &gate, false, false);
            fault(&run, "watch.health-timeout", 0);
        }
        if (!fresh_transport(&run, now) && !state.health.held)
            next = now;
        if (now >= next) {
            if (commit(&run, helpers, &state, &snap, &previous, ++generation)) {
                rc = 74;
                break;
            }
            if (run.fixture && !snap.condition && !state.qualified) {
                rc = 70;
                break;
            }
            if (run.fixture && state.health.held && !atomic_load(&run.failed)) {
                ptm_readiness simulated = {.delivery = state.delivery};
                if (simulated_idle(&simulated)) {
                    rc = 74;
                    break;
                }
                state.stable_ns = simulated.stable_ns;
                state.first_ns = simulated.first_ns;
                state.points = simulated.points;
                state.qualified = true;
            }
            next = state.health.held ? ptm_watch_time() + PTM_SECOND
                                     : state.health.last_ns + PTM_HEALTH_PERIOD_NS;
        }
        usleep(10000);
    }
cleanup:
    if (atomic_load(&loop_failure)) {
        fault(&run, "watch.main-loop", 0);
        rc = 70;
    }
    snap.condition = atomic_load(&run.emergency) ? PTM_EMERGENCY : PTM_WAITING;
    strlcpy(snap.reason, rc ? "watch.interrupted" : "watch.closed", sizeof snap.reason);
    if (ptm_write_status(root, &snap))
        rc = 74;
    atomic_store(&run.stopping, 1);
    if (have_transport)
        join_thread(transport);
    if (have_windows)
        join_thread(windows);
    for (int i = 0; i < SERVICES; i++) {
        if (!helpers[i].started)
            continue;
        join_thread(helpers[i].thread);
        close(helpers[i].sockets[0]);
        close(helpers[i].sockets[1]);
    }
    if (atomic_load(&run.failed))
        rc = 74;
    if (append_record("watch/events.jsonl", "{\"kind\":\"tail\",\"rc\":%d,\"mono_ns\":%lld}\n", rc,
                      ptm_watch_time()))
        rc = 74;
    if (exclusive >= 0)
        close(exclusive);
    close(lock);
    return rc;
}

#ifndef PTM_WATCH_TEST
int main(int argc, char **argv) {
    // Query this exact signed helper. A different responsible process may
    // yield different access. No request, marker, log reader, ledger or G0.
    if (argc == 2 && !strcmp(argv[1],"--preflight")) {
        ptm_conditions env = {0};
        ptm_watch_environment(&env);
        long long start = ptm_watch_time();
        int access = ptm_screen_permission();
        long long elapsed = ptm_watch_time() - start;
        printf("{\"offline\":true,\"unix_s\":%lld,\"uid\":%u,\"pid\":%d,"
               "\"access\":%d,\"fresh\":%d,\"elapsed_ns\":%lld,\"screen\":%d,"
               "\"ws\":%d,\"ws_birth\":%lld,\"ac\":%d,\"lid\":%d,\"unlocked\":%d,"
               "\"low_power\":%d,\"thermal\":%d,\"pressure\":%d,\"swapouts\":%lld,"
               "\"swap_bytes\":%lld}\n", (long long)time(NULL),getuid(),getpid(),access,
               elapsed < 240 * PTM_MS,elapsed,env.screen,env.ws,env.ws_birth,env.ac,env.lid,
               env.unlocked,env.low_power,env.thermal,env.pressure,env.swapouts,env.swap_bytes);
        return 0;
    }
    return argc == 2 ? ptm_watch_main(argv[1]) : 64;
}
#endif

#ifdef PTM_WATCH_TEST
/* Synthetic messages enter the same bounded datagram reader as production.
 * These hooks are absent from the shipping helper. No live receipt is made. */
static bool intro_test(void) {
    watch_run source = {.ws = 448};
    char first[384], second[384];
    int a = snprintf(first, sizeof first, "Filtering the log data using \"(subsystem == "
                     "\"org.plumlab.TestMonitor.watch\" AND processIdentifier == %d) OR "
                     "((processIdentifier == 0 OR process == \"WindowServer\") AND "
                     "(logType == 16 OR logType == 17)) OR processIdentifier == -1\"", getpid());
    int b = snprintf(second, sizeof second, "Filtering the log data using \"(subsystem == "
                     "\"org.plumlab.TestMonitor.watch\" AND processIdentifier == %d) OR "
                     "FALSEPREDICATE OR processIdentifier == 448\"", getpid());
    reader r = {.run = &source, .lane = 0, .endpoint = -1};
    if (a <= 0 || b <= 0 || (size_t)a >= sizeof first || (size_t)b >= sizeof second ||
        emit_row(&r, first, a) || r.rows || r.ws || !r.intro_seen ||
        emit_row(&r, first, a) != -1 || emit_row(&r, "bad", 3) != -1)
        return false;
    r = (reader){.run = &source, .lane = 2, .endpoint = -1};
    if (emit_row(&r, first, a) != -1 || emit_row(&r, second, b - 1) != -1 ||
        emit_row(&r, second, b) || r.rows || r.ws || !r.intro_seen)
        return false;
    r = (reader){.run = &source, .lane = 4, .endpoint = -1};
    if (emit_row(&r, second, b) != -1 || emit_row(&r, first, a) != -1)
        return false;
    r.lane = 2;
    source.ws++;
    if (emit_row(&r, second, b) != -1)
        return false;
    source.ws--;
    const char data[] = "{\"eventType\":\"activityCreateEvent\"}";
    if (emit_row(&r, data, sizeof data - 1) || r.rows != 1 || emit_row(&r, second, b) != -1)
        return false;
    r = (reader){.run = &source, .lane = 0, .endpoint = -1};
    source.fixture = 1;
    if (emit_row(&r, first, a) != -1)
        return false;
    source.fixture = 0;
    first[a - 2] = '2';
    return emit_row(&r, first, a) == -1 && !r.rows && !r.intro_seen;
}

int ptm_watch_channel_test(const char *root) {
    if (!intro_test())
        return 21;
    puts("watch.intro two exact stream headers, zero events; duplicate, malformed, late, "
         "misrouted, wrong identity, fixture and archive rejected");
    service s = {.role = TABLE};
    if (channels(s.sockets))
        return 1;
    exchange q = {.request = 22, .generation = 8};
    ptm_gate table = submit(&s, &q, 0, 0);
    ptm_reply r = {0};
    bool ok = !receive_reply(&s, &table, &q, &r) && table.status == PTM_EXPIRED &&
              ptm_gate_impact(&table) == PTM_TABLE_GAP;
    printf("watch.table timeout_ns=%lld optional=%d\n",
           (long long)(table.terminal_ns - table.queued_ns), ok);
    if (!ok)
        return 2;
    exchange stale = q;
    if (send(s.sockets[1], &stale, sizeof stale, 0) != sizeof stale)
        return 3;
    q = (exchange){.request = 23, .generation = 9};
    s.role = CORE;
    ptm_gate gate = submit(&s, &q, 0, 0);
    if (send(s.sockets[1], &q, sizeof q, 0) != sizeof q || !receive_reply(&s, &gate, &q, &r) ||
        r.generation != 9 || r.request != 23)
        return 4;
    q = (exchange){.request = 24, .generation = 10};
    gate = submit(&s, &q, 0, 0);
    if (send(s.sockets[1], &q, sizeof q - 1, 0) != (ssize_t)sizeof q - 1 ||
        receive_reply(&s, &gate, &q, &r) || gate.status != PTM_EXPIRED)
        return 5;
    printf("watch.request late predecessor rejected fresh=9 half-packet expired_ns=%lld\n",
           (long long)(gate.terminal_ns - gate.queued_ns));
    close(s.sockets[0]);
    close(s.sockets[1]);
    if (chdir(root) || mkdir("watch", 0700))
        return 6;
    watch_run run = {.fixture = 1};
    atomic_store(&run.permission, 1);
    atomic_store(&run.permission_ns, PTM_SECOND);
    if (!permission_current(&run, PTM_SECOND + PTM_HEALTH_LIMIT_NS) ||
        permission_current(&run, PTM_SECOND + PTM_HEALTH_LIMIT_NS + 1))
        return 11;
    if (mkdir("bound", 0700) || chdir("bound"))
        return 12;
    int first = output_lock(root);
    if (first < 0 || output_lock(root) >= 0 || output_lock("/wrong") >= 0)
        return 13;
    close(first);
    int next = output_lock(root);
    if (next < 0 || chdir(".."))
        return 14;
    close(next);
    puts("watch.output competing and wrong-directory lock refused, released and reacquired");
    watch_run late = {.fixture = 1, .preflight_delay_us = 265000};
    service permission;
    long long before = ptm_watch_time();
    if (start_service(&permission, &late, PERMISSION))
        return 15;
    // Reproduce the handshake log write outlasting the start of the
    // independent query. Measure its own timestamps, not the residual wait.
    usleep(80000);
    if (permission_current(&late, ptm_watch_time()))
        return 16;
    while (!atomic_load(&late.permission_ns) && ptm_watch_time() - before < PTM_SECOND)
        usleep(1000);
    long long after = ptm_watch_time();
    atomic_store(&late.stopping, 1);
    pthread_join(permission.thread, NULL);
    close(permission.sockets[0]);
    close(permission.sockets[1]);
    long long sent = atomic_load(&late.test_request_start);
    long long end = atomic_load(&late.permission_ns);
    if (after - before < 240 * PTM_MS || sent < before || end - sent < 240 * PTM_MS ||
        after < end || permission_current(&late, after))
        return 17;
    printf("watch.permission long preflight elapsed_ns=%lld late result rejected\n", end - sent);
    int pair[2];
    if (channels(pair))
        return 7;
    consumer c = {.run = &run, .input = pair[0]};
    pthread_t worker;
    if (pthread_create(&worker, NULL, consume, &c))
        return 8;
    for (int i = 0; i < 2; i++) {
        observation o = {
            .lane = i * 2,
            .raw_ns = ptm_watch_time(),
            .log = {.kind = PTM_LOG_FAULT, .ws = i, .pid = i ? 123 : 0, .wall_ns = wall()}};
        if (send(pair[1], &o, sizeof o, 0) != sizeof o)
            return 9;
    }
    atomic_store(&c.done, 1);
    pthread_join(worker, NULL);
    close(pair[0]);
    close(pair[1]);
    if (!atomic_load(&run.emergency) || access("watch/first-error.json", F_OK))
        return 1;
    atomic_store(&run.attempt, 900);
    run.test_next_attempt = 901;
    fault(&run, "test.failure-during-handoff", 0);
    if (access("watch/invalid-900", F_OK) || !access("watch/invalid-901", F_OK)) {
        fprintf(stderr, "invalid marker did not stay bound to the captured attempt\n");
        return 22;
    }
    return 0;
}
#endif
