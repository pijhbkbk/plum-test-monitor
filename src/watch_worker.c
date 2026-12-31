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

#include "watch_journal.h"
#include "watch_permission.h"
#include "watch_reader.h"
#include "watch_observation.h"
typedef struct {
    char root[PATH_MAX], output[PATH_MAX], run[37], nonce[37];
    int fixture, ws;
    long long ws_birth, until_s;
    atomic_int stopping, failed, emergency, delivered, attempt;
    atomic_llong primary_ns, ws_ns, archive_ns, next_core;
    ptm_permission_slot access;
    ptm_journal *journal;
    ptm_delivery markers;
    ptm_reader_flow flows[3];
    atomic_ullong sent_meta, consumed_meta;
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

#define PTM_META_COUNTERS(r) atomic_load(&(r)->sent_meta), atomic_load(&(r)->consumed_meta)
// Test-level direct calls may run without a journal. Live service threads
// are started only after the controller has opened the bounded timing writer.
#define timing(r,...) ((r)->journal ? ptm_journal_add((r)->journal,__VA_ARGS__) : \
                     append_record("watch/events.jsonl",__VA_ARGS__))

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
    long long persist_begin=ptm_watch_time();
    int fd = open("watch/first-error.json", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd >= 0) {
        if (n <= 0 || n >= (int)sizeof line || write(fd, line, (size_t)n) != n || fsync(fd))
            atomic_store(&run->failed, 1);
        close(fd);
    }
    if (timing(run,"{\"kind\":\"fault-lock\",\"worker\":%d,\"attempt\":%d,\"reason\":\"%s\","
             "\"first\":%d,\"error\":%d,\"begin_ns\":%lld,\"done_ns\":%lld}\n",
             getpid(),id,reason,fd>=0,fd<0?errno:0,persist_begin,ptm_watch_time()))
        atomic_store(&run->failed,1);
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
#ifdef PTM_FIELD_ONLY
    if (run->fixture)
        return 0;
#else
    if (!run->fixture)
        return 0;
#endif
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

static int permission_current(watch_run *run, long long now);

static void *observe_windows(void *context) {
    watch_run *run = context;
    sqlite3 *reader = NULL;
    if (sqlite3_open_v2("ledger.sqlite", &reader, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW, NULL)) {
        sqlite3_close(reader);
        atomic_store(&run->failed, 1);
        return NULL;
    }
    sqlite3_busy_timeout(reader, 30);
    int schema = ptm_observation_schema(reader);
    if (schema < 0) {
        atomic_store(&run->failed, 1);
        sqlite3_close(reader);
        return NULL;
    }
    ptm_window_writer *writer = ptm_window_start(run->root, &run->failed);
    if (!writer) {
        sqlite3_close(reader);
        atomic_store(&run->failed, 1);
        return NULL;
    }
    ptm_instance active = {0};
    unsigned count = 0;
    unsigned long long dev = 0, ino = 0;
    long long due = 0;
    int prior = 0;
    while (!atomic_load(&run->stopping) && !atomic_load(&run->failed)) {
        if (schema && due) {
            long long now = ptm_watch_time();
            if (now < due) {
                atomic_store(&run->failed, 1);
                break;
            }
            if (now - due < PTM_WINDOW_PERIOD_NS) {
                long long left = PTM_WINDOW_PERIOD_NS - (now - due);
                usleep((useconds_t)((left + 999) / 1000));
                continue;
            }
        }
        ptm_observation row = {.observation_schema = schema, .surface = -1, .front_raw = PTM_FRONT_UNKNOWN};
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
            if (!active.attempt) {
                dev = ino = 0;
                prior = 0;
                due = 0;
            }
            row.prior_id = prior;
            row.front_schema = 2;
            row.front_seq = count + 1;
            row.key_window = PTM_FRONT_UNKNOWN; // Only the target can attest its own key window.
            row.begin_ns = ptm_watch_time();
            ptm_permission_view permission = {0};
            if (schema) {
                row.due_ns = due = ptm_window_phase(due, row.begin_ns);
                row.permission = ptm_access_observe(&run->access, row.begin_ns, &permission) == PTM_ACCESS_OK;
                if (row.permission) {
                    row.permission_generation = (long long)permission.completed;
                    row.permit_start_ns = permission.source_start_ns;
                    row.permit_return_ns = permission.stamp_ns;
                    row.permit_publish_ns = permission.published_ns;
                }
            }
            if (run->fixture) {
#ifdef PTM_FRONT_TEST
                if (!schema)
                    row.permission = 1;
                ptm_watch_desktop(&row); // Isolated source, no system or window API.
#else
                row.front_ns = row.begin_ns;
                row.foreground = row.front_raw = PTM_FRONT_TARGET;
                if (!schema)
                    row.permission = 1;
                row.cg_begin_ns = row.cg_end_ns = row.begin_ns;
                row.display = row.onsite = row.surface = row.level_zero = 1;
                row.window_id = row.owner.attempt;
                row.width = 640;
                row.height = 400;
#endif
            } else {
                if (!schema)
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
                if (schema && row.permission && !ptm_access_same(&run->access, row.mono_ns, &permission))
                    row.permission = 0;
                if (row.mono_ns - row.begin_ns > 240 * PTM_MS)
                    row.foreground = PTM_FRONT_LATE;
                row.focused = row.foreground == PTM_FRONT_TARGET;
                if (!active.attempt)
                    active = row.owner;
                if (!prior && row.surface == 1)
                    prior = row.window_id;
                if (ptm_window_offer(writer, &row, ++count))
                    break;
            }
        } else {
            atomic_store(&run->attempt, 0);
            due = active.attempt && schema ? ptm_window_phase(due, ptm_watch_time()) : 0;
        }
        if (!schema || !due)
            usleep(50000);
    }
    if (ptm_window_stop(writer))
        fault(run, "watch.window-write-or-drain", 0);
    sqlite3_close(reader);
    return NULL;
}

#include "watch_services.inc"

/* Only metadata crosses to the consumer. The two stream readers have distinct
 * descriptors. Archive rows come from an independent query after delivery. */
typedef struct {
    ptm_log_row log;
    int lane, seq;
    unsigned generation, ordinal;
    long long raw_ns;
} observation;

typedef struct {
    watch_run *run;
    int endpoint;
    int lane, fd;
    pid_t child;
    int rows, footer, ws;
    bool intro_seen, eof, broken;
    unsigned generation, ignored, accepted, sent;
    long long opened_ns, limit_ns, from_s, until_s, acknowledged_ns;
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
    if (lane->rows == INT_MAX)
        return -1;
    ++lane->rows;
    lane->ws += item.ws;
    if (item.kind == PTM_LOG_IGNORE) {
        ++lane->ignored;
        return 0;
    }
    ++lane->accepted;
    if (!run->fixture && lane->lane != 4 && (item.ws || item.kind == PTM_LOG_HEARTBEAT)) {
        long long age = wall() - item.wall_ns;
        if (age < -PTM_SECOND || age >= (item.ws ? 9 : 5) * PTM_SECOND)
            return -1;
    }
    observation receipt = {
        .log = item, .lane = lane->lane, .seq = lane->rows, .raw_ns = ptm_watch_time(),
        .generation = lane->generation, .ordinal = lane->sent + 1};
    if (item.kind == PTM_LOG_MARKER && lane->lane < 4 &&
        append_record(lane->lane == 0 ? "watch/markers-a.jsonl" : "watch/markers-b.jsonl",
                      "{\"run\":\"%s\",\"fixture\":%d,\"session\":\"%s\",\"pid\":%d,"
                      "\"route\":%d,\"number\":%d,\"seq\":%d,\"raw_ns\":%lld,\"ack_ns\":%lld}\n",
                      run->run, run->fixture, run->nonce, item.pid, lane->lane, item.number, lane->rows,
                      receipt.raw_ns, receipt.raw_ns))
        return -1;
    if (send(lane->endpoint, &receipt, sizeof receipt, 0) != sizeof receipt)
        return -1;
    ++lane->sent;
    atomic_fetch_add(&run->sent_meta, 1);
    return 0;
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
        lane->eof = true;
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
        if (lane < 0 || lane > 4 || (lane & 1)) {
            atomic_store(&run->failed, 1);
            break;
        }
        if (!ptm_reader_next(&run->flows[lane / 2], r.generation, r.ordinal)) {
            atomic_store(&run->failed, 1);
            break;
        }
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
        if (!atomic_load(&run->failed)) {
            if (!ptm_reader_ack(&run->flows[lane / 2], r.generation, r.ordinal))
                atomic_store(&run->failed, 1);
            else
                atomic_fetch_add(&run->consumed_meta, 1);
        }
    }
    return NULL;
}

static int start_reader(reader *r, watch_run *run, int endpoint, int lane) {
    if (lane < 0 || lane > 4 || (lane & 1))
        return -1;
    unsigned generation = ptm_reader_begin(&run->flows[lane / 2]);
    if (!generation)
        return -1;
    *r = (reader){.run = run, .endpoint = endpoint, .lane = lane, .fd = -1,
                  .generation = generation, .opened_ns = ptm_watch_time(), .line = malloc(1U << 20)};
    return r->line ? 0 : -1;
}

/* A prepared record alone is not a committed receipt. A failure to write,
 * sync or close keeps the generation failed, including on later cleanup. */
static bool persist_reader(reader *r, int status, bool valid) {
    watch_run *run = r->run;
    unsigned long long ack = atomic_load(&run->flows[r->lane / 2].acknowledged);
    int consumed = (ack >> 32) == r->generation ? (int)(unsigned)ack : -1;
    char row[768];
    int n = snprintf(row, sizeof row,
                     "{\"kind\":\"reader-end\",\"schema\":1,\"worker\":%d,\"lane\":%d,"
                     "\"run\":\"%s\",\"session\":\"%s\",\"fixture\":%d,"
                     "\"generation\":%u,\"from_s\":%lld,\"until_s\":%lld,"
                     "\"opened_ns\":%lld,\"end_ns\":%lld,\"limit_ns\":%lld,\"rows\":%d,\"ignored\":%u,"
                     "\"accepted\":%u,\"sent\":%u,\"consumed\":%d,\"footer\":%d,"
                     "\"eof\":%d,\"raw\":%d,\"valid\":%d}\n",
                     getpid(), r->lane, run->run, run->nonce, run->fixture, r->generation,
                     r->from_s, r->until_s, r->opened_ns,
                     ptm_watch_time(), r->limit_ns, r->rows, r->ignored, r->accepted, r->sent, consumed,
                     r->footer, r->eof, status, valid);
    if (n <= 0 || n >= (int)sizeof row)
        return false;
    int fd = open("watch/readers.jsonl", O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_WRONLY, 0600);
    bool durable = fd >= 0 && write(fd, row, (size_t)n) == n && !fsync(fd);
    if (fd >= 0 && close(fd))
        durable = false;
    long long completed = ptm_watch_time();
    bool accepted = valid && durable && completed <= r->limit_ns;
    int error = timing(run, "{\"kind\":\"reader-ack\",\"schema\":1,\"worker\":%d,"
                            "\"run\":\"%s\",\"session\":\"%s\",\"fixture\":%d,"
                            "\"lane\":%d,\"generation\":%u,\"opened_ns\":%lld,"
                            "\"valid\":%d,\"mono_ns\":%lld}\n",
                       getpid(), run->run, run->nonce, run->fixture, r->lane, r->generation,
                       r->opened_ns, accepted, completed);
    if (!accepted || error)
        return false;
    /* Keep the original durability instant across polling, join and cleanup.
     * A delayed observer must not extend the archive freshness interval. */
    r->acknowledged_ns = completed;
    return true;
}

/* Capture by value before handoff. A late caller can check the longer-lived
 * flow without reading any part of a reader slot already being reused. */
typedef struct {
    reader *source;
    ptm_reader_flow *flow;
    unsigned generation;
} reader_token;

static reader_token reader_identity(reader *r) {
    if (!r->generation)
        return (reader_token){0};
    return (reader_token){r, &r->run->flows[r->lane / 2], r->generation};
}

static int close_reader(reader_token token, int expected) {
    unsigned generation = token.generation;
    ptm_reader_flow *flow = token.flow;
    if (!generation)
        return expected ? -1 : 0;
    if (!ptm_reader_claim(flow, generation))
        return ptm_reader_committed(flow, generation) ? 0 : -1;
    reader *r = token.source;
    if (r->generation != generation || flow != &r->run->flows[r->lane / 2]) {
        ptm_reader_finish(flow, generation, false);
        return -1;
    }
    bool valid = r->line && r->fd >= 0 && !r->broken && !r->used;
    if (r->fd >= 0 && close(r->fd))
        valid = false;
    int status = -1, signal_sent = 0;
    if (r->child > 0) {
        pid_t pid = 0;
        for (int i = 0; i < 100; i++) {
            pid = waitpid(r->child, &status, WNOHANG);
            if (pid == r->child || (pid < 0 && errno != EINTR))
                break;
            /* Only a direct, unreaped child owned by this claimant. */
            if ((i == 0 && !expected) || i == 50) {
                struct proc_bsdinfo info;
                if (proc_pidinfo(r->child, PROC_PIDTBSDINFO, 0, &info, sizeof info) == sizeof info &&
                    info.pbi_ppid == (unsigned)getpid() && info.pbi_status != SZOMB) {
                    int sig = i ? SIGKILL : SIGTERM;
                    if (!kill(r->child, sig))
                        signal_sent = sig;
                    else if (errno != ESRCH)
                        valid = false;
                }
            }
            usleep(10000);
        }
        if (pid != r->child || (status && (expected || signal_sent != SIGTERM ||
                                          !WIFSIGNALED(status) || WTERMSIG(status) != SIGTERM)))
            valid = false;
    } else if (!r->run->fixture) {
        valid = false;
    }
    if (r->lane == 4)
        valid = valid && expected && r->eof && r->footer && r->ws &&
                (r->run->fixture || (r->from_s > 0 && r->until_s > r->from_s));
    if (r->run->fixture)
        valid = valid && r->eof;
    while (valid && !atomic_load(&r->run->failed) && ptm_watch_time() < r->limit_ns &&
           atomic_load(&flow->acknowledged) != ptm_reader_tag(generation, r->sent))
        usleep(1000);
    valid = valid && !atomic_load(&r->run->failed) && ptm_watch_time() <= r->limit_ns &&
            ptm_reader_balanced(flow, generation, (unsigned)r->rows, r->ignored, r->accepted, r->sent);
    free(r->line);
    r->line = NULL;
    r->fd = -1;
    r->child = 0;
    bool durable = persist_reader(r, status, valid);
    if (!ptm_reader_finish(flow, generation, durable) || !durable)
        return -1;
    return 0;
}

/* A single retired archive can wait for its child and receipts off the
 * live pipe thread. The producer joins before it reuses or leaves the slot. */
typedef struct {
    reader_token token;
    pthread_t thread;
    atomic_int done;
    int result;
    bool active;
} archive_job;

static void *finish_archive(void *context) {
    archive_job *job = context;
    job->result = close_reader(job->token, 1);
    atomic_store(&job->done, 1);
    return NULL;
}

static int join_archive(archive_job *job) {
    join_thread(job->thread);
    job->active = false;
    return job->result;
}

#ifndef PTM_FIELD_ONLY
/* In the fixture domain use two kernel pipes and a separately opened
 * archive file. No live log reader, pulse or clock extension is called. */
#ifdef PTM_WATCH_TEST
/* Both channel tests use the same framed sender. Fault scenarios have no
 * authorization, system reader or valid delivery marker set. */
static int send_fault_pair(watch_run *run, int fd) {
    if (!run->fixture)
        return -1;
    for (int i = 0; i < 2; ++i) {
        unsigned generation = ptm_reader_begin(&run->flows[i]);
        observation event = {.lane = i * 2, .seq = 1, .raw_ns = ptm_watch_time(),
                             .generation = generation, .ordinal = 1,
                             .log = {.kind = PTM_LOG_FAULT, .ws = i, .pid = i ? 123 : 0,
                                     .wall_ns = wall()}};
        if (!generation || send(fd, &event, sizeof event, 0) != sizeof event)
            return -1;
        atomic_fetch_add(&run->sent_meta, 1);
    }
    return 0;
}
#endif

static int fixture_delivery(watch_run *run, int endpoint) {
#ifdef PTM_FRONT_TEST
    if (ptm_front_test_delivery())
        return send_fault_pair(run, endpoint);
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
    for (int i = 0; i < 3; i++) {
        lanes[i].limit_ns = lanes[i].opened_ns + 12 * PTM_SECOND;
        if (close_reader(reader_identity(&lanes[i]), i == 2))
            rc = -1;
    }
    return rc;
}

#endif
static int log_reader(reader *r, watch_run *run, int endpoint, int lane, time_t first, time_t last) {
    if (run->fixture || !run->until_s || time(NULL) >= run->until_s ||
        start_reader(r, run, endpoint, lane))
        return -1;
    r->from_s = first;
    r->until_s = last;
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
    pid_t spawned = 0;
    int rc = posix_spawn_file_actions_init(&actions);
    if (!rc) {
        rc = posix_spawnattr_init(&attr);
        if (!rc) {
            char *env[] = {"LANG=en_US.UTF-8", "PATH=/usr/bin:/bin", NULL};
            rc = posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT) ||
                 posix_spawn_file_actions_adddup2(&actions, pair[1], 1) ||
                 posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0) ||
                 posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0) ||
                 posix_spawn(&spawned, stream[0], &actions, &attr, lane == 4 ? show : stream, env);
            if (!rc)
                r->child = spawned;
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
    archive_job job = {0};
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
        if (job.active && atomic_load(&job.done)) {
            if (join_archive(&job) ||
                append_record("watch/events.jsonl",
                              "{\"kind\":\"archive\",\"end_s\":%lld,\"rows\":%d,\"ws\":%d,"
                              "\"mono_ns\":%lld}\n", (long long)archive_end, lanes[2].rows,
                              lanes[2].ws, lanes[2].acknowledged_ns))
                goto end;
            atomic_store(&run->archive_ns, lanes[2].acknowledged_ns);
            if (stop_ns && query_ns > stop_ns) {
                rc = 0;
                goto end;
            }
        }
        if (!job.active && lanes[2].fd < 0 &&
            ((sent == PTM_MARKS && !archive_end && now - marker_ns >= 3 * PTM_SECOND) ||
             (archive_end && time(NULL) - archive_end >= 30) ||
             (stop_ns && now - stop_ns >= 2 * PTM_SECOND))) {
            time_t from = archive_end ? archive_end : begin;
            archive_end = time(NULL);
            if (archive_end <= from || log_reader(&lanes[2], run, endpoint, 4, from, archive_end))
                goto end;
            query_ns = now;
            lanes[2].limit_ns = now + 12 * PTM_SECOND;
        }
        if ((job.active || lanes[2].fd >= 0) && now - query_ns > 12 * PTM_SECOND)
            goto end;
        struct pollfd p[3];
        for (int i = 0; i < 3; i++)
            p[i] = (struct pollfd){.fd = i == 2 && job.active ? -1 : lanes[i].fd, .events = POLLIN};
        int count = poll(p, 3, 20);
        if (count < 0 && errno != EINTR)
            goto end;
        for (int i = 0; i < 3 && count > 0; i++) {
            if (!p[i].revents)
                continue;
            int drained = drain(&lanes[i]);
            if (!drained)
                continue;
            if (i != 2 || drained < 0) {
                lanes[i].broken = true;
                goto end;
            }
            job.token = reader_identity(&lanes[2]);
            atomic_store(&job.done, 0);
            if (pthread_create(&job.thread, NULL, finish_archive, &job))
                goto end;
            job.active = true;
        }
    }
end:
    if (job.active && join_archive(&job))
        rc = -1;
    for (int i = 0; i < 3; ++i) {
        reader *lane = &lanes[i];
        if (!lane->generation)
            continue;
        if (i != 2)
            lane->limit_ns = stop_ns ? stop_ns + 12 * PTM_SECOND : ptm_watch_time();
        if (close_reader(reader_identity(lane), 0))
            rc = -1;
    }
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
#ifdef PTM_FIELD_ONLY
        rc = run->fixture ? -1 : live_delivery(run, pair[1]);
#else
        rc = run->fixture ? fixture_delivery(run, pair[1]) : live_delivery(run, pair[1]);
#endif
        atomic_store(&c.done, 1);
        join_thread(thread);
    }
    close(pair[0]);
    close(pair[1]);
    if (rc || atomic_load(&run->delivered) != 40 ||
        atomic_load(&run->sent_meta) != atomic_load(&run->consumed_meta)) {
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

#ifndef PTM_FIELD_ONLY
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

#endif
#include "watch_commit.inc"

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
    run.journal=ptm_journal_open("watch/events.jsonl",&run.failed);
    if(!run.journal){
        if(exclusive>=0)close(exclusive);
        close(lock);return 74;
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
#ifdef PTM_FIELD_ONLY
                run.fixture) {
#else
                (run.fixture && simulated_idle(&state))) {
#endif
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
            if (commit(&run, helpers, &state, &snap, &previous, ++generation, next)) {
                rc = 74;
                break;
            }
#ifndef PTM_FIELD_ONLY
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
#endif
            long long missed = 0;
            next = state.health.held ? ptm_watch_time() + PTM_SECOND
                                     : ptm_next_sample(next, ptm_watch_time(), &missed);
            if (!next || (missed && timing(&run, "{\"kind\":\"schedule-gap\",\"channel\":\"core\","
                                              "\"generation\":%llu,\"missed\":%lld,\"next_ns\":%lld}\n",
                                           generation, missed, next))) {
                rc = 74;
                break;
            }
            atomic_store(&run.next_core, state.health.held ? 0 : next);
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
    if (ptm_journal_close(run.journal) || atomic_load(&run.failed))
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
    if(!ptm_access_start(&run.access,1,PTM_SECOND,PTM_SECOND)||
       !ptm_access_finish(&run.access,1,PTM_SECOND,1,1))return 11;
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
    while (!atomic_load(&late.access.stamp_ns) && ptm_watch_time() - before < PTM_SECOND)
        usleep(1000);
    long long after = ptm_watch_time();
    atomic_store(&late.stopping, 1);
    pthread_join(permission.thread, NULL);
    close(permission.sockets[0]);
    close(permission.sockets[1]);
    long long sent = atomic_load(&late.test_request_start);
    long long end = atomic_load(&late.access.stamp_ns);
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
    int status = send_fault_pair(&run, pair[1]);
    atomic_store(&c.done, 1);
    pthread_join(worker, NULL);
    close(pair[0]);
    close(pair[1]);
    if (status || atomic_load(&run.failed) || atomic_load(&run.sent_meta) != 2 ||
        atomic_load(&run.consumed_meta) != 2)
        return 9;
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
