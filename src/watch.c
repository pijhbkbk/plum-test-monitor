#include "watch.h"
#include "front_sample.h"
#include "watch_observation.h"
#include "window_io.h"
#include "watch_internal.h"
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <uuid/uuid.h>

long long ptm_watch_time(void) { return (long long)clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW); }

long long ptm_watch_birth(pid_t pid) {
    struct proc_bsdinfo info;
    if (pid <= 1 || proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof info) != sizeof info)
        return 0;
    return info.pbi_start_tvsec * 1000000LL + info.pbi_start_tvusec;
}

static int answer(int code, const char *message, char *why, size_t cap) {
    if (why && cap)
        strlcpy(why, message, cap);
    return code;
}

static int small_read(const char *root, const char *name, char *data, size_t cap) {
    char path[PATH_MAX];
    if (!root || !name || cap < 2 || snprintf(path, sizeof path, "%s/%s", root, name) >= PATH_MAX)
        return -1;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st;
    int ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == getuid() && !(st.st_mode & 077) &&
             st.st_size > 0 && st.st_size < (off_t)cap &&
             read(fd, data, (size_t)st.st_size) == st.st_size;
    close(fd);
    if (!ok || memchr(data, 0, (size_t)st.st_size))
        return -1;
    data[st.st_size] = 0;
    return 0;
}

int ptm_write_status(const char *root, const ptm_snapshot *s) {
    char path[PATH_MAX], temp[PATH_MAX], buf[384];
    if (snprintf(path, sizeof path, "%s/watch/status", root) >= PATH_MAX ||
        snprintf(temp, sizeof temp, "%s.%d.next", path, getpid()) >= PATH_MAX)
        return -1;
    int count = snprintf(buf, sizeof buf, "PTMW1 %s %d %d %lld %lld %lld %d %s\n", s->run, s->fixture,
                         s->worker, s->birth, s->committed, s->generation, s->condition, s->reason);
    if (count <= 0 || count >= (int)sizeof buf)
        return -1;
    int fd = open(temp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return -1;
    bool written = write(fd, buf, (size_t)count) == count;
    if (close(fd) || !written || rename(temp, path)) {
        unlink(temp);
        return -1;
    }
    return 0;
}

int ptm_watch_check(const char *root, int id, int fixture, char *why, size_t cap) {
    char buf[384], run[64], path[PATH_MAX];
    ptm_snapshot s = {0};
    uuid_t parsed;
    int consumed = 0;
    if (id < 0 || (fixture != 0 && fixture != 1) || small_read(root, "run.id", run, sizeof run) ||
        uuid_parse(run, parsed))
        return answer(1, "watch.identity", why, cap);
    if (snprintf(path, sizeof path, "%s/watch/emergency", root) >= PATH_MAX)
        return answer(1, "watch.path", why, cap);
    if (!access(path, F_OK))
        return answer(2, "watch.emergency", why, cap);
    if (small_read(root, "watch/status", buf, sizeof buf) ||
        sscanf(buf, "PTMW1 %36s %d %d %lld %lld %lld %d %63s%n", s.run, &s.fixture, &s.worker, &s.birth,
               &s.committed, &s.generation, &s.condition, s.reason, &consumed) != 8 ||
        strcmp(buf + consumed, "\n") || strcmp(s.run, run) || s.fixture != fixture)
        return answer(1, "watch.unavailable", why, cap);
    if (!fixture) {
        struct proc_bsdinfo proc;
        char path[PROC_PIDPATHINFO_MAXSIZE];
        if (proc_pidinfo(s.worker, PROC_PIDTBSDINFO, 0, &proc, sizeof proc) != sizeof proc ||
            proc.pbi_ppid != (unsigned)getppid() || proc_pidpath(s.worker, path, sizeof path) <= 0 ||
            !strrchr(path, '/') || strcmp(strrchr(path, '/'), "/ptm-watch"))
            return answer(1, "watch.supervisor", why, cap);
    }
    if (s.condition == PTM_EMERGENCY)
        return answer(2, s.reason, why, cap);
    if (s.condition)
        return answer(1, s.reason, why, cap);
    if (id > 0) {
        if (snprintf(path, sizeof path, "%s/watch/invalid-%d", root, id) >= PATH_MAX ||
            !access(path, F_OK))
            return answer(1, "watch.invalidated", why, cap);
    }
    long long now = ptm_watch_time();
    if (s.generation <= 0 || s.committed <= 0 || now < s.committed ||
        now - s.committed > PTM_HEALTH_LIMIT_NS || s.birth <= 0 || ptm_watch_birth(s.worker) != s.birth)
        return answer(1, "watch.stale", why, cap);
    return answer(0, fixture ? "fixture.ready" : "watch.ready", why, cap);
}

int ptm_watch_ready(const char *root, int fixture, char *why, size_t cap) {
    return ptm_watch_check(root, 0, fixture, why, cap);
}

int ptm_record_marker(ptm_delivery *d, int lane, int number) {
    if (lane < 0 || lane >= PTM_LANES || number < 0 || number >= PTM_MARKS || d->invalid ||
        (d->masks[lane] & (1U << number)) ||
        ((lane == 1 || lane == 3) && !(d->masks[lane - 1] & (1U << number)))) {
        d->invalid = 1;
        return -1;
    }
    d->masks[lane] |= 1U << number;
    return 0;
}

int ptm_received(const ptm_delivery *d) {
    if (d->invalid)
        return -1;
    int total = 0;
    for (int i = 0; i < PTM_LANES; ++i)
        total += __builtin_popcount(d->masks[i]);
    return total;
}

int ptm_ready_update(ptm_readiness *r, const ptm_gate *core, bool protected, bool qualified) {
    if (core->channel != PTM_CORE && core->channel != PTM_HEALTH)
        return 0;
    if (core->status == PTM_WAIT ||
        (core->channel == PTM_CORE && core->generation <= r->health.generation))
        return 0;
    bool fresh = ptm_watch_update(&r->health, core, protected);
    if (!fresh && !r->health.held)
        return 0;
    if (!fresh || !qualified || ptm_received(&r->delivery) != PTM_LANES * PTM_MARKS) {
        r->points = 0;
        r->first_ns = r->stable_ns = 0;
        r->qualified = false;
        return 0;
    }
    if (!r->points)
        r->first_ns = r->health.last_ns;
    if (r->points < 5)
        ++r->points;
    if (r->points == 5 && !r->stable_ns && r->health.last_ns - r->first_ns >= 16 * PTM_SECOND)
        r->stable_ns = r->health.last_ns;
    if (r->stable_ns && r->health.last_ns - r->stable_ns >= 180 * PTM_SECOND)
        r->qualified = true;
    return r->qualified;
}

/* Observation extensions must be selected by the ledger, never by a row.
 * An absent version is historical. A malformed or duplicate value is not. */
int ptm_observation_schema(sqlite3 *reader) {
    const char *sql = "select value from run_facts where key='observation_schema'";
    sqlite3_stmt *q = NULL;
    int result = -1;
    const char *exists = "select count(*) from sqlite_schema where type='table' and name='run_facts'";
    if (sqlite3_prepare_v2(reader, exists, -1, &q, NULL) != SQLITE_OK)
        return -1;
    int present = sqlite3_step(q) == SQLITE_ROW ? sqlite3_column_int(q, 0) : -1;
    if (sqlite3_finalize(q) != SQLITE_OK || present < 0)
        return -1;
    if (!present)
        return 0;
    q = NULL;
    if (sqlite3_prepare_v2(reader, sql, -1, &q, NULL) == SQLITE_OK) {
        int rc = sqlite3_step(q);
        if (rc == SQLITE_DONE)
            result = 0;
        else if (rc == SQLITE_ROW && sqlite3_column_type(q, 0) == SQLITE_TEXT &&
                 sqlite3_column_bytes(q, 0) == 1 && sqlite3_column_text(q, 0)[0] == '1' &&
                 sqlite3_step(q) == SQLITE_DONE)
            result = 1;
    }
    return sqlite3_finalize(q) == SQLITE_OK ? result : -1;
}

/* An attempt is observable while live. Final verification also requires
 * a recorded wait and the launch event from this exact ledger. */
int ptm_instance_lookup(sqlite3 *db, int id, ptm_instance *p) {
    const char *query =
        "select c.run,a.id,a.pid,a.birth,e.mono_ns,coalesce(a.reaped_ns,0),p.body->>'adapter' "
        /* SQLite can reorder filters. Guard the operand of every JSON expression
         * itself, including under a different query plan or a mixed text log. */
        "from control c,plan p,attempts a join (select attempt,mono_ns,boot,"
        "case when kind='launch' and json_valid(detail) then detail else '{}' end as facts "
        "from events where kind='launch') e on a.id=e.attempt "
        "where ((?1=0 and a.phase='live') or a.id=?1) and a.boot=c.boot and e.boot=c.boot "
        "and json_type(e.facts,'$.pid')='integer' and json_type(e.facts,'$.birth_us')='integer' "
        "and e.facts->>'pid'=a.pid and e.facts->>'birth_us'=a.birth "
        "and (select count(*) from json_each(e.facts) where key in ('pid','birth_us'))=2 "
        "and (select count(*) from events where attempt=a.id and kind='launch')=1 limit 2";
    sqlite3_stmt *q = NULL;
    if (sqlite3_prepare_v2(db, query, -1, &q, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int(q, 1, id);
    int rc = -1;
    if (sqlite3_step(q) == SQLITE_ROW) {
        const char *run = (const char *)sqlite3_column_text(q, 0);
        const char *domain = (const char *)sqlite3_column_text(q, 6);
        uuid_t parsed;
        if (run && !uuid_parse(run, parsed) && domain &&
            (!strcmp(domain, "metal_fixture") || !strcmp(domain, "godot_metal_ac_v1"))) {
            strlcpy(p->run, run, sizeof p->run);
            p->front_schema = 0;
            p->observation_schema = 0;
            p->attempt = sqlite3_column_int(q, 1);
            p->pid = sqlite3_column_int(q, 2);
            p->birth_us = sqlite3_column_int64(q, 3);
            p->launch_ns = sqlite3_column_int64(q, 4);
            p->end_ns = sqlite3_column_int64(q, 5);
            p->fixture = !strcmp(domain, "metal_fixture");
            if (p->attempt > 0 && p->pid > 1 && p->birth_us > 0 && p->launch_ns > 0 &&
                sqlite3_step(q) == SQLITE_DONE)
                rc = 0;
        }
    }
    sqlite3_finalize(q);
    return rc;
}

// Version 2 adds an independent foreground observation. A late/unknown
// foreground can be exported as failure evidence but cannot attest a window.
static bool valid_fields(const ptm_observation *r) {
    if ((r->focused != 0 && r->focused != 1) ||
        (r->permission != 0 && r->permission != 1) ||
        (r->display != 0 && r->display != 1) || r->onsite < 0)
        return false;
    if (r->observation_schema && !ptm_observation_valid(r))
        return false;
    if (!r->front_schema)
        return true; // Original M3.1 shape.
    return r->front_schema == 2 && r->front_seq && r->begin_ns > 0 &&
           r->begin_ns <= r->mono_ns && r->foreground >= PTM_FRONT_LATE &&
           r->foreground <= PTM_FRONT_TARGET && r->key_window == PTM_FRONT_UNKNOWN &&
           (r->front_ns ? r->front_ns >= r->begin_ns && r->front_ns <= r->mono_ns
                        : r->foreground < 0) &&
           (r->foreground == PTM_FRONT_LATE) == (r->mono_ns - r->begin_ns > 240 * PTM_MS) &&
           r->focused == (r->foreground == PTM_FRONT_TARGET);
}

int ptm_window_line(const ptm_observation *r, char *text, size_t cap) {
    if (!valid_fields(r))
        return -1;
    char extra[768] = "";
    if (r->front_schema) {
        int n = snprintf(extra, sizeof extra,
                         ",\"front_schema\":2,\"front_seq\":%u,\"begin_ns\":%lld,"
                         "\"front_ns\":%lld,\"foreground\":%d,\"key_window\":%d",
                         r->front_seq, r->begin_ns, r->front_ns, r->foreground, r->key_window);
        if (n < 0 || (size_t)n >= sizeof extra)
            return -1;
        if (r->observation_schema) {
            size_t left = sizeof extra - (size_t)n;
            int k = snprintf(extra + n, left,
                             ",\"observation_schema\":1,\"front_raw\":%d,\"due_ns\":%lld,"
                             "\"arrived_ns\":%lld,\"cg_begin_ns\":%lld,\"cg_end_ns\":%lld,"
                             "\"prior_id\":%d,\"surface\":%d,\"level_zero\":%d,"
                             "\"permission_generation\":%lld,\"permit_start_ns\":%lld,"
                             "\"permit_return_ns\":%lld,\"permit_publish_ns\":%lld",
                             r->front_raw, r->due_ns, r->arrived_ns, r->cg_begin_ns, r->cg_end_ns,
                             r->prior_id, r->surface, r->level_zero, r->permission_generation,
                             r->permit_start_ns, r->permit_return_ns, r->permit_publish_ns);
            if (k < 0 || (size_t)k >= left)
                return -1;
        }
    }
    int len = snprintf(text, cap,
                       "{\"run\":\"%s\",\"attempt\":%d,\"fixture\":%d,\"pid\":%d,\"birth_us\":%lld,"
                       "\"mono_ns\":%lld,\"focused\":%d,\"permission\":%d,\"screen_ok\":%d,"
                       "\"onscreen\":%d,\"window_id\":%d,\"x\":%d,\"y\":%d,"
                       "\"width\":%d,\"height\":%d%s,\"clock_dev\":%llu,\"clock_ino\":%llu}\n",
                       r->owner.run, r->owner.attempt, r->owner.fixture, r->owner.pid,
                       r->owner.birth_us, r->mono_ns, r->focused, r->permission, r->display,
                       r->onsite, r->window_id, r->x, r->y, r->width, r->height, extra,
                       r->clock_device, r->clock_inode);
    return len > 0 && (size_t)len < cap ? len : -1;
}

int ptm_write_window(const char *root, const ptm_observation *r) {
    char path[PATH_MAX], text[1280];
    if (snprintf(path, sizeof path, "%s/watch/windows/%d.jsonl", root, r->owner.attempt) >= PATH_MAX)
        return -1;
    int len = ptm_window_line(r, text, sizeof text);
    if (len <= 0)
        return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    int ok = write(fd, text, (size_t)len) == len;
    return close(fd) || !ok ? -1 : 0;
}

// Parse only the exact integer vocabulary emitted above. Do not let a
// narrowed integer, duplicate key or extra private field reach a projection.
static bool number(const char **at, const char *key, long long low, long long high, long long *v) {
    size_t n = strlen(key);
    if (strncmp(*at, key, n))
        return false;
    const char *start = *at + n;
    char *end;
    errno = 0;
    long long x = strtoll(start, &end, 10);
    if (errno || end == start || x < low || x > high)
        return false;
    *at = end;
    *v = x;
    return true;
}

static int decode(const char *line, ptm_observation *r) {
    int used = 0;
    uuid_t uuid;
    if (sscanf(line, "{\"run\":\"%36[0-9a-f-]\"%n", r->owner.run, &used) != 1 ||
        !used || uuid_parse(r->owner.run, uuid))
        return -1;
    const char *at = line + used;
    long long value;
#define FIELD(key, member, low, high)                                    \
    do {                                                                 \
        if (!number(&at, ",\"" #key "\":", low, high, &value))           \
            return -1;                                                   \
        r->member = value;                                               \
    } while (0)
    FIELD(attempt, owner.attempt, 1, INT_MAX);
    FIELD(fixture, owner.fixture, 0, 1);
    FIELD(pid, owner.pid, 2, INT_MAX);
    FIELD(birth_us, owner.birth_us, 1, LLONG_MAX);
    FIELD(mono_ns, mono_ns, 1, LLONG_MAX);
    FIELD(focused, focused, 0, 1);
    FIELD(permission, permission, 0, 1);
    FIELD(screen_ok, display, 0, 1);
    FIELD(onscreen, onsite, 0, INT_MAX);
    FIELD(window_id, window_id, INT_MIN, INT_MAX);
    FIELD(x, x, INT_MIN, INT_MAX);
    FIELD(y, y, INT_MIN, INT_MAX);
    FIELD(width, width, INT_MIN, INT_MAX);
    FIELD(height, height, INT_MIN, INT_MAX);
    if (!strncmp(at, ",\"front_schema\":", sizeof ",\"front_schema\":" - 1)) {
        FIELD(front_schema, front_schema, 2, 2);
        FIELD(front_seq, front_seq, 1, UINT_MAX);
        FIELD(begin_ns, begin_ns, 1, LLONG_MAX);
        FIELD(front_ns, front_ns, 0, LLONG_MAX);
        FIELD(foreground, foreground, PTM_FRONT_LATE, PTM_FRONT_TARGET);
        FIELD(key_window, key_window, PTM_FRONT_UNKNOWN, PTM_FRONT_UNKNOWN);
        if (!strncmp(at, ",\"observation_schema\":", sizeof ",\"observation_schema\":" - 1)) {
            FIELD(observation_schema, observation_schema, 1, 1);
            FIELD(front_raw, front_raw, PTM_FRONT_UNKNOWN, PTM_FRONT_TARGET);
            FIELD(due_ns, due_ns, 1, LLONG_MAX);
            FIELD(arrived_ns, arrived_ns, 1, LLONG_MAX);
            FIELD(cg_begin_ns, cg_begin_ns, 0, LLONG_MAX);
            FIELD(cg_end_ns, cg_end_ns, 0, LLONG_MAX);
            FIELD(prior_id, prior_id, 0, INT_MAX);
            FIELD(surface, surface, -1, 2);
            FIELD(level_zero, level_zero, 0, INT_MAX);
            FIELD(permission_generation, permission_generation, 0, LLONG_MAX);
            FIELD(permit_start_ns, permit_start_ns, 0, LLONG_MAX);
            FIELD(permit_return_ns, permit_return_ns, 0, LLONG_MAX);
            FIELD(permit_publish_ns, permit_publish_ns, 0, LLONG_MAX);
        }
    }
#undef FIELD
    const char *keys[] = {",\"clock_dev\":", ",\"clock_ino\":"};
    unsigned long long *fields[] = {&r->clock_device, &r->clock_inode};
    for (int i = 0; i < 2; ++i) {
        size_t n = strlen(keys[i]);
        if (strncmp(at, keys[i], n))
            return -1;
        at += n;
        char *end;
        errno = 0;
        *fields[i] = strtoull(at, &end, 10);
        if (errno || end == at)
            return -1;
        at = end;
    }
    if (strcmp(at, "}\n"))
        return -1;
    char exact[1280];
    return ptm_window_line(r, exact, sizeof exact) > 0 && !strcmp(line, exact) ? 0 : -1;
}

char *ptm_public_windows(const char *root, int id, long long dev, long long ino, size_t *count) {
    char path[PATH_MAX], line[1280], *data = NULL;
    if (snprintf(path, sizeof path, "%s/watch/windows/%d.jsonl", root, id) >= PATH_MAX)
        return NULL;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat st;
    if (fd < 0)
        return NULL;
    FILE *f = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_nlink==1 &&
              st.st_size <= 32*1024*1024 ? fdopen(fd,"r") : NULL;
    if (!f) {
        close(fd);
        return NULL;
    }
    FILE *out = open_memstream(&data, count);
    bool ok = out != NULL;
    while (ok && fgets(line,sizeof line,f)) {
        ptm_observation row = {0};
        char *tail = strstr(line, ",\"clock_dev\":");
        if (!tail || decode(line, &row) || row.owner.attempt != id) {
            ok = false;
            break;
        }
        unsigned long long d = row.clock_device, n = row.clock_inode;
        int status = !n && !d ? 0 : d==(unsigned long long)dev && n==(unsigned long long)ino &&
                                    dev && ino ? 1 : -1;
        *tail=0;
        ok=fprintf(out,"%s,\"clock_match\":%d}\n",line,status)>0;
    }
    if (ferror(f))
        ok=false;
    if (fclose(f))
        ok=false;
    if (out && fclose(out))
        ok=false;
    if (ok)
        return data;
    free(data);
    return NULL;
}

int ptm_verify_windows(const char *root, const ptm_instance *id, long long draw, const char *clock_path,
                       char *why, size_t cap) {
    char path[PATH_MAX], line[1280];
    if (snprintf(path, sizeof path, "%s/watch/windows/%d.jsonl", root, id->attempt) >= PATH_MAX)
        return answer(1, "window.path", why, cap);
    bool clock_only = clock_path != NULL;
    struct stat extension = {0};
    bool synthetic_clock = clock_only && id->fixture && !strcmp(clock_path, "fixture");
    if (clock_only && !synthetic_clock) {
        char real[PATH_MAX];
        if (!realpath(clock_path, real) || strcmp(real, clock_path) || lstat(real, &extension) ||
            !S_ISREG(extension.st_mode) || extension.st_nlink != 1)
            return answer(1, "clock.identity", why, cap);
    }
    if (!clock_only &&
        (draw < id->launch_ns || draw > id->end_ns || draw - id->launch_ns > 20 * PTM_SECOND))
        return answer(1, "window.first-draw", why, cap);
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    FILE *file = NULL;
    if (fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size <= 32 * 1024 * 1024 &&
        st.st_uid == getuid() && !(st.st_mode & 077))
        file = fdopen(fd, "r");
    if (!file) {
        if (fd >= 0)
            close(fd);
        return answer(1, "window.missing", why, cap);
    }
    ptm_window window = {.launch_ns = id->launch_ns};
    ptm_observation first = {0}, source = {0};
    long long previous = 0, previous_due = 0, previous_arrival = 0;
    int mapped = 0, schema = id->front_schema;
    unsigned expected = 0;
    const char *error = NULL;
    while (fgets(line, sizeof line, file)) {
        ptm_observation r = {0};
        ++expected;
        if (decode(line, &r) || strcmp(id->run, r.owner.run) || id->pid != r.owner.pid ||
            id->attempt != r.owner.attempt || id->fixture != r.owner.fixture ||
            id->birth_us != r.owner.birth_us || r.mono_ns < id->launch_ns ||
            r.mono_ns > id->end_ns || r.mono_ns <= previous ||
            ((schema || expected > 1) && schema != r.front_schema) ||
            r.observation_schema != id->observation_schema ||
            (r.observation_schema && (r.arrived_ns < previous_arrival || !ptm_permission_follows(&source, &r) ||
              (previous_due && (r.due_ns <= previous_due ||
                                (r.due_ns - previous_due) % PTM_WINDOW_PERIOD_NS)))) ||
            (r.front_schema && (r.front_seq != expected || r.begin_ns < id->launch_ns ||
                                r.begin_ns <= previous))) {
            error = "window.stale-or-partial";
            break;
        }
        schema = r.front_schema;
        previous_due = r.due_ns;
        previous_arrival = r.arrived_ns;
        if (r.permission_generation)
            source = r;
        if (r.clock_inode && r.clock_device) {
            if (clock_only && (synthetic_clock ? (r.clock_device != 1 || r.clock_inode != 1)
                                               : ((uint32_t)extension.st_dev != r.clock_device ||
                                                  extension.st_ino != r.clock_inode))) {
                error = "clock.mismatch";
                break;
            }
            mapped = 1;
        }
        if (!clock_only && r.mono_ns >= draw) {
            // Keep all negative, timing and geometry checks for a crossing
            // interval. It cannot attest foreground until a post-draw sample.
            bool current = !r.front_schema || r.front_ns >= draw;
            if (!window.draw_ns)
                ptm_window_update(&window, draw, r.focused == 1, true, false);
            if (r.focused != 1 || r.display != 1 || r.permission != 1 || r.onsite != 1 ||
                r.window_id <= 0 || r.width != 640 || r.height < 400 || r.height > 460 ||
                (r.observation_schema && (!ptm_observation_visible(&r) ||
                    (first.window_id && r.prior_id != first.window_id))) ||
                (first.window_id &&
                 (r.window_id != first.window_id || r.x != first.x || r.y != first.y ||
                  r.height != first.height || r.mono_ns - previous > 240 * PTM_MS)) ||
                (current && ptm_window_update(&window, r.mono_ns, true, false, true) != PTM_ACCEPT)) {
                error = !r.front_schema                       ? "window.focus-or-geometry"
                        : r.foreground == PTM_FRONT_LATE     ? "window.observation-late"
                        : r.foreground == PTM_FRONT_UNKNOWN  ? "window.foreground-unknown"
                        : r.permission != 1                  ? "window.permission-unavailable"
                        : r.display != 1                     ? "window.display"
                        : r.onsite != 1                      ? "window.visibility"
                        : !current                           ? "window.foreground-before-draw"
                        : r.foreground != PTM_FRONT_TARGET   ? "window.foreground"
                                                            : "window.geometry-or-gap";
                break;
            }
            if (!first.window_id)
                first = r;
        }
        previous = r.mono_ns;
    }
    if (ferror(file))
        error = "window.read";
    fclose(file);
    if (!error && clock_only && !mapped)
        error = "clock.unobserved";
    if (!error && !clock_only && (!window.proof_ns || id->end_ns - previous > 240 * PTM_MS))
        error = "window.incomplete";
    return answer(error != NULL, error ? error : "observed", why, cap);
}

static int verify(const char *root, int attempt, int fixture, long long draw, const char *clock,
                  char *why, size_t cap) {
    char path[PATH_MAX];
    if (attempt <= 0 || !root || snprintf(path, sizeof path, "%s/ledger.sqlite", root) >= PATH_MAX)
        return answer(1, "window.attempt", why, cap);
    sqlite3 *reader = NULL;
    ptm_instance owner = {0};
    int rc = sqlite3_open_v2(path, &reader, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW, NULL);
    if (!rc)
        rc = ptm_instance_lookup(reader, attempt, &owner);
    if (!rc) {
        sqlite3_stmt *q = NULL;
        rc = sqlite3_prepare_v2(reader, "select value from run_facts where key='front_schema'",
                                -1, &q, NULL);
        if (rc == SQLITE_OK) {
            int step = sqlite3_step(q);
            if (step == SQLITE_ROW && sqlite3_column_bytes(q, 0) == 1 &&
                !strcmp((const char *)sqlite3_column_text(q, 0), "2"))
                owner.front_schema = 2;
            else if (step != SQLITE_DONE)
                rc = -1;
        }
        sqlite3_finalize(q);
    }
    if (!rc) {
        owner.observation_schema = ptm_observation_schema(reader);
        if (owner.observation_schema < 0 || (owner.observation_schema && owner.front_schema != 2))
            rc = -1;
    }
    sqlite3_close(reader);
    if (rc || owner.fixture != fixture || owner.end_ns <= owner.launch_ns)
        return answer(1, "window.owner", why, cap);
    if (ptm_window_drained(root, &owner, 0, why, cap))
        return 1;
    return ptm_verify_windows(root, &owner, draw, clock, why, cap);
}

int ptm_watch_window(const char *root, int id, int fixture, long long draw_ns, char *why, size_t cap) {
    return verify(root, id, fixture, draw_ns, NULL, why, cap);
}

int ptm_watch_clock(const char *root, int id, int fixture, const char *clock_path, char *why,
                    size_t cap) {
    if (!clock_path)
        return answer(1, "clock.missing", why, cap);
    return verify(root, id, fixture, 0, clock_path, why, cap);
}
