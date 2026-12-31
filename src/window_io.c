#include "window_io.h"
#include "watch.h"
#include "watch_observation.h"
#include <CommonCrypto/CommonDigest.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    ptm_observation row;
    unsigned number, depth;
    bool end;
} packet;
struct ptm_window_writer {
    pthread_t thread;
    pthread_mutex_t lock;
    pthread_cond_t available;
    atomic_int *failed;
    char root[PATH_MAX];
    packet slot[PTM_WINDOW_SLOTS];
    unsigned index, used;
    bool stop;
#ifdef PTM_WATCH_TEST
    atomic_uint delay_us;
#endif
};
typedef struct {
    ptm_instance owner;
    CC_SHA256_CTX hash;
    int fd;
    unsigned rows, peak;
    long long bytes, last, lag;
    bool ready;
} sink;

static bool same_id(const ptm_instance *a, const ptm_instance *b) {
    return a->attempt == b->attempt && a->fixture == b->fixture && a->pid == b->pid &&
           a->birth_us == b->birth_us && a->launch_ns == b->launch_ns && !strcmp(a->run, b->run);
}
static long long limit(const ptm_instance *id) {
    long long delta = (id->fixture ? 1 : 30) * PTM_SECOND;
    return id->end_ns > 0 && id->end_ns <= LLONG_MAX - delta ? id->end_ns + delta : 0;
}
static void finish_hash(CC_SHA256_CTX *ctx, char hex[65]) {
    unsigned char digest[32];
    CC_SHA256_Final(digest, ctx);
    for (unsigned i = 0; i < 32; i++)
        snprintf(hex + 2 * i, 3, "%02x", digest[i]);
}
static bool file_name(char *out, const char *root, int id, const char *suffix) {
    int n = snprintf(out, PATH_MAX, "%s/watch/windows/%d.%s", root, id, suffix);
    return n > 0 && n < PATH_MAX;
}

static bool submit(ptm_window_writer *w, packet *p) {
    pthread_mutex_lock(&w->lock);
    bool ok = !w->stop && !atomic_load(w->failed) && w->used < PTM_WINDOW_SLOTS;
    if (ok) {
        p->depth = w->used + 1;
        w->slot[(w->index + w->used) % PTM_WINDOW_SLOTS] = *p;
        w->used++;
        pthread_cond_signal(&w->available);
    } else
        atomic_store(w->failed, 1);
    pthread_mutex_unlock(&w->lock);
    return ok;
}
int ptm_window_offer(ptm_window_writer *w, const ptm_observation *r, unsigned number) {
    packet p = {.row = *r, .number = number};
    return submit(w, &p) ? 0 : -1;
}
int ptm_window_end(ptm_window_writer *w, const ptm_instance *id, unsigned count) {
    packet p = {.row.owner = *id, .number = count, .end = true};
    return submit(w, &p) ? 0 : -1;
}
static bool take(ptm_window_writer *w, packet *out) {
    pthread_mutex_lock(&w->lock);
    while (!w->stop && !w->used)
        pthread_cond_wait(&w->available, &w->lock);
    bool ok = w->used > 0;
    if (ok) {
        *out = w->slot[w->index];
        w->index = (w->index + 1) % PTM_WINDOW_SLOTS;
        w->used--;
    }
    pthread_mutex_unlock(&w->lock);
    return ok;
}

// The early indication is still based on an actual observation after the
// corresponding marker. A delayed disk write cannot reset the eight seconds.
static int early(const char *root, sqlite3 *reader, sink *s, const ptm_observation *r) {
    if (s->ready || (r->observation_schema && !ptm_observation_visible(r)) || r->window_id <= 0 || r->focused != 1 || r->permission != 1 || r->display != 1 ||
        r->onsite != 1 || r->width != 640 || r->height < 400 || r->height > 460)
        return 0;
    sqlite3_stmt *q = NULL;
    const char *sql =
        "select cast(detail as integer) from events where kind='first-draw-read' and attempt=?";
    long long draw = 0;
    if (sqlite3_prepare_v2(reader, sql, -1, &q, NULL) == SQLITE_OK) {
        sqlite3_bind_int(q, 1, r->owner.attempt);
        if (sqlite3_step(q) == SQLITE_ROW)
            draw = sqlite3_column_int64(q, 0);
    }
    sqlite3_finalize(q);
    if (draw < r->owner.launch_ns || r->mono_ns < draw || (r->front_schema && r->front_ns < draw) ||
        r->mono_ns - draw > 8 * PTM_SECOND ||
        ptm_watch_time() - draw > 8 * PTM_SECOND)
        return 0;
    char path[PATH_MAX];
    if (snprintf(path, sizeof path, "%s/watch/window-ready-%d", root, r->owner.attempt) >= PATH_MAX)
        return -1;
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0 || close(fd))
        return -1;
    s->ready = true;
    return 0;
}
static bool append(const char *root, sqlite3 *reader, sink *s, const packet *p) {
    ptm_observation received=p->row;
    received.arrived_ns=ptm_watch_time();
    const ptm_observation *r = &received;
    if (s->fd < 0) {
        char file[PATH_MAX];
        if (p->number != 1 || !file_name(file, root, r->owner.attempt, "jsonl"))
            return false;
        *s = (sink){.owner = r->owner,
                    .fd = open(file, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)};
        if (s->fd < 0)
            return false;
        CC_SHA256_Init(&s->hash);
    }
    char line[1280];
    int n = ptm_window_line(r, line, sizeof line);
    if ((r->front_schema && (r->front_seq != p->number || r->begin_ns < r->owner.launch_ns ||
                             r->begin_ns <= s->last)) ||
        n <= 0 || !same_id(&s->owner, &r->owner) || p->number != s->rows + 1 || r->mono_ns <= s->last ||
        r->mono_ns < r->owner.launch_ns || r->owner.end_ns || s->bytes + n > 32 * 1024 * 1024 ||
        write(s->fd, line, n) != n)
        return false;
    CC_SHA256_Update(&s->hash, line, (CC_LONG)n);
    s->last = r->mono_ns;
    s->rows++;
    s->bytes += n;
    if (p->depth > s->peak)
        s->peak = p->depth;
    long long lag = ptm_watch_time() - r->mono_ns;
    if (lag > s->lag)
        s->lag = lag;
    return !early(root, reader, s, r);
}
#define DRAIN_PREFIX                                                                                   \
    "{\"schema\":1,\"run\":\"%s\",\"fixture\":%d,\"attempt\":%d,"                                      \
    "\"pid\":%d,\"birth_us\":%lld,\"launch_ns\":%lld,\"reaped_ns\":%lld,"
#define DRAIN_SUFFIX                                                                                   \
    "\"rows\":%u,\"bytes\":%lld,\"last_ns\":%lld,\"sha256\":\"%s\","                                   \
    "\"peak\":%u,\"max_write_lag_ns\":%lld,\"flushed_ns\":%lld}\n"
static bool complete(ptm_window_writer *w, sink *s, const packet *p) {
    const ptm_instance *id = &p->row.owner;
    struct stat open_file, named;
    char path[PATH_MAX], temp[PATH_MAX], header[768], hex[65];
    if (s->fd < 0 || !same_id(&s->owner, id) || !s->rows || s->rows != p->number ||
        s->last > id->end_ns || !file_name(path, w->root, id->attempt, "jsonl") || fsync(s->fd) ||
        fstat(s->fd, &open_file) || lstat(path, &named) || open_file.st_ino != named.st_ino ||
        open_file.st_dev != named.st_dev || named.st_nlink != 1 || named.st_size != s->bytes ||
        !S_ISREG(named.st_mode) || named.st_uid != getuid() || (named.st_mode & 077))
        return false;
    int rc = close(s->fd);
    s->fd = -1;
    long long flushed = ptm_watch_time();
    if (rc || flushed < id->end_ns || flushed > limit(id) || atomic_load(w->failed))
        return false;
    finish_hash(&s->hash, hex);
    int n = snprintf(header, sizeof header, DRAIN_PREFIX DRAIN_SUFFIX, id->run, id->fixture,
                     id->attempt, id->pid, id->birth_us, id->launch_ns, id->end_ns, s->rows, s->bytes,
                     s->last, hex, s->peak, s->lag, flushed);
    if (n <= 0 || n >= (int)sizeof header || !file_name(temp, w->root, id->attempt, "draining") ||
        !file_name(path, w->root, id->attempt, "drain.json"))
        return false;
    int fd = open(temp, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return false;
    bool ok = write(fd, header, n) == n && !fsync(fd);
    return !close(fd) && ok && ptm_watch_time() <= limit(id) && !atomic_load(w->failed) &&
           !renamex_np(temp, path, RENAME_EXCL);
}
static void *save_rows(void *arg) {
    ptm_window_writer *w = arg;
    sink s = {.fd = -1};
    char path[PATH_MAX];
    sqlite3 *reader = NULL;
    bool ok =
        snprintf(path, sizeof path, "%s/ledger.sqlite", w->root) < PATH_MAX &&
        sqlite3_open_v2(path, &reader, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW, NULL) == SQLITE_OK;
    if (ok)
        sqlite3_busy_timeout(reader, 30);
    packet p;
    while (ok && take(w, &p)) {
#ifdef PTM_WATCH_TEST
        unsigned delay = atomic_exchange(&w->delay_us, 0);
        if (delay)
            usleep(delay);
#endif
        ok = p.end ? complete(w, &s, &p) : append(w->root, reader, &s, &p);
    }
    if (s.fd >= 0) {
        close(s.fd); // Interrupted owner: retain the partial raw file, never a drain record.
        ok = false;
    }
    if (!ok)
        atomic_store(w->failed, 1);
    sqlite3_close(reader);
    return NULL;
}
ptm_window_writer *ptm_window_start(const char *root, atomic_int *failed) {
    ptm_window_writer *w = calloc(1, sizeof *w);
    if (!w)
        return NULL;
    w->failed = failed;
    if (strlcpy(w->root, root, sizeof w->root) >= sizeof w->root || pthread_mutex_init(&w->lock, NULL))
        goto fail;
    if (pthread_cond_init(&w->available, NULL)) {
        pthread_mutex_destroy(&w->lock);
        goto fail;
    }
    if (!pthread_create(&w->thread, NULL, save_rows, w))
        return w;
    pthread_cond_destroy(&w->available);
    pthread_mutex_destroy(&w->lock);
fail:
    free(w);
    return NULL;
}
int ptm_window_stop(ptm_window_writer *w) {
    pthread_mutex_lock(&w->lock);
    w->stop = true;
    pthread_cond_signal(&w->available);
    pthread_mutex_unlock(&w->lock);
    if (pthread_join(w->thread, NULL))
        abort(); // Never free storage borrowed by a live thread.
    int failed = atomic_load(w->failed);
    pthread_cond_destroy(&w->available);
    pthread_mutex_destroy(&w->lock);
    free(w);
    return failed ? -1 : 0;
}
#ifdef PTM_WATCH_TEST
void ptm_window_test_delay(ptm_window_writer *w, unsigned usec) { atomic_store(&w->delay_us, usec); }
#endif

static bool drain_ok(const char *root, const ptm_instance *id, int fd) {
    char record[768], expect[512], path[PATH_MAX], claimed[65], actual[65];
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_uid != getuid() ||
        st.st_mode & 077 || st.st_size <= 0 || st.st_size >= (off_t)sizeof record ||
        read(fd, record, st.st_size) != st.st_size)
        return false;
    record[st.st_size] = 0;
    int prefix = snprintf(expect, sizeof expect, DRAIN_PREFIX, id->run, id->fixture, id->attempt,
                          id->pid, id->birth_us, id->launch_ns, id->end_ns);
    unsigned count, peak;
    long long last, bytes, lag, flushed;
    int used = 0;
    if (prefix <= 0 || prefix >= (int)sizeof expect || strncmp(record, expect, prefix) ||
        sscanf(record + prefix,
               "\"rows\":%u,\"bytes\":%lld,\"last_ns\":%lld,"
               "\"sha256\":\"%64[0-9a-f]\",\"peak\":%u,\"max_write_lag_ns\":%lld,"
               "\"flushed_ns\":%lld}%n",
               &count, &bytes, &last, claimed, &peak, &lag, &flushed, &used) != 7 ||
        used <= 0 || prefix + used + 1 != st.st_size || record[st.st_size - 1] != '\n' || !count ||
        !peak || peak > PTM_WINDOW_SLOTS || last < id->launch_ns || last > id->end_ns || lag < 0 ||
        flushed < id->end_ns || flushed > limit(id) || !file_name(path, root, id->attempt, "jsonl"))
        return false;
    int source = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (source < 0)
        return false;
    bool ok = !fstat(source, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1 && st.st_uid == getuid() &&
              !(st.st_mode & 077) && st.st_size == bytes && bytes > 0 && bytes <= 32 * 1024 * 1024;
    unsigned rows = 0;
    long long size = 0;
    char block[16384];
    CC_SHA256_CTX sha;
    CC_SHA256_Init(&sha);
    while (ok) {
        ssize_t n = read(source, block, sizeof block);
        if (n < 0 && errno == EINTR)
            continue;
        if (!n)
            break;
        if (n < 0 || size + n > bytes) {
            ok = false;
            break;
        }
        for (ssize_t k = 0; k < n; k++)
            rows += block[k] == '\n';
        size += n;
        CC_SHA256_Update(&sha, block, (CC_LONG)n);
    }
    finish_hash(&sha, actual);
    return !close(source) && ok && size == bytes && rows == count && !strcmp(actual, claimed);
}
int ptm_window_drained(const char *root, const ptm_instance *id, int wait_for_file, char *why,
                       size_t cap) {
    char path[PATH_MAX];
    if (!file_name(path, root, id->attempt, "drain.json") || !limit(id)) {
        snprintf(why, cap, "window.drain.identity");
        return 1;
    }
    int fd;
    for (;;) {
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd >= 0)
            break;
        if (errno != ENOENT || !wait_for_file || ptm_watch_time() >= limit(id)) {
            snprintf(why, cap, "window.drain.missing");
            return 1;
        }
        usleep(10000);
    }
    bool ok = drain_ok(root, id, fd);
    if (close(fd) || !ok) {
        snprintf(why, cap, "window.drain.invalid");
        return 1;
    }
    return 0;
}
