#include "ptm.h"
#include "watch.h"
#include <libproc.h>
#include <poll.h>
#include <pthread.h>
#include <sys/file.h>

// One reader and one bounded writer per active child. Only the reader touches
// SQLite. A slow disk never holds the queue mutex. Missing regions are holes
// at original byte offsets, described in gaps.csv, never synthesized output.
enum { CHUNK = 16384, SLOTS = 256 };
typedef struct {
    i64 seq, wall, mono, offset;
    int which, len;
    char data[CHUNK];
} block;
typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t ready;
    int head, used, peak, limit, done, loss, slow;
    int fd[2];
    FILE *index;
    block blocks[SLOTS];
} queue;
static int send_bytes(int fd, const block *b) {
    ssize_t n = pwrite(fd, b->data, b->len, b->offset);
    return n == b->len;
}
static void *writer(void *ctx) {
    queue *q = ctx;
    for (;;) {
        pthread_mutex_lock(&q->mutex);
        while (!q->used && !q->done)
            pthread_cond_wait(&q->ready, &q->mutex);
        if (!q->used) {
            pthread_mutex_unlock(&q->mutex);
            break;
        }
        block b = q->blocks[q->head];
        q->head = (q->head + 1) % SLOTS;
        q->used--;
        pthread_mutex_unlock(&q->mutex);
        if (q->slow)
            usleep(8000);
        int ok = send_bytes(q->fd[b.which], &b);
        if (!ok)
            q->loss = 1;
        if (fprintf(q->index, "%lld,%lld,%lld,%d,%lld,%d,%d\n", b.seq, b.wall, b.mono, b.which,
                    b.offset, b.len, ok) < 0 ||
            fflush(q->index))
            q->loss = 1;
    }
    return NULL;
}
static void offer(queue *q, const block *b) {
    pthread_mutex_lock(&q->mutex);
    q->blocks[(q->head + q->used) % SLOTS] = *b;
    q->used++;
    if (q->used > q->peak)
        q->peak = q->used;
    pthread_cond_signal(&q->ready);
    pthread_mutex_unlock(&q->mutex);
}
static void gap(int id, int stream, i64 start, i64 len, const char *why) {
    ptm_event(id, "gap",
              ptm_text("select json_object('stream',%d,'offset',%lld,'length',%lld,'reason',%Q)",
                       stream, start, len, why));
}
int ptm_drain(int id, pid_t pid, i64 birth, int pipes[2], int timeout, int stall, int *raw,
              const char **cause) {
    queue *q = calloc(1, sizeof *q);
    CHECK(q);
    pthread_mutex_init(&q->mutex, NULL);
    pthread_cond_init(&q->ready, NULL);
    char path[PATH_MAX];
    struct pollfd input[2];
    snprintf(path, sizeof path, "attempts/%d/index.csv", id);
    q->index = fopen(path, "wx");
    CHECK(q->index);
    fprintf(q->index, "seq,wall_ns,mono_ns,stream,offset,length,stored\n");
    fflush(q->index);
    q->slow = simulated && !access("simulate-slow", F_OK);
    q->limit = q->slow ? 2 : SLOTS;
    for (int i = 0; i < 2; i++) {
        snprintf(path, sizeof path, "attempts/%d/%s.log", id, i ? "stderr" : "stdout");
        q->fd[i] = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
        CHECK(q->fd[i] >= 0);
        input[i] = (struct pollfd){pipes[i], POLLIN, 0};
        CHECK(!fcntl(pipes[i], F_SETFL, O_NONBLOCK));
    }
    pthread_t thread;
    CHECK(!pthread_create(&thread, NULL, writer, q));
    i64 started = ptm_now(), progress = started, exit_ns = 0, seq = 0, offset[2] = {0}, lost[2] = {0},
        first[2] = {0}, last_check = 0;
    int loss = 0;
    struct timespec modified = {0};
    snprintf(path, sizeof path, "attempts/%d/progress", id);
    int invisible_import =
        metal_plan && ptm_int("select point in ('cold','warm','repeat') from attempts where id=%d", id);
    int visual =
        metal_plan &&
        ptm_int("select s.ord>=6 from attempts a join steps s on a.point=s.id where a.id=%d", id);
    i64 draw = 0,
        origin = visual ? ptm_int("select mono_ns from events where attempt=%d and kind='launch'", id)
                        : started;
    char marker[72], line[96] = {0}, window[PATH_MAX];
    size_t used = 0;
    snprintf(marker, sizeof marker, "PLUM_FIRST_DRAW pid=%d", pid);
    snprintf(window, sizeof window, "watch/window-ready-%d", id);
    int window_ok = 0;
    i64 reply_ns = 0, deadline_ns = 0;
    int path_result = 0, query_error = 0, queried = 0;
    while (!exit_ns || input[0].fd >= 0 || input[1].fd >= 0) {
        int rc = poll(input, 2, 15);
        if (rc < 0 && errno == EINTR)
            continue;
        CHECK(rc >= 0);
        for (int i = 0; i < 2; i++)
            if (input[i].revents) {
                block b = {0};
                int n = (int)read(input[i].fd, b.data, sizeof b.data);
                if (n < 0 && (errno == EAGAIN || errno == EINTR))
                    continue;
                if (n <= 0) {
                    if (n < 0) {
                        loss = 1;
                        gap(id, i, offset[i], -1, "reader");
                    }
                    close(input[i].fd);
                    input[i].fd = -1;
                    continue;
                }
                b.seq = ++seq;
                b.wall = ptm_wall();
                b.mono = ptm_now();
                b.offset = offset[i];
                b.which = i;
                b.len = n;
                if (visual && !i && !draw) {
                    for (int j = 0; j < n; j++) {
                        if (b.data[j] == '\n') {
                            if (used == strlen(marker) && !memcmp(line, marker, used)) {
                                draw = b.mono;
                                ptm_event(id, "first-draw-read", ptm_text("select %lld", draw));
                                break;
                            }
                            used = 0;
                        } else if (used < sizeof line && b.data[j] != '\r')
                            line[used++] = b.data[j];
                    }
                }
                pthread_mutex_lock(&q->mutex);
                int full = q->used >= q->limit;
                pthread_mutex_unlock(&q->mutex);
                if (full) {
                    if (!lost[i])
                        first[i] = offset[i];
                    lost[i] += n;
                    loss = 1;
                } else {
                    if (lost[i]) {
                        gap(id, i, first[i], lost[i], "queue");
                        lost[i] = 0;
                    }
                    offer(q, &b);
                }
                offset[i] += n;
            }
        i64 now = ptm_now();
        if (!exit_ns) {
            // A single final path observation belongs to this already
            // adopted, unreaped direct child. Never poll again to gain time.
            if (invisible_import && !queried && input[0].fd < 0 && input[1].fd < 0) {
                queried = 1;
                char image[PROC_PIDPATHINFO_MAXSIZE];
                i64 sent = ptm_now();
                errno = 0;
                path_result = proc_pidpath(pid, image, sizeof image);
                query_error = errno;
                reply_ns = ptm_now();
                deadline_ns = sent + 240000000LL;
                i64 limit = started + timeout * 1000000LL;
                if (limit < deadline_ns)
                    deadline_ns = limit;
                if (path_result == 0 && query_error != ESRCH)
                    loss = 1;
                if (reply_ns >= deadline_ns)
                    loss = 1;
            }
            int w = waitpid(pid, raw, WNOHANG);
            if (w < 0 && errno == EINTR)
                continue;
            CHECK(w >= 0);
            if (w == pid) {
                exit_ns = ptm_now();
                if (queried && path_result == 0 && query_error == ESRCH)
                    ptm_event(id, "import-esrch",
                              ptm_text("select "
                                       "json_object('visible',0,'adopted',1,'reply_generation',%lld,'"
                                       "reply_request',%d,'path_result',0,'path_errno',%d,'reply_ns',%"
                                       "lld,'deadline_ns',%lld,'wait_ns',%lld)",
                                       birth, id, query_error, reply_ns, deadline_ns, exit_ns));
                ptm_sql("update attempts set reaped_ns=%lld where id=%d", exit_ns, id);
                ptm_event(id, "waitpid",
                          ptm_text("select json_object('raw',%d,'source',%Q)", *raw, *cause));
            } else if (!**cause && now - last_check > 15000000) {
                last_check = now;
                struct stat s;
                if (stall && !stat(path, &s) &&
                    (modified.tv_sec != s.st_mtimespec.tv_sec ||
                     modified.tv_nsec != s.st_mtimespec.tv_nsec)) {
                    modified = s.st_mtimespec;
                    progress = now;
                    ptm_event(id, "progress", "file");
                }
                const char *why = NULL;
                char why_watch[256] = {0};
                int watch =
                    metal_plan ? ptm_watch_check(home, id, simulated, why_watch, sizeof why_watch) : 0;
                if (watch || !ptm_live_valid()) {
                    why = watch == 2 ? "emergency" : "protection";
                    ptm_event(id, "first-loss", why);
                    ptm_event(id, "gap", watch == 2 ? "device protection" : "health blind interval");
                } else if (ptm_int("select mode='hold' from control"))
                    why = "protection";
                else if (ptm_int("select mode='stopped' or s.state='ended' from control,attempts a "
                                 "join steps s on a.point=s.id where a.id=%d",
                                 id))
                    why = "operator";
                else if (visual && !draw && now - origin > 20000000000LL)
                    why = "draw.timeout";
                else if (visual && draw && !window_ok && now - draw > 8000000000LL) {
                    window_ok = !access(window, F_OK);
                    if (!window_ok)
                        why = "window.timeout";
                } else if (now - origin >= timeout * 1000000LL)
                    why = "timeout";
                else if (stall && now - progress >= stall * 1000000LL)
                    why = "stalled";
                if (why && ptm_owns(pid, birth, session) && kill(pid, SIGKILL) == 0) {
                    *cause = why;
                    ptm_event(id, "signal.9", why);
                }
            }
        } else if (now - exit_ns > (metal_plan && !simulated ? 30000000000LL : 1000000000LL)) {
            for (int i = 0; i < 2; i++)
                if (input[i].fd >= 0) {
                    close(input[i].fd);
                    gap(id, i, offset[i], -1, "inherited");
                    loss = 1;
                }
            break;
        }
    }
    pthread_mutex_lock(&q->mutex);
    q->done = 1;
    pthread_cond_signal(&q->ready);
    pthread_mutex_unlock(&q->mutex);
    pthread_join(thread, NULL);
    pthread_mutex_destroy(&q->mutex);
    pthread_cond_destroy(&q->ready);
    for (int i = 0; i < 2; i++) {
        if (lost[i])
            gap(id, i, first[i], lost[i], "queue");
        if (fsync(q->fd[i]))
            q->loss = 1;
        close(q->fd[i]);
    }
    if (fclose(q->index))
        q->loss = 1;
    if (q->loss) {
        gap(id, -1, 0, -1, "write");
        loss = 1;
    }
    char peak[32];
    snprintf(peak, sizeof peak, "%d", q->peak * CHUNK);
    ptm_save("queue.txt", peak);
    ptm_event(id, "bytes",
              ptm_text("select json_object('out',%lld,'err',%lld,'queue_peak_bytes',%d)", offset[0],
                       offset[1], q->peak * CHUNK));
    snprintf(peak, sizeof peak, "%d", q->used * CHUNK);
    ptm_save("queue-current.txt", peak);
    free(q);
    return !loss;
}
