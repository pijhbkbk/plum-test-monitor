#ifndef PTM_WATCH_JOURNAL_H
#define PTM_WATCH_JOURNAL_H
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Bounded append-only timing stream. One writer owns the fd. Producers
 * copy formatted values only. A write, full ring or seal failure closes
 * eligibility; it is never repaired by dropping an older row. Critical
 * status, fault locks, archive and marker receipts keep their own barriers. */
enum { PTM_TRACE_ROWS = 256, PTM_TRACE_LEN = 2048 };
typedef struct {
    int n;
    char data[PTM_TRACE_LEN];
} ptm_trace_line;
typedef struct {
    ptm_trace_line rows[PTM_TRACE_ROWS];
    pthread_mutex_t lock;
    pthread_cond_t wait;
    pthread_t tid;
    int fd, closing;
    unsigned long long in, out, written;
    unsigned peak;
    atomic_int *failed;
} ptm_journal;

static inline void *ptm_journal_writer(void *arg) {
    ptm_journal *j = arg;
    for (;;) {
        pthread_mutex_lock(&j->lock);
        while (j->out == j->in && !j->closing)
            pthread_cond_wait(&j->wait, &j->lock);
        if (j->out == j->in) {
            pthread_mutex_unlock(&j->lock);
            break;
        }
        const ptm_trace_line *s = &j->rows[j->out % PTM_TRACE_ROWS];
        pthread_mutex_unlock(&j->lock);
        if (write(j->fd, s->data, (size_t)s->n) != s->n)
            atomic_store(j->failed, 1);
        else
            j->written++;
        pthread_mutex_lock(&j->lock);
        ++j->out;
        pthread_mutex_unlock(&j->lock);
    }
    return NULL;
}
static inline ptm_journal *ptm_journal_open(const char *path, atomic_int *failed) {
    ptm_journal *j = calloc(1, sizeof *j);
    if (!j)
        return NULL;
    j->failed = failed;
    j->fd = open(path, O_APPEND | O_CREAT | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (j->fd < 0)
        goto alloc;
    if (pthread_mutex_init(&j->lock, NULL))
        goto fd;
    if (pthread_cond_init(&j->wait, NULL))
        goto lock;
    if (!pthread_create(&j->tid, NULL, ptm_journal_writer, j))
        return j;
    pthread_cond_destroy(&j->wait);
lock:
    pthread_mutex_destroy(&j->lock);
fd:
    close(j->fd);
alloc:
    free(j);
    return NULL;
}
static inline int ptm_journal_add(ptm_journal *j, const char *format, ...)
    __attribute__((format(printf, 2, 3)));
static inline int ptm_journal_add(ptm_journal *j, const char *format, ...) {
    if (!j)
        return -1;
    ptm_trace_line row;
    va_list ap;
    va_start(ap, format);
    row.n = vsnprintf(row.data, sizeof row.data, format, ap);
    va_end(ap);
    if (row.n < 1 || row.n >= PTM_TRACE_LEN || row.data[row.n - 1] != '\n') {
        atomic_store(j->failed, 1);
        return -1;
    }
    pthread_mutex_lock(&j->lock);
    int ok = !j->closing && j->in - j->out < PTM_TRACE_ROWS;
    if (ok) {
        ptm_trace_line *dest = &j->rows[j->in++ % PTM_TRACE_ROWS];
        dest->n = row.n;
        memcpy(dest->data, row.data, (size_t)row.n);
        if (j->in - j->out > j->peak)
            j->peak = (unsigned)(j->in - j->out);
        pthread_cond_signal(&j->wait);
    } else
        atomic_store(j->failed, 1);
    pthread_mutex_unlock(&j->lock);
    return ok ? 0 : -1;
}
/* Only the controller calls close, after joining every producer. */
static inline int ptm_journal_close(ptm_journal *j) {
    if (!j)
        return -1;
    pthread_mutex_lock(&j->lock);
    j->closing = 1;
    pthread_cond_signal(&j->wait);
    pthread_mutex_unlock(&j->lock);
    if (pthread_join(j->tid, NULL))
        abort();
    int ok = j->in == j->out && j->written == j->out && !atomic_load(j->failed);
    char s[256];
    int n = snprintf(s, sizeof s,
                     "{\"kind\":\"journal-end\",\"worker\":%d,\"enqueued\":%llu,"
                     "\"written\":%llu,\"peak\":%u,\"ok\":%d}\n",
                     getpid(), j->in, j->written, j->peak, ok);
    if (n < 0 || n >= (int)sizeof s || write(j->fd, s, (size_t)n) != n || fsync(j->fd))
        ok = 0;
    if (close(j->fd))
        ok = 0;
    if (!ok)
        atomic_store(j->failed, 1);
    pthread_cond_destroy(&j->wait);
    pthread_mutex_destroy(&j->lock);
    free(j);
    return ok ? 0 : -1;
}
#endif
