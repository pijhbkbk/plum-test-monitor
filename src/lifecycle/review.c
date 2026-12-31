/* Standalone synthetic transcript review. No application entry point, control
 * channel or background services are linked. A good prefix never grants credit. */
#include "watch_internal.h"
#include "r4_proof.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#if !defined(PG_TEST) || !defined(PTM_R4) || defined(PTM_FIELD_ONLY)
#error "This frontend accepts only synthetic evidence"
#endif

struct block {
    char *data;
    size_t size;
};

/* The caller owns every buffer, including on a short or failed read. */
static bool read_block(const char *name, size_t limit, struct block *out) {
    struct stat st;
    int fd = open(name, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0)
        return false;
    bool ok = false;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 1 ||
        (uint64_t)st.st_size > limit)
        goto done;
    out->size = (size_t)st.st_size;
    if (!(out->data = malloc(out->size)))
        goto done;
    size_t pos = 0;
    while (pos < out->size) {
        ssize_t n = read(fd, out->data + pos, out->size - pos);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            goto done;
        pos += (size_t)n;
    }
    char last;
    ok = read(fd, &last, 1) == 0 && !memchr(out->data, '\0', out->size);
done:
    return close(fd) == 0 && ok;
}

static bool bounded_log(const char *file) {
    struct stat s;
    return !lstat(file, &s) && S_ISREG(s.st_mode) && s.st_size > 0 && s.st_size <= (64LL << 20);
}

static bool stamp(const char *text, long long *ns) {
    if (*text < '1' || *text > '9' || strlen(text) > 19 ||
        text[strspn(text, "0123456789")])
        return false;
    errno = 0;
    *ns = strtoll(text, NULL, 10);
    return !errno && *ns > 0;
}

static bool correlate(const char *run, const long long times[3], const struct block *activation,
                      const struct block *host, const struct block *scene) {
    long long head[9], info[9], row[9];
    const char *p = activation->data, *end = p + activation->size;
    if (!r3_numbers(&p, end, head) || head[0] != 3 || head[1] != 1 ||
        head[2] < 1 || head[2] > INT_MAX || head[3] < 1 || head[3] > INT_MAX ||
        head[4] < 6 || head[4] > PTM_WATCH_SLOT_COUNT || head[5] < 1 || head[5] > INT_MAX ||
        head[6] <= 1 || head[6] > INT_MAX || head[7] <= 0 || head[8] <= 0 || head[8] >= times[0] ||
        !r3_numbers(&p, end, info) || info[0] || info[8] || info[6] <= 0 || info[7] <= info[6] ||
        (!info[1] && info[2]))
        return false;
    for (int i = 1; i <= 5; ++i)
        if (info[i] > 1)
            return false;
    ptm_instance owner = {.fixture = 1, .front_schema = 5, .attempt = (int)head[2],
        .slot = (int)head[4], .generation = (int)head[5], .pid = (int)head[6],
        .birth_us = head[7], .launch_ns = head[8], .end_ns = times[2]};
    if (strlcpy(owner.run, run, sizeof owner.run) != 36)
        return false;
    r3_gate gate = {.launch = owner.launch_ns, .draw = times[0], .terminal = times[1]};
    while (p < end)
        if (!r3_numbers(&p, end, row) || !r3_feed(&gate, row))
            return false;
    r4_message key = {0}, ack = {0};
    if (!r3_accepted(&gate) || !r4_binding(&key, run, owner.attempt, owner.slot, owner.generation,
                                           owner.pid, owner.birth_us, owner.launch_ns) ||
        !r4_pair_logs(host->data, host->size, scene->data, scene->size, &key, &gate, &ack))
        return false;
    char path[80];
    int n = snprintf(path, sizeof path, "watch/windows/%d.jsonl", owner.attempt);
    struct stat s;
    return n > 0 && (size_t)n < sizeof path && !lstat("watch", &s) && S_ISDIR(s.st_mode) &&
           !lstat("watch/windows", &s) && S_ISDIR(s.st_mode) && bounded_log(path) &&
           ptm_r4_replay(".", &owner, &ack, times[0]);
}

int main(int argc, char **argv) {
    long long times[3];
    if (argc != 6 || !stamp(argv[3], &times[0]) || !stamp(argv[4], &times[1]) ||
        !stamp(argv[5], &times[2]) || times[0] >= times[1] || times[1] > times[2]) {
        fputs("usage: ptm-r4-review DIR UUID DRAW_NS TERMINAL_NS REAP_NS\n", stderr);
        return 64;
    }
    struct block activation = {0}, host = {0}, scene = {0};
    bool ok = chdir(argv[1]) == 0 && read_block("activation.csv", 4 << 20, &activation) &&
              read_block("handoff-host.csv", 2 << 20, &host) &&
              read_block("handoff.csv", 2 << 20, &scene) &&
              correlate(argv[2], times, &activation, &host, &scene);
    free(activation.data);
    free(host.data);
    free(scene.data);
    puts(ok ? "synthetic handoff: consistent, no score" : "synthetic handoff: unproven, no score");
    return ok ? 0 : 2;
}
