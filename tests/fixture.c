#include "adapter.h"
#include "ptm.h"
int ptm_load(void);
int ptm_metal_fixture(int argc, char **argv);
static void emit(int fd, const void *p, size_t n) {
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR)
            continue;
        CHECK(w > 0);
        p = (const char *)p + w;
        n -= w;
    }
}
int main(int argc, char **argv) {
    const char *fault = getenv("PTM_INJECT");
    if (fault && (SAME(fault, "X") || SAME(fault, "gap"))) {
        dprintf(2, "injected interrupted checkpoint\n");
        raise(SIGKILL);
        return 73;
    }
    if (getenv("PTM_METAL_FIXTURE"))
        return ptm_metal_fixture(argc, argv);
    const char *mode = argc > 1 ? argv[1] : "ok";
    if (SAME(mode, "load")) {
        int rc = ptm_load();
        if (rc || !getenv("PTM_RUN"))
            return rc;
    }
    const char *run = getenv("PTM_RUN"), *point = getenv("PTM_POINT"), *id = getenv("PTM_ID");
    if (!run || !point || !id || !getenv("PTM_ORDINAL"))
        return 64;
    int n = atoi(getenv("PTM_ORDINAL"));
    if (SAME(mode, "symptoms") && n < 5) {
        ptm_save("checkpoint", n == 2 ? "CHECK_B" : "CHECK_A");
        for (int i = 0; i < 10; i++)
            dprintf(i % 2 + 1, "event-%d\n", i);
        raise(SIGKILL);
        return 71;
    }
    if (SAME(mode, "flood") || SAME(mode, "delayed")) {
        unsigned char block[8192];
        for (int i = 0; i < 8192; i++)
            block[i] = (unsigned char)i;
        for (int i = 0; i < 128; i++) {
            emit(1, block, sizeof block);
            emit(2, block, sizeof block);
        }
        if (SAME(mode, "delayed")) {
            pid_t child = fork();
            CHECK(child >= 0);
            if (!child) {
                usleep(150000);
                emit(1, "after", 5);
                _exit(0);
            }
        }
        emit(1, "out-end", 7);
        emit(2, "err-end", 7);
    } else if (SAME(mode, "secret")) {
        for (int i = 0; i < 15; i++) {
            dprintf(1, "entry-%d\n[PRI", i);
            usleep(45000);
            dprintf(1, "VATE]mock-\nvalue[/PRIVATE]\n");
            usleep(45000);
        }
        ptm_save("mock-value.secret", "private");
    } else if (SAME(mode, "silent") || SAME(mode, "stall")) {
        for (int i = 0; i < 15; i++) {
            if (n != 1 || !SAME(mode, "stall"))
                ptm_save("progress", i % 2 ? "a" : "b");
            usleep(40000);
        }
    } else {
        dprintf(1, "begin %s #%s\n", point, id);
        if (SAME(mode, "slow"))
            usleep(1400000);
        if (SAME(mode, "wait"))
            usleep(350000);
        if (*mode && strspn(mode, "XY.") == strlen(mode) && n <= (int)strlen(mode) &&
            mode[n - 1] != '.') {
            char summary[128];
            snprintf(summary, sizeof summary, "fixture signal %c", mode[n - 1]);
            dprintf(1, "phase failure %c\n", mode[n - 1]);
            dprintf(2, "%s", summary);
            ptm_save("program.log", summary);
            ptm_save("cleanup.log", "fixture termination requested");
            raise(mode[n - 1] == 'X' ? SIGKILL : SIGTERM);
            return 71;
        }
    }
    if (fault && SAME(fault, "fail"))
        mode = "negative";
    if (fault && SAME(fault, "delay"))
        usleep(1200000);
    if (getenv("PTM_REPLAY") && !SAME(mode, "negative")) {
        char here[PATH_MAX];
        CHECK(getcwd(here, sizeof here));
        if (ptm_adapter_emit(getenv("PTM_REPLAY"), point, here))
            return 70;
    }
    if (SAME(mode, "missing") && n == 1)
        return 0;
    char proof[256];
    snprintf(proof, sizeof proof, "%s %s %s %s", run, id, point,
             SAME(mode, "negative") ? "FAIL" : "OK");
    ptm_save("receipt", proof);
    return 0;
}
