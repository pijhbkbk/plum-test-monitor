#include "ptm.h"
static int checks;
#define PROVE(n, expr)                                                                                 \
    do {                                                                                               \
        CHECK(expr);                                                                                   \
        checks++;                                                                                      \
        printf("PTM-%02d %s\n", n, #expr);                                                             \
    } while (0)
int main(void) {
    ptm_db(":memory:");
    PROVE(11, ptm_emergency("confirmed-blackout"));
    PROVE(11, ptm_emergency("confirmed-gpu-loss"));
    PROVE(11, ptm_emergency("host-restart"));
    PROVE(11, ptm_emergency("hardware-off"));
    PROVE(12, !ptm_emergency("gpuRole / Default"));
    PROVE(12, !ptm_emergency("Cursor Fault"));
    PROVE(12, !ptm_emergency("no first frame"));
    PROVE(12, !ptm_emergency("GPU query timeout"));
    PROVE(12, !ptm_emergency("cpu 80%") && ptm_emergency("confirmed-gpu-loss"));
    pid_t self = getpid();
    i64 birth = ptm_birth(self);
    PROVE(16, ptm_owns(self, birth, session));
    PROVE(16, !ptm_owns(self, birth + 1, session));
    PROVE(16, !ptm_owns(self, birth, "previous"));
    PROVE(16, !ptm_owns(self, 0, session));
    sqlite3_close(db);
    printf("core checks=%d\n", checks);
}
