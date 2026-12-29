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
    PROVE(31, !ptm_entry_allowed(1,0,1,0,0));
    PROVE(31, !ptm_entry_allowed(1,1,1,1,0));
    PROVE(31, !ptm_entry_allowed(1,0,0,0,0));
    PROVE(31, !ptm_entry_allowed(1,0,0,0,1));
    PROVE(31, !ptm_same_confirmation("digest","wrong","one",3,"one",3));
    PROVE(31, !ptm_same_confirmation("digest","digest","one",3,"two",3));
    PROVE(31, !ptm_same_confirmation("digest","digest","one",3,"one",2));
    PROVE(31, ptm_same_confirmation("digest","digest","one",3,"one",3));
    ptm_sql("create table live_gate(supervisor,birth);");
    metal_plan = 1;
    PROVE(31, !ptm_live_valid());
    PROVE(31, !ptm_budget_available("pace-1-A"));
    ptm_sql("create table plan(body);insert into plan values('{}');"
            "create table steps(ord,id,unit,spec);"
            "insert into steps values(11,'p1','pace',json_object('timeout_ms',210000)),"
            "(12,'p2','pace',json_object('timeout_ms',210000)),"
            "(23,'f1','free',json_object('timeout_ms',300000)),"
            "(24,'f2','free',json_object('timeout_ms',300000)),"
            "(6,'smoke','point',json_object('timeout_ms',95000));");
    const char *arms[] = {"p1","p2","f1","f2","smoke"};
    const i64 cost[] = {510,300,690,390,185};
    for (int j=0;j<5;j++) {
        i64 t=cost[j]*1000000000LL;
        PROVE(31, !ptm_budget_fits(arms[j],t-1));
        PROVE(31, ptm_budget_fits(arms[j],t));
        PROVE(31, ptm_budget_fits(arms[j],t+1));
    }
    PROVE(31, !ptm_budget_fits("p1", 560000000000LL - 60000000000LL));
    sqlite3_close(db);
    printf("core checks=%d\n", checks);
}
