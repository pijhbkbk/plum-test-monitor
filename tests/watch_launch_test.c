/* Synthetic ledger only. No application, window, or permission API. */
#include "watch_internal.h"
#include <stdio.h>
#include <stdlib.h>

static void sql(sqlite3 *db, const char *text) {
    if (sqlite3_exec(db, text, NULL, NULL, NULL) != SQLITE_OK) {
        fprintf(stderr, "%s\n", sqlite3_errmsg(db));
        exit(2);
    }
}

static void expect(sqlite3 *db, const char *name, int valid) {
    for (int id = 0; id <= 1; ++id) {
        ptm_instance row = {0};
        int found = ptm_instance_lookup(db, id, &row) == 0;
        if (found != valid || (found && (row.attempt != 1 || row.pid != 72 || row.birth_us != 91))) {
            fprintf(stderr, "launch.%s id=%d expected=%d found=%d\n", name, id, valid, found);
            exit(1);
        }
    }
    printf("launch.%s PASS\n", name);
}

int main(void) {
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK)
        return 2;
    sql(db, "create table control(run text,boot text);"
            "insert into control values('11111111-1111-1111-1111-111111111111','fixture');"
            "create table plan(body text);insert into plan values('{\"adapter\":\"metal_fixture\"}');"
            "create table attempts(id integer,pid integer,birth integer,reaped_ns integer,boot text,phase text);"
            "insert into attempts values(1,72,91,null,'fixture','live');"
            "create table events(attempt integer,kind text,mono_ns integer,boot text,detail text);"
            "insert into events values(1,'tail',700,'fixture','complete'),"
            "(1,'note',660,'fixture','not JSON'),"
            "(1,'launch',100,'fixture','{\"pid\":72,\"birth_us\":91}');");
    expect(db, "mixed", 1);
    sql(db, "create index events_by_attempt on events(attempt,boot,mono_ns);"
            "pragma automatic_index=off;pragma reverse_unordered_selects=on;");
    expect(db, "different_plan", 1);
    sql(db, "create index watch_launch_lookup on events(attempt) where kind='launch'");
    expect(db, "partial_index", 1);
    sql(db, "update events set detail='{\"pid\":72.0,\"birth_us\":91}' where kind='launch'");
    expect(db, "fractional_type", 0);
    sql(db, "update events set detail='{\"pid\":72,\"pid\":17,\"birth_us\":91}' where kind='launch'");
    expect(db, "duplicate_field", 0);
    sql(db, "update events set detail='{\"pid\":72,\"birth_us\":91}' where kind='launch';"
            "insert into events values(1,'launch',101,'fixture','plain text');");
    expect(db, "duplicate_source", 0);
    sql(db, "delete from events where mono_ns=101;update events set detail='{}' where kind='launch'");
    expect(db, "missing", 0);
    sql(db, "update events set detail='{\"pid\":72,\"birth_us\":91}' where kind='launch'");
    expect(db, "restored", 1);
    return sqlite3_close(db) != SQLITE_OK;
}
