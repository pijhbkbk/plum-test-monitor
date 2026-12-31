/* The actual summary query, using only an in-memory SQLite database. */
#include "projection.h"
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    int result = 87;
    const char *input =
        "create table plan(body);create table steps(ord,id,unit,spec);"
        "insert into plan values(json_object('adapter','metal_fixture','profile',"
            "json_object('identity','omit','display_target_id',314,'run_id','omit','screen',1)));"
        "insert into steps values(2,'second','point',json_object('depends',json_array('first'),"
            "'args',json_array('omit'),'timeout_ms',95000));"
        "insert into steps values(1,'first','point',json_object('depends',json_array(),"
            "'args',json_array('omit'),'timeout_ms',180000));";
    if (sqlite3_open(":memory:", &db) != SQLITE_OK ||
        sqlite3_exec(db, input, NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(db, PTM_SUMMARY_SQL, -1, &stmt, NULL) != SQLITE_OK ||
        sqlite3_step(stmt) != SQLITE_ROW) goto done;
    const char *body = (const char *)sqlite3_column_text(stmt,0);
    if (!body || strstr(body, "omit") || strstr(body, "display_target_id") ||
        !strstr(body, "\"profile\":{\"screen\":1}") ||
        !strstr(body, "\"steps\":[{\"id\":\"first\"") ||
        !strstr(body, "\"depends\":[]") || !strstr(body, "\"depends\":[\"first\"]") ||
        sqlite3_step(stmt) != SQLITE_DONE) goto done;
    result = 0;
done:
    if (result) fprintf(stderr, "projection failed (%d)\n",sqlite3_errcode(db));
    int finalized = sqlite3_finalize(stmt);
    if (sqlite3_close(db)!=SQLITE_OK || finalized!=SQLITE_OK) return 88;
    if (!result) puts("ordered dependency arrays and redaction verified");
    return result;
}
