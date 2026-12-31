#include "score.h"
#include <CommonCrypto/CommonDigest.h>
#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define REQUIRE(x)                                                                                     \
    do {                                                                                               \
        if (!(x)) {                                                                                    \
            fprintf(stderr, "score:%d %s\n", __LINE__, #x);                                            \
            exit(1);                                                                                   \
        }                                                                                              \
    } while (0)
static void sql(sqlite3 *db, const char *q) {
    char *msg = NULL;
    if (sqlite3_exec(db, q, NULL, NULL, &msg) != SQLITE_OK) {
        fprintf(stderr, "%s\n", msg);
        sqlite3_free(msg);
        exit(1);
    }
}
static void save(const char *name, const char *value) {
    FILE *f = fopen(name, "wx");
    REQUIRE(f && fputs(value, f) >= 0 && !fclose(f));
}
static void digest(const char *body, char hash[65]) {
    unsigned char sha[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(body, (CC_LONG)strlen(body), sha);
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++)
        snprintf(hash + 2 * i, 3, "%02x", sha[i]);
}
static void generate(int id, const char *point, const char *mode, const char *kind, int pid,
                     char proof[65]) {
    char path[128];
    snprintf(path, sizeof path, "attempts/%d", id);
    REQUIRE(!mkdir(path, 0700));
    strcat(path, "/raw");
    REQUIRE(!mkdir(path, 0700));
    char *fields = NULL;
    int count = 0;
    REQUIRE(!ptm_score_fixture(path, point, mode, pid, &fields, &count));
    char *config = sqlite3_mprintf("{\"pid\":%d,\"vsync\":%d,\"max_fps\":%d}", pid,
                                   !strcmp(mode, "pace"), !strcmp(mode, "pace") ? 60 : 0);
    char *run = sqlite3_mprintf(
        "{\"schema\":\"PlumRTS-1\",\"kind\":\"%s\",\"mode\":\"%s\","
        "\"status\":\"complete\",\"events_saved\":true,\"seed\":20261226,\"period\":240,"
        "\"start_config\":%s,\"end_config\":%s,\"extra\":\"omit-me\",%s}",
        kind, mode, config, config, fields);
    free(fields);
    sqlite3_free(config);
    /* These extra copies are outside the baseline projection. Change one
     * clock field before sealing. A missing CPU metric is never a zero. */
    if (id == 35 || id == 36 || id == 37 || id == 38) {
        sqlite3 *clock_db = NULL;
        REQUIRE(sqlite3_open(":memory:", &clock_db) == SQLITE_OK);
        const char *mutation = id == 35   ? "'$.cpu_open.after_us',?1->>'$.cpu_open.event_us'+250"
                               : id == 36 ? "'$.cpu_open.after_us',?1->>'$.cpu_open.event_us'+251"
                               : id == 37 ? "'$.cpu_close.tid',212"
                                          : "'$.cpu_close.process_cpu_ns',1";
        char *q = sqlite3_mprintf("select json_set(?1,%s)", mutation);
        sqlite3_stmt *s = NULL;
        REQUIRE(sqlite3_prepare_v2(clock_db, q, -1, &s, NULL) == SQLITE_OK &&
                sqlite3_bind_text(s, 1, run, -1, SQLITE_TRANSIENT) == SQLITE_OK &&
                sqlite3_step(s) == SQLITE_ROW);
        sqlite3_free(run);
        run = sqlite3_mprintf("%s", sqlite3_column_text(s, 0));
        sqlite3_finalize(s);
        sqlite3_free(q);
        sqlite3_close(clock_db);
    }
    char *clean = NULL;
    REQUIRE(!ptm_score_sanitize(run, &clean) && !strstr(clean, "omit-me"));
    sqlite3_free(run);
    char file[160];
    snprintf(file, sizeof file, "%s/run.json", path);
    save(file, clean);
    char asset[65];
    digest(clean, asset);
    free(clean);
    char why[128];
    if (ptm_score_verify(path, point, mode, pid, 1, why, sizeof why)) {
        fprintf(stderr, "failed %s %s\n", point, why);
        exit(1);
    }
    REQUIRE(!ptm_score_verify(path, point, mode, pid, 1, why, sizeof why));
    REQUIRE(ptm_score_verify(path, point, mode, pid, 0, why, sizeof why));
    REQUIRE(ptm_score_verify(path, point, mode, pid + 1, 1, why, sizeof why));
    if (!strcmp(kind, "measure")) {
        REQUIRE(!strcmp(mode, "pace") ? count != 7201 : count > 6001);
        char seal[65];
        REQUIRE(proof && !ptm_score_binding(path, seal));
        snprintf(file, sizeof file, "attempts/%d/metal-result.json", id);
        char *body = sqlite3_mprintf("{\"attempt\":%d,\"pid\":%d,\"point\":\"%s\",\"result\":0,"
                                     "\"score_sha256\":\"%s\",\"asset_sha256\":\"%s\"}",
                                     id, pid, point, seal, asset);
        REQUIRE(body);
        save(file, body);
        digest(body, proof);
        sqlite3_free(body);
    }
    printf("raw %s pid=%d events=%d idempotent=1 wrong_owner_rejected=1 domain_rejected=1\n", point,
           pid, count);
}
static void effects(void) {
    const int ac[6] = {1, 0, 0, 1, 1, 0};
    const double values[][6] = {{3., 4., 3., 4., 3., 4.},    {-4., -5., -3., -3., -4., -3.},
                                {1., -1., -1., 1., 1., -1.}, {-2., 1., 3., -1., 2., -1.},
                                {1., 3., 4., 5., 8., 13.},   {-14., -9., -4., -2., .5, 2.},
                                {0., 0., 0., 0., 0., 0.},    {-1., 0., 1., 1., 1., 3.},
                                {1., 2., 3., 4., 5., 6.},    {-2.5, -1., 1., 2., .5, 4.}};
    FILE *f = fopen("effects.jsonl", "wx");
    REQUIRE(f);
    for (size_t i = 0; i < sizeof values / sizeof *values; ++i) {
        char *answer = NULL;
        REQUIRE(!ptm_score_effects(values[i], ac, 6, &answer));
        fprintf(f, "{\"values\":[");
        for (int j = 0; j < 6; ++j)
            fprintf(f, "%s%.17g", j ? "," : "", values[i][j]);
        fprintf(f, "],\"summary\":%s}\n", answer);
        free(answer);
    }
    char *answer = NULL;
    REQUIRE(!ptm_score_effects(values[0], ac, 5, &answer) && strstr(answer, "INSUFFICIENT") &&
            strstr(answer, "\"interval95\":null"));
    free(answer);
    REQUIRE(ptm_score_effects(values[0], ac, 7, &answer));
    const double bad[] = {NAN};
    REQUIRE(ptm_score_effects(bad, ac, 1, &answer));
    REQUIRE(!fclose(f));
}

static void cpu_limits(sqlite3 *db) {
    for (int i = 35; i <= 38; i++) {
        const char *point = i % 2 ? "pace-1-A" : "pace-1-C";
        char proof[65];
        generate(i, point, "pace", "measure", 1000 + i, proof);
        char *q = sqlite3_mprintf(
            "insert into chosen values(%d,%Q,1,1,1,'已完成',0,%d,%d,%d,%Q,'verified','pace-1');"
            "insert into prefix values(%d,'metal-seal',%Q)",
            i, point, 100 * i, 100 * i + 20, 1000 + i, proof, i, proof);
        sql(db, q);
        sqlite3_free(q);
        if (i % 2)
            continue;
        char *result = NULL;
        REQUIRE(!ptm_score_project(db) && !ptm_score_report(db, &result));
        sqlite3_stmt *st = NULL;
        const char *expr = i == 36
                               ? "select json_type(?1,'$.pace.pairs[0].A.main_cpu_pct')='real' and "
                                 "json_type(?1,'$.pace.pairs[0].C.main_cpu_pct')='null' and "
                                 "?1->>'$.pace.pairs[0].C.process_cpu_issue'='endpoint_invalid'"
                               : "select ?1->>'$.pace.pairs[0].A.main_cpu_issue'='thread_identity' and "
                                 "json_type(?1,'$.pace.pairs[0].A.process_cpu_pct')='real' and "
                                 "?1->>'$.pace.pairs[0].C.process_cpu_issue'='counter_invalid' and "
                                 "json_type(?1,'$.pace.pairs[0].C.main_cpu_pct')='real'";
        REQUIRE(sqlite3_prepare_v2(db, expr, -1, &st, NULL) == SQLITE_OK &&
                sqlite3_bind_text(st, 1, result, -1, SQLITE_STATIC) == SQLITE_OK &&
                sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 1);
        sqlite3_finalize(st);
        free(result);
        sql(db, "delete from chosen");
    }
    puts("CPU endpoints: 250 us valid; 251 us unavailable; changed TID and process rollback isolated");
}
static void reject_frame(const char *name, const char *change, const char *expected) {
    REQUIRE(!mkdir(name, 0700));
    char file[128];
    snprintf(file, sizeof file, "%s/events.csv", name);
    FILE *out = fopen(file, "wx"), *in = fopen("attempts/23/raw/events.csv", "r");
    REQUIRE(out && in);
    char line[512];
    int i = -1;
    while (fgets(line, sizeof line, in)) {
        int emit = 1;
        if (!strcmp(change, "drop") && i == 1621)
            emit = 0;
        if (!strcmp(change, "phase") && i == 1401)
            line[0] = '0';
        if (!strcmp(change, "short") && i == 7440)
            emit = 0;
        if (!strcmp(change, "lock") && i >= 0) {
            if (i > 6720)
                break;
            char *rest = strchr(strchr(line, ',') + 1, ',');
            REQUIRE(rest);
            fprintf(out, "%d,%d%s", i, 100000 + i * 16667, rest);
            emit = 0;
        }
        if (emit)
            fputs(line, out);
        i++;
    }
    REQUIRE(!fclose(in) && !fclose(out));
    char *metadata = NULL;
    size_t len = 0;
    FILE *file_in = fopen("attempts/23/raw/run.json", "r");
    REQUIRE(file_in && getline(&metadata, &len, file_in) > 0 && !fclose(file_in));
    sqlite3 *db = NULL;
    REQUIRE(sqlite3_open(":memory:", &db) == SQLITE_OK);
    const char *adjust = !strcmp(change, "lock")    ? "'$.boundary_frame',720,'$.last_frame',6720"
                         : !strcmp(change, "short") ? "'$.last_frame',7439"
                         : !strcmp(change, "owner") ? "'$.cpu_open.pid',9999"
                         : !strcmp(change, "warm")  ? "'$.boundary_frame',960"
                         : !strcmp(change, "cycle") ? "'$.cycle_logic[0]',1"
                                                    : "'$.seed',20261226";
    char *q = sqlite3_mprintf("select json_set(%Q,%s)", metadata, adjust);
    sqlite3_stmt *s = NULL;
    REQUIRE(sqlite3_prepare_v2(db, q, -1, &s, NULL) == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW);
    snprintf(file, sizeof file, "%s/run.json", name);
    save(file, (const char *)sqlite3_column_text(s, 0));
    sqlite3_finalize(s);
    sqlite3_free(q);
    sqlite3_close(db);
    free(metadata);
    char why[128];
    int status = ptm_score_verify(name, "free-1-C", "free", 1023, 1, why, sizeof why);
    printf("mutation=%s rejected=%d reason=%s\n", name, !!status, why);
    REQUIRE(status && (!expected || !strcmp(why, expected)));
}
int main(int argc, char **argv) {
    REQUIRE(argc == 2 && (!mkdir(argv[1], 0700) || errno == EEXIST) && !chdir(argv[1]));
    REQUIRE(!mkdir("attempts", 0700));
    effects();
    sqlite3 *db = NULL;
    REQUIRE(sqlite3_open(":memory:", &db) == SQLITE_OK);
    sql(db, "create table plan(body);insert into plan values('{\"adapter\":\"metal_fixture\"}');"
            "create temp table "
            "chosen(id,point,pair_attempt,arm_ok,eligible,result,raw,started_mono,reaped_ns,pid,proof_"
            "sha,reason,pair_id);"
            "create table steps(id,spec,unit)");
    generate(6, "smoke-pace-A", "pace", "smoke", 1006, NULL);
    generate(10, "C-service", "pace", "service", 1010, NULL);
    const char *orders[] = {"ACCACAACACCA", "CAACACCACAAC"};
    FILE *csv = fopen("attempts.csv", "wx");
    REQUIRE(csv);
    fputs("id,point,pair_attempt,arm_ok,eligible,result,raw,started_mono,reaped_ns,pid,mode,side,unit,"
          "proof_sha\n",
          csv);
    for (int i = 11; i <= 34; i++) {
        int k = (i - 11) / 12, j = (i - 11) % 12;
        const char *mode = k ? "free" : "pace";
        int pair = 1 + j / 2;
        const char *s = orders[k] + j;
        char point[48];
        snprintf(point, sizeof point, "%s-%d-%c", mode, pair, *s);
        char proof[65];
        generate(i, point, mode, "measure", 1000 + i, proof);
        char *q = sqlite3_mprintf(
            "insert into steps values(%Q,json_object('side','%c','mode',%Q),'%s-%d');"
            "insert into chosen values(%d,%Q,1,1,1,'已完成',0,%d,%d,%d,%Q,'verified','%s-%d')",
            point, *s, mode, mode, pair, i, point, 100 * i, 100 * i + 20, 1000 + i, proof, mode, pair);
        sql(db, q);
        sqlite3_free(q);
        fprintf(csv, "%d,%s,1,1,1,已完成,0,%d,%d,%d,%s,%c,%s-%d,%s\n", i, point, 100 * i, 100 * i + 20,
                1000 + i, mode, *s, mode, pair, proof);
    }
    REQUIRE(!fclose(csv));
    sql(db,
        "create temp table prefix as select id attempt,'metal-seal' kind,proof_sha detail from chosen");
    char *result = NULL;
    REQUIRE(!ptm_score_project(db) && !ptm_score_report(db, &result));
    save("score.json", result);
    free(result);
    sql(db, "savepoint bad;update chosen set proof_sha='wrong' where id=11");
    REQUIRE(!ptm_score_project(db) && !ptm_score_report(db, &result) &&
            strstr(result, "score.evidence.changed"));
    free(result);
    sql(db, "rollback to bad;delete from prefix where attempt=11");
    REQUIRE(!ptm_score_project(db) && !ptm_score_report(db, &result) &&
            strstr(result, "score.evidence.changed"));
    free(result);
    sql(db, "rollback to bad;release bad;update chosen set pair_attempt=2 where id in (21,22)");
    REQUIRE(!ptm_score_report(db, &result) && strstr(result, "RETRY_SENSITIVE"));
    save("retry-sensitivity.json", result);
    free(result);
    sql(db, "update chosen set pair_attempt=1 where id in (21,22)");
    sql(db, "update chosen set pair_attempt=2 where id=11");
    REQUIRE(!ptm_score_report(db, &result) && strstr(result, "mixed_generation"));
    free(result);
    sql(db, "update chosen set eligible=0 where id=11");
    REQUIRE(!ptm_score_report(db, &result) && strstr(result, "incomplete"));
    free(result);
    sql(db, "update chosen set eligible=1,pair_attempt=2 where id in (11,12)");
    REQUIRE(!ptm_score_report(db, &result) && strstr(result, "\"replacement\":{\"complete_pairs\":1"));
    free(result);
    sql(db, "delete from chosen");
    REQUIRE(!ptm_score_report(db, &result) && strstr(result, "NOT_RUN"));
    free(result);
    cpu_limits(db);
    sqlite3_close(db);
    reject_frame("missing", "drop", "frame_work_or_time");
    reject_frame("misnumbered", "phase", "frame_work_or_time");
    reject_frame("owner", "owner", "run_metadata");
    reject_frame("warm", "warm", "event_extent");
    reject_frame("logic", "cycle", "run_metadata");
    reject_frame("locked", "lock", "rate_limit");
    reject_frame("short", "short", "steady_extent");
    puts("score: fixture-only, original clocks and all intervals retained");
    return 0;
}
