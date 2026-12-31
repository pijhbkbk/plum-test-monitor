#include "adapter.h"

#include <CommonCrypto/CommonDigest.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <uuid/uuid.h>

static int64_t until(int64_t origin_ns, int64_t span_ns)
{
    return origin_ns > 0 && origin_ns <= INT64_MAX - span_ns ? origin_ns + span_ns : 0;
}

static int64_t earliest(int64_t a, int64_t b)
{
    return a < b ? a : b;
}

ptm_gate ptm_gate_new(ptm_channel channel, uint64_t request, uint64_t generation,
                      int64_t queued_ns, int64_t created_ns, int64_t sample_ns, int64_t health_ns)
{
    int64_t end_ns = 0;
    switch (channel) {
    case PTM_HANDSHAKE:
    case PTM_REQUEST: end_ns = until(queued_ns, 240 * PTM_MS); break;
    case PTM_TABLE:
#ifdef PTM_R4
        /* queued_ns still identifies the actual datagram. Use the earlier
         * point origin for its budget, never time spent in the queue twice. */
        if(sample_ns>0 && sample_ns<=queued_ns)
            end_ns=until(sample_ns,230*PTM_MS);
#else
        end_ns = until(queued_ns, 230 * PTM_MS);
#endif
        break;
    case PTM_R10_TABLE:
        if (created_ns >= queued_ns) end_ns = until(created_ns, 230 * PTM_MS);
        break;
    case PTM_CORE: end_ns = until(sample_ns, 320 * PTM_MS); break;
    case PTM_HEALTH: end_ns = until(health_ns, PTM_HEALTH_LIMIT_NS); break;
    }
    if (sample_ns) end_ns = earliest(end_ns, until(sample_ns, 320 * PTM_MS));
    if (health_ns) end_ns = earliest(end_ns, until(health_ns, PTM_HEALTH_LIMIT_NS));
    ptm_gate g = {.channel = channel, .request = request, .generation = generation,
                  .queued_ns = queued_ns, .created_ns = created_ns, .deadline_ns = end_ns};
    if (queued_ns <= 0 || !end_ns || !request || !generation) g.status = PTM_LOST;
    return g;
}

static bool correlated(const ptm_gate *g, const ptm_reply *r)
{
    return r && r->request == g->request && r->generation == g->generation &&
           r->queued_ns == g->queued_ns && (!g->created_ns || r->created_ns == g->created_ns);
}

ptm_status ptm_gate_update(ptm_gate *g, int64_t now_ns, const ptm_reply *r, ptm_status event)
{
    if (g->status != PTM_WAIT) return g->status;
    if (now_ns > g->deadline_ns) g->status = PTM_EXPIRED;
    else if (event == PTM_CANCELLED || event == PTM_LOST) g->status = event;
    else if (correlated(g, r) && r->valid && r->complete &&
             r->queued_ns <= r->created_ns && r->created_ns <= r->first_ns &&
             r->first_ns <= r->last_ns && r->last_ns <= r->decoded_ns &&
             r->decoded_ns <= r->identity_ns && r->identity_ns <= r->committed_ns &&
             r->committed_ns <= now_ns) g->status = PTM_ACCEPT;
    else if (now_ns == g->deadline_ns) g->status = PTM_EXPIRED;
    if (g->status != PTM_WAIT) g->terminal_ns = now_ns;
    return g->status;
}

bool ptm_gate_cleanup(ptm_gate *g, const ptm_reply *r, int64_t now_ns)
{
    if (!correlated(g, r) || g->cleanup_ns || g->status == PTM_WAIT ||
        g->status == PTM_ACCEPT || r->created_ns < g->queued_ns ||
        now_ns < r->created_ns || now_ns < g->terminal_ns) return false;
    g->cleanup_ns = now_ns;
    return true;
}

ptm_impact ptm_gate_impact(const ptm_gate *g)
{
    if (g->status == PTM_WAIT || g->status == PTM_ACCEPT) return PTM_NO_CHANGE;
    if (g->channel == PTM_TABLE) return PTM_TABLE_GAP;
    if (g->channel == PTM_R10_TABLE) return PTM_R10_STOP;
    return PTM_PROTECTION_GAP;
}

bool ptm_watch_update(ptm_watch *w, const ptm_gate *g, bool protection)
{
    /* A timer may close the previous interval. It never opens a new one.
     * A stale timer enqueued before a new commit cannot close its successor. */
    if (g->channel == PTM_HEALTH && g->status == PTM_EXPIRED && !w->held &&
        w->last_ns && g->deadline_ns == until(w->last_ns, PTM_HEALTH_LIMIT_NS)) {
        w->held = true;
        w->held_at_ns = g->terminal_ns;
        w->blind_from_ns = w->last_ns;
        w->blind_until_ns = 0;
        return false;
    }
    if (g->channel != PTM_CORE || g->status == PTM_WAIT ||
        g->generation <= w->generation || g->terminal_ns <= w->last_ns) return false;
    w->generation = g->generation;
    if (g->status != PTM_ACCEPT || !protection ||
        (!w->held && w->last_ns && g->terminal_ns - w->last_ns > PTM_HEALTH_LIMIT_NS)) {
        if (!w->held) {
            w->held = true;
            w->held_at_ns = g->terminal_ns;
            w->blind_from_ns = w->last_ns ? w->last_ns : g->queued_ns;
            w->blind_until_ns = 0;
        }
        return false;
    }
    if (w->held) {
        if (g->queued_ns <= w->held_at_ns) return false;
        w->blind_until_ns = g->terminal_ns;
        w->held = false;
    }
    w->last_ns = g->terminal_ns;
    return true;
}

ptm_status ptm_window_update(ptm_window *w, int64_t now_ns,
                             bool focus, bool first_draw, bool proof)
{
    if (w->lost_ns) return PTM_EXPIRED;
    if (now_ns < w->launch_ns || now_ns < w->last_ns) return PTM_LOST;
    w->last_ns = now_ns;
    if (!w->draw_ns) {
        const int64_t draw_end_ns = until(w->launch_ns, 20 * PTM_SECOND);
        if (now_ns <= draw_end_ns && first_draw && focus) w->draw_ns = now_ns;
        else if (now_ns < draw_end_ns) return PTM_WAIT;
        else w->lost_ns = now_ns;
    }
    if (w->draw_ns) {
        const int64_t proof_end_ns = until(w->draw_ns, 8 * PTM_SECOND);
        if (!focus) w->lost_ns = now_ns;
        else if (w->proof_ns) return PTM_ACCEPT;
        else if (proof && now_ns <= proof_end_ns) {
            w->proof_ns = now_ns;
            return PTM_ACCEPT;
        } else if (now_ns < proof_end_ns) return PTM_WAIT;
        else w->lost_ns = now_ns;
    }
    return PTM_EXPIRED;
}

static int compare_ns(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

int ptm_score_frames(const uint64_t *values, size_t count, ptm_score *out)
{
    if (!values || !out || count == 0 || count > 1000000) return -1;
    ptm_score score = {.count = count};
    for (size_t i = 0; i < count; ++i) {
        if (!values[i] || UINT64_MAX - score.duration_ns < values[i]) return -1;
        score.duration_ns += values[i];
        if (values[i] >= 50 * PTM_MS) ++score.long_count;
    }
    uint64_t *sorted = malloc(count * sizeof(*sorted));
    if (!sorted) return -1;
    memcpy(sorted, values, count * sizeof(*sorted));
    qsort(sorted, count, sizeof(*sorted), compare_ns);
    score.max_ns = sorted[count - 1];
    score.p99_ns = sorted[(count * 99 + 99) / 100 - 1];
    size_t tail = (count + 99) / 100;
    uint64_t slow_ns = 0;
    for (size_t i = count - tail; i < count; ++i) slow_ns += sorted[i];
    score.fps = 1e9 * count / score.duration_ns;
    score.low_fps = 1e9 * tail / slow_ns;
    *out = score;
    free(sorted);
    return 0;
}

/* The profile is a protocol constant, never inferred from observed results. */
static const char profile[] =
    "{"
    "\"source\":\"controlled-clock\","
    "\"physical_engine\":\"unbound\","
    "\"live_score\":false,"
    "\"arch\":\"arm64\","
    "\"screen\":\"internal\","
    "\"display_hz\":60,"
    "\"width\":1280,"
    "\"height\":800,"
    "\"renderer\":\"Metal/Mobile\","
    "\"audio\":\"Dummy\","
    "\"units\":4096,"
    "\"bars\":4096,"
    "\"visible\":8192,"
    "\"uploads\":4,"
    "\"phases\":240,"
    "\"seed\":20261226,"
    "\"warmup_s\":10,"
    "\"pace_steady_s\":120,"
    "\"free_intervals\":6000,"
    "\"handshake_ms\":240,"
    "\"request_ms\":240,"
    "\"table_ms\":230,"
    "\"core_ms\":320,"
    "\"health_ms\":5500,"
    "\"schedule_ms\":4800,"
    "\"import_lt_ms\":50,"
    "\"markers\":40,"
    "\"g0_s\":180,"
    "\"draw_s\":20,"
    "\"proof_s\":8,"
    "\"tests\":2,"
    "\"assertions\":5,"
    "\"mock_score\":\"nearest-rank-p99,slowest-ceil-1pct,ge50ms\","
    "\"historical_score\":\"unbound\""
    "}";

static const char *const preflight[] = {
    "C-tests", "cold", "warm", "repeat", "C-export", "smoke-pace-A",
    "smoke-pace-C", "smoke-free-A", "smoke-free-C", "C-service"
};

static bool column_is(sqlite3_stmt *s, int i, const char *value)
{
    if (sqlite3_column_type(s, i) != SQLITE_TEXT) return false;
    const unsigned char *got = sqlite3_column_text(s, i);
    return got && sqlite3_column_bytes(s, i) == (int)strlen(value) &&
           !memcmp(got, value, strlen(value));
}

static bool step_matches(sqlite3_stmt *s, int n, bool nine, bool recover, char previous[64])
{
    static const char order[] = "ACCACAACACCA" "CAACACCACAAC";
    char unit[32] = "point", name[64], side[2] = "";
    const char *mode = "";
    if (n < 10) {
        const char *id = preflight[n];
        if (nine && n >= 7) id = n == 7 ? "smoke-pace-C2" : "smoke-pace-A2";
        snprintf(name, sizeof(name), "%s", id);
        if (n >= 5 && n < 9) {
            mode = nine || n < 7 ? "pace" : "free";
            side[0] = id[11];
        }
    } else {
        int arm = n - 10;
        mode = arm < 12 ? "pace" : "free";
        side[0] = order[arm];
        snprintf(unit, sizeof(unit), "%s-%d", mode, 1 + (arm % 12) / 2);
        snprintf(name, sizeof(name), "%s-%s", unit, side);
    }
    if (!column_is(s, 0, name) || !column_is(s, 1, name) || !column_is(s, 2, unit) ||
        !column_is(s, 3, mode) || !column_is(s, 4, side) || !column_is(s, 5, previous) ||
        sqlite3_column_int(s, 6) != (n != 0) ||
        !column_is(s, 7, recover && n == 11 ? "X." : "ok") || sqlite3_column_int(s, 8) != 1)
        return false;
    snprintf(previous, 64, "%s", name);
    return true;
}

static int check_plan(const char *json, const char *step)
{
    static const char header[] =
        "SELECT json_extract(?1,'$.scenario') WHERE json_extract(?1,'$.version')=1 "
        "AND json_extract(?1,'$.adapter')='replay' "
        "AND json_type(?1,'$.steps')='array' "
        "AND NOT EXISTS (SELECT parent,key FROM json_tree(?1) GROUP BY parent,key HAVING count(*)>1) "
        "AND NOT EXISTS (SELECT key,type,value FROM json_each(?2) EXCEPT "
        " SELECT key,type,value FROM json_each(?1,'$.profile'))";
    static const char steps[] =
        "SELECT value->>'id',value->>'stage',value->>'unit',coalesce(value->>'mode',''),"
        "coalesce(value->>'side',''),coalesce(value->>'$.depends[0]',''),"
        "json_array_length(value,'$.depends'),value->>'$.args[0]',"
        "(value->>'image'='fixture' AND value->>'resource'='serial' AND "
        "value->>'timeout_ms'=5000 AND value->>'cwd'='attempt' AND "
        "value->>'input'='synthetic-v1' AND value->>'success'='receipt' AND "
        "json_type(value,'$.depends')='array' AND json_array_length(value,'$.args')=1) "
        "FROM json_each(?1,'$.steps') ORDER BY key";
    sqlite3 *db = NULL;
    sqlite3_stmt *s = NULL;
    int result = -1;
    if (!json || strlen(json) > 1024 * 1024 || sqlite3_open(":memory:", &db) != SQLITE_OK) goto end;
    if (sqlite3_prepare_v2(db, header, -1, &s, NULL) != SQLITE_OK ||
        sqlite3_bind_text(s, 1, json, -1, SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_bind_text(s, 2, profile, -1, SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_step(s) != SQLITE_ROW) goto end;
    bool nine = column_is(s, 0, "nine"), recover = column_is(s, 0, "recover");
    if (!nine && !recover && !column_is(s, 0, "full")) goto end;
    sqlite3_finalize(s);
    s = NULL;
    if (sqlite3_prepare_v2(db, steps, -1, &s, NULL) != SQLITE_OK ||
        sqlite3_bind_text(s, 1, json, -1, SQLITE_STATIC) != SQLITE_OK) goto end;
    char previous[64] = "";
    bool found = !step;
    for (int n = 0; n < (nine ? 9 : 34); ++n) {
        if (sqlite3_step(s) != SQLITE_ROW || !step_matches(s, n, nine, recover, previous)) goto end;
        if (step && !strcmp(previous, step)) found = true;
    }
    if (found && sqlite3_step(s) == SQLITE_DONE) result = 0;
end:
    sqlite3_finalize(s);
    sqlite3_close(db);
    return result;
}

int ptm_adapter_plan(const char *json)
{
    return check_plan(json, NULL);
}

/* All evidence here is synthetic. Only the fixture emits files. The verifier
 * reopens each artifact without following the final path component and checks
 * it against the frozen plan and attempt identity. */
typedef struct {
    char root[PATH_MAX], run[37], plan_hash[65];
    const char *step;
    int attempt;
} replay;

static char *read_text(const char *file)
{
    int fd = open(file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return NULL;
    struct stat info;
    char *data = NULL;
    if (fstat(fd, &info) == 0 && S_ISREG(info.st_mode) &&
        info.st_size > 0 && info.st_size <= 1024 * 1024) {
        size_t size = (size_t)info.st_size;
        data = malloc(size + 1);
        if (data) {
            if (read(fd, data, size) != (ssize_t)size || memchr(data, 0, size)) {
                free(data);
                data = NULL;
            } else data[size] = 0;
        }
    }
    close(fd);
    return data;
}

static void hash_text(const char *s, char hash[65])
{
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(s, (CC_LONG)strlen(s), digest);
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; ++i)
        snprintf(hash + 2 * i, 3, "%02x", digest[i]);
}

static bool path_for(const replay *ctx, int n, const char *name, char path[PATH_MAX])
{
    int len = n ? snprintf(path, PATH_MAX, "%s/attempts/%d/%s", ctx->root, n, name)
                : snprintf(path, PATH_MAX, "%s/%s", ctx->root, name);
    return len > 0 && len < PATH_MAX;
}

static char *artifact(const replay *ctx, int n, const char *name)
{
    char path[PATH_MAX];
    return path_for(ctx, n, name, path) ? read_text(path) : NULL;
}

static FILE *create_artifact(const replay *ctx, const char *name)
{
    char path[PATH_MAX];
    if (!path_for(ctx, ctx->attempt, name, path)) return NULL;
    int fd = open(path, O_WRONLY | O_NOFOLLOW | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return NULL;
    FILE *file = fdopen(fd, "w");
    if (!file) close(fd);
    return file;
}

static bool finish(FILE *file)
{
    bool ok = !ferror(file) && fflush(file) == 0 && fsync(fileno(file)) == 0;
    return fclose(file) == 0 && ok;
}

static bool open_replay(replay *ctx, const char *plan, const char *step, const char *dir)
{
    if (!plan || !step || !dir || strlen(plan) >= sizeof(ctx->root)) return false;
    strcpy(ctx->root, plan);
    char *slash = strrchr(ctx->root, '/');
    const char *end = strrchr(dir, '/');
    if (!slash || strcmp(slash + 1, "plan.json") || !end) return false;
    *slash = 0;
    long number = strtol(end + 1, NULL, 10);
    if (number <= 0 || number > 1000000) return false;
    ctx->step = step;
    ctx->attempt = (int)number;
    char path[PATH_MAX];
    if (!path_for(ctx, ctx->attempt, "", path) || strlen(dir) != strlen(path) - 1 ||
        strncmp(path, dir, strlen(dir))) return false;
    struct stat info;
    if (lstat(dir, &info) || !S_ISDIR(info.st_mode)) return false;
    char *run = artifact(ctx, 0, "run.id"), *json = read_text(plan);
    uuid_t id;
    bool ok = run && json && (strlen(run) == 36 || (strlen(run) == 37 && run[36] == '\n'));
    if (ok) {
        run[36] = 0;
        ok = !uuid_parse(run, id) && !check_plan(json, step);
        if (ok) {
            memcpy(ctx->run, run, sizeof(ctx->run));
            hash_text(json, ctx->plan_hash);
        }
    }
    free(json);
    free(run);
    return ok;
}

static bool equal_file(const replay *ctx, const char *name, const char *expected,
                       bool emit, char hash[65])
{
    if (emit) {
        FILE *f = create_artifact(ctx, name);
        if (!f) return false;
        fputs(expected, f);
        if (!finish(f)) return false;
    }
    char *actual = artifact(ctx, ctx->attempt, name);
    bool ok = actual && !strcmp(actual, expected);
    if (ok) hash_text(actual, hash);
    free(actual);
    return ok;
}

typedef struct {
    const char *key[64], *value[64];
    size_t count;
} receipt;

static bool parse_receipt(receipt *r, char *text)
{
    if (!text || !*text || text[strlen(text) - 1] != '\n') return false;
    for (char *line = text; *line;) {
        char *end = strchr(line, '\n');
        if (!end || r->count == 64) return false;
        *end = 0;
        char *sep = strchr(line, '=');
        if (!sep || sep == line || !sep[1]) return false;
        *sep = 0;
        for (size_t i = 0; i < r->count; ++i) if (!strcmp(r->key[i], line)) return false;
        r->key[r->count] = line;
        r->value[r->count++] = sep + 1;
        line = end + 1;
    }
    return true;
}

static const char *field(const receipt *r, const char *key)
{
    for (size_t i = 0; i < r->count; ++i)
        if (!strcmp(key, r->key[i])) return r->value[i];
    return "";
}

static int64_t number(const receipt *r, const char *key)
{
    const char *s = field(r, key);
    if (!*s || strlen(s) > 18 || s[strspn(s, "0123456789")]) return -1;
    return strtoll(s, NULL, 10);
}

static bool matches(const receipt *r, const char *key, const char *s)
{
    return !strcmp(field(r, key), s);
}

static bool same_attempt(const receipt *r, const replay *ctx)
{
    return matches(r, "source", "controlled-clock") && matches(r, "run", ctx->run) &&
           number(r, "attempt") == ctx->attempt && matches(r, "step", ctx->step) &&
           matches(r, "plan_sha256", ctx->plan_hash) && matches(r, "engine_eligible", "0");
}

static bool visual(const char *id)
{
    return !strncmp(id, "smoke-", 6) || !strncmp(id, "pace-", 5) || !strncmp(id, "free-", 5);
}

static bool scored(const char *id)
{
    return !strncmp(id, "pace-", 5) || !strncmp(id, "free-", 5);
}

/* The replay protocol accepts only this canonical two-case XML vocabulary.
 * Arbitrary DOCTYPEs, extra cases and a summary with missing case hits fail. */
static bool xml_proof(const replay *ctx, bool emit, char hash[65])
{
    char xml[512];
    snprintf(xml, sizeof(xml),
        "<suite run=\"%s\" attempt=\"%d\" tests=\"2\" assertions=\"5\" failures=\"0\">\n"
        "<testcase id=\"synthetic-import\" assertions=\"2\"/>\n"
        "<testcase id=\"synthetic-frame\" assertions=\"3\"/>\n</suite>\n", ctx->run, ctx->attempt);
    return equal_file(ctx, "tests.xml", xml, emit, hash);
}

static bool health_proof(const replay *ctx, bool emit)
{
    const char *names[] = {"health-a.csv", "health-b.csv", "archive.csv"};
    ptm_watch watch = {0};
    int64_t first_ns = 0;
    for (int lane = 0; lane < 3; ++lane) {
        if (emit) {
            FILE *f = create_artifact(ctx, names[lane]);
            if (!f) return false;
            fprintf(f, "lane,run,attempt,marker,sample_ns,commit_ns\n");
            for (int i = 1; i <= 40; ++i) {
                int64_t t = i * PTM_HEALTH_PERIOD_NS;
                fprintf(f, "%d,%s,%d,%d,%" PRId64 ",%" PRId64 "\n",
                        lane, ctx->run, ctx->attempt, i, t, t + 30 * PTM_MS);
            }
            if (!finish(f)) return false;
        }
        char *rows = artifact(ctx, ctx->attempt, names[lane]);
        if (!rows) return false;
        char *p = rows;
        char *header = strsep(&p, "\n");
        bool ok = !strcmp(header, "lane,run,attempt,marker,sample_ns,commit_ns");
        for (int i = 1; ok && i <= 40; ++i) {
            char expected[192];
            int64_t t = i * PTM_HEALTH_PERIOD_NS, commit = t + 30 * PTM_MS;
            snprintf(expected, sizeof(expected), "%d,%s,%d,%d,%" PRId64 ",%" PRId64,
                     lane, ctx->run, ctx->attempt, i, t, commit);
            char *row = strsep(&p, "\n");
            ok = row && !strcmp(row, expected);
            if (lane != 0 || !ok) continue;
            ptm_gate g = ptm_gate_new(PTM_CORE, i, i, t, 0, t, watch.last_ns);
            ptm_reply reply = {(uint64_t)i, (uint64_t)i, t, t, t + PTM_MS, t + 2 * PTM_MS,
                               t + 3 * PTM_MS, t + 4 * PTM_MS, commit, true, true};
            ok = ptm_gate_update(&g, commit, &reply, PTM_WAIT) == PTM_ACCEPT &&
                 ptm_watch_update(&watch, &g, true);
            if (i == 1) first_ns = watch.last_ns;
        }
        ok = ok && p && !*p;
        free(rows);
        if (!ok) return false;
    }
    return watch.last_ns - first_ns >= 180 * PTM_SECOND && !watch.held;
}

static bool import_identity(const receipt *r, const replay *ctx, int cold_attempt,
                            const char *cache_hash)
{
    bool cold = ctx->attempt == cold_attempt;
    return same_attempt(r, ctx) && number(r, "birth") > 0 &&
           number(r, "birth") == number(r, "registered_birth") &&
           number(r, "registered_attempt") == ctx->attempt &&
           number(r, "artifact_attempt") == ctx->attempt &&
           number(r, "exit_attempt") == ctx->attempt &&
           number(r, "exit_code") == 0 && matches(r, "exit_race", "ESRCH") &&
           number(r, "confirm_ns") >= 0 && number(r, "confirm_ns") < 50 * PTM_MS &&
           number(r, "cache_hit") == (cold ? 0 : 1) &&
           number(r, "cache_source") == cold_attempt && matches(r, "cache_sha256", cache_hash);
}

typedef struct {
    int cold, exported;
    char cache[65], pack[65], clock[65];
} inputs;

static bool pack_proof(const receipt *r, const replay *ctx, const inputs *in)
{
    return same_attempt(r, ctx) && number(r, "cache_source") == in->cold &&
           number(r, "export_attempt") == in->exported &&
           matches(r, "cache_sha256", in->cache) && matches(r, "pack_sha256", in->pack) &&
           matches(r, "clock_sha256", in->clock) && matches(r, "signature", "mock-v1") &&
           matches(r, "loaded_sha256", in->pack);
}

/* Look for the latest matching stage and validate that exact artifact.
 * A corrupt newer handoff is not silently replaced with an older success. */
static int prior(const replay *ctx, const char *stage)
{
    for (int n = ctx->attempt - 1; n > 0; --n) {
        char *text = artifact(ctx, n, "replay.txt");
        receipt r = {0};
        bool found = parse_receipt(&r, text) && matches(&r, "step", stage);
        free(text);
        if (found) return n;
    }
    return 0;
}

static bool bind_inputs(const replay *ctx, inputs *in, bool emit)
{
    bool cold = !strcmp(ctx->step, "cold"), exporting = !strcmp(ctx->step, "C-export");
    in->cold = cold ? ctx->attempt : prior(ctx, "cold");
    if (in->cold <= 0) return false;
    replay source = *ctx;
    source.attempt = in->cold;
    source.step = "cold";
    char text[512];
    snprintf(text, sizeof(text), "cache-v1 %s %d %s\n", ctx->run, in->cold, ctx->plan_hash);
    if (!equal_file(&source, "cache.txt", text, emit && cold, in->cache)) return false;
    if (cold) return true;
    int previous = 0;
    for (size_t i = 1; i <= 3; ++i) {
        source.step = preflight[i];
        if (!strcmp(ctx->step, source.step)) return true;
        source.attempt = prior(ctx, source.step);
        if (source.attempt <= previous) return false;
        receipt r = {0};
        char *proof = artifact(ctx, source.attempt, "replay.txt");
        bool ok = parse_receipt(&r, proof) && import_identity(&r, &source, in->cold, in->cache);
        free(proof);
        if (!ok) return false;
        previous = source.attempt;
    }
    in->exported = exporting ? ctx->attempt : prior(ctx, "C-export");
    if (in->exported <= previous) return false;
    source.attempt = in->exported;
    source.step = "C-export";
    snprintf(text, sizeof(text), "clock-v1 %s %d\n", ctx->run, in->exported);
    hash_text(text, in->clock);
    snprintf(text, sizeof(text), "mock-pck %s %d %s %s\n", ctx->run,
             in->exported, in->cache, in->clock);
    if (!equal_file(&source, "pack.txt", text, emit && exporting, in->pack)) return false;
    if (exporting) return true;
    receipt export_receipt = {0};
    char *proof = artifact(ctx, in->exported, "replay.txt");
    bool ok = parse_receipt(&export_receipt, proof) && pack_proof(&export_receipt, &source, in);
    free(proof);
    return ok;
}

static uint64_t interval_ns(bool pace, size_t index)
{
    if (index == 17) return 199000000;
    if (!pace) return 8000000;
    /* Distribute the integer remainder across the 7199 non-spike intervals. */
    const uint64_t budget = UINT64_C(120000000000) - 199000000;
    size_t normal = index < 17 ? index : index - 1;
    return budget / 7199 + (normal <= budget % 7199);
}

static bool frame_proof(const replay *ctx, bool emit, ptm_score *score, char hash[65])
{
    bool pace = !strncmp(ctx->step, "pace-", 5);
    size_t count = pace ? 7200 : 6000;
    if (emit) {
        FILE *f = create_artifact(ctx, "frames.csv");
        if (!f) return false;
        fputs("index,dt_ns\n", f);
        for (size_t i = 1; i <= count; ++i)
            fprintf(f, "%zu,%" PRIu64 "\n", i, interval_ns(pace, i));
        if (!finish(f)) return false;
    }
    char *rows = artifact(ctx, ctx->attempt, "frames.csv");
    if (!rows) return false;
    hash_text(rows, hash);
    uint64_t *values = calloc(count, sizeof(*values));
    char *p = rows;
    bool ok = values && !strcmp(strsep(&p, "\n"), "index,dt_ns");
    for (size_t i = 1; ok && i <= count; ++i) {
        char *row = strsep(&p, "\n");
        char expected[64];
        snprintf(expected, sizeof(expected), "%zu,%" PRIu64, i, interval_ns(pace, i));
        ok = row && !strcmp(row, expected);
        if (ok) values[i - 1] = strtoull(strchr(row, ',') + 1, NULL, 10);
    }
    ok = ok && p && !*p && !ptm_score_frames(values, count, score);
    free(values);
    free(rows);
    return ok;
}

static bool window_proof(const receipt *r)
{
    ptm_window w = {.launch_ns = number(r, "launch_ns")};
    int64_t draw = number(r, "draw_ns"), proof = number(r, "proof_ns");
    return w.launch_ns > 0 && matches(r, "backend", "Metal/Mobile") &&
           matches(r, "audio", "Dummy") && matches(r, "display", "internal-60Hz-1280x800") &&
           number(r, "visible") == 8192 && number(r, "uploads") == 4 && number(r, "phases") == 240 &&
           number(r, "seed") == 20261226 && number(r, "sustained") > 1 &&
           ptm_window_update(&w, draw, matches(r, "focused_at_draw", "1"), true, false) == PTM_WAIT &&
           w.draw_ns == draw &&
           ptm_window_update(&w, proof, matches(r, "focused_at_proof", "1"), false, true) == PTM_ACCEPT &&
           ptm_window_update(&w, number(r, "end_ns"), matches(r, "continuous_focus", "1"),
                             false, false) == PTM_ACCEPT;
}

int ptm_adapter_emit(const char *plan, const char *step, const char *dir)
{
    replay ctx;
    if (!open_replay(&ctx, plan, step, dir)) return -1;
    inputs in = {0};
    bool tests = !strcmp(step, "C-tests"), measured = scored(step);
    char xml[65] = {0}, frames[65] = {0};
    ptm_score score = {0};
    if (tests) {
        if (!xml_proof(&ctx, true, xml) || !health_proof(&ctx, true)) return -1;
    } else if (!bind_inputs(&ctx, &in, true)) return -1;
    if (measured && !frame_proof(&ctx, true, &score, frames)) return -1;
    FILE *f = create_artifact(&ctx, "replay.txt");
    if (!f) return -1;
    int a = ctx.attempt;
    fprintf(f, "source=controlled-clock\nrun=%s\nattempt=%d\nstep=%s\nplan_sha256=%s\n"
            "engine_eligible=0\n", ctx.run, a, step, ctx.plan_hash);
    if (tests) {
        fprintf(f, "tests_sha256=%s\n", xml);
    } else {
        fprintf(f, "cache_source=%d\ncache_sha256=%s\n", in.cold, in.cache);
        if (!in.exported) {
            fprintf(f, "birth=%d\nregistered_birth=%d\nregistered_attempt=%d\n"
                    "artifact_attempt=%d\nexit_attempt=%d\nexit_code=0\nexit_race=ESRCH\n"
                    "confirm_ns=49999999\ncache_hit=%d\n", 100 + a, 100 + a, a, a, a, a != in.cold);
        } else {
            fprintf(f, "export_attempt=%d\npack_sha256=%s\nclock_sha256=%s\n"
                    "signature=mock-v1\nloaded_sha256=%s\n", in.exported, in.pack, in.clock, in.pack);
        }
    }
    if (visual(step)) {
        uint64_t duration = measured ? score.duration_ns : 2 * (uint64_t)PTM_SECOND;
        fprintf(f, "backend=Metal/Mobile\naudio=Dummy\ndisplay=internal-60Hz-1280x800\n"
                "visible=8192\nuploads=4\nphases=240\nseed=20261226\nsustained=40\n"
                "launch_ns=1000000000\ndraw_ns=2000000000\nproof_ns=3000000000\n"
                "focused_at_draw=1\nfocused_at_proof=1\ncontinuous_focus=1\n"
                "end_ns=%" PRIu64 "\n", duration + UINT64_C(13000000000));
    }
    if (measured)
        fprintf(f, "warmup_ns=10000000000\ncount=%zu\nduration_ns=%" PRIu64 "\n"
                "p99_ns=%" PRIu64 "\nmax_ns=%" PRIu64 "\nlong_count=%zu\n"
                "fps=%.9f\nlow_fps=%.9f\nframes_sha256=%s\n"
                "process_cpu_pct=80\nindex_cpu_pct=20\n", score.count, score.duration_ns, score.p99_ns,
                score.max_ns, score.long_count, score.fps, score.low_fps, frames);
    if (!strcmp(step, "C-service")) fputs("units=4096\nbars=4096\ncorrect=1\n", f);
    return finish(f) ? 0 : -1;
}

static bool verify_receipt(const replay *ctx, const receipt *r)
{
    if (!same_attempt(r, ctx)) return false;
    const char *step = ctx->step;
    if (!strcmp(step, "C-tests")) {
        char hash[65];
        return xml_proof(ctx, false, hash) && matches(r, "tests_sha256", hash) &&
               health_proof(ctx, false);
    }
    inputs in = {0};
    if (!bind_inputs(ctx, &in, false)) return false;
    if (!in.exported) return import_identity(r, ctx, in.cold, in.cache);
    if (!pack_proof(r, ctx, &in)) return false;
    if (!strcmp(step, "C-service"))
        return number(r, "units") == 4096 && number(r, "bars") == 4096 && number(r, "correct") == 1;
    if (visual(step) && !window_proof(r)) return false;
    if (!scored(step)) return true;
    char hash[65], fps[48], low[48];
    ptm_score s;
    if (!frame_proof(ctx, false, &s, hash)) return false;
    snprintf(fps, sizeof(fps), "%.9f", s.fps);
    snprintf(low, sizeof(low), "%.9f", s.low_fps);
    return number(r, "warmup_ns") == 10 * PTM_SECOND &&
           number(r, "end_ns") - number(r, "proof_ns") - number(r, "warmup_ns") ==
               (int64_t)s.duration_ns &&
           number(r, "count") == (int64_t)s.count && number(r, "duration_ns") == (int64_t)s.duration_ns &&
           number(r, "p99_ns") == (int64_t)s.p99_ns && number(r, "max_ns") == (int64_t)s.max_ns &&
           number(r, "long_count") == (int64_t)s.long_count && matches(r, "fps", fps) &&
           matches(r, "low_fps", low) && matches(r, "frames_sha256", hash);
}

int ptm_adapter_verify(const char *plan, const char *step, const char *dir)
{
    replay ctx;
    if (!open_replay(&ctx, plan, step, dir)) return -1;
    char *text = artifact(&ctx, ctx.attempt, "replay.txt");
    receipt r = {0};
    bool ok = parse_receipt(&r, text) && verify_receipt(&ctx, &r);
    free(text);
    return ok ? 0 : -1;
}
