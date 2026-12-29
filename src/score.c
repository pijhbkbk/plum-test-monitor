#include "score.h"
#include <CommonCrypto/CommonDigest.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PERIOD PTM_SCORE_PERIOD
#define MAX_FRAMES PTM_FRAME_CAPACITY
#define META_LIMIT (4 * 1024 * 1024)
typedef int64_t i64;

static int finish(FILE *stream, char **json) {
    int failed = ferror(stream);
    if (fclose(stream) || failed || !*json) {
        free(*json);
        *json = NULL;
        return -1;
    }
    return 0;
}

/* Reconstruct the integer workload independently of the runner. Collect
 * position weights once per phase offset to avoid per-frame scene traversal. */
static pthread_once_t cycle_once = PTHREAD_ONCE_INIT;
static i64 cycle[PERIOD];
static void build_cycle(void) {
    i64 body[PERIOD] = {0}, weight[PERIOD] = {0}, base = 0;
    uint32_t seed = 20261226;
    int wave[PERIOD];
    for (int j = 0; j < PERIOD; ++j)
        wave[j] = (int)round(256 * sin(j * acos(-1.0) / 120));
    for (int u = 0; u < 4096; ++u) {
        seed = 1664525u * seed + 1013904223u;
        unsigned shift = (seed >> 8) % PERIOD;
        int x = 64 * (34 + 19 * (u % 32) + 623 * (u / 2048));
        int y = 64 * (60 + 11 * ((u % 2048) / 32));
        base += (i64)(u + 1) * (x + 8191 * y);
        weight[shift] += u + 1;
        body[shift] += (u < 2048 ? 1 : -1) * (u + 1);
    }
    for (int p = 0; p < PERIOD; ++p) {
        i64 sum = base + 1009 * llround(9. * wave[p] / 256) +
                  1013 * llround(5. * wave[(p + 60) % PERIOD] / 256) + 4 * p;
        for (int q = 0; q < PERIOD; ++q) {
            int k = (q + PERIOD - p) % PERIOD;
            sum += body[k] * llround(2.5 * wave[p] + 0.375 * wave[(q + 60) % PERIOD]);
            sum += weight[k] * (8191 * llround(0.1875 * wave[q]) + 17 * (5 + q / 40));
        }
        cycle[p] = sum;
    }
}
i64 ptm_score_logic(unsigned phase) {
    pthread_once(&cycle_once, build_cycle);
    return phase < PERIOD ? cycle[phase] : -1;
}

static FILE *source(int dir, const char *name, off_t limit) {
    int fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return NULL;
    struct stat st;
    FILE *file = NULL;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= limit)
        file = fdopen(fd, "r");
    if (!file)
        close(fd);
    return file;
}

static char *read_run(int dir) {
    FILE *file = source(dir, "run.json", META_LIMIT);
    if (!file)
        return NULL;
    char *raw = malloc(META_LIMIT + 1);
    size_t n = raw ? fread(raw, 1, META_LIMIT + 1, file) : 0;
    int bad = ferror(file);
    if (fclose(file) || bad || !n || n > META_LIMIT || memchr(raw, 0, n)) {
        free(raw);
        return NULL;
    }
    raw[n] = 0;
    return raw;
}

typedef struct {
    sqlite3 *db;
    sqlite3_stmt *get;
} document;

static int lookup(document *d, const char *key) {
    sqlite3_reset(d->get);
    if (sqlite3_bind_text(d->get, 2, key, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_step(d->get) != SQLITE_ROW)
        return SQLITE_ERROR;
    return sqlite3_column_type(d->get, 0);
}
static int named(document *d, const char *key, const char *text) {
    return lookup(d, key) == SQLITE_TEXT && (size_t)sqlite3_column_bytes(d->get, 0) == strlen(text) &&
           !strcmp((const char *)sqlite3_column_text(d->get, 0), text);
}
static int flag(document *d, const char *key) {
    return lookup(d, key) == SQLITE_INTEGER &&
           !strcmp((const char *)sqlite3_column_text(d->get, 1), "true");
}
static i64 number(document *d, const char *key) {
    if (lookup(d, key) != SQLITE_INTEGER ||
        strcmp((const char *)sqlite3_column_text(d->get, 1), "integer"))
        return INT64_MIN;
    return sqlite3_column_int64(d->get, 0);
}
static int open_document(document *d, const char *raw) {
    if (!raw || !*raw || strnlen(raw, META_LIMIT + 1) > META_LIMIT || strstr(raw, "\\u0000") ||
        sqlite3_open(":memory:", &d->db) != SQLITE_OK)
        return 0;
    sqlite3_stmt *check = NULL;
    int ok =
        sqlite3_prepare_v2(
            d->db,
            "SELECT json_valid(?1) AND NOT EXISTS (SELECT 1 FROM json_tree(?1) WHERE key IS NOT NULL "
            "GROUP BY parent,key HAVING count(*)>1)",
            -1, &check, NULL) == SQLITE_OK &&
        sqlite3_bind_text(check, 1, raw, -1, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_step(check) == SQLITE_ROW && sqlite3_column_int(check, 0);
    sqlite3_finalize(check);
    return ok &&
           sqlite3_prepare_v2(d->db, "SELECT json_extract(?1,?2),json_type(?1,?2)", -1, &d->get,
                              NULL) == SQLITE_OK &&
           sqlite3_bind_text(d->get, 1, raw, -1, SQLITE_STATIC) == SQLITE_OK;
}
static void close_document(document *d) {
    sqlite3_finalize(d->get);
    sqlite3_close(d->db);
}

enum {
    OK,
    ERROR_CODE,
    PID,
    TID,
    IS_MAIN,
    BEGIN,
    END,
    PROCESS,
    MAIN,
    ENTRY,
    AFTER,
    EVENT,
    FRAME,
    N_KEYS
};
static const char *const keys[N_KEYS] = {"ok",          "error",    "pid",      "tid",
                                         "is_main",     "begin_ns", "end_ns",   "process_cpu_ns",
                                         "main_cpu_ns", "entry_us", "after_us", "event_us",
                                         "frame"};
typedef struct {
    int fixture, pace, kind, pid, clock;
    i64 boundary, last, cpu[2][N_KEYS];
} metadata;
enum { MEASURE, SMOKE, SERVICE };
static const char *const kinds[] = {"measure", "smoke", "service"};

static int metadata_ok(document *d, metadata *m) {
    m->fixture = named(d, "$.score_source", "PTM-ISOLATED-1");
    if (!m->fixture && lookup(d, "$.score_source") != SQLITE_NULL)
        return 0;
    m->pace = named(d, "$.mode", "pace");
    if (!m->pace && !named(d, "$.mode", "free"))
        return 0;
    for (m->kind = 0; m->kind < 3 && !named(d, "$.kind", kinds[m->kind]); ++m->kind) {
    }
    m->boundary = number(d, "$.boundary_frame");
    m->last = number(d, "$.last_frame");
    i64 pid = number(d, "$.start_config.pid");
    if (m->kind == 3 || !named(d, "$.schema", "PlumRTS-1") || !named(d, "$.status", "complete") ||
        !flag(d, "$.events_saved") || number(d, "$.seed") != 20261226 ||
        number(d, "$.period") != PERIOD || number(d, "$.first_frame") != 0 || m->last < 1 ||
        m->last >= MAX_FRAMES || m->boundary >= m->last || m->boundary < -1 || pid < 1 ||
        pid > INT_MAX || number(d, "$.end_config.pid") != pid ||
        number(d, "$.start_config.vsync") != m->pace || number(d, "$.end_config.vsync") != m->pace ||
        number(d, "$.start_config.max_fps") != 60 * m->pace ||
        number(d, "$.end_config.max_fps") != 60 * m->pace)
        return 0;
    m->pid = (int)pid;
    m->clock = flag(d, "$.clock_present");
    char key[80];
    for (int i = 0; i < PERIOD; ++i) {
        snprintf(key, sizeof key, "$.cycle_logic[%d]", i);
        if (number(d, key) != ptm_score_logic(i))
            return 0;
    }
    if (lookup(d, "$.cycle_logic[240]") != SQLITE_NULL)
        return 0;
    for (int k = 0; k < 2; ++k) {
        const char *name = k ? "close" : "open";
        for (int i = 0; i < N_KEYS; ++i) {
            snprintf(key, sizeof key, "$.cpu_%s.%s", name, keys[i]);
            m->cpu[k][i] = number(d, key);
        }
        if (m->kind == MEASURE && m->cpu[k][PID] != INT64_MIN && m->cpu[k][PID] != pid)
            return 0;
        for (int j = 0; j < 3; ++j) {
            snprintf(key, sizeof key, "$.cpu_%s.%s", name,
                     j == 0   ? "unit"
                     : j == 1 ? "cpu_unit"
                              : "generation_ns");
            if (lookup(d, key) != SQLITE_NULL && (j == 2 || !named(d, key, "ns")))
                return 0;
        }
    }
    return 1;
}
static int parse(const char *raw, metadata *m) {
    document d = {0};
    int ok = open_document(&d, raw) && metadata_ok(&d, m);
    close_document(&d);
    return ok;
}

int ptm_score_sanitize(const char *raw, char **json) {
    metadata m;
    *json = NULL;
    if (!parse(raw, &m))
        return -1;
    size_t len;
    FILE *f = open_memstream(json, &len);
    if (!f)
        return -1;
    fprintf(f,
            "{\"schema\":\"PlumRTS-1\",\"status\":\"complete\",\"kind\":\"%s\",\"mode\":\"%s\","
            "\"period\":240,\"seed\":20261226,\"first_frame\":0,\"last_frame\":%" PRId64
            ",\"boundary_frame\":%" PRId64 ",\"events_saved\":true,\"clock_present\":%s",
            kinds[m.kind], m.pace ? "pace" : "free", m.last, m.boundary, m.clock ? "true" : "false");
    if (m.fixture)
        fputs(",\"score_source\":\"PTM-ISOLATED-1\"", f);
    for (int k = 0; k < 2; ++k) {
        fprintf(f, ",\"%s_config\":{\"pid\":%d,\"vsync\":%d,\"max_fps\":%d},\"cpu_%s\":{",
                k ? "end" : "start", m.pid, m.pace, 60 * m.pace, k ? "close" : "open");
        int emitted = 0;
        for (int i = 0; i < N_KEYS; ++i)
            if (m.cpu[k][i] != INT64_MIN)
                fprintf(f, "%s\"%s\":%" PRId64, emitted++ ? "," : "", keys[i], m.cpu[k][i]);
        fputc('}', f);
    }
    fputs(",\"cycle_logic\":[", f);
    for (int i = 0; i < PERIOD; ++i)
        fprintf(f, "%s%" PRId64, i ? "," : "", ptm_score_logic(i));
    fputs("]}", f);
    return finish(f, json);
}

/* Hash the exact exported numeric representation and byte streams, in a
 * fixed order with 32-byte component digests. The unredacted run.json is
 * independently covered by the adapter's asset_sha256. */
static void hex_digest(const void *bytes, size_t n, char hex[65]) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(bytes, (CC_LONG)n, digest);
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++)
        snprintf(hex + 2 * i, 3, "%02x", digest[i]);
}
static int hash_table(int d, const char *name, unsigned char *h) {
    FILE *file = source(d, name, 32 * 1024 * 1024);
    if (!file)
        return 0;
    CC_SHA256_CTX state;
    CC_SHA256_Init(&state);
    unsigned char chunk[65536];
    size_t n, remaining = 32 * 1024 * 1024;
    while ((n = fread(chunk, 1, sizeof chunk, file)) > 0) {
        if (n > remaining) {
            fclose(file);
            return 0;
        }
        remaining -= n;
        CC_SHA256_Update(&state, chunk, (CC_LONG)n);
    }
    int bad = ferror(file);
    return !fclose(file) && !bad && CC_SHA256_Final(h, &state);
}
static int binding(const char *raw_dir, char digest[65], char asset[65]) {
    int d = open(raw_dir, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (d < 0)
        return -1;
    char *raw = read_run(d), *numeric = NULL;
    unsigned char hashes[3][CC_SHA256_DIGEST_LENGTH];
    int ok = raw && !ptm_score_sanitize(raw, &numeric) && hash_table(d, "events.csv", hashes[1]) &&
             hash_table(d, "steady.csv", hashes[2]);
    if (ok) {
        CC_SHA256(numeric, (CC_LONG)strlen(numeric), hashes[0]);
        hex_digest(hashes, sizeof hashes, digest);
        hex_digest(raw, strlen(raw), asset);
    }
    free(numeric);
    free(raw);
    close(d);
    return ok ? 0 : -1;
}
int ptm_score_binding(const char *raw_dir, char digest[65]) {
    char asset[65];
    return binding(raw_dir, digest, asset);
}

static int sealed(int id, int pid, const char *point, const char *expected) {
    if (!point || id < 1 || pid <= 0 || !expected || strlen(expected) != 64)
        return 0;
    char parent[96], dir[112], digest[65], asset[65], proof[65];
    snprintf(parent, sizeof parent, "attempts/%d", id);
    snprintf(dir, sizeof dir, "%s/raw", parent);
    int fd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return 0;
    FILE *f = source(fd, "metal-result.json", 8192);
    close(fd);
    if (!f)
        return 0;
    char text[8193];
    size_t n = fread(text, 1, sizeof text, f);
    int bad = ferror(f);
    if (fclose(f) || bad || !n || n >= sizeof text || memchr(text, 0, n))
        return 0;
    text[n] = 0;
    hex_digest(text, n, proof);
    if (strcmp(expected, proof) || binding(dir, digest, asset))
        return 0;
    document d = {0};
    int ok = open_document(&d, text) && number(&d, "$.attempt") == id && number(&d, "$.pid") == pid &&
             number(&d, "$.result") == 0 && named(&d, "$.point", point) &&
             named(&d, "$.score_sha256", digest) && named(&d, "$.asset_sha256", asset);
    close_document(&d);
    return ok;
}

/* Only the export projection is adjusted. The original attempt, handoff and
 * pair-commit event still describe the historical decision. */
int ptm_score_project(sqlite3 *db) {
    const char *sql = "SELECT c.id,c.pid,c.point,c.proof_sha,"
                      "(SELECT count(*)=1 AND min(e.detail)=c.proof_sha FROM temp.prefix e "
                      "WHERE e.attempt=c.id AND e.kind='metal-seal') FROM temp.chosen c JOIN steps s "
                      "ON s.id=c.point WHERE s.unit!='point' AND c.arm_ok=1";
    sqlite3_stmt *read = NULL, *flag = NULL;
    int rc = SQLITE_ERROR;
    if (sqlite3_exec(db,
                     "CREATE TEMP TABLE IF NOT EXISTS score_lost(id INTEGER PRIMARY KEY);"
                     "DELETE FROM temp.score_lost",
                     NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(db, sql, -1, &read, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(db, "INSERT INTO temp.score_lost VALUES(?1)", -1, &flag, NULL) != SQLITE_OK)
        goto done;
    while ((rc = sqlite3_step(read)) == SQLITE_ROW) {
        int id = sqlite3_column_int(read, 0);
        if (sqlite3_column_int(read, 4) &&
            sealed(id, sqlite3_column_int(read, 1), (const char *)sqlite3_column_text(read, 2),
                   (const char *)sqlite3_column_text(read, 3)))
            continue;
        sqlite3_reset(flag);
        if (sqlite3_bind_int(flag, 1, id) != SQLITE_OK || sqlite3_step(flag) != SQLITE_DONE) {
            rc = SQLITE_ERROR;
            break;
        }
    }
done:
    sqlite3_finalize(read);
    sqlite3_finalize(flag);
    if (rc != SQLITE_DONE)
        return -1;
    return sqlite3_exec(db,
                        "UPDATE temp.chosen SET eligible=0 WHERE (pair_id,pair_attempt) IN "
                        "(SELECT pair_id,pair_attempt FROM temp.chosen WHERE id IN (SELECT id FROM "
                        "temp.score_lost));"
                        "UPDATE temp.chosen SET arm_ok=0,reason='score.evidence.changed' "
                        "WHERE id IN (SELECT id FROM temp.score_lost)",
                        NULL, NULL, NULL) == SQLITE_OK
               ? 0
               : -1;
}

typedef struct {
    int intervals, over[4], boundary;
    i64 warmup, total, first, last, raw_cpu[2], margin;
    double fps, low, p50, p95, p99, max, near;
    const char *cpu_reason[2];
    int64_t draw[PERIOD][3];
} metrics;

static void clocks(const metadata *m, metrics *r) {
    const i64 *a = m->cpu[0], *b = m->cpu[1];
    i64 margin = 4000;
    r->cpu_reason[0] = r->cpu_reason[1] = "clock_missing";
    if (!m->clock)
        return;
    r->cpu_reason[0] = r->cpu_reason[1] = "endpoint_invalid";
    for (int j = 0; j < 2; ++j) {
        const i64 *p = m->cpu[j];
        if (p[OK] != 1 || p[ERROR_CODE] != 0 || p[PID] != m->pid || p[BEGIN] <= 0 ||
            p[END] < p[BEGIN] || p[FRAME] != (j ? m->last : m->boundary) ||
            p[EVENT] != (j ? r->last : r->first) || p[ENTRY] < p[EVENT] || p[AFTER] < p[ENTRY] ||
            p[AFTER] - p[EVENT] > 250)
            return;
        margin += (p[AFTER] - p[EVENT]) * 1000;
    }
    i64 span = r->total * 1000;
    if (a[END] >= b[BEGIN] || llabs(b[END] - a[BEGIN] - span) > margin)
        return;
    r->margin = margin;
    int main_tid = a[IS_MAIN] == 1 && b[IS_MAIN] == 1 && a[TID] > 0 && a[TID] == b[TID];
    if (main_tid && a[MAIN] >= 0 && a[PROCESS] >= 0 && b[MAIN] > a[MAIN] && b[PROCESS] > a[PROCESS] &&
        (b[MAIN] - a[MAIN]) - (b[PROCESS] - a[PROCESS]) > margin) {
        r->cpu_reason[0] = r->cpu_reason[1] = "counter_contradiction";
        return;
    }
    for (int j = 0; j < 2; ++j) {
        int k = j ? PROCESS : MAIN;
        if (!j && !main_tid)
            r->cpu_reason[j] = "thread_identity";
        else if (a[k] < 0 || b[k] <= a[k] || b[k] - a[k] < 500 || (!j && b[k] - a[k] > span))
            r->cpu_reason[j] = "counter_invalid";
        else {
            r->raw_cpu[j] = b[k] - a[k];
            r->cpu_reason[j] = NULL;
        }
    }
}

static const char header[] = PTM_EVENT_HEADER "\n";
static int row(FILE *f, i64 values[14]) {
    char line[512];
    if (!fgets(line, sizeof line, f))
        return feof(f) ? 0 : -1;
    const char *s = line;
    for (int i = 0; i < 14; ++i) {
        if (*s < '0' || *s > '9')
            return -1;
        i64 value = 0;
        while (*s >= '0' && *s <= '9') {
            int digit = *s++ - '0';
            if (value > (INT64_MAX - digit) / 10)
                return -1;
            value = value * 10 + digit;
        }
        if (*s++ != (i == 13 ? '\n' : ','))
            return -1;
        values[i] = value;
    }
    return 1;
}

static int cmp64(const void *x, const void *y) {
    return (*(const i64 *)x > *(const i64 *)y) - (*(const i64 *)x < *(const i64 *)y);
}
static const char *evaluate(FILE *f, const metadata *m, i64 *t, metrics *r) {
    char line[512];
    if (!fgets(line, sizeof line, f) || strcmp(line, header))
        return "events_header";
    i64 v[14], pf = 0, df = 0;
    int n = 0, bound = -1, status;
    while ((status = row(f, v)) == 1) {
        if (n >= MAX_FRAMES || v[0] != n || v[1] > INT64_MAX / 10000 || (n && v[1] <= t[n - 1]) ||
            v[2] != n % PERIOD || v[3] != 1 || v[4] != 4096 || v[5] != 4096 || v[6] != 4 ||
            v[7] != 8192 || v[8] != ptm_score_logic(n % PERIOD))
            return "frame_work_or_time";
        if (!n) {
            pf = v[12];
            df = v[13];
        }
        if (v[12] - n != pf || v[13] - n != df)
            return "frame_gap";
        if (n >= 2) {
            if (v[9] < 4 || v[10] < 4 || v[11] < 20480)
                return "insufficient_draws";
            i64 *last = r->draw[n % PERIOD];
            if (m->kind != SERVICE && last[0] && memcmp(last, v + 9, sizeof r->draw[0]))
                return "draw_drift";
            memcpy(last, v + 9, sizeof r->draw[0]);
        }
        t[n] = v[1];
        if (m->kind == MEASURE && bound < 0 && n % PERIOD == 0 && t[n] - t[0] >= 10000000)
            bound = n;
        n++;
    }
    if (status || ferror(f) || n != m->last + 1 || bound != m->boundary)
        return "event_extent";
    if (m->kind == SMOKE)
        return n == 241 ? NULL : "smoke_extent";
    if (m->kind == SERVICE)
        return n == 33 && m->pace ? NULL : "service_extent";
    if (bound < 0 || bound >= n - 1)
        return "warmup";
    int count = n - 1 - bound;
    r->intervals = count;
    r->boundary = bound;
    r->first = t[bound];
    r->last = t[n - 1];
    r->total = r->last - r->first;
    r->warmup = r->first - t[0];
    if (m->pace ? r->total < 120000000 || t[n - 2] - r->first >= 120000000 : count != 6000)
        return "steady_extent";
    i64 *d = malloc(sizeof(i64) * count);
    if (!d)
        return "memory";
    int near = 0, constant = 0;
    const double period = 1e6 / 60;
    for (int i = 0; i < count; ++i) {
        i64 x = d[i] = t[bound + i + 1] - t[bound + i];
        near += x > period * .5 && fabs(x - round(x / period) * period) < period * .05;
        constant += m->pace ? (x == 16641 || x == 16642) : x == 8000;
        r->over[0] += x > 20000;
        r->over[1] += x * 30 > 1000000;
        r->over[2] += x > 50000;
        r->over[3] += x > 100000;
    }
    r->near = (double)near / count;
    r->fps = 1e6 * count / r->total;
    int locked = r->near >= .8;
    for (int i = 1; i <= 4; i++)
        locked |= fabs(r->fps - 60. / i) < (60. / i) * .02;
    const char *err = NULL;
    if (m->pace ? r->fps > 61.2 : r->fps <= 61.2 || locked)
        err = "rate_limit";
    if (count > 17 && d[16] == 199000 && constant == count - 1)
        err = "replay_template";
    if (!m->fixture && m->cpu[0][TID] == 23 && m->cpu[0][MAIN] == r->first * 125 &&
        m->cpu[1][PROCESS] == r->last * 260)
        err = "isolated_clock";
    qsort(d, count, sizeof *d, cmp64);
    int k = (count + 99) / 100;
    i64 total = 0;
    for (int i = count - k; i < count; ++i)
        total += d[i];
    r->low = 1e6 * k / total;
    r->max = d[count - 1] / 1000.;
    r->p50 = d[(count * 50 - 1) / 100] / 1000.;
    r->p95 = d[(count * 95 - 1) / 100] / 1000.;
    r->p99 = d[(count * 99 - 1) / 100] / 1000.;
    free(d);
    clocks(m, r);
    return err;
}

static int projection(int dir, const i64 *t, int start, int last, int create) {
    char tmp[64];
    errno = 0;
    FILE *f = source(dir, "steady.csv", 8 * 1024 * 1024);
    int writing = 0;
    if (!f && create && errno == ENOENT) {
        snprintf(tmp, sizeof tmp, ".steady-%d-%08x", getpid(), arc4random());
        int fd = openat(dir, tmp, O_WRONLY | O_CLOEXEC | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (fd < 0)
            return 0;
        f = fdopen(fd, "w");
        if (!f) {
            close(fd);
            unlinkat(dir, tmp, 0);
            return 0;
        }
        writing = 1;
    }
    if (!f)
        return 0;
    int bad = 0;
    for (int i = start - 1; i <= last; ++i) {
        char expected[96] = "frame,t_us\n", actual[96];
        if (i >= start)
            snprintf(expected, sizeof expected, "%d,%" PRId64 "\n", i, t[i]);
        if (writing ? fputs(expected, f) == EOF
                    : (!fgets(actual, sizeof actual, f) || strcmp(actual, expected))) {
            bad = 1;
            break;
        }
    }
    if (!bad && (ferror(f) || (!writing && !feof(f) && fgetc(f) != EOF) || ferror(f) ||
                 (writing && (fflush(f) || fsync(fileno(f))))))
        bad = 1;
    if (fclose(f))
        bad = 1;
    if (writing) {
        if (!bad && linkat(dir, tmp, dir, "steady.csv", 0))
            bad = 1;
        if (unlinkat(dir, tmp, 0))
            bad = 1;
    }
    return !bad;
}
static const char *verify(const char *dir, const char *point, const char *mode, int pid, int fixture,
                          int create, metrics *r) {
    memset(r, 0, sizeof *r);
    int d = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (d < 0)
        return "attempt_directory";
    char *raw = read_run(d);
    metadata m;
    const char *err = "run_metadata";
    int expected = !strncmp(point, "smoke-", 6)  ? SMOKE
                   : !strcmp(point, "C-service") ? SERVICE
                                                 : MEASURE;
    if (!parse(raw, &m))
        goto done;
    if (pid <= 0 || pid != m.pid || (fixture != m.fixture) || m.kind != expected ||
        strcmp(mode, m.pace ? "pace" : "free")) {
        err = "attempt_identity";
        goto done;
    }
    FILE *f = source(d, "events.csv", 32 * 1024 * 1024);
    i64 *t = calloc(MAX_FRAMES, sizeof *t);
    if (!f || !t)
        err = "events_unreadable";
    else {
        err = evaluate(f, &m, t, r);
        if (!err && expected == MEASURE && !projection(d, t, r->boundary, (int)m.last, create))
            err = "steady_projection";
    }
    if (f && fclose(f))
        err = "events_close";
    free(t);
done:
    free(raw);
    close(d);
    return err;
}
int ptm_score_verify(const char *dir, const char *point, const char *mode, int pid, int fixture,
                     char *why, size_t cap) {
    metrics result;
    const char *error = verify(dir, point, mode, pid, fixture, 1, &result);
    if (why && cap)
        snprintf(why, cap, "%s", error ? error : "");
    return error ? -1 : 0;
}

/* Reproduce the frozen Random(int).choices sequence. A single 32-bit key
 * initializes MT19937, with two tempered words per 53-bit uniform variate.
 * Each six-pair summary starts its own stream. No process-global RNG state. */
typedef struct {
    uint32_t word[624];
    int index;
} bootstrap;
static void seed_bootstrap(bootstrap *r) {
    uint32_t *x = r->word;
    x[0] = 19650218;
    for (int i = 1; i < 624; i++)
        x[i] = 1812433253u * (x[i - 1] ^ (x[i - 1] >> 30)) + (unsigned)i;
    int j = 1;
    for (int i = 0; i < 1247; i++) {
        uint32_t previous = x[j - 1] ^ (x[j - 1] >> 30);
        if (i < 624)
            x[j] = (x[j] ^ (previous * 1664525u)) + 20261226u;
        else
            x[j] = (x[j] ^ (previous * 1566083941u)) - (unsigned)j;
        if (++j == 624) {
            x[0] = x[623];
            j = 1;
        }
    }
    x[0] = 0x80000000u;
    r->index = 624;
}
static uint32_t next_word(bootstrap *r) {
    uint32_t *x = r->word;
    if (r->index == 624) {
        for (int i = 0; i < 624; i++) {
            uint32_t pair = (x[i] & 0x80000000u) | (x[(i + 1) % 624] & 0x7fffffffu);
            x[i] = x[(i + 397) % 624] ^ (pair >> 1) ^ ((pair & 1u) ? 0x9908b0dfu : 0);
        }
        r->index = 0;
    }
    uint32_t y = x[r->index++];
    y ^= y >> 11;
    y ^= (y << 7) & 0x9d2c5680u;
    y ^= (y << 15) & 0xefc60000u;
    return y ^ (y >> 18);
}
static int draw_index(bootstrap *r) {
    uint32_t a = next_word(r) >> 5;
    uint32_t b = next_word(r) >> 6;
    return (int)(6 * ((a * 67108864. + b) / 9007199254740992.));
}
static int cmpdbl(const void *a, const void *b) {
    return (*(const double *)a > *(const double *)b) - (*(const double *)a < *(const double *)b);
}
static double median(const double *values, int n) {
    double copy[6];
    if (!n)
        return NAN;
    memcpy(copy, values, (size_t)n * sizeof *copy);
    qsort(copy, (size_t)n, sizeof *copy, cmpdbl);
    return n % 2 ? copy[n / 2] : (copy[n / 2 - 1] + copy[n / 2]) / 2;
}
static void numeric(FILE *f, double x) {
    if (isfinite(x))
        fprintf(f, "%.17g", x);
    else
        fputs("null", f);
}
static int summary(FILE *f, const double *v, const int *ac, int n, int observed) {
    int pos = 0, neg = 0, counts[2] = {0};
    double groups[2][6];
    for (int i = 0; i < n; i++) {
        if (!isfinite(v[i]) || fabs(v[i]) > 1e100 || (ac[i] != 0 && ac[i] != 1))
            return -1;
        pos += v[i] > 0;
        neg += v[i] < 0;
        groups[ac[i]][counts[ac[i]]++] = v[i];
    }
    const char *signal = observed ? "INSUFFICIENT" : "NOT_RUN";
    double center = median(v, n), x = median(groups[1], counts[1]), y = median(groups[0], counts[0]);
    fprintf(f,
            "{\"complete_pairs\":%d,\"improved\":%d,\"worse\":%d,\"tied\":%d,\"median_effect_pct\":", n,
            pos, neg, n - pos - neg);
    numeric(f, center);
    fputs(",\"by_order_pct\":{\"AC\":", f);
    numeric(f, x);
    fputs(",\"CA\":", f);
    numeric(f, y);
    fputs("},\"interval95\":", f);
    if (n == 6) {
        if (!counts[0] || !counts[1])
            return -1;
        bootstrap rng;
        seed_bootstrap(&rng);
        double *trials = malloc(10000 * sizeof *trials);
        if (!trials)
            return -1;
        for (int i = 0; i < 10000; i++) {
            double sample[6];
            for (int j = 0; j < 6; j++)
                sample[j] = v[draw_index(&rng)];
            trials[i] = median(sample, 6);
        }
        qsort(trials, 10000, sizeof *trials, cmpdbl);
        double lo = trials[249], hi = trials[9749];
        free(trials);
        fprintf(f, "[%.17g,%.17g]", lo, hi);
        if ((x < 0 && y > 0) || (x > 0 && y < 0))
            signal = "ORDER_SENSITIVE";
        else if (center >= 3 && lo > 0 && pos >= 5)
            signal = "GAIN_SIGNAL";
        else if (center <= -3 && hi < 0 && neg >= 5)
            signal = "LOSS_SIGNAL";
        else if (lo >= -3 && hi <= 3)
            signal = "WITHIN_BAND";
        else
            signal = "UNCERTAIN";
    } else
        fputs("null", f);
    fprintf(f, ",\"signal\":\"%s\"}", signal);
    return 0;
}
int ptm_score_effects(const double *v, const int *ac, size_t n, char **json) {
    *json = NULL;
    if (n > 6 || (n && (!v || !ac)))
        return -1;
    size_t size = 0;
    FILE *f = open_memstream(json, &size);
    if (!f)
        return -1;
    int bad = summary(f, v, ac, (int)n, 1);
    if (finish(f, json) || bad) {
        free(*json);
        *json = NULL;
        return -1;
    }
    return 0;
}

typedef struct {
    int count, admitted, version[2], id[2], changed;
    i64 first_reap, second_reap;
    const char *error;
    metrics sample[2];
} pairing;
static const char *const orders[2][6] = {{"AC", "CA", "CA", "AC", "AC", "CA"},
                                         {"CA", "AC", "AC", "CA", "CA", "AC"}};
static const char *const modes[] = {"pace", "free"};

static void arm_json(FILE *f, const metrics *s, int id) {
    fprintf(f,
            "{\"attempt_id\":%d,\"intervals\":%d,\"boundary_frame\":%d,\"warmup_us\":%" PRId64
            ",\"boundary_us\":%" PRId64 ",\"last_us\":%" PRId64 ",\"total_us\":%" PRId64
            ",\"fps\":%.17g,\"low1_fps\":%.17g,\"elapsed_s\":%.17g,\"max_ms\":%.17g,"
            "\"p50_ms\":%.17g,\"p95_ms\":%.17g,\"p99_ms\":%.17g,\"near_multiples_fraction\":%.17g,"
            "\"cpu_uncertainty_ns\":",
            id, s->intervals, s->boundary, s->warmup, s->first, s->last, s->total, s->fps, s->low,
            s->total / 1e6, s->max, s->p50, s->p95, s->p99, s->near);
    if (s->margin > 0)
        fprintf(f, "%" PRId64, s->margin);
    else
        fputs("null", f);
    const char *limits[] = {"gt20", "gt_1_30s", "gt50", "gt100"};
    for (int i = 0; i < 4; i++)
        fprintf(f, ",\"%s_count\":%d,\"%s_pct\":%.17g,\"%s_per_min\":%.17g", limits[i], s->over[i],
                limits[i], 100. * s->over[i] / s->intervals, limits[i], 60e6 * s->over[i] / s->total);
    for (int i = 0; i < 2; i++) {
        const char *k = i ? "process" : "main";
        if (s->cpu_reason[i])
            fprintf(f, ",\"%s_cpu_issue\":\"%s\",\"%s_cpu_ms_frame\":null,\"%s_cpu_pct\":null", k,
                    s->cpu_reason[i], k, k);
        else {
            i64 ns = s->raw_cpu[i], us = ns / 1000 + (ns % 1000 >= 500);
            fprintf(f,
                    ",\"raw_%s_delta_ns\":%" PRId64 ",\"%s_cpu_ms_frame\":%.17g,\"%s_cpu_pct\":%.17g",
                    k, ns, k, us / (1000. * s->intervals), k, us * 100. / s->total);
        }
    }
    fputc('}', f);
}

/* The executor supplies the as-of snapshot. Never look up a partner outside
 * chosen or infer the pair generation from either arm's ordinal. */
static int read_pairs(sqlite3 *db, pairing (*pairs)[6], int *fixture) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT body->>'adapter' FROM plan", -1, &st, NULL) != SQLITE_OK)
        return -1;
    int ok = 0;
    if (sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_TEXT) {
        const char *kind = (const char *)sqlite3_column_text(st, 0);
        *fixture = !strcmp(kind, "metal_fixture");
        ok = *fixture || !strcmp(kind, "godot_metal_ac_v1");
    }
    sqlite3_finalize(st);
    const char *q =
        "SELECT c.id,c.point,c.pair_attempt,c.arm_ok,c.eligible,c.result,c.raw,c.started_mono,"
        "c.reaped_ns,c.pid,s.spec->>'mode',s.spec->>'side',s.unit,c.proof_sha,c.reason FROM chosen c "
        "JOIN steps s "
        "ON c.point=s.id WHERE s.unit!='point' ORDER BY c.id";
    if (!ok || sqlite3_prepare_v2(db, q, -1, &st, NULL) != SQLITE_OK)
        return -1;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const char *mode = (const char *)sqlite3_column_text(st, 10);
        const char *side = (const char *)sqlite3_column_text(st, 11);
        const char *unit = (const char *)sqlite3_column_text(st, 12);
        const char *point = (const char *)sqlite3_column_text(st, 1);
        if (!mode || !unit || !point || !side || !*side || side[1] ||
            (strcmp(mode, "pace") && strcmp(mode, "free")) || strlen(unit) != 6 ||
            strncmp(mode, unit, 4) || unit[4] != '-' || unit[5] < '1' || unit[5] > '6') {
            ok = 0;
            break;
        }
        int m = !strcmp(mode, "free"), k = unit[5] - '1';
        pairing *p = &pairs[m][k];
        int version = sqlite3_column_int(st, 2);
        int id = sqlite3_column_int(st, 0);
        i64 start = sqlite3_column_int64(st, 7), end = sqlite3_column_int64(st, 8);
        p->count++;
        if (version == 1 && end > 0)
            p->first_reap = end;
        if (sqlite3_column_type(st, 14) == SQLITE_TEXT &&
            !strcmp((const char *)sqlite3_column_text(st, 14), "score.evidence.changed"))
            p->changed = 1;
        if (!sqlite3_column_int(st, 4))
            continue;
        int j = p->admitted++;
        if (j >= 2 || version < 1 || *side != orders[m][k][j] || id < 1 || !sqlite3_column_int(st, 3) ||
            sqlite3_column_type(st, 6) != SQLITE_INTEGER || sqlite3_column_int(st, 6) != 0 ||
            sqlite3_column_type(st, 5) != SQLITE_TEXT ||
            strcmp((const char *)sqlite3_column_text(st, 5), "已完成") || start <= 0 || end <= start) {
            p->error = "arm_evidence";
            continue;
        }
        p->version[j] = version;
        p->id[j] = id;
        p->second_reap = end;
        char dir[96];
        snprintf(dir, sizeof dir, "attempts/%d/raw", id);
        const char *reason =
            verify(dir, point, mode, sqlite3_column_int(st, 9), *fixture, 0, &p->sample[j]);
        if (reason)
            p->error = reason;
        else if (!sealed(id, sqlite3_column_int(st, 9), point,
                         (const char *)sqlite3_column_text(st, 13)))
            p->error = "score.evidence.changed";
        else if (!*fixture && p->sample[j].total + p->sample[j].warmup > (end - start) / 1000)
            p->error = "physical_duration";
    }
    sqlite3_finalize(st);
    return ok && rc == SQLITE_DONE ? 0 : -1;
}

static int emit_mode(FILE *f, pairing *pairs, int m) {
    double v[4][6];
    int ac[4][6], n[4] = {0}, observed = 0;
    const char *sets[] = {"first", "final", "replacement", "common"};
    fprintf(f, ",\"%s\":{\"primary\":\"%s\",\"pairs\":[", modes[m], m ? "fps" : "p99_ms");
    for (int k = 0; k < 6; k++) {
        pairing *p = &pairs[k];
        int forward = orders[m][k][0] == 'A';
        observed += p->count;
        fprintf(f, "%s{\"pair_id\":%d,\"order\":\"%s\",\"attempts\":%d", k ? "," : "", k + 1,
                orders[m][k], p->count);
        if (p->admitted < 2)
            p->error = p->changed ? "score.evidence.changed" : p->count ? "incomplete" : "not_run";
        if (!p->error && (p->version[0] != p->version[1] || p->id[1] != p->id[0] + 1))
            p->error = "mixed_generation";
        if (!p->error && memcmp(p->sample[0].draw, p->sample[1].draw, sizeof p->sample[0].draw))
            p->error = "draw_mismatch";
        if (p->error) {
            fprintf(f, ",\"valid\":false,\"reason\":\"%s\"}", p->error);
            continue;
        }
        const metrics *a = &p->sample[!forward], *c = &p->sample[forward];
        double x = m ? a->fps : a->p99, y = m ? c->fps : c->p99;
        double change = 100. * (m ? y - x : x - y) / x;
        int replacement = p->version[0] > 1;
        fprintf(f,
                ",\"valid\":true,\"pair_attempt\":%d,\"C_minus_A\":%.17g,\"improvement_pct\":%.17g,"
                "\"recovery_ns\":",
                p->version[0], y - x, change);
        if (replacement && p->first_reap > 0 && p->second_reap > p->first_reap)
            fprintf(f, "%" PRId64, p->second_reap - p->first_reap);
        else
            fputs("null", f);
        fputs(",\"A\":", f);
        arm_json(f, a, p->id[!forward]);
        fputs(",\"C\":", f);
        arm_json(f, c, p->id[forward]);
        fputc('}', f);
        for (int i = 0; i < 4; i++) {
            if ((i == 0 || i == 3) && replacement)
                continue;
            if (i == 2 && !replacement)
                continue;
            v[i][n[i]] = change;
            ac[i][n[i]++] = forward;
        }
    }
    fputc(']', f);
    for (int i = 0; i < 4; i++) {
        fprintf(f, ",\"%s\":", sets[i]);
        if (summary(f, v[i], ac[i], n[i], observed))
            return -1;
    }
    double first = median(v[0], n[0]), last = median(v[1], n[1]);
    fputs(",\"final_minus_first_pp\":", f);
    numeric(f, last - first);
    const char *sensitivity = (!n[0] || !n[1])   ? "UNKNOWN"
                              : first * last < 0 ? "RETRY_SENSITIVE"
                                                 : "NO_SIGN_FLIP";
    fprintf(f, ",\"sensitivity\":\"%s\"}", sensitivity);
    return 0;
}
int ptm_score_report(sqlite3 *db, char **json) {
    *json = NULL;
    pairing(*pairs)[6] = calloc(2, sizeof *pairs);
    int fixture = 0;
    if (!pairs || read_pairs(db, pairs, &fixture)) {
        free(pairs);
        return -1;
    }
    size_t size = 0;
    FILE *f = open_memstream(json, &size);
    if (!f) {
        free(pairs);
        return -1;
    }
    bootstrap rng;
    seed_bootstrap(&rng);
    uint64_t witness = UINT64_C(14695981039346656037);
    for (int i = 0; i < 60000; i++)
        witness = (witness ^ (uint64_t)draw_index(&rng)) * UINT64_C(1099511628211);
    fprintf(f,
            "{\"schema\":\"PTM-Metal-Score-1\",\"source\":\"%s\",\"seed\":20261226,"
            "\"resamples\":10000,\"index_fnv64\":\"%016" PRIx64 "\"",
            fixture ? "metal_fixture" : "godot_metal_ac_v1", witness);
    int failed = emit_mode(f, pairs[0], 0) || emit_mode(f, pairs[1], 1);
    fputc('}', f);
    free(pairs);
    if (finish(f, json) || failed) {
        free(*json);
        *json = NULL;
        return -1;
    }
    return 0;
}
