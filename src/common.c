#include "ptm.h"
#include <CommonCrypto/CommonDigest.h>
#include <libproc.h>
#include <mach-o/dyld.h>
#include <sys/file.h>
#include <sys/sysctl.h>

sqlite3 *db;
char home[PATH_MAX], bin[PATH_MAX], session[128];
int simulated;
int metal_plan;
int legacy;
// Never infer authorization from a capability file or synthetic receipt.
int ptm_live_valid(void) {
    if (!metal_plan || simulated)
        return 1;
    int pid = ptm_int("select supervisor from live_gate");
    return ptm_owns(pid, ptm_int("select birth from live_gate"), session) &&
           ptm_int("select l.run=c.run and l.plan_hash=c.hash and l.boot=%Q and l.until_s>%lld and "
                   "l.supervisor=%d from live_gate l,control c",
                   session, ptm_wall() / 1000000000, getppid());
}
#ifndef PTM_FIELD_ONLY
int ptm_test_hook(const char *role, int id, char *out, size_t cap) {
    if (!simulated)
        return 0;
    const char *v = ptm_text("select value from run_facts where key=%Q", role);
    if (!*v)
        return 0;
    const char *start = strchr(v, ':');
    if (!start || atoi(v) != id)
        return 0;
    return strlcpy(out, start + 1, cap) < cap;
}
#endif
// Pure comparisons shared with the isolated checks. These helpers never
// create a service, live grant, target, or interaction.
bool ptm_same_confirmation(const char *expected, const char *response, const char *preview,
                           size_t size, const char *readback, size_t bytes) {
    return expected && response && preview && size && readback && size == bytes &&
           SAME(expected, response) && !memcmp(preview, readback, size);
}
bool ptm_entry_allowed(int metal, int fixture, int live, int tty, int resume) {
    if (live)
        return metal && !fixture && tty && !resume;
    return !metal || fixture;
}
int ptm_budget_fits(const char *point, i64 left) {
    i64 reserved = ptm_int("select "
                           "(coalesce(json_extract(body,'$.budget.tail_s'),30)+coalesce(json_extract("
                           "body,'$.budget.recovery_s'),60))*1000 from plan");
    i64 required = ptm_int(
        "select sum(v.spec->>'timeout_ms') from steps s join steps v on v.ord>=s.ord and (v.id=s.id or "
        "(s.unit!='point' and v.unit=s.unit) or (s.ord between 2 and 4 and v.ord<=4)) where s.id=%Q",
        point);
    return required > 0 && required <= 7495000 && reserved == 90000 &&
           left >= (required + reserved) * 1000000LL;
}
int ptm_budget_available(const char *point) {
    if (!metal_plan || simulated)
        return 1;
    if (!ptm_live_valid())
        return 0;
    i64 left = ptm_int("select until_s from live_gate") * 1000000000LL - ptm_wall();
    return ptm_budget_fits(point, left);
}
_Noreturn void ptm_die(const char *msg) {
    fprintf(stderr, "操作未完成 · %s\n", msg);
    exit(2);
}
i64 ptm_wall(void) { return clock_gettime_nsec_np(CLOCK_REALTIME); }
i64 ptm_now(void) { return clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW); }
i64 ptm_birth(int pid) {
    struct proc_bsdinfo info;
    if (pid <= 0 || proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof info) != sizeof info)
        return 0;
    return info.pbi_start_tvsec * 1000000LL + info.pbi_start_tvusec;
}
int ptm_owns(pid_t pid, i64 birth, const char *boot) {
    return birth > 0 && SAME(boot, session) && ptm_birth(pid) == birth;
}
int ptm_lock(const char *path) {
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return -1;
    if (flock(fd, LOCK_EX | LOCK_NB)) {
        close(fd);
        return -1;
    }
    return fd;
}
void ptm_save(const char *path, const char *data) {
    char temp[PATH_MAX];
    CHECK(snprintf(temp, sizeof temp, "%s.%d.new", path, getpid()) < PATH_MAX);
    int fd = open(temp, O_WRONLY | O_TRUNC | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    CHECK(fd >= 0);
    size_t n = strlen(data);
    CHECK(write(fd, data, n) == (ssize_t)n);
    CHECK(!close(fd) && !rename(temp, path));
}
char *ptm_read(const char *path, size_t limit, size_t *length) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    struct stat s;
    if (fstat(fd, &s) || !S_ISREG(s.st_mode) || s.st_size < 0 || (uint64_t)s.st_size > limit) {
        close(fd);
        return NULL;
    }
    size_t n = (size_t)s.st_size;
    char *data = calloc(n + 1, 1);
    if (data && read(fd, data, n) != (ssize_t)n) {
        free(data);
        data = NULL;
    }
    close(fd);
    if (length)
        *length = n;
    return data;
}
int ptm_hash(const char *path, char out[65]) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return 0;
    struct stat s;
    if (fstat(fd, &s) || !S_ISREG(s.st_mode)) {
        close(fd);
        return 0;
    }
    unsigned char digest[32], buffer[65536];
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    ssize_t n;
    while ((n = read(fd, buffer, sizeof buffer)) > 0)
        CC_SHA256_Update(&ctx, buffer, (CC_LONG)n);
    close(fd);
    if (n < 0)
        return 0;
    CC_SHA256_Final(digest, &ctx);
    for (int i = 0; i < 32; i++)
        snprintf(out + 2 * i, 3, "%02x", digest[i]);
    return 1;
}
void ptm_db(const char *name) {
    size_t size = sizeof session;
    CHECK(!sysctlbyname("kern.bootsessionuuid", session, &size, NULL, 0));
    CHECK(sqlite3_open(name, &db) == SQLITE_OK);
    sqlite3_busy_timeout(db, 4000);
    ptm_sql("pragma foreign_keys=on; pragma synchronous=full;");
}
#define FORMAT()                                                                                       \
    va_list args;                                                                                      \
    va_start(args, query);                                                                             \
    char *sql = sqlite3_vmprintf(query, args);                                                         \
    va_end(args);                                                                                      \
    CHECK(sql)
static void fail_sql(void) {
    fprintf(stderr, "账本错误 · %s\n", sqlite3_errmsg(db));
    exit(3);
}
void ptm_sql(const char *query, ...) {
    FORMAT();
    int rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
    sqlite3_free(sql);
    if (rc != SQLITE_OK)
        fail_sql();
}
static sqlite3_stmt *prepare(char *sql) {
    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    sqlite3_free(sql);
    if (rc != SQLITE_OK)
        fail_sql();
    rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW && rc != SQLITE_DONE)
        fail_sql();
    return stmt;
}
i64 ptm_int(const char *query, ...) {
    FORMAT();
    sqlite3_stmt *stmt = prepare(sql);
    i64 v = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    return v;
}
const char *ptm_text(const char *query, ...) {
    static char *items[32];
    static unsigned next;
    FORMAT();
    sqlite3_stmt *stmt = prepare(sql);
    unsigned i = next++ % 32;
    sqlite3_free(items[i]);
    const unsigned char *v = sqlite3_column_text(stmt, 0);
    items[i] = sqlite3_mprintf("%s", v ? (const char *)v : "");
    sqlite3_finalize(stmt);
    CHECK(items[i]);
    return items[i];
}
void ptm_event(int attempt, const char *kind, const char *detail) {
    time_t t = time(NULL);
    struct tm local;
    localtime_r(&t, &local);
    ptm_sql("insert into events(wall_ns,mono_ns,utc_offset,boot,source,attempt,kind,detail) "
            "values(%lld,%lld,%ld,%Q,%d,%d,%Q,%Q)",
            ptm_wall(), ptm_now(), local.tm_gmtoff, session, getpid(), attempt, kind, detail);
}
int ptm_emergency(const char *event) {
    return SAME(event, "confirmed-blackout") || SAME(event, "confirmed-gpu-loss") ||
           SAME(event, "host-restart") || SAME(event, "hardware-off");
}
