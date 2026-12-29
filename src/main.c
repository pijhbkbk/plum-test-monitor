#include "ptm.h"
#include "vault.h"
#include <mach-o/dyld.h>
#include <spawn.h>
#include <sys/file.h>
#include <uuid/uuid.h>
extern char **environ;

static void open_run(const char *dir) {
    struct stat s;
    if (*dir != '/' || lstat(dir, &s) || !S_ISDIR(s.st_mode) || s.st_uid != getuid() ||
        (s.st_mode & 077) || chdir(dir) || !getcwd(home, sizeof home) || access("ledger.sqlite", R_OK))
        ptm_die("找不到本用户的私有试验目录");
    ptm_db("ledger.sqlite");
    if (!ptm_int("select count(*) from control where protocol=1"))
        ptm_die("不支持的接口");
    simulated = ptm_int("select body->>'adapter'!='native' from plan");
}
static void create_run(const char *dir, const char *data, const char *parent) {
    CHECK(*dir == '/' && !mkdir(dir, 0700) && !chdir(dir) && getcwd(home, sizeof home));
    CHECK(!mkdir("attempts", 0700));
    uuid_t id;
    char uuid[37], digest[65];
    uuid_generate(id);
    uuid_unparse_lower(id, uuid);
    ptm_save("plan.json", data);
    ptm_save("run.id", uuid);
    CHECK(ptm_hash("plan.json", digest));
    ptm_db("ledger.sqlite");
    ptm_sql("pragma journal_mode=wal;begin immediate");
    ptm_plan(data);
    ptm_sql("create table control(protocol integer,run text,build text,hash text,boot text,mode text);"
            "insert into control values(1,%Q,%Q,%Q,%Q,'running');"
            "create table events(seq integer primary key,wall_ns integer,mono_ns integer,utc_offset "
            "integer,boot text,source integer,attempt integer,kind text,detail text);"
            "create table archive(primary_dir text,emergency_dir text,identity text);"
            "create table commands(seq integer primary key,run text,action text,point text,version "
            "integer,actor integer,submitted integer,ack text);"
            "create table attempts(id integer primary key,point text,previous integer,ordinal "
            "integer,phase text,pid integer,birth integer,boot text,parent integer,start_ns "
            "integer,end_ns integer,raw integer,cause text,reason text,result text,eligible integer "
            "default 0,reaped_ns integer,started_mono integer);"
            "create index lookup on attempts(point,reason);",
            uuid, PTM_BUILD, digest, session);
    ptm_event(0, "freeze", digest);
    const char *primary = getenv("PTM_PRIMARY");
    if (primary) {
        const char *backup = getenv("PTM_EMERGENCY"), *identity = getenv("PTM_VOLUME_ID");
        CHECK(backup && identity && *backup == '/' && primary[0] == '/' && *identity);
        ptm_sql("insert into archive values(%Q,%Q,%Q)", primary, backup, identity);
    }
    if (parent) {
        uuid_t parent_uuid;
        CHECK(!uuid_parse(parent, parent_uuid));
        ptm_event(0, "prior-run", parent);
    }
    ptm_sql("commit");
    sqlite3_close(db);
}
// Archive destinations are opt-in operator settings, never taken from an
// imported plan. The private local ledger remains authoritative.
static void archive_run(void) {
    int lock = ptm_lock("archive.lock");
    if (lock < 0)
        return;
    const char *primary = ptm_text("select primary_dir from archive");
    const char *fallback = ptm_text("select emergency_dir from archive");
    const char *identity = ptm_text("select identity from archive");
    sqlite3 *reader = NULL;
    CHECK(sqlite3_open_v2("ledger.sqlite", &reader, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    sqlite3_busy_timeout(reader, 2000);
    while (access("finish", F_OK)) {
        int result = ptm_vault_sync(primary, fallback, identity, reader);
        const char *msg = result == 0   ? "synced"
                          : result == 1 ? "emergency"
                          : result == 2 ? "wrong-volume"
                                        : "incomplete";
        ptm_save("archive.status", msg);
        for (int i = 0; i < 20 && access("finish", F_OK); i++)
            usleep(100000);
    }
    sqlite3_close(reader);
    close(lock);
}
static int launch_role(const char *name) {
    char path[PATH_MAX];
    int pid = 0;
    if (SAME(name, "sampler")) {
        CHECK(snprintf(path, sizeof path, "%s/ptm-sampler", bin) < PATH_MAX);
        char *argv[] = {path, home, NULL};
        if (posix_spawn(&pid, path, NULL, NULL, argv, environ))
            return 0;
    } else {
        CHECK(snprintf(path, sizeof path, "%s/ptm", bin) < PATH_MAX);
        char *argv[] = {path, (char *)name, home, NULL};
        if (posix_spawn(&pid, path, NULL, NULL, argv, environ))
            return 0;
    }
    return pid;
}
// A session-local guardian. No login item or privileged helper is installed.
static void supervise(void) {
    int lock = ptm_lock("service.lock");
    if (lock < 0)
        return;
    unlink("finish");
    unlink("shutdown");
    const char *roles[] = {"executor", "host", "sampler", "archive"};
    int roles_count = ptm_int("select count(*) from archive") ? 4 : 3;
    int ids[4] = {0};
    i64 next[4] = {0};
    char last[512] = "";
    int closing = 0;
    ptm_event(0, "service", PTM_BUILD);
    for (;;) {
        int alive = 0;
        if (!access("shutdown", F_OK) && !closing) {
            closing = 1;
            ptm_save("finish", "1");
        }
        for (int i = 0; i < roles_count; i++) {
            int status = 0;
            if (ids[i] && waitpid(ids[i], &status, WNOHANG) > 0) {
                ptm_event(0, "role-exit",
                          ptm_text("select json_object('role',%Q,'pid',%d,'raw',%d)", roles[i], ids[i],
                                   status));
                ids[i] = 0;
                next[i] = ptm_now() + 300000000;
            }
            if (!closing && !ids[i] && ptm_now() >= next[i]) {
                ids[i] = launch_role(roles[i]);
                next[i] = ptm_now() + 500000000;
                ptm_event(0, "role-start",
                          ptm_text("select json_object('role',%Q,'pid',%d)", roles[i], ids[i]));
            }
            alive += ids[i] != 0;
        }
        if (closing && !alive)
            break;
        char lines[512];
        int target = ptm_int("select pid from attempts where phase='live'");
        snprintf(lines, sizeof lines,
                 "executor %d %lld\nhost %d %lld\nsampler %d %lld\nguardian %d %lld\ntarget %d %lld\n",
                 ids[0], ptm_birth(ids[0]), ids[1], ptm_birth(ids[1]), ids[2], ptm_birth(ids[2]),
                 getpid(), ptm_birth(getpid()), target,
                 ptm_int("select birth from attempts where phase='live'"));
        if (!SAME(last, lines)) {
            ptm_save("pids.txt", lines);
            strlcpy(last, lines, sizeof last);
        }
        usleep(access("done", F_OK) ? 80000 : 300000);
    }
    ptm_event(0, "offline", "clean");
    if (roles_count == 4) {
        int state = ptm_vault_sync(ptm_text("select primary_dir from archive"),
                                   ptm_text("select emergency_dir from archive"),
                                   ptm_text("select identity from archive"), db);
        ptm_save("archive.status", state == 0   ? "synced"
                                   : state == 1 ? "emergency"
                                   : state == 2 ? "wrong-volume"
                                                : "incomplete");
    }
    unlink("pids.txt");
    close(lock);
}
static void detached(const char *path, const char *dir) {
    // The parent has closed every database handle before fork. Exec before
    // touching frameworks or creating threads in the child.
    pid_t p = fork();
    CHECK(p >= 0);
    if (!p) {
        if (setsid() < 0)
            _exit(71);
        int fd = open("/dev/null", O_RDWR);
        if (fd < 0 || dup2(fd, 0) < 0)
            _exit(72);
        int out = open("service.log", O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
        if (out < 0 || dup2(out, 1) < 0 || dup2(out, 2) < 0)
            _exit(73);
        close(fd);
        close(out);
        execl(path, path, "service", dir, (char *)NULL);
        _exit(74);
    }
    for (int i = 0; i < 200; i++) {
        if (!access("pids.txt", F_OK) && access("finish", F_OK))
            return;
        int s;
        if (waitpid(p, &s, WNOHANG) > 0 && s != 0)
            ptm_die("后台启动失败");
        usleep(10000);
    }
    ptm_die("后台未及时确认，请检查 service.log");
}
static void validate_run(void) {
    char sum[65];
    size_t n = 0;
    char *plan = ptm_read("plan.json", 1048576, &n);
    if (!plan || n != strlen(plan) || !ptm_hash("plan.json", sum) ||
        !ptm_int("select hash=%Q and body=%Q and (select count(*) from "
                 "steps)=json_array_length(body,'$.steps') and not exists(select 1 from steps s where "
                 "json_extract(body,'$.steps['||(s.ord-1)||']')!=s.spec or s.spec->>'id'!=s.id) from "
                 "control,plan",
                 sum, plan))
        ptm_die("冻结计划已变化，禁止重新派发");
    free(plan);
}
static void command(const char *action, const char *point, int version) {
    if (!(simulated && ptm_emergency(action)) &&
        !ptm_int(
            "select %Q in ('open','close','pause','continue','end','retry','revise','stop','protect')",
            action))
        ptm_die("指令无效");
    ptm_sql("insert into commands(run,action,point,version,actor,submitted) select "
            "run,%Q,%Q,%d,%d,%lld from control",
            action, point, version, getuid(), ptm_wall());
    i64 seq = sqlite3_last_insert_rowid(db);
    for (int i = 0; i < 150; i++) {
        const char *v = ptm_text("select ack from commands where seq=%lld", seq);
        if (*v) {
            puts(v);
            if (SAME(v, "rejected"))
                exit(1);
            return;
        }
        usleep(20000);
    }
    ptm_die("指令已入账，后台尚未确认");
}
int main(int argc, char **argv) {
    umask(077);
    if (argc < 3)
        ptm_die("请指定操作与路径");
    char self[PATH_MAX], raw[PATH_MAX];
    uint32_t size = sizeof raw;
    CHECK(!_NSGetExecutablePath(raw, &size) && realpath(raw, self));
    strlcpy(bin, self, sizeof bin);
    *strrchr(bin, '/') = 0;
    const char *action = argv[1];
    if (SAME(action, "start") || SAME(action, "preview")) {
        size_t n = 0;
        char *data = ptm_read(argv[2], 1024 * 1024, &n);
        if (!data || strlen(data) != n)
            ptm_die("计划不可读或过大");
        ptm_db(":memory:");
        ptm_plan(data);
        printf("已校验 %lld 项 · %s\n", ptm_int("select count(*) from steps"),
               simulated ? "隔离夹具" : "本机原生程序");
        sqlite3_close(db);
        if (SAME(action, "start")) {
            CHECK(argc == 4 || argc == 5);
            create_run(argv[3], data, argc == 5 ? argv[4] : NULL);
            detached(self, home);
        }
        free(data);
        return 0;
    }
    open_run(argv[2]);
    if (SAME(action, "resume") || SAME(action, "executor") || SAME(action, "host") ||
        SAME(action, "service"))
        validate_run();
    if (SAME(action, "resume")) {
        sqlite3_close(db);
        detached(self, home);
        return 0;
    }
    if (SAME(action, "service"))
        supervise();
    else if (SAME(action, "executor"))
        ptm_executor();
    else if (SAME(action, "archive"))
        archive_run();
    else if (SAME(action, "host"))
        ptm_host();
    else if (SAME(action, "shutdown")) {
        ptm_save("shutdown", "1");
        for (int i = 0; i < 500; i++) {
            int fd = ptm_lock("service.lock");
            if (fd >= 0) {
                close(fd);
                return 0;
            }
            usleep(20000);
        }
        ptm_die("后台仍在回收，请稍后重试");
    } else if (SAME(action, "command") && (argc == 6 || argc == 7)) {
        if (strlen(argv[4]) > 63 || strspn(argv[5], "0123456789") != strlen(argv[5]) ||
            strlen(argv[5]) > 9 || !*argv[5])
            ptm_die("无效请求版本");
        if (argc == 7 && !ptm_int("select run=%Q from control", argv[6]))
            ptm_die("裁决与当前试验不符");
        if (!simulated && argc == 6 && !SAME(argv[3], "open") && !SAME(argv[3], "close"))
            ptm_die("请绑定试验编号");
        command(argv[3], argv[4], atoi(argv[5]));
    } else if (SAME(action, "export") && (argc == 5 || argc == 6))
        return ptm_export(argv[3], argv[4], argc == 6 ? argv[5] : "safe");
    else
        ptm_die("未知操作");
    sqlite3_close(db);
    return 0;
}
