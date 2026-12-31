#include "assembly.h"
#include "pack_scope.h"
#include "pairs.h"
#include "ptm.h"
#include "vault.h"
#include <mach-o/dyld.h>
#include <spawn.h>
#include <sys/file.h>
#include <uuid/uuid.h>
extern char **environ;

static void open_run(const char *dir, int exporting) {
    struct stat s;
    if (*dir != '/' || lstat(dir, &s) || !S_ISDIR(s.st_mode) || s.st_uid != getuid() ||
        (s.st_mode & 077) || chdir(dir) || !getcwd(home, sizeof home) || access("ledger.sqlite", R_OK))
        ptm_die("找不到本用户的私有试验目录");
    if (exporting) {
        CHECK(sqlite3_open_v2("ledger.sqlite", &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
        sqlite3_busy_timeout(db, 4000);
    } else
        ptm_db("ledger.sqlite");
    if (!ptm_int("select count(*) from control where protocol in (1,2,3)"))
        ptm_die("不支持的接口");
    legacy = ptm_int("select protocol=1 from control");
    if (legacy && !exporting)
        ptm_die("旧版账本仅支持只读导出，请用原版本管理");
    simulated = ptm_int("select body->>'adapter' in ('fixture','replay','metal_fixture') from plan");
    metal_plan = ptm_int("select body->>'adapter' in ('godot_metal_ac_v1','metal_fixture') from plan");
    if (!exporting && !ptm_pack_execution_matches(metal_plan, simulated))
        ptm_die("当前构建不允许接管此类计划");
    if (metal_plan && !exporting &&
        !ptm_int("select protocol=3 and body->>'$.profile.revision'='r10-ptm-2' and "
                 "body->>'$.profile.release_pack'='bundle_resources_v1' and build=%Q "
                 "from control,plan", PTM_BUILD))
        ptm_die("旧版 Metal 账本或不同构建仅支持只读导出");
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
            "insert into control values(2,%Q,%Q,%Q,%Q,'running');"
            "create table events(seq integer primary key,wall_ns integer,mono_ns integer,utc_offset "
            "integer,boot text,source integer,attempt integer,kind text,detail text);"
            "create table archive(primary_dir text,emergency_dir text,identity text);"
            "create table commands(seq integer primary key,run text,action text,point text,version "
            "integer,actor integer,submitted integer,ack text);"
            "create table attempts(id integer primary key,point text,previous integer,ordinal "
            "integer,phase text,pid integer,birth integer,boot text,parent integer,start_ns "
            "integer,end_ns integer,raw integer,cause text,reason text,result text,eligible integer "
            "default 0,reaped_ns integer,started_mono integer,pair_id text,pair_attempt integer,arm_ok "
            "integer default 0,stream_ok integer,exit_signal integer,exit_code integer,signal_origin "
            "text,verification integer default 0,verification_ns integer,proof_sha text,image_sha "
            "text,input_hash text);"
            "create index lookup on attempts(point,reason);",
            uuid, PTM_BUILD, digest, session);
    ptm_pairs_init();
    if (metal_plan)
        ptm_assembly_schema();
    ptm_event(0, "freeze", digest);
#ifndef PTM_FIELD_ONLY
    if (simulated) {
        const char *names[] = {"PTM_FAULT", "PTM_ROLE_FAULT", "PTM_VERIFY_WINDOW", "PTM_METAL_FAULT",
#ifdef PTM_ASSEMBLY_TEST
                               "PTM_M31_FAULT",
#endif
                               NULL};
        for (int i = 0; names[i]; i++) {
            const char *value = getenv(names[i]);
            if (value && strlen(value) < 96 &&
                strspn(value, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_:-.") ==
                    strlen(value)) {
                ptm_sql("insert into run_facts values(%Q,%Q)", names[i], value);
                ptm_event(0, "fixture-injection",
                          ptm_text("select json_object('key',%Q,'value',%Q)", names[i], value));
            }
        }
    }
#endif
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
    if (SAME(name, "sampler") || SAME(name, "watch")) {
        CHECK(snprintf(path, sizeof path, "%s/ptm-%s", bin, name) < PATH_MAX);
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
// Recovery counters belong to a role, not its PID. Only an explicit
// acknowledgement or a sustained stable interval closes a failure streak.
static void role_failed(const char *role, int status) {
    ptm_sql("begin immediate;update roles set failures=failures+1 where role=%Q", role);
    int n = ptm_int("select failures from roles where role=%Q", role);
    i64 delay = 300000000LL << (n < 5 ? n - 1 : 4);
    ptm_sql("update roles set next_ns=%lld,pending=%d,version=version+%d where role=%Q",
            ptm_now() + delay, n >= 3, n >= 3, role);
    ptm_event(0, n >= 3 ? "role-pending" : "role-backoff",
              ptm_text("select "
                       "json_object('role',role,'count',failures,'version',version,'raw',%d,'delay_ns',"
                       "%lld) from roles where role=%Q",
                       status, delay, role));
    ptm_sql("commit");
}
static void supervise(void) {
    if (metal_plan && !simulated) {
        if (!ptm_int(
                "select count(*) from live_gate l join control c on c.run=l.run and c.hash=l.plan_hash "
                "where l.supervisor=%d and l.birth=%lld and l.boot=%Q and l.until_s>%lld",
                getpid(), ptm_birth(getpid()), session, ptm_wall() / 1000000000))
            ptm_die("缺少本次明确启动确认");
    }
    int lock = ptm_lock("service.lock");
    if (lock < 0)
        return;
    unlink("finish");
    unlink("shutdown");
    const char *roles[] = {"executor", "host", "sampler", "archive", "watch"};
    int use_archive = ptm_int("select count(*) from archive");
    int ids[5] = {0};
    i64 started[5] = {0};
    char last[512] = "";
    int closing = 0;
    for (int i = 0; i < 5; i++)
        ptm_sql("insert or ignore into roles values(%Q,0,0,0,0)", roles[i]);
    ptm_event(0, "service", PTM_BUILD);
    char previous_roles[1024] = "";
    for (;;) {
        const char *roles_json =
            ptm_text("select json_object('run',run,'pending',(select "
                     "json_group_array(json_object('role',role,'failures',failures,'version',version)) "
                     "from roles where pending)) from control");
        if (!SAME(previous_roles, roles_json)) {
            ptm_save("roles.json", roles_json);
            strlcpy(previous_roles, roles_json, sizeof previous_roles);
        }
        int alive = 0;
        if (!access("shutdown", F_OK) && !closing) {
            closing = 1;
            ptm_save("finish", "1");
        }
        for (int i = 0; i < 5; i++) {
            if ((i == 3 && !use_archive) || (i == 4 && !metal_plan))
                continue;
            int status = 0;
            if (ids[i] && waitpid(ids[i], &status, WNOHANG) > 0) {
                ptm_event(0, "role-exit",
                          ptm_text("select json_object('role',%Q,'pid',%d,'raw',%d)", roles[i], ids[i],
                                   status));
                ids[i] = 0;
                if (!closing)
                    role_failed(roles[i], status);
            }
            if (!closing && ids[i] && started[i] && ptm_now() - started[i] > 60000000000LL) {
                started[i] = 0;
                ptm_sql("update roles set failures=0 where role=%Q and pending=0", roles[i]);
            }
            if (!closing && !ids[i] &&
                ptm_int("select pending=0 and next_ns<=%lld from roles where role=%Q", ptm_now(),
                        roles[i])) {
                ids[i] = launch_role(roles[i]);
                started[i] = ptm_now();
                if (!ids[i])
                    role_failed(roles[i], -1);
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
    ptm_sql("delete from live_gate");
    if (use_archive) {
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
    int link[2];
    CHECK(!pipe(link));
    pid_t p = fork();
    CHECK(p >= 0);
    if (!p) {
        close(link[1]);
        char confirm;
        if (read(link[0], &confirm, 1) != 1)
            _exit(70);
        close(link[0]);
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
    close(link[0]);
    if (metal_plan && !simulated) {
        ptm_db("ledger.sqlite");
        i64 birth = ptm_birth(p);
        CHECK(birth > 0);
        ptm_sql(
            "insert into live_gate select run,hash,body->>'until_utc_s',%d,%lld,%Q from control,plan",
            p, birth, session);
        ptm_event(0, "operator-confirmed", "interactive plan digest");
        sqlite3_close(db);
    }
    CHECK(write(link[1], "x", 1) == 1);
    close(link[1]);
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
    if (SAME(action, "retry-role")) {
        ptm_sql("begin immediate;update roles set next_ns=0,pending=0 where pending=1 and role=%Q and "
                "version=%d",
                point, version);
        int changed = sqlite3_changes(db);
        ptm_event(0, "role-approval",
                  ptm_text("select json_object('role',%Q,'version',%d,'applied',%d)", point, version,
                           changed));
        ptm_sql("commit");
        puts(changed ? "accepted" : "duplicate");
        return;
    }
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
    if (SAME(action, "start-live") || SAME(action, "start") || SAME(action, "preview")) {
        size_t n = 0;
        char *data = ptm_read(argv[2], 1024 * 1024, &n);
        if (!data || strlen(data) != n)
            ptm_die("计划不可读或过大");
        ptm_db(":memory:");
        ptm_plan(data);
        printf("已校验 %lld 项 · %s\n", ptm_int("select count(*) from steps"),
               simulated ? "隔离夹具" : "本机原生程序");
        int live = SAME(action, "start-live");
        if (!SAME(action, "preview") && !ptm_pack_execution_matches(metal_plan, simulated))
            ptm_die("计划与当前构建用途不符，未创建场次");
#ifdef PTM_ASSEMBLY_TEST
        if (live || !simulated)
            ptm_die("隔离测试程序不得接管现场");
#endif
        if (live) {
            if (argc != 4 || !ptm_entry_allowed(metal_plan, simulated, 1,
                    isatty(STDIN_FILENO) && isatty(STDOUT_FILENO), 0))
                ptm_die("需真实绑定和操作员在本机交互确认");
            char container[PATH_MAX], actual[PATH_MAX];
            strlcpy(container, argv[3], sizeof container);
            char *separator = strrchr(container, '/');
            if (!separator || !separator[1])
                ptm_die("请指定独立的场次目录");
            *separator = 0;
            if (!realpath(container, actual) ||
                !ptm_int("select json_extract(body,'$.bindings.output')=%Q from plan", actual))
                ptm_die("真实场次必须位于已核验的输出目录内");
            i64 duration = ptm_int("select json_extract(body,'$.budget.total_s') from plan");
            i64 deadline = ptm_int("select body->>'until_utc_s' from plan");
            i64 now = ptm_wall() / 1000000000;
            if (duration <= 0 || duration > 7200 || deadline <= now + 270 || deadline - now > duration)
                ptm_die("缺少有效的新场授权时段");
            char hash[65], response[128], expected[100];
            CHECK(ptm_hash(argv[2], hash));
            snprintf(expected, sizeof expected, "CONFIRM %s", hash);
            printf("仅供已获单独批准的真实场次。核对镜像、权限和截止秒 %lld，确认请输入 %s\n", deadline,
                   expected);
            fflush(stdout);
            if (!fgets(response, sizeof response, stdin))
                ptm_die("未确认");
            response[strcspn(response, "\r\n")] = 0;
            if (!SAME(response, expected))
                ptm_die("未确认");
            size_t length = 0;
            char *confirmed = ptm_read(argv[2], 1048576, &length);
            if (!ptm_same_confirmation(expected, response, data, n, confirmed, length))
                ptm_die("预览后计划已改变");
            free(confirmed);
        }
        sqlite3_close(db);
        if (live || SAME(action, "start")) {
            if (!live && !ptm_entry_allowed(metal_plan, simulated, 0, 0, 0))
                ptm_die("普通启动不允许真实场次");
            CHECK(argc == 4 || argc == 5);
            create_run(argv[3], data, argc == 5 ? argv[4] : NULL);
            detached(self, home);
        }
        free(data);
        return 0;
    }
    open_run(argv[2], SAME(action, "export"));
#ifdef PTM_ASSEMBLY_TEST
    if (!simulated)
        ptm_die("隔离测试程序不得接管现场");
#endif
    if (SAME(action, "resume") || SAME(action, "executor") || SAME(action, "host") ||
        SAME(action, "service"))
        validate_run();
    if (metal_plan && !simulated &&
        (SAME(action, "executor") || SAME(action, "host") || SAME(action, "archive")) &&
        !ptm_live_valid())
        ptm_die("未处于当前获准后台会话");
    if (SAME(action, "resume")) {
        if (!ptm_entry_allowed(metal_plan, simulated, 0, 0, 1))
            ptm_die("实际场次不可沿用上次批准重新启动后台");
        sqlite3_close(db);
        detached(self, home);
        return 0;
    }
#ifndef PTM_FIELD_ONLY
    if (simulated && (SAME(action, "executor") || SAME(action, "host"))) {
        char target[32];
        if (ptm_test_hook("PTM_ROLE_FAULT", 1, target, sizeof target) && SAME(action, target))
            return 89;
    }
#endif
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
        for (int i = 0; i < (metal_plan ? 1800 : 500); i++) {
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
        if (SAME(argv[3], "retry-role") && argc != 7)
            ptm_die("重试组件需绑定试验编号");
        command(argv[3], argv[4], atoi(argv[5]));
    } else if (SAME(action, "export") && (argc == 5 || argc == 6))
        return ptm_export(argv[3], argv[4], argc == 6 ? argv[5] : "safe");
    else
        ptm_die("未知操作");
    sqlite3_close(db);
    return 0;
}
