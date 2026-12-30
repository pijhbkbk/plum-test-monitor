#include "assembly.h"
#include "metal.h"
#include "ptm.h"
#include "watch.h"
#include <CommonCrypto/CommonDigest.h>
#include <libproc.h>
#include <spawn.h>
// During error unwinding only: unreaped direct child + kernel-confirmed
// parent relationship. Never adopt an instance from a previous host.
static pid_t suspended;
static void reap_suspended(void) {
    struct proc_bsdinfo info;
    if (suspended > 0 &&
        proc_pidinfo(suspended, PROC_PIDTBSDINFO, 0, &info, sizeof info) == sizeof info &&
        info.pbi_ppid == (unsigned)getpid()) {
        if (!kill(suspended, SIGKILL))
            while (waitpid(suspended, NULL, 0) < 0 && errno == EINTR) {
            }
    }
}
static void start_attempt(int id) {
    char path[PATH_MAX], dir[PATH_MAX], digest[65];
    CHECK(snprintf(dir, sizeof dir, "%s/attempts/%d", home, id) < PATH_MAX);
    char point[64];
    strlcpy(point, ptm_text("select point from attempts where id=%d", id), sizeof point);
    int stall = ptm_int("select spec->>'stall_ms' from steps where id=%Q", point);
    int timeout = ptm_int("select spec->>'timeout_ms' from steps where id=%Q", point);
    int error = EINVAL;
    int role = metal_plan ? ptm_metal_role(point) : 0;
    ptm_assembly a;
    const ptm_runtime *runtime = NULL;
    if (role < 0 || !ptm_hash("plan.json", digest) || !ptm_int("select hash=%Q from control", digest) ||
        (!role && !ptm_image(ptm_text("select spec->>'image' from steps where id=%Q", point),
                             ptm_text("select sha from steps where id=%Q", point), path)) ||
        mkdir(dir, 0700))
        goto failed;
    char why[4096] = {0};
    if (metal_plan) {
        if (!ptm_live_valid() || !ptm_budget_available(point) ||
            ptm_metal_prepare(home, id, simulated, why, sizeof why)) {
            ptm_event(id, "prepare-failed", simulated ? why :
                      (role ? "release binding, preparation or budget unavailable" :
                              "input or budget unavailable"));
            goto failed;
        }
        if (role) {
            if (!ptm_assembly_read(db, home, simulated, &a))
                goto failed;
            runtime = &a.side[role - 1];
            strlcpy(path, runtime->path, sizeof path);
        } else if (!simulated) {
            char actual[PATH_MAX];
            if (ptm_metal_path(home, id, path, actual) || !ptm_hash(actual, digest) ||
                !ptm_int("select sha=%Q from steps where id=%Q", digest, point))
                goto failed;
            strlcpy(path, actual, sizeof path);
        }
    }
    char *args[51] = {path}, *env[32] = {"PATH=/usr/bin:/bin", "LC_ALL=C"};
    int count = ptm_int("select json_array_length(spec,'$.args') from steps where id=%Q", point);
    CHECK(count >= 0 && count <= 48);
    CC_SHA256_CTX argv_ctx;
    CC_SHA256_Init(&argv_ctx);
    for (int i = 0; i < count; i++) {
        const char *arg =
            ptm_text("select json_extract(spec,'$.args[%d]') from steps where id=%Q", i, point);
        if (metal_plan)
            arg = ptm_text("select replace(%Q,'{attempt}',%Q)", arg, dir);
        args[i + 1] = strdup(arg);
        CHECK(args[i + 1]);
        CC_SHA256_Update(&argv_ctx, arg, (CC_LONG)strlen(arg) + 1);
    }
    unsigned char raw_hash[32];
    char arg_hash[65];
    CC_SHA256_Final(raw_hash, &argv_ctx);
    for (int i = 0; i < 32; i++)
        snprintf(arg_hash + 2 * i, 3, "%02x", raw_hash[i]);
    env[2] = sqlite3_mprintf("PTM_ID=%d", id);
    env[3] = sqlite3_mprintf("PTM_POINT=%s", point);
    env[4] = sqlite3_mprintf("PTM_RUN=%s", ptm_text("select run from control"));
    env[5] =
        sqlite3_mprintf("PTM_ORDINAL=%lld", ptm_int("select ordinal from attempts where id=%d", id));
    env[6] = sqlite3_mprintf("PTM_INPUT=%s",
                             ptm_text("select spec->>'input' from steps where id=%Q", point));
    int k = 7;
#ifndef PTM_FIELD_ONLY
    if (ptm_int("select body->>'adapter'='replay' from plan"))
        env[k++] = sqlite3_mprintf("PTM_REPLAY=%s/plan.json", home);
    if (simulated && getenv("PTM_LOAD_FILE"))
        env[k++] = sqlite3_mprintf("PTM_LOAD_FILE=%s", getenv("PTM_LOAD_FILE"));
#endif
    if (metal_plan) {
        const char *keys[] = {"HOME",           "CFFIXED_USER_HOME", "TMPDIR",
                              "XDG_CACHE_HOME", "XDG_CONFIG_HOME",   "XDG_DATA_HOME",
                              "XDG_STATE_HOME", "XDG_RUNTIME_DIR"};
        const char *folders[] = {"home", "home", "tmp", "cache", "config", "data", "state", "runtime"};
        for (int i = 0; i < 8; i++)
            env[k++] = sqlite3_mprintf("%s=%s/%s", keys[i], dir, folders[i]);
        env[k++] = sqlite3_mprintf("PTM_ROOT=%s", home);
#ifndef PTM_FIELD_ONLY
        if (simulated) {
            env[k++] = sqlite3_mprintf("PTM_METAL_FIXTURE=1");
            char fault[96];
            if (ptm_test_hook("PTM_METAL_FAULT", id, fault, sizeof fault))
                env[k++] = sqlite3_mprintf("PTM_METAL_FAULT=%s", fault);
        }
#endif
    }
#ifndef PTM_FIELD_ONLY
    char fault[96];
    if (ptm_test_hook("PTM_FAULT", id, fault, sizeof fault))
        env[k++] = sqlite3_mprintf("PTM_INJECT=%s", fault);
#endif
    for (int i = 0; i < k; i++)
        CHECK(env[i]);
    posix_spawn_file_actions_t act;
    posix_spawnattr_t attr;
    CHECK(!posix_spawn_file_actions_init(&act) && !posix_spawnattr_init(&attr));
    CHECK(!posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_START_SUSPENDED));
    CHECK(!posix_spawn_file_actions_addchdir(&act, dir));
    CHECK(!posix_spawn_file_actions_addopen(&act, 0, "/dev/null", O_RDONLY, 0));
    int streams[2], write_ends[2];
    for (int i = 0; i < 2; i++) {
        int pair[2];
        CHECK(!pipe(pair));
        streams[i] = pair[0];
        write_ends[i] = pair[1];
        CHECK(!posix_spawn_file_actions_adddup2(&act, pair[1], i + 1));
    }
    pid_t pid;
    int bad_binding = metal_plan &&
                      (!ptm_metal_spec(db, point, simulated) ||
                       (runtime && (!ptm_hash(path, digest) || !SAME(digest, runtime->launch_sha))));
    int held = metal_plan && (!ptm_live_valid() || !ptm_budget_available(point) ||
                              ptm_watch_ready(home, simulated, why, sizeof why));
    error = bad_binding ? EINVAL : held ? EAGAIN : posix_spawn(&pid, path, &act, &attr, args, env);
    for (int i = 0; i < 2; i++)
        close(write_ends[i]);
    for (int i = 0; i < count; i++)
        free(args[i + 1]);
    for (int i = 2; i < k; i++)
        sqlite3_free(env[i]);
    posix_spawn_file_actions_destroy(&act);
    posix_spawnattr_destroy(&attr);
    if (error) {
        close(streams[0]);
        close(streams[1]);
        if (held) {
            ptm_sql("begin immediate;update attempts set "
                    "phase='returned',cause='protection',end_ns=%lld where id=%d",
                    ptm_wall(), id);
            ptm_event(id, "gap", "guard unavailable before launch");
            ptm_sql("commit");
            return;
        }
        goto failed;
    }
    suspended = pid;
    i64 birth = ptm_birth(pid);
    char loaded[PROC_PIDPATHINFO_MAXSIZE], loaded_hash[65] = {0};
    struct proc_bsdinfo info = {0};
    const char *expected_path = path, *expected_sha = runtime ? runtime->launch_sha : "";
    i64 expected_birth = birth;
    unsigned expected_parent = (unsigned)getpid();
#ifdef PTM_ASSEMBLY_TEST
    if (runtime && ptm_test_hook("PTM_M31_FAULT", id, fault, sizeof fault)) {
        if (SAME(fault, "wrong-path"))
            expected_path = runtime->source;
        if (SAME(fault, "wrong-image"))
            expected_sha = runtime->source_sha;
        if (SAME(fault, "wrong-birth"))
            expected_birth++;
        if (SAME(fault, "wrong-parent"))
            expected_parent++;
    }
#endif
    int identity = proc_pidpath(pid, loaded, sizeof loaded) > 0 && ptm_hash(loaded, loaded_hash) &&
                   SAME(expected_path, loaded) && birth > 0 && ptm_birth(pid) == expected_birth &&
                   proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof info) == sizeof info &&
                   info.pbi_ppid == expected_parent &&
                   (runtime ? SAME(loaded_hash, expected_sha) &&
                                  ptm_int("select sha=%Q from steps where id=%Q", runtime->source_sha, point)
                            : ptm_int("select sha=%Q from steps where id=%Q", loaded_hash, point));
    if (identity && runtime) {
        ptm_assembly current;
        identity = ptm_assembly_read(db, home, simulated, &current) && SAME(current.sha, a.sha) &&
                   SAME(current.private_sha, a.private_sha) && ptm_metal_spec(db, point, simulated);
    }
    ptm_sql("begin immediate;update attempts set phase='live',pid=%d,birth=%lld,parent=%d,image_sha=%Q "
            "where id=%d",
            pid, birth, getpid(), loaded_hash, id);
    if (runtime)
        ptm_sql("insert into runtime_bindings values(%d,'%c',%Q,%Q,%Q,%Q,%d,%Q,%Q,%lld,%lld)",
                id, runtime->role, runtime->source_sha, runtime->launch_sha, runtime->clock_sha,
                a.origin.pack, a.origin.attempt, a.sha, arg_hash, runtime->clock_dev,
                runtime->clock_inode);
    ptm_event(id, "launch",
              ptm_text("select "
                       "json_object('pid',%d,'birth_us',%lld,'parent',%d,'sha',%Q,'argv_sha256',%Q,'"
                       "confirmed',%d,'assembly_sha256',%Q) from steps where id=%Q",
                       pid, birth, getpid(), loaded_hash, arg_hash, identity, runtime ? a.sha : NULL, point));
    ptm_sql("commit");
    // This direct child is suspended and has not been reaped. A PID alone
    // is never accepted as authority to signal an adopted process.
    int raw = 0;
    const char *cause = "";
    ptm_sql("begin immediate");
    const char *mode = ptm_text("select mode from control");
    if (SAME(mode, "stopped") || ptm_int("select state='ended' from steps where id=%Q", point))
        cause = "operator";
    else if (SAME(mode, "hold"))
        cause = "protection";
    else if (!SAME(mode, "running"))
        cause = "paused";
    if (!identity)
        cause = "image.mismatch";
    if (!ptm_live_valid() || (metal_plan && (!ptm_budget_available(point) ||
                                             ptm_watch_ready(home, simulated, why, sizeof why))))
        cause = "protection";
    CHECK(ptm_owns(pid, birth, session) && !kill(pid, *cause ? SIGKILL : SIGCONT));
    suspended = 0;
    if (*cause)
        ptm_event(id, "signal.9", cause);
    ptm_sql("commit");
    int complete = ptm_drain(id, pid, birth, streams, timeout, stall, &raw, &cause);
#ifndef PTM_FIELD_ONLY
    char gap_fault[96];
    if (ptm_test_hook("PTM_FAULT", id, gap_fault, sizeof gap_fault) && SAME(gap_fault, "gap")) {
        complete = 0;
        ptm_event(id, "gap", "fixture lost tail");
    }
#endif
    ptm_sql("begin immediate;update attempts set "
            "phase='returned',raw=%d,cause=%Q,end_ns=%lld,stream_ok=%d,exit_signal=nullif(%d,0),exit_"
            "code=nullif(%d,-1),signal_origin=nullif(%Q,'') where id=%d",
            raw, cause, ptm_wall(), complete, WIFSIGNALED(raw) ? WTERMSIG(raw) : 0,
            WIFEXITED(raw) ? WEXITSTATUS(raw) : -1, cause, id);
    ptm_event(id, "tail", complete ? "complete" : "gap");
    ptm_sql("commit");
    return;
failed:
    ptm_sql("begin immediate;update attempts set phase='returned',cause='launch.failed',end_ns=%lld "
            "where id=%d",
            ptm_wall(), id);
    ptm_event(id, "launch-failed", ptm_text("select %d", error));
    ptm_sql("commit");
}
void ptm_host(void) {
    CHECK(atexit(reap_suspended) == 0);
    int lock = ptm_lock("host.lock");
    if (lock < 0)
        return;
    ptm_sql("begin immediate");
    int old = ptm_int("select id from attempts where phase in ('claimed','live')");
    if (old) {
        const char *why = ptm_owns(ptm_int("select pid from attempts where id=%d", old),
                                   ptm_int("select birth from attempts where id=%d", old),
                                   ptm_text("select boot from attempts where id=%d", old))
                              ? "parent lost, observed alive"
                              : "parent lost, identity unknown";
        ptm_sql("update attempts set phase='unknown',result='未知',reason=%Q where id=%d", why, old);
        ptm_event(old, "gap", why);
    }
    ptm_sql("commit");
    while (access("finish", F_OK)) {
        int id = ptm_int("select a.id from attempts a join steps s on a.point=s.id,control where "
                         "phase='intent' and mode='running' and s.state='active' limit 1");
        if (!id) {
            usleep(access("done", F_OK) ? 30000 : 200000);
            continue;
        }
        ptm_sql("begin immediate; update attempts set phase='claimed' where id=%d and phase='intent' "
                "and (select mode='running' from control) and point in(select id from steps where "
                "state='active')",
                id);
        int claimed = sqlite3_changes(db);
        if (claimed)
            ptm_event(id, "claim", "host");
        ptm_sql("commit");
        if (claimed)
            start_attempt(id);
    }
    close(lock);
}
