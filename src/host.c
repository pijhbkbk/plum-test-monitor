#include "ptm.h"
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
    if (!ptm_hash("plan.json", digest) || !ptm_int("select hash=%Q from control", digest) ||
        !ptm_image(ptm_text("select spec->>'image' from steps where id=%Q", point),
                   ptm_text("select sha from steps where id=%Q", point), path) ||
        mkdir(dir, 0700))
        goto failed;
    char *args[51] = {path}, *env[16] = {"PATH=/usr/bin:/bin", "LC_ALL=C"};
    int count = ptm_int("select json_array_length(spec,'$.args') from steps where id=%Q", point);
    CHECK(count >= 0 && count <= 48);
    for (int i = 0; i < count; i++) {
        args[i + 1] =
            strdup(ptm_text("select json_extract(spec,'$.args[%d]') from steps where id=%Q", i, point));
        CHECK(args[i + 1]);
    }
    env[2] = sqlite3_mprintf("PTM_ID=%d", id);
    env[3] = sqlite3_mprintf("PTM_POINT=%s", point);
    env[4] = sqlite3_mprintf("PTM_RUN=%s", ptm_text("select run from control"));
    env[5] =
        sqlite3_mprintf("PTM_ORDINAL=%lld", ptm_int("select ordinal from attempts where id=%d", id));
    env[6] = sqlite3_mprintf("PTM_INPUT=%s",
                             ptm_text("select spec->>'input' from steps where id=%Q", point));
    int k = 7;
    if (ptm_int("select body->>'adapter'='replay' from plan"))
        env[k++] = sqlite3_mprintf("PTM_REPLAY=%s/plan.json", home);
    if (simulated && getenv("PTM_LOAD_FILE"))
        env[k++] = sqlite3_mprintf("PTM_LOAD_FILE=%s", getenv("PTM_LOAD_FILE"));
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
    error = posix_spawn(&pid, path, &act, &attr, args, env);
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
        goto failed;
    }
    suspended = pid;
    i64 birth = ptm_birth(pid);
    ptm_sql("begin immediate;update attempts set phase='live',pid=%d,birth=%lld,parent=%d where id=%d",
            pid, birth, getpid(), id);
    ptm_event(
        id, "launch",
        ptm_text(
            "select json_object('pid',%d,'birth_us',%lld,'parent',%d,'sha',sha) from steps where id=%Q",
            pid, birth, getpid(), point));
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
    CHECK(ptm_owns(pid, birth, session) && !kill(pid, *cause ? SIGKILL : SIGCONT));
    suspended = 0;
    if (*cause)
        ptm_event(id, "signal.9", cause);
    ptm_sql("commit");
    int complete = ptm_drain(id, pid, birth, streams, timeout, stall, &raw, &cause);
    if (!complete && !*cause)
        cause = "stream.gap";
    ptm_sql(
        "begin immediate;update attempts set phase='returned',raw=%d,cause=%Q,end_ns=%lld where id=%d",
        raw, cause, ptm_wall(), id);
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
