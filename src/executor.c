#include "adapter.h"
#include "ptm.h"

static void snapshot(void) {
    const char *view = ptm_text(
        "select json_object('name',body->>'name','run_id',run,'state',case mode when 'paused' then "
        "'已暂停' when 'stopped' then '已停线' when 'hold' then '保护中' when 'expired' then "
        "'时段结束' else case when exists(select 1 from steps where state='active') then '运行中' when "
        "exists(select 1 from steps where state='pending') then '待决' when not exists(select 1 from "
        "steps where state not in ('done','negative','ended')) then '已完成' else '等待中' end end,"
        "'total',(select count(*) from steps),'completed',(select count(*) from steps where state in "
        "('done','negative')),'pending',(select count(*) from steps where state='pending'),"
        "'current',coalesce((select id from steps where state in ('active','pending') order by state "
        "limit 1),''),"
        "'failures',(select count(*) from attempts where result in "
        "('中断','功能失败')),'restarts',(select count(*) from attempts where previous>0),"
        "'steps',(select json_group_array(json_object('id',id,'state',case state when 'active' then "
        "'执行中' when 'pending' then '待决' when 'done' then '已完成' when 'ended' then '已结束' when "
        "'unknown' then '归属待核' when 'negative' then '功能失败' else '等待中' "
        "end,'version',version,'count',(select count(*) from attempts a where a.point=s.id and "
        "result='中断'),'depends',json(spec->'depends'))) from steps s),"
        "'attempts',(select "
        "json_group_array(json_object('id',a.id,'point',point,'pid',coalesce(pid,0),'started',start_ns/"
        "1e9,'ended',coalesce(end_ns/"
        "1e9,0),'result',coalesce(result,'执行中'),'reason',coalesce(reason,''),'elapsed_ms',coalesce(("
        "reaped_ns-started_mono)/1e6,0),'previous',previous,'input',s.spec->>'input')) from attempts a "
        "join steps s on point=s.id order by a.id)) from control,plan");
    ptm_save("status.json", view);
}
// The crash hooks have no effect in the native program domain. Each
// checkpoint is consumed once, outside SQLite, so restart actually recovers.
static void interrupt_once(const char *window) {
    const char *test_window = getenv("PTM_TEST_WINDOW");
    if (simulated && test_window && SAME(window, test_window)) {
        int fd = open("interrupted", O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0600);
        if (fd >= 0) {
            CHECK(write(fd, window, strlen(window)) == (ssize_t)strlen(window));
            close(fd);
            _exit(79);
        }
    }
}
static void commands(void) {
    while (ptm_int("select count(*) from commands where ack is null")) {
        int seq = ptm_int("select min(seq) from commands where ack is null");
        const char *cmd = ptm_text("select action from commands where seq=%d", seq);
        const char *point = ptm_text("select point from commands where seq=%d", seq);
        int version = ptm_int("select version from commands where seq=%d", seq);
        int ok = ptm_int("select run=(select run from control) and actor=%d from commands where seq=%d",
                         getuid(), seq);
        int current =
            ptm_int("select version=%d and state='pending' from steps where id=%Q", version, point);
        const char *ack = "accepted";
        if (!ok)
            ack = "rejected";
        else if ((simulated && ptm_emergency(cmd)) || SAME(cmd, "protect")) {
            ptm_sql("update control set mode='hold' where mode!='stopped'");
            ptm_event(0, "protection", cmd);
            ptm_event(0, "gap", "protected interval begins");
        } else if (SAME(cmd, "pause"))
            ptm_sql("update control set mode='paused' where mode='running'");
        else if (SAME(cmd, "continue")) {
            if (ptm_int("select mode='hold' from control"))
                ptm_event(0, "protection", "operator resumed");
            ptm_sql("update control set mode='running' where mode in ('paused','hold')");
        } else if (SAME(cmd, "stop"))
            ptm_sql("update control set mode='stopped'");
        else if (SAME(cmd, "open") || SAME(cmd, "close")) {
        } else if (ptm_int("select exists(select 1 from commands where seq<%d and action=%Q and "
                           "point=%Q and version=%d and ack='accepted')",
                           seq, cmd, point, version))
            ack = "duplicate";
        else if (SAME(cmd, "end") && ptm_int("select version=%d and state not in "
                                             "('done','negative','ended') from steps where id=%Q",
                                             version, point))
            ptm_sql("update steps set state='ended' where id=%Q", point);
        else if (current && SAME(cmd, "retry"))
            ptm_sql("update steps set state='ready',next_ns=0 where id=%Q", point);
        else if (current && SAME(cmd, "revise"))
            ptm_sql("update steps set state='ended' where id=%Q", point);
        else
            ack = "rejected";
        ptm_sql("update commands set ack=%Q where seq=%d", ack, seq);
        ptm_event(0, "decision",
                  ptm_text("select "
                           "json_object('seq',seq,'action',action,'point',point,'version',version,'"
                           "actor',actor,'submitted',submitted,'ack',ack) from commands where seq=%d",
                           seq));
    }
}
static void settle(int id) {
    const char *point = ptm_text("select point from attempts where id=%d", id);
    const char *cause = ptm_text("select cause from attempts where id=%d", id);
    int raw = ptm_int("select raw from attempts where id=%d", id);
    char reason[100], path[PATH_MAX], expected[200], dir[PATH_MAX], plan[PATH_MAX];
    strlcpy(reason, cause, sizeof reason);
    const char *state = "ready", *result = "中断";
    if (SAME(cause, "protection") || SAME(cause, "paused")) {
        state = "ready";
        result = "保护中断";
    } else if (SAME(cause, "operator")) {
        state = "ended";
        result = "受控终止";
    } else if (!*cause && WIFSIGNALED(raw))
        snprintf(reason, sizeof reason, "target.signal.%d", WTERMSIG(raw));
    else if (!*cause && raw)
        snprintf(reason, sizeof reason, "target.exit.%d", WEXITSTATUS(raw));
    else if (!*cause) {
        snprintf(path, sizeof path, "attempts/%d/receipt", id);
        size_t proof_bytes = 0;
        char *proof = ptm_read(path, 4096, &proof_bytes);
        snprintf(expected, sizeof expected, "%s %d %s", ptm_text("select run from control"), id, point);
        int ready =
            proof && proof_bytes == strlen(proof) && strncmp(proof, expected, strlen(expected)) == 0;
        CHECK(snprintf(dir, sizeof dir, "%s/attempts/%d", home, id) < PATH_MAX &&
              snprintf(plan, sizeof plan, "%s/plan.json", home) < PATH_MAX);
        if (!ready)
            strlcpy(reason, "receipt.missing-or-stale", sizeof reason);
        else if (SAME(proof + strlen(expected), " FAIL")) {
            state = "negative";
            result = "功能失败";
            strlcpy(reason, "assertion", sizeof reason);
        } else if (!SAME(proof + strlen(expected), " OK") ||
                   (ptm_int("select body->>'adapter'='replay' from plan") &&
                    ptm_adapter_verify(plan, point, dir)))
            strlcpy(reason, "proof.invalid", sizeof reason);
        else {
            state = "done";
            result = "已完成";
            strlcpy(reason, "verified", sizeof reason);
        }
        free(proof);
    }
    int count = 0;
    if (SAME(state, "ready") && SAME(result, "中断")) {
        count =
            1 +
            ptm_int("select count(*) from attempts where point=%Q and reason=%Q and result='中断' and "
                    "id>coalesce((select max(id) from attempts where point=%Q and result='已完成'),0)",
                    point, reason, point);
        if (count >= 3)
            state = "pending";
    }
    ptm_sql("update attempts set reason=%Q,result=%Q,eligible=%d,phase='committed' where id=%d", reason,
            result, SAME(state, "done"), id);
    if (ptm_int("select state='ended' from steps where id=%Q", point)) {
        ptm_sql("update attempts set eligible=0 where id=%d", id);
        ptm_event(id, "commit", reason);
        return;
    }
    if (count > 0) {
        int ordinal = ptm_int("select ordinal from attempts where id=%d", id);
        i64 wait = 50000000LL << (ordinal < 6 ? ordinal : 6);
        ptm_sql("update steps set state=%Q,version=version+%d,next_ns=%lld where id=%Q", state,
                count >= 3, ptm_now() + wait, point);
        const char *unit = ptm_text("select unit from steps where id=%Q", point);
        if (!SAME(unit, "point")) {
            ptm_sql(
                "update attempts set eligible=0 where point in (select id from steps where unit=%Q);",
                unit);
            ptm_sql(
                "update steps set state='ready',next_ns=%lld where unit=%Q and id!=%Q and state='done'",
                ptm_now() + wait, unit, point);
        }
        ptm_event(id,
                  count >= 3   ? "pending"
                  : count == 2 ? "reproduced"
                               : "unconfirmed",
                  ptm_text("select json_object('signature',%Q,'count',%d,'backoff_ns',%lld)", reason,
                           count, wait));
    } else {
        ptm_sql("update steps set state=%Q where id=%Q", state, point);
        if (SAME(state, "ready")) {
            ptm_sql("update attempts set eligible=0 where point in (select id from steps where "
                    "unit!='point' and unit=(select unit from steps where id=%Q))",
                    point);
        }
        if (SAME(state, "ready"))
            ptm_sql("update steps set state='ready' where state='done' and unit!='point' and "
                    "unit=(select unit from steps where id=%Q)",
                    point);
        if (SAME(state, "done")) {
            int worst = ptm_int("select max(n) from (select count(*) n from attempts where point=%Q "
                                "and result='中断' group by reason)",
                                point);
            ptm_event(id, "handoff", worst == 1 ? "未复现" : worst > 1 ? "复现后恢复" : "首次完成");
        }
    }
    ptm_event(id, "commit", reason);
}
static int dispatch(void) {
    if (ptm_int("select mode!='running' from control") ||
        ptm_int("select count(*) from steps where state='active'"))
        return 0;
    const char *point =
        ptm_text("select s.id from steps s where s.state='ready' and s.next_ns<=%lld "
                 "and (json_type(s.spec,'$.after_attempts') is null or (select count(*) from attempts "
                 "a where a.point=json_extract(s.spec,'$.after_attempts.point') and "
                 "a.phase='committed')>=json_extract(s.spec,'$.after_attempts.minimum')) "
                 "and not exists(select 1 from json_each(s.spec,'$.depends') d join steps p on "
                 "d.value=p.id where p.state!='done') "
                 "and not exists(select 1 from steps p where p.state='unknown' and "
                 "p.spec->>'resource'=s.spec->>'resource') "
                 "and (unit='point' or not exists(select 1 from steps p where p.unit=s.unit and "
                 "p.state in ('pending','ended','unknown'))) order by s.ord limit 1",
                 ptm_now());
    if (!*point)
        return 0;
    ptm_sql("insert into attempts(point,previous,ordinal,phase,start_ns,started_mono,boot) select "
            "%Q,coalesce(max(id),0),count(*)+1,'intent',%lld,%lld,%Q from attempts where point=%Q",
            point, ptm_wall(), ptm_now(), session, point);
    int id = (int)sqlite3_last_insert_rowid(db);
    ptm_sql("update steps set state='active' where id=%Q", point);
    ptm_event(id, "intent",
              ptm_text("select "
                       "json_object('point',point,'previous',previous,'ordinal',ordinal,'dir','"
                       "attempts/'||id) from attempts where id=%d",
                       id));
    unlink("done");
    return 1;
}
void ptm_executor(void) {
    int lock = ptm_lock("executor.lock");
    if (lock < 0)
        return;
    ptm_sql("begin immediate");
    if (ptm_int("select boot!=%Q from control", session)) {
        ptm_sql("update control set boot=%Q,mode=case when mode='stopped' then mode else 'hold' end",
                session);
        ptm_event(0, "protection", "host-restart");
        ptm_event(0, "gap", "boot session changed");
    }
    ptm_event(0, "executor", "attached");
    ptm_sql("commit");
    i64 shown = -1;
    while (access("finish", F_OK)) {
        ptm_sql("begin immediate");
        commands();
        int id = ptm_int("select id from attempts where phase='returned' order by id limit 1");
        if (id) {
            interrupt_once("pre-commit");
            settle(id);
        }
        ptm_sql("update attempts set phase='cancelled',result='取消',reason='operator',end_ns=%lld "
                "where phase='intent' and ((select mode from control)='stopped' or point in (select id "
                "from steps where state='ended')); update steps set state='ended' where state='active' "
                "and id in (select point from attempts where phase='cancelled')",
                ptm_wall());
        ptm_sql("update steps set state='unknown' where state='active' and id in (select point from "
                "attempts where phase='unknown')");
        if (ptm_int("select mode='running' and coalesce(body->>'until_utc_s',0)>0 and "
                    "body->>'until_utc_s'<=%lld from control,plan",
                    ptm_wall() / 1000000000)) {
            ptm_sql("update control set mode='expired'");
            ptm_event(0, "expired", "remaining steps retained");
        }
        int sent = dispatch();
        ptm_sql("commit");
        if (sent)
            interrupt_once("intent");
        if (id) {
            interrupt_once("post-commit");
            ptm_event(id, "durable", "sqlite-full");
        }
        i64 seq = ptm_int("select max(seq) from events");
        if (seq != shown) {
            snapshot();
            shown = seq;
        }
        int idle = !ptm_int("select exists(select 1 from steps where state in ('active','ready'))");
        if (idle && access("done", F_OK))
            ptm_save("done", "1");
        int waiting = !sent && !id && !ptm_int("select count(*) from steps where state='active'") &&
                      ptm_int("select mode!='running' or exists(select 1 from steps where state in "
                              "('pending','unknown','negative','ended')) from control");
        usleep(idle || waiting ? 200000 : sent ? 15000 : 30000);
    }
    close(lock);
}
