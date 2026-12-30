#include "assembly.h"
#include "adapter.h"
#include "metal.h"
#include "pairs.h"
#include "ptm.h"
#include "watch.h"

static void snapshot(void) {
    const char *view = ptm_text(
        "select json_object('name',body->>'name','run_id',run,'state',case mode when 'paused' then "
        "'已暂停' when 'stopped' then '已停线' when 'hold' then '保护中' when 'expired' then "
        "'时段结束' else case "
        "when exists(select 1 from steps where state='active') then '运行中' "
        "when exists(select 1 from steps where state='pending') then '待决' "
        "when exists(select 1 from steps where state='ready' and block='') then '等待中' "
        "when exists(select 1 from steps where state in ('ready','unknown')) then '受阻' "
        "when exists(select 1 from steps where state!='done') then '部分完成' else '已完成' end end,"
        "'total',(select count(*) from steps),'completed',(select count(*) from steps where "
        "state='done'),'pending',(select count(*) from steps where state='pending'),"
        "'current',coalesce((select id from steps where state in ('active','pending') order by state "
        "limit 1),''),"
        "'failures',(select count(*) from attempts where result in "
        "('中断','功能失败')),'restarts',(select count(*) from attempts where previous>0),"
        "'blocked',(select count(*) from steps where block!='' or state='unknown'),"
        "'watch',coalesce((select value from run_facts where key='watch'),''),"
        "'assembly',json((select value from run_facts where key='assembly')),"
        "'roles',(select "
        "json_group_array(json_object('role',role,'failures',failures,'version',version)) from roles "
        "where pending),"
        "'steps',(select json_group_array(json_object('id',id,'unit',unit,'block',block,'state',case "
        "state when 'active' then '执行中' when 'pending' then '待决' when 'done' then '已完成' when "
        "'ended' then '已结束' when 'unknown' then '归属待核' when 'negative' then '功能失败' else "
        "case when block!='' then '受阻' else '等待中' end end,"
        "'version',version,'count',(select count(*) from attempts a where a.point=s.id and "
        "result='中断'),'depends',json(spec->'depends'))) from steps s),"
        "'attempts',(select "
        "json_group_array(json_object('id',a.id,'point',point,'pid',coalesce(pid,0),'started',start_ns/"
        "1e9,'ended',coalesce(end_ns/"
        "1e9,0),'result',coalesce(result,'执行中'),'reason',coalesce(reason,''),'elapsed_ms',coalesce(("
        "reaped_ns-started_mono)/"
        "1e6,0),'previous',previous,'input',s.spec->>'input','pair_attempt',pair_attempt,'arm_ok',arm_"
        "ok,'eligible',eligible)) from attempts a join steps s on point=s.id order by a.id)) from "
        "control,plan");
    ptm_save("status.json", view);
}
// The crash hooks have no effect in the native program domain. Each
// checkpoint is consumed once, outside SQLite, so restart actually recovers.
static void interrupt_once(const char *window) {
#ifndef PTM_FIELD_ONLY
    const char *test_window = getenv("PTM_TEST_WINDOW");
    if (simulated && test_window && SAME(window, test_window)) {
        int fd = open("interrupted", O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0600);
        if (fd >= 0) {
            CHECK(write(fd, window, strlen(window)) == (ssize_t)strlen(window));
            close(fd);
            _exit(79);
        }
    }
#else
    (void)window;
#endif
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
            ptm_pair_end(point);
        else if (current && SAME(cmd, "retry"))
            ptm_sql("update steps set state='ready',next_ns=0 where id=%Q", point);
        else if (current && SAME(cmd, "revise"))
            ptm_pair_end(point);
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
typedef struct {
    int id, generation, verdict;
    i64 runtime;
    ptm_smoke_note smoke;
    char proof[65], checkpoint[64], detail[256];
} observation;

// Reserve a verification generation, then release the SQLite writer before
// opening artifacts or calling any potentially slow parser. Only the holder
// of executor.lock can resume a returned attempt after process loss.
static observation verify_next(void) {
    observation obs = {0};
    int id = ptm_int("select id from attempts where phase='returned' order by id limit 1");
    if (!id)
        return obs;
    ptm_sql("begin immediate;update attempts set verification=verification+1 where id=%d and "
            "phase='returned'",
            id);
    CHECK(sqlite3_changes(db) == 1);
    obs.id = id;
    obs.generation = ptm_int("select verification from attempts where id=%d", id);
    ptm_event(id, "verify-begin", ptm_text("select %d", obs.generation));
    ptm_sql("commit");
    interrupt_once("verify");
    i64 start = ptm_now();
    const char *point = ptm_text("select point from attempts where id=%d", id);
    char path[PATH_MAX], expected[200], dir[PATH_MAX], plan[PATH_MAX];
    snprintf(path, sizeof path, "attempts/%d/checkpoint", id);
    char *mark = ptm_read(path, 63, NULL);
    if (mark && *mark && strspn(mark, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_-") == strlen(mark) && simulated)
        strlcpy(obs.checkpoint, mark, sizeof obs.checkpoint);
    else
        strlcpy(obs.checkpoint, "stage-completion", sizeof obs.checkpoint);
    free(mark);
    if (ptm_int("select (raw=0 or (raw=256 and %d)) and cause='' and stream_ok and pid>0 and birth>0 "
                "and reaped_ns>=started_mono from attempts where id=%d",
                metal_plan, id)) {
        if (metal_plan) {
            char why[4096] = {0};
            obs.verdict = ptm_metal_verify_noted(home, id, simulated, why, sizeof why, &obs.smoke);
            if (!obs.verdict && !ptm_assembly_pair(id)) {
                strlcpy(why, "pair.assembly.evidence", sizeof why);
                obs.verdict = 2;
            }
            strlcpy(obs.detail, why, sizeof obs.detail);
            if (!simulated && obs.verdict && *why) {
                snprintf(path, sizeof path, "attempts/%d/verification-%d.txt",id,obs.generation);
                int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,0600);
                bool saved = fd >= 0 && write(fd, why, strlen(why)) == (ssize_t)strlen(why);
                if (fd >= 0 && close(fd))
                    saved = false;
                if (!saved)
                    ptm_event(id,"gap","private verification note unavailable");
            }
            snprintf(path, sizeof path, "attempts/%d/metal-result.json", id);
            if (!ptm_hash(path, obs.proof))
                obs.verdict = 2;
        } else {
            snprintf(path, sizeof path, "attempts/%d/receipt", id);
            size_t bytes = 0;
            char *proof = ptm_read(path, 4096, &bytes);
            snprintf(expected, sizeof expected, "%s %d %s", ptm_text("select run from control"), id,
                     point);
            CHECK(snprintf(dir, sizeof dir, "%s/attempts/%d", home, id) < PATH_MAX &&
                  snprintf(plan, sizeof plan, "%s/plan.json", home) < PATH_MAX);
            if (!proof || bytes != strlen(proof) || strncmp(proof, expected, strlen(expected)) ||
                !ptm_hash(path, obs.proof))
                obs.verdict = 3;
            else if (SAME(proof + strlen(expected), " FAIL"))
                obs.verdict = 1;
            else if (!SAME(proof + strlen(expected), " OK") ||
                     (ptm_int("select body->>'adapter'='replay' from plan") &&
                      ptm_adapter_verify(plan, point, dir)))
                obs.verdict = 2;
            free(proof);
        }
    }
    obs.runtime = ptm_now() - start;
    return obs;
}
static void settle(const observation *obs) {
    int id = obs->id;
    CHECK(ptm_int("select phase='returned' and verification=%d from attempts where id=%d",
                  obs->generation, id));
    const char *point = ptm_text("select point from attempts where id=%d", id);
    const char *cause = ptm_text("select cause from attempts where id=%d", id);
    int raw = ptm_int("select raw from attempts where id=%d", id);
    char reason[100];
    strlcpy(reason, cause, sizeof reason);
    const char *state = "ready", *result = "中断";
    if (SAME(cause, "emergency")) {
        ptm_sql("update control set mode='hold' where mode!='stopped'");
        ptm_event(id, "protection", "confirmed emergency");
        result = "保护中断";
    } else if (SAME(cause, "protection") || SAME(cause, "paused"))
        result = "保护中断";
    else if (SAME(cause, "operator")) {
        state = "ended";
        result = "受控终止";
    } else if (!*cause && WIFSIGNALED(raw))
        snprintf(reason, sizeof reason, "target.signal.%d", WTERMSIG(raw));
    else if (!*cause && raw && !(metal_plan && obs->verdict == 1))
        snprintf(reason, sizeof reason, "target.exit.%d", WEXITSTATUS(raw));
    else if (!*cause && !ptm_int("select stream_ok from attempts where id=%d", id))
        strlcpy(reason, "stream.gap", sizeof reason);
    else if (!*cause) {
        if (obs->verdict == 1) {
            state = "negative";
            result = "功能失败";
            strlcpy(reason, "assertion", sizeof reason);
        } else if (obs->verdict == 3)
            strlcpy(reason, "receipt.missing-or-stale", sizeof reason);
        else if (obs->verdict || !*obs->proof)
            strlcpy(reason, "proof.invalid", sizeof reason);
        else {
            state = "done";
            result = "已完成";
            strlcpy(reason, "verified", sizeof reason);
        }
    }
    if (metal_plan && *obs->proof && (SAME(state, "done") || SAME(state, "negative")))
        ptm_event(id, "metal-seal", obs->proof);
    if (*obs->detail)
        ptm_event(id, "verification-note", simulated ? obs->detail : "see private stage evidence");
    ptm_sql("update attempts set proof_sha=nullif(%Q,''),verification_ns=%lld where id=%d", obs->proof,
            obs->runtime, id);
    int count = 0;
    if (SAME(state, "ready") && SAME(result, "中断")) {
        const char *component = !strncmp(reason, "target.", 7)  ? "target"
                                : SAME(reason, "stream.gap")    ? "logger"
                                : !strncmp(reason, "proof.", 6) ? "verifier"
                                                                : "host";
        const char *evidence = obs->checkpoint;
        const char *signature = reason;
        bool noted = metal_plan && raw == 256 && !*cause && SAME(reason, "target.exit.1") &&
                     (obs->smoke.kind == PTM_SMOKE_DRAW_MISMATCH ||
                      obs->smoke.kind == PTM_SMOKE_FOCUS_DRIFT);
        if (noted)
            signature = obs->smoke.kind == PTM_SMOKE_DRAW_MISMATCH
                            ? "scene.draw_mismatch" : "scene.window_drift.focus";
        ptm_sql("insert into failure_signatures select "
                "%d,run,s.id,s.unit,coalesce(s.spec->>'side',''),coalesce(s.spec->>'mode',''),coalesce("
                "s.spec->>'stage',s.id),%Q,%Q,%Q,%Q,%Q from steps s,control where s.id=%Q",
                id, evidence, component, reason, signature,
                noted ? "scene-prefix" : "symptom-only", point);
        /* Retain the approved retry ceiling on the process symptom. Count
         * more specific scene observations separately, never as votes for a cause. */
        if (noted) {
            int n = ptm_int("select count(*) from failure_signatures where point=%Q and checkpoint=%Q "
                            "and component=%Q and signature=%Q and attempt>coalesce((select max(id) "
                            "from attempts where point=%Q and result='已完成'),0)",
                            point, evidence, component, signature, point);
            ptm_event(id, "scene-observation",
                      ptm_text("select json_object('symptom',%Q,'scene_signature',%Q,'scene_count',%d,"
                               "'last_frame',%d,'end_focus_lost',%d,'window_rejected',%d,"
                               "'window_reason',%Q,'eligible',0,'retry_basis','process-symptom')",
                               reason, signature, n, obs->smoke.last_frame, obs->smoke.end_focus_lost,
                               obs->smoke.window_rejected, obs->smoke.window_reason));
        }
        count = ptm_int("select count(*) from failure_signatures where point=%Q and checkpoint=%Q and "
                        "component=%Q and symptom=%Q and attempt>coalesce((select max(id) from "
                        "attempts where point=%Q and result='已完成'),0)",
                        point, evidence, component, reason, point);
        if (count >= 3)
            state = "pending";
    }
    ptm_sql("update attempts set reason=%Q,result=%Q,arm_ok=%d,eligible=case when pair_id is null then "
            "%d else 0 end,phase='committed' where id=%d",
            reason, result, SAME(state, "done"), SAME(state, "done"), id);
    if (ptm_int("select state='ended' from steps where id=%Q", point)) {
        ptm_sql("update attempts set arm_ok=0,eligible=0 where id=%d", id);
        ptm_event(id, "commit", reason);
        ptm_pair_finish(id);
        return;
    }
    if (count > 0) {
        int ordinal = ptm_int("select ordinal from attempts where id=%d", id);
        i64 wait = metal_plan && !simulated ? 60000000000LL : 50000000LL << (ordinal < 6 ? ordinal : 6);
        ptm_sql("update steps set state=%Q,version=version+%d,next_ns=%lld where id=%Q", state,
                count >= 3, ptm_now() + wait, point);
        const char *unit = ptm_text("select unit from steps where id=%Q", point);
        if (!SAME(unit, "point")) {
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
        if (SAME(state, "negative"))
            ptm_sql("update steps set state='ended' where unit!='point' and unit=(select unit from "
                    "steps where id=%Q) and id!=%Q",
                    point, point);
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
    ptm_pair_finish(id);
}
static int dispatch(void) {
    if (ptm_int("select mode!='running' from control") ||
        ptm_int("select count(*) from steps where state='active'"))
        return 0;
    const char *point = ptm_text(
        "select id from steps where state='ready' and next_ns<=%lld and block='' order by ord limit 1",
        ptm_now());
    if (*point && !ptm_budget_available(point)) {
        ptm_sql("update control set mode='expired'");
        ptm_event(0, "budget-unavailable", point);
        return 0;
    }
    if (!*point)
        return 0;
    if (metal_plan && ptm_metal_role(point) > 0 && !ptm_int("select count(*) from assembly"))
        return -1;
    ptm_sql("insert into attempts(point,previous,ordinal,phase,start_ns,started_mono,boot) select "
            "%Q,coalesce(max(id),0),count(*)+1,'intent',%lld,%lld,%Q from attempts where point=%Q",
            point, ptm_wall(), ptm_now(), session, point);
    int id = (int)sqlite3_last_insert_rowid(db);
    ptm_sql("update attempts set input_hash=(select hash from control) where id=%d", id);
    ptm_pair_assign(id);
    ptm_sql("update steps set state='active' where id=%Q", point);
    ptm_event(id, "intent",
              ptm_text("select "
                       "json_object('point',point,'previous',previous,'ordinal',ordinal,'pair_attempt',"
                       "pair_attempt,'pair_id',pair_id,'dir','"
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
        observation observation_now = verify_next();
        int id = observation_now.id;
        char why[256] = {0};
        int watch = metal_plan ? ptm_watch_ready(home, simulated, why, sizeof why) : 0;
        ptm_sql("begin immediate");
        commands();
        if (id) {
            interrupt_once("pre-commit");
            settle(&observation_now);
        }
        if (metal_plan) {
            const char *status = watch ? (watch == 2 ? "设备保护" : "看护未就绪") : "看护已就绪";
            if (!ptm_int("select exists(select 1 from run_facts where key='watch' and value=%Q)",
                         status)) {
                ptm_sql("insert or replace into run_facts values('watch',%Q)", status);
                ptm_event(0, "watch", status);
            }
            if (watch == 2)
                ptm_sql("update control set mode='hold' where mode!='stopped'");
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
        if (metal_plan && !simulated && watch &&
            ptm_int("select mode='running' and not exists(select 1 from attempts) and %lld>=(select "
                    "min(mono_ns) from events)+600000000000 from control",
                    ptm_now())) {
            ptm_sql("update control set mode='expired'");
            ptm_event(0, "preflight-limit", "600s");
        }
        ptm_route();
        int sent = watch ? 0 : dispatch();
        ptm_sql("commit");
        if (sent > 0)
            interrupt_once("intent");
        if (id) {
            interrupt_once("post-commit");
            ptm_event(id, "durable", "sqlite-full");
        }
        if (sent < 0) {
            // No target exists. The ledger is unlocked; the independent host,
            // watch and supervisor remain live throughout packaging.
            ptm_assembly_prepare();
            sent = 0;
        }
        i64 seq = ptm_int("select max(seq) from events");
        if (seq != shown) {
            snapshot();
            shown = seq;
        }
        int idle = !ptm_int(
            "select exists(select 1 from steps where state='active' or (state='ready' and block=''))");
        if (idle && access("done", F_OK))
            ptm_save("done", "1");
        int waiting = !sent && !id && !ptm_int("select count(*) from steps where state='active'") &&
                      ptm_int("select mode!='running' or exists(select 1 from steps where state in "
                              "('pending','unknown','negative','ended')) from control");
        usleep(idle || waiting || watch ? 200000 : sent ? 15000 : 30000);
    }
    close(lock);
}
