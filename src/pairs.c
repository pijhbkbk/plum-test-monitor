#include "pairs.h"
#include "ptm.h"

void ptm_pairs_init(void) {
    ptm_sql("create table pair_groups(run text,mode text,pair_id text,pair_attempt integer,"
            "first_point text,second_point text,first_id integer unique,second_id integer unique,"
            "plan_hash text,build text,state text,reason text,created_seq integer,closed_seq integer,"
            "primary key(run,mode,pair_id,pair_attempt));"
            "create unique index once_per_pair on pair_groups(run,mode,pair_id) where state='accepted';"
            "create unique index one_open on pair_groups(run,mode,pair_id) where state='open';"
            "create table live_gate(run text,plan_hash text,until_s integer,supervisor integer,birth "
            "integer,boot text);"
            "create table roles(role text primary key,failures integer,next_ns integer,pending "
            "integer,version integer);"
            "create table failure_signatures(attempt integer primary key,run text,point text,unit "
            "text,side text,mode text,stage text,checkpoint text,component text,symptom text,signature "
            "text,confidence text);"
            "create index attempt_phase on attempts(phase);create index attempt_event on "
            "events(attempt,kind);"
            "create index pair_lookup on attempts(pair_id,pair_attempt);"
            "create table run_facts(key text primary key,value text);");
}
static void pair_event(int id, const char *kind) {
    ptm_event(id, kind,
              ptm_text("select "
                       "json_object('run',run,'mode',mode,'pair_id',pair_id,'pair_attempt',pair_"
                       "attempt,'first',first_id,'second',second_id,'state',state,'why',reason) from "
                       "pair_groups where first_id=%d or second_id=%d",
                       id, id));
}
void ptm_pair_assign(int id) {
    // ord determines the side. Local retry ordinals never determine a generation.
    ptm_sql("update attempts set pair_id=(select nullif(unit,'point') from steps where id=point) where "
            "id=%d",
            id);
    if (!ptm_int("select pair_id is not null from attempts where id=%d", id))
        return;
    if (ptm_int("select s.ord=(select min(ord) from steps where unit=s.unit) from attempts a join "
                "steps s on s.id=a.point where a.id=%d",
                id)) {
        ptm_sql("insert into pair_groups select run,coalesce(s.spec->>'mode','generic'),s.unit,"
                "coalesce((select max(pair_attempt) from pair_groups g where g.pair_id=s.unit),0)+1,"
                "s.id,t.id,a.id,null,hash,build,'open','',null,null from control,attempts a join steps "
                "s on s.id=a.point join steps t on t.unit=s.unit and t.ord=s.ord+1 "
                "where a.id=%d and not exists(select 1 from pair_groups g where g.pair_id=s.unit and "
                "state in ('open','accepted'))",
                id);
        CHECK(sqlite3_changes(db) == 1);
        pair_event(id, "pair-open");
        ptm_sql("update pair_groups set created_seq=(select max(seq) from events) where first_id=%d",
                id);
    } else {
        ptm_sql("update pair_groups set second_id=%d where state='open' and second_id is null and "
                "second_point=(select point from attempts where id=%d) and exists(select 1 from "
                "attempts a where a.id=first_id and a.arm_ok=1 and a.phase='committed' and "
                "a.pair_attempt=pair_groups.pair_attempt)",
                id, id);
        CHECK(sqlite3_changes(db) == 1);
        pair_event(id, "pair-bind");
    }
    ptm_sql("update attempts set pair_attempt=(select pair_attempt from pair_groups where first_id=%d "
            "or second_id=%d) where id=%d",
            id, id, id);
}
// Closing an interrupted generation is final. A later retry can only open
// a new one. No score, speed or percentile is consulted here.
static void close_group(int id, const char *state, const char *why) {
    ptm_sql("update pair_groups set state=%Q,reason=%Q where (first_id=%d or second_id=%d) and "
            "state='open'",
            state, why, id, id);
    if (!sqlite3_changes(db))
        return;
    int ok = SAME(state, "accepted");
    pair_event(id, ok ? "pair-commit" : "pair-retire");
    ptm_sql("update pair_groups set closed_seq=(select max(seq) from events) where first_id=%d or "
            "second_id=%d;"
            "update attempts set eligible=%d where id in (select first_id from pair_groups where "
            "first_id=%d or second_id=%d union select second_id from pair_groups where first_id=%d or "
            "second_id=%d)",
            id, id, ok, id, id, id, id);
}
void ptm_pair_finish(int id) {
    if (!ptm_int("select pair_id is not null from attempts where id=%d", id))
        return;
    if (!ptm_int("select arm_ok from attempts where id=%d", id)) {
        close_group(id, "retired", ptm_text("select reason from attempts where id=%d", id));
        return;
    }
    if (!ptm_int("select count(*) from pair_groups where second_id=%d and state='open'", id))
        return;
    // Check the exact two process instances, original ordering and frozen plan
    // again at the single commit boundary. A previous handoff is not enough.
    const char *identity = "a.image_sha=s.sha";
    if (metal_plan)
        identity =
            "exists(select 1 from runtime_bindings b,assembly pack where b.attempt=a.id "
            "and b.role=s.spec->>'side' and b.source_sha=s.sha and a.image_sha=b.launch_sha "
            "and b.launch_sha=json_extract(pack.manifest,'$.'||b.role||'.launch_image_sha256') "
            "and b.source_sha=json_extract(pack.manifest,'$.'||b.role||'.source_image_sha256') "
            "and b.assembly_sha=pack.sha and pack.run=g.run and pack.plan_hash=c.hash "
            "and b.pck=pack.pck and b.export_attempt=pack.export_attempt "
            "and exists(select 1 from events e where e.attempt=a.id and e.kind='launch' "
            "and e.detail->>'assembly_sha256'=pack.sha and e.detail->>'confirmed'=1 "
            "and e.detail->>'sha'=a.image_sha and e.detail->>'argv_sha256'=b.argv_sha) "
            "and (select count(distinct role) from runtime_bindings "
            "where attempt in (g.first_id,g.second_id))=2)";
    int valid = ptm_int(
        "select count(*)=2 from pair_groups g join attempts a on a.id in(g.first_id,g.second_id) join "
        "steps s on s.id=a.point join control c on c.run=g.run and c.build=g.build and "
        "c.hash=g.plan_hash "
        "where g.second_id=%d and g.first_id<g.second_id and g.state='open' and "
        "a.pair_attempt=g.pair_attempt and a.pair_id=g.pair_id and "
        "a.point=case when a.id=g.first_id then g.first_point else g.second_point end and "
        "s.unit=g.pair_id and coalesce(s.spec->>'mode','generic')=g.mode and "
        "a.phase='committed' and a.arm_ok=1 and a.pid>0 and a.birth>0 and a.reaped_ns>=a.started_mono "
        "and a.raw=0 and a.boot=c.boot and a.stream_ok=1 and (%s) and a.input_hash=c.hash "
        "and exists(select 1 from events e where e.attempt=a.id and e.kind='handoff') and "
        "exists(select 1 from events e where e.attempt=a.id and e.kind='waitpid')",
        id, identity);
    if (!valid) {
        close_group(id, "retired", "identity-incomplete");
        ptm_sql(
            "update steps set state='unknown' where unit=(select pair_id from attempts where id=%d)",
            id);
        ptm_event(id, "gap", "pair identity incomplete");
        return;
    }
    close_group(id, "accepted", "verified");
}
void ptm_pair_end(const char *point) {
    int id = ptm_int(
        "select first_id from pair_groups where state='open' and (first_point=%Q or second_point=%Q)",
        point, point);
    if (id)
        close_group(id, "ended", "operator");
    ptm_sql("update steps set state='ended',block='' where id=%Q or (unit!='point' and unit=(select "
            "unit from steps where id=%Q))",
            point, point);
    ptm_event(0, "unit-end",
              ptm_text("select json_object('point',id,'unit',unit) from steps where id=%Q", point));
}
void ptm_route(void) {
    // Hard dependencies are different from serial order. A terminally missing
    // pair may be skipped only by a plan that explicitly permits that outcome.
    ptm_sql(
        "with route as materialized (select s.id, case "
        "when s.state!='ready' then '' "
        "when exists(select 1 from steps p where p.state='unknown' and "
        "p.spec->>'resource'=s.spec->>'resource') then '互斥资源归属待核' "
        "when s.unit!='point' and exists(select 1 from steps p where p.unit=s.unit and p.state in "
        "('ended','pending','unknown','negative')) then '本对未闭合或待决' "
        "when s.unit!='point' and exists(select 1 from steps p where p.ord<s.ord and p.unit!='point' "
        "and p.unit!=s.unit and p.state!='done' and not(p.state in ('ended','negative') and (select "
        "body->>'allow_missing_pairs' is 1 from plan))) then '等待前一对裁决或完成' "
        "when json_type(s.spec,'$.after_attempts') is not null and (select count(*) from attempts a "
        "where a.point=json_extract(s.spec,'$.after_attempts.point') and "
        "a.phase='committed')<json_extract(s.spec,'$.after_attempts.minimum') then "
        "'尚未达到指定尝试次数' "
        "else coalesce((select '依赖 '||p.id||' · '||case p.state when 'negative' then '功能失败' when "
        "'ended' then '已结束' when 'unknown' then '归属待核' when 'pending' then '待决' else '未完成' "
        "end from json_each(s.spec,'$.depends') d join steps p on p.id=d.value where p.state!='done' "
        "order by p.ord limit 1),'') end reason from steps s) "
        "update steps set block=r.reason from route r where r.id=steps.id and steps.block!=r.reason");
    if (sqlite3_changes(db)) {
        ptm_event(0, "routing",
                  ptm_text("select json_group_object(id,block) from steps where block!=''"));
    }
}
// Reconstruct eligibility from immutable events. All scopes use the same
// prefix; a partner outside a one-attempt export is never a scoreable pair.
void ptm_pair_project(long long cutoff_ns) {
    if (!ptm_int("select count(*) from sqlite_master where type='table' and name='pair_groups'")) {
        ptm_sql("alter table chosen add column pair_attempt integer;alter table chosen add column "
                "pair_id text;"
                "alter table chosen add column arm_ok integer; update chosen set eligible=null where "
                "point in(select id from steps where unit!='point');"
                "create temp table projected_pairs as select null pair_id,null "
                "pair_attempt,'legacy-unknown' state where 0");
        return;
    }
    ptm_sql(
        "update chosen set arm_ok=0,verification=0,verification_ns=null,proof_sha=null where "
        "phase!='committed';"
        "update chosen set exit_signal=null,exit_code=null where raw is null;"
        "update chosen set stream_ok=null where phase not in ('returned','committed');"
        "update chosen set image_sha=null where phase in ('intent','claimed');"
        "update chosen set signal_origin=null where not exists(select 1 from prefix where "
        "attempt=chosen.id and kind='signal.9');"
        "update chosen set eligible=case when pair_id is null then arm_ok else 0 end;"
        "create temp table projected_pairs as select g.run,g.mode,g.pair_id,g.pair_attempt,g.first_id,"
        "case when exists(select 1 from prefix where attempt=g.second_id and kind='intent') then "
        "g.second_id end second_id,"
        "case when g.closed_seq in(select seq from events where wall_ns<=%lld) then g.state else "
        "'open' end state,"
        "case when g.closed_seq in(select seq from events where wall_ns<=%lld) then g.reason else '' "
        "end reason,"
        "g.created_seq,case when g.closed_seq in(select seq from events where wall_ns<=%lld) then "
        "g.closed_seq end closed_seq "
        "from pair_groups g where g.created_seq in(select seq from events where wall_ns<=%lld) and "
        "exists(select 1 from chosen c where c.id in(g.first_id,g.second_id))",
        cutoff_ns, cutoff_ns, cutoff_ns, cutoff_ns);
    ptm_sql("update chosen set eligible=1 where exists(select 1 from projected_pairs g join chosen a "
            "on a.id=g.first_id join chosen b on b.id=g.second_id "
            "where g.state='accepted' and chosen.id in(a.id,b.id) and a.pair_attempt=g.pair_attempt "
            "and b.pair_attempt=g.pair_attempt and a.pair_id=g.pair_id and b.pair_id=g.pair_id and "
            "a.arm_ok=1 and b.arm_ok=1 "
            "and exists(select 1 from events e where e.seq=g.closed_seq and e.kind='pair-commit' and "
            "e.wall_ns<=%lld and json_extract(e.detail,'$.first')=a.id and "
            "json_extract(e.detail,'$.second')=b.id))",
            cutoff_ns);
}
