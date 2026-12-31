// SQL-only executor test. Nothing is spawned, and the sole intent is in memory.
#include "../src/executor.c"

static void setup(void) {
    simulated = 1;
    metal_plan = 1;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    ptm_sql("create table control(run,mode,hash);insert into control values('fixture','running','hash');"
            "create table plan(body);insert into plan values('{}');"
            "create table steps(id,unit,spec,state,version,next_ns,ord,block);"
            "insert into steps values('smoke-pace-A','point','{}','active',0,0,1,''),"
            "('smoke-pace-C','point','{\"depends\":[\"smoke-pace-A\"]}','ready',0,0,2,''),"
            "('C-tests','point','{}','ready',0,0,3,'');"
            "create table events(seq integer primary key,wall_ns,mono_ns,utc_offset,boot,source,"
            "attempt,kind,detail);"
            "create table attempts(id integer primary key,point,previous,ordinal,phase,verification,"
            "start_ns,started_mono,boot,input_hash,pair_id,pair_attempt,cause,raw,proof_sha,"
            "verification_ns,reason,result,arm_ok,eligible,stream_ok);");
    ptm_pairs_init();
}

static void inject(int id, ptm_smoke_kind kind) {
    const bool protected = id == 1;
    const bool lost = kind == PTM_SMOKE_FOCUS_DRIFT;
    observation obs = {.id = id, .generation = 1, .verdict = 2,
                       .checkpoint = "stage-completion",
                       .smoke = {.kind = kind, .window_rejected = true, .end_focus_lost = lost,
                                 .last_frame = 17 + id, .window_reason = "window.focus-or-geometry"}};
    ptm_sql("begin immediate;update steps set state='active' where id='smoke-pace-A';"
            "insert into attempts(id,point,previous,ordinal,phase,verification,raw,cause,stream_ok) "
            "values(%d,'smoke-pace-A',%d,%d,'returned',1,%d,%Q,1)",
            id, id - 1, id, protected ? 9 : 256, protected ? "protection" : "");
    settle(&obs);
    ptm_route();
    ptm_sql("commit");
    CHECK(ptm_int("select count(*) from attempts where phase='committed' and arm_ok=0 and eligible=0")
          == id);
    CHECK(ptm_int("select result='保护中断' and raw=9 from attempts where id=1"));
    CHECK(ptm_int("select count(*) from failure_signatures") == id - 1);
    CHECK(ptm_int("select count(*) from events where kind='scene-observation'") == id - 1);
    if (protected)
        return;
    const char *label = lost ? "scene.window_drift.focus" : "scene.draw_mismatch";
    CHECK(ptm_int("select raw=256 and reason='target.exit.1' from attempts where id=%d", id));
    CHECK(ptm_int("select symptom='target.exit.1' and signature=%Q and confidence='scene-prefix' "
                  "from failure_signatures where attempt=%d", label, id));
    CHECK(ptm_int("select count(*) from events where attempt=%d and kind=%Q and "
                  "detail->>'signature'='target.exit.1' and detail->>'count'=%d", id,
                  id == 2 ? "unconfirmed" : id == 3 ? "reproduced" : "pending", id - 1) == 1);
    CHECK(ptm_int("select count(*) from events where attempt=%d and kind='scene-observation' and "
                  "detail->>'symptom'='target.exit.1' and detail->>'scene_signature'=%Q and "
                  "detail->>'scene_count'=%d and detail->>'last_frame'=%d and "
                  "detail->>'end_focus_lost'=%d and detail->>'window_rejected'=1 and "
                  "detail->>'window_reason'='window.focus-or-geometry' and detail->>'eligible'=0 and "
                  "detail->>'retry_basis'='process-symptom'", id, label, id == 4 ? 2 : 1, 17 + id,
                  lost) == 1);
    puts(ptm_text("select detail from events where attempt=%d and kind='scene-observation'", id));
}

int main(int argc, char **argv) {
    CHECK(argc == 2 && !mkdir(argv[1], 0700) && !chdir(argv[1]));
    setup();
    inject(1, PTM_SMOKE_UNCLASSIFIED);
    inject(2, PTM_SMOKE_DRAW_MISMATCH);
    inject(3, PTM_SMOKE_FOCUS_DRIFT);
    inject(4, PTM_SMOKE_DRAW_MISMATCH);
    CHECK(ptm_int("select count(*) from events where kind='pending'") == 1);
    CHECK(ptm_int("select state='pending' and version=1 from steps where id='smoke-pace-A'"));
    CHECK(ptm_int("select state='ready' and block!='' from steps where id='smoke-pace-C'"));
    CHECK(ptm_int("select count(*)=0 from events where kind in ('metal-seal','pair-commit')"));
    CHECK(dispatch() == 1);
    CHECK(ptm_int("select point='C-tests' and phase='intent' from attempts where id=5"));
    ptm_sql("update steps set state='done' where id='C-tests';update steps set next_ns=0");
    ptm_route();
    CHECK(!dispatch());
    CHECK(ptm_int("select count(*) from attempts where point='smoke-pace-A'") == 4);
    CHECK(sqlite3_close(db) == SQLITE_OK);
    puts("scene ledger synthetic protection=1 process_exit_1=3 draw=2 focus=1 pending=1 "
         "scores=0 independent_intents=1 target_launches=0");
    return 0;
}
