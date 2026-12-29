// The fixture has no window ledger. A label can coexist with rejection, and
// cannot promote an interrupted smoke to a successful or completed negative.
static void smoke_envelope(context *c, const char *dir, const char *body, const char *reason, int n,
                           bool lost_focus) {
    char config_text[2048], end[2048], meta[32768], stdout_text[4096], index[PATH_MAX];
    snprintf(config_text, sizeof config_text,
             "{\"pid\":7,\"version\":{\"major\":4,\"minor\":8,\"hash\":\"%s\"},"
             "\"architecture\":\"arm64\",\"display\":\"macOS\",\"editor\":false,\"release\":true,"
             "\"driver\":\"metal\",\"method\":\"mobile\",\"rd\":true,\"vendor\":\"Apple\","
             "\"gpu\":\"Apple M1\",\"audio\":\"Dummy\",\"thread_model\":1,\"on_render_thread\":true,"
             "\"is_main_thread\":true,\"main_engine_thread_id\":23,\"caller_engine_thread_id\":23,"
             "\"vsync\":1,\"max_fps\":60,\"focused\":true,\"drawable\":true,\"window_mode\":0,"
             "\"screen\":0,\"screen_scale\":2,\"max_screen_scale\":2,\"hz\":60,"
             "\"points_derived\":[640,400],\"window_px\":[1280,800],\"texture_px\":[1280,800],"
             "\"viewport_px\":[1280,800],\"rd_px\":[1280,800],\"content_scale_mode\":0,"
             "\"content_scale_factor\":1,\"scaling_3d_scale\":1}", PTM_METAL_A);
    EXPECT("end config", load(c->sql, lost_focus ? "select json_set(?1,'$.focused',json('false'))"
                                                : "select json(?1)", config_text, end, sizeof end));
    c->pid = 7;
    EXPECT("smoke stage", SAME(kind(c->n), "smoke"));
    c->id = 1;
    strlcpy(c->dir, dir, sizeof c->dir);
    strlcpy(c->root, dir, sizeof c->root);
    strlcpy(c->point, "smoke-pace-A", sizeof c->point);
    EXPECT("index path", join(index, dir, "index.csv"));
    char *query = sqlite3_mprintf(
        "select json_set(?1,'$.start_config',json(%Q),'$.end_config',json(%Q),"
        "'$.score_source','PTM-ISOLATED-1','$.clock_present',json('true'),'$.status','invalid',"
        "'$.reason',%Q,'$.last_frame',%d,'$.capacity',65536)", config_text, end, reason, n - 1);
    EXPECT("fixture envelope", query && load(c->sql, query, body, meta, sizeof meta));
    sqlite3_free(query);
    const char *const variants[] = {
        "coherent", "wrong pid", "wrong count", "unstored chunk", "missing draw receipt",
        "missing wait", "controlled exit", "success", "wrong fixture domain", "drift plus geometry",
        "missing Apple header", "out of order", "missing saved flag", "contradictory draw time",
        "unconfirmed launch", "wrong generation", "wrong parent", "duplicate receipt", "late index",
        "truncated stream", "missing tail", "extra draw", "missing saved output", "device mismatch",
        "bool pid", "fractional count", "missing ledger bytes", "mixed domain", "missing newline",
        "empty reason", "wrong index offset", "malformed marker", "stale frame file",
        "missing launch", "extra signal", "missing mapped role", "stale end", "wrong wait origin",
        "foreign device before valid device", "foreign device after valid device",
        "last chunk after bytes receipt", "stream wall before birth",
        "boolean content mode", "floating content mode", "boolean content factor",
        "boolean 3D scale", "legal post-reap tail", "first chunk before launch",
        "integral floating factors", "duplicate device"
    };
    bool classified[COUNT(variants)] = {false};
    for (size_t i = 0; i < COUNT(variants); ++i) {
        char altered[32768];
        const char *fixture = meta;
        const char *mutate = NULL;
        switch (i) {
        case 7: mutate = "select json_set(?1,'$.status','complete','$.reason','')"; break;
        case 8: mutate = "select json_remove(?1,'$.score_source')"; break;
        case 9: mutate = "select json_set(?1,'$.end_config.window_px[0]',1279)"; break;
        case 12: mutate = "select json_set(?1,'$.events_saved',json('false'))"; break;
        case 24: mutate = "select json_set(?1,'$.start_config.pid',json('true'))"; break;
        case 25: mutate = "select json_set(?1,'$.last_frame',2.5)"; break;
        case 27: mutate = "select json_set(?1,'$.source','godot_metal_ac_v1')"; break;
        case 29: mutate = "select json_set(?1,'$.reason','')"; break;
        }
        if (mutate) {
            EXPECT("change one field", load(c->sql, mutate, meta, altered, sizeof altered));
            fixture = altered;
        }
        // Change both configs and stdout together. Otherwise an unrelated
        // mismatch would hide SQLite's conversion of JSON true/false to 1/0.
        char changed_start[2048];
        const char *shown = config_text;
        if ((i >= 42 && i <= 45) || i == 48) {
            const char *keys[] = {"content_scale_mode", "content_scale_mode",
                                  "content_scale_factor", "scaling_3d_scale"};
            const char *values[] = {"false", "0.0", "true", "true"};
            const char *key = i == 48 ? "content_scale_factor" : keys[i - 42];
            const char *value = i == 48 ? "1.0" : values[i - 42];
            char *sql = sqlite3_mprintf("select json_set(?1,'$.start_config.%s',json(%Q),"
                                        "'$.end_config.%s',json(%Q))", key, value, key, value);
            EXPECT("change consistent configuration",
                   sql && load(c->sql, sql, meta, altered, sizeof altered) &&
                   field(c->sql, altered, "$.start_config", changed_start, sizeof changed_start));
            sqlite3_free(sql);
            fixture = altered;
            shown = changed_start;
        }
        const char *banner = "PTM isolated Metal / Mobile / Apple M1\n";
        if (i == 10)
            banner = "";
        if (i == 23)
            banner = "Metal / Mobile / Apple M1\n";
        if (i == 38)
            banner = "Metal 4.0 - Forward Mobile - Using Device #0: Apple - Apple M1\n"
                     "PTM isolated Metal / Mobile / Apple M1\n";
        if (i == 39)
            banner = "PTM isolated Metal / Mobile / Apple M1\n"
                     "Metal 4.0 - Forward Mobile - Using Device #0: Apple - Apple M1\n";
        if (i == 49)
            banner = "PTM isolated Metal / Mobile / Apple M1\n"
                     "PTM isolated Metal / Mobile / Apple M1\n";
        snprintf(stdout_text, sizeof stdout_text,
                 "%s%sPLUM_RTS_CONFIG %s\nPLUM_FIRST_DRAW pid=%d%s\n%s"
                 "PLUM_RTS_END %s %s saved=%s events=%d%s",
                 banner, i == 11 ? "PLUM_FIRST_DRAW pid=7\n" : "", shown, 7 + (i == 1),
                 i == 31 ? "\runexpected" : "", i == 21 ? "PLUM_FIRST_DRAW pid=7\n" : "",
                 i == 7 ? "complete" : "invalid", i == 7 ? "" : reason, i == 22 ? "false" : "true",
                 n + (i == 2), i == 28 ? "" : "\n");
        FILE *idx = fopen(index, "w");
        EXPECT("fixture stdout offsets", idx);
        fputs("seq,wall_ns,mono_ns,stream,offset,length,stored\n", idx);
        i64 mono = i == 18 ? 4000000000LL : 1000000;
        size_t size = strlen(stdout_text);
        if (i == 40 || i == 46) {
            size_t pos = (size_t)(strstr(stdout_text, "PLUM_RTS_END") - stdout_text);
            fprintf(idx, "1,10000,%lld,0,0,%zu,1\n2,10001,%lld,0,%zu,%zu,1\n",
                    mono, pos, 3000000020LL + (i == 40), pos, size - pos);
        } else if (i == 47) {
            fprintf(idx, "1,10000,9999,0,0,1,1\n2,10001,%lld,0,1,%zu,1\n", mono, size - 1);
        } else {
            fprintf(idx, "1,%d,%lld,0,%d,%zu,%d\n", i == 41 ? 999 : 10000, mono,
                    i == 30, size - (i == 19), i != 3);
        }
        EXPECT("fixture close", !fclose(idx));
        char *sql = sqlite3_mprintf(
            "delete from events;delete from attempts;"
            "insert into attempts values(1,7,1,256,1,null,'',null,1,11,'test',3000000000);"
            "insert into events values(1,1,'launch','{\"confirmed\":1,\"pid\":7,\"birth_us\":1,"
            "\"parent\":11}',11,'test',10000),"
            "(2,1,'first-draw-read','%lld',11,'test',1000001),"
            "(3,1,'waitpid','{\"raw\":256,\"source\":\"\"}',11,'test',3000000010),"
            "(4,1,'bytes','{\"out\":%d,\"err\":0}',11,'test',3000000020),"
            "(5,1,'tail','complete',11,'test',3000000030);", mono, (int)strlen(stdout_text));
        EXPECT("ledger fixture", sql && sqlite3_exec(c->sql, sql, NULL, NULL, NULL) == SQLITE_OK);
        sqlite3_free(sql);
        const char *receipt = NULL;
        switch (i) {
        case 4: receipt = "delete from events where seq=2"; break;
        case 5: receipt = "delete from events where seq=3"; break;
        case 6: receipt = "update attempts set cause='protection'"; break;
        case 13: receipt = "update events set detail='999999' where seq=2"; break;
        case 14: receipt = "update events set detail=json_set(detail,'$.confirmed',0) where seq=1"; break;
        case 15: receipt = "update events set detail=json_set(detail,'$.birth_us',2) where seq=1"; break;
        case 16: receipt = "update events set source=12 where seq=2"; break;
        case 17: receipt = "insert into events select * from events where seq=2"; break;
        case 20: receipt = "delete from events where seq=5"; break;
        case 26: receipt = "delete from events where seq=4"; break;
        case 33: receipt = "delete from events where seq=1"; break;
        case 34: receipt = "insert into events values(6,1,'signal.9','protection',11,'test',1500000)"; break;
        case 36: receipt = "update events set boot='different' where seq=5"; break;
        case 37: receipt = "update events set detail=json_set(detail,'$.source','operator') where seq=3"; break;
        }
        EXPECT("apply isolated fault",
               !receipt || sqlite3_exec(c->sql, receipt, NULL, NULL, NULL) == SQLITE_OK);
        c->end = i == 32 ? 100000 : INT64_MAX;
        c->raw = i == 7 ? 0 : 256;
        strlcpy(c->point, i == 35 ? "unknown" : "smoke-pace-A", sizeof c->point);
        *c->note = (ptm_smoke_note){0};
        EXPECT("no score or terminal negative", scene(c, stdout_text, fixture, dir) == 2);
        bool coherent = i == 0 || i == 46 || i == 48;
        ptm_smoke_kind expected = !coherent ? PTM_SMOKE_UNCLASSIFIED :
            SAME(reason, "draw_mismatch") ? PTM_SMOKE_DRAW_MISMATCH : PTM_SMOKE_FOCUS_DRIFT;
        if (c->note->kind != expected)
            fprintf(stderr, "unexpected scene note in %s, status %s, sql %s\n",
                    variants[i], c->why, sqlite3_errmsg(c->sql));
        classified[i] = c->note->kind == expected;
        if (coherent)
            EXPECT("rejected window remains separate", c->note->window_rejected &&
                   SAME(c->note->window_reason, "window.owner") && SAME(c->why, "window.owner"));
    }
    for (size_t i = 0; i < COUNT(variants); ++i)
        EXPECT(variants[i], classified[i]);
    c->end = INT64_MAX;
    printf("smoke envelopes %s focus_loss=%d variants=%zu\n", reason, lost_focus, COUNT(variants));
}

/* Included by metal_test.c. Synthetic prefixes only, never real scores. */
static void smoke_diagnostics(const char *root) {
    char dir[PATH_MAX], path[PATH_MAX], why[128];
    EXPECT("new smoke prefix directory", join(dir, root, "smoke-diagnostics") && !mkdir(dir,0700));
    EXPECT("csv", join(path, dir, "events.csv"));
    ptm_smoke_note note;
    context c = {.fixture=1, .birth=1, .end=INT64_MAX, .started=1000, .raw=256, .n=5,
                 .note=&note, .why=why, .cap=sizeof why};
    EXPECT("temporary SQL", sqlite3_open(":memory:", &c.sql)==SQLITE_OK);
    EXPECT("empty stderr", store_file(dir, "stderr.log", ""));
    EXPECT("fixture ledger schema",
           sqlite3_exec(c.sql, "create table attempts(id,pid,birth,raw,exit_code,exit_signal,cause,"
                         "signal_origin,stream_ok,parent,boot,reaped_ns);"
                         "create table events(seq,attempt,kind,detail,source,boot,mono_ns);",
                         NULL, NULL, NULL) == SQLITE_OK);
    for (int test=0; test<21; ++test) {
        bool drift = test==1 || test==3 || test==12 || test==14;
        bool focus_loss = drift ? test!=3 : test==2;
        int count = test == 19 ? 13 : test == 20 ? 3 : drift ? 6 : 65;
        const char *reason = drift ? "window_drift" : "draw_mismatch";
        FILE *frames = fopen(path, "w");
        EXPECT("create CSV", frames);
        fprintf(frames,"%s\n",PTM_EVENT_HEADER);
        for (int n=0; n<count+(test==6)-(test==7); n++) {
            int primitives = ((!drift && test!=4 && n==count-1) || (test==5 && n==63) ||
                              (test==12 && n==5)) ? 98 : 20578;
            fprintf(frames,"%d,%d,%d,1,4096,4096,4,%d,%" PRId64 ",%d,%d,%d,%d,%d\n",
                    n,200000+n*16650,n,(test==8 && n==62)?0:8192,
                    ptm_score_logic(n)+(test==9 && n==1),n==64?4:8,n==64?49:53,
                    primitives,n+1,n+1+(test==10 && n==64));
        }
        EXPECT("write CSV",!fclose(frames));
        char *run=NULL;
        size_t len=0;
        FILE *json=open_memstream(&run,&len);
        EXPECT("meta",json);
        fprintf(json,"{\"schema\":\"PlumRTS-1\",\"kind\":\"smoke\",\"mode\":\"%s\","
                     "\"seed\":20261226,\"period\":240,\"first_frame\":0,\"boundary_frame\":-1,"
                     "\"capacity\":65536,\"service\":{},\"events_saved\":%s,\"start_config\":{\"pid\":7,\"focused\":true},"
                     "\"end_config\":{\"pid\":%d,\"focused\":%s},\"cycle_logic\":[",
                test==11?"free":"pace",test==13?"false":"true",test==14?8:7,
                focus_loss?"false":"true");
        for (int i=0;i<240;i++)
            fprintf(json,"%s%" PRId64,i?",":"",ptm_score_logic(i)+(test==15 && i==239));
        fputs("]}",json);
        EXPECT("write meta",!fclose(json));
        char name[16];
        EXPECT("meta readable", valid_json(c.sql,run) &&
               field(c.sql,run,"$.kind",name,sizeof name) && SAME(name,"smoke"));
        c.raw = test == 16 ? 0 : 256;
        c.n = test == 17 ? 10 : 5;
        c.reaped = test == 18 ? 20000 : 3000000000LL;
        note = (ptm_smoke_note){0};
        note_smoke(&c, run, dir, reason, count, !focus_loss, true, "window.owner");
        ptm_smoke_kind expected = test == 1 ? PTM_SMOKE_FOCUS_DRIFT :
            (test == 0 || test == 2 || test == 19 || test == 20) ? PTM_SMOKE_DRAW_MISMATCH
                                                                 : PTM_SMOKE_UNCLASSIFIED;
        EXPECT("smoke classification", note.kind == expected);
        if (test < 3 || test == 19 || test == 20)
            EXPECT("independent window status",note.window_rejected && note.last_frame==count-1 &&
                   note.end_focus_lost==focus_loss);
        if (test == 0) {
            FILE *reopen=fopen(path,"r");
            EXPECT("never promote to negative",reopen && !frame_prefix(reopen,count,-1,"pace",reason));
            fclose(reopen);
        }
        if (test < 3 || test == 19 || test == 20)
            smoke_envelope(&c, dir, run, reason, count, focus_loss);
        free(run);
    }
    EXPECT("close temporary SQL", sqlite3_close(c.sql) == SQLITE_OK);
}
