#include "assembly.h"
#include "watch.h"
#include "pairs.h"
#include "ptm.h"
#include "score.h"
#include <CommonCrypto/CommonDigest.h>
#include <math.h>
#include <sys/sysctl.h>
#include <zlib.h>

// ZIP32, stored entries. One export CLI per snapshot. All names below are
// constants or decimal IDs. No directory traversal of the child's workspace.
typedef struct {
    char *data;
    size_t n;
    FILE *fp;
} buffer;
static void begin(buffer *b) {
    *b = (buffer){0};
    b->fp = open_memstream(&b->data, &b->n);
    CHECK(b->fp);
}
static void finish(buffer *b) {
    CHECK(!ferror(b->fp) && !fclose(b->fp));
    b->fp = NULL;
}
static FILE *out;
static buffer central, sums, gaps, report;
static int files, missing, private_data;
static i64 from_ns, until_ns;
static void u16(FILE *f, unsigned v) {
    fputc(v & 255, f);
    fputc((v >> 8) & 255, f);
}
static void u32(FILE *f, unsigned v) {
    u16(f, v);
    u16(f, v >> 16);
}
static void entry(const char *name, const char *data, size_t n) {
    CHECK(ftello(out) >= 0 && ftello(out) < UINT32_MAX - (i64)n - 512 && n < UINT32_MAX &&
          files < 65534);
    unsigned start = (unsigned)ftello(out), crc = (unsigned)crc32(0, (const Bytef *)data, (uInt)n);
    for (int i = 0; i < 2; i++) {
        FILE *f = i ? central.fp : out;
        u32(f, i ? 0x02014b50 : 0x04034b50);
        if (i)
            u16(f, 20);
        u16(f, 20);
        u16(f, 0x800);
        u16(f, 0);
        u16(f, 0);
        u16(f, 33);
        u32(f, crc);
        u32(f, (unsigned)n);
        u32(f, (unsigned)n);
        u16(f, (unsigned)strlen(name));
        u16(f, 0);
        if (i) {
            u16(f, 0);
            u16(f, 0);
            u16(f, 0);
            u32(f, 0);
            u32(f, start);
        }
        fputs(name, f);
    }
    if (n)
        CHECK(fwrite(data, 1, n, out) == n);
    if (sums.fp) {
        unsigned char digest[32];
        CC_SHA256(data, (CC_LONG)n, digest);
        for (int i = 0; i < 32; i++)
            fprintf(sums.fp, "%02x", digest[i]);
        fprintf(sums.fp, "  %s\n", name);
    }
    files++;
}
static void add(const char *name, buffer *b) {
    finish(b);
    entry(name, b->data, b->n);
    free(b->data);
}
static void seal(void) {
    finish(&sums);
    entry("SHA256SUMS", sums.data, sums.n);
    free(sums.data);
    finish(&central);
    size_t off = (size_t)ftello(out);
    CHECK(off + central.n < UINT32_MAX && fwrite(central.data, 1, central.n, out) == central.n);
    u32(out, 0x06054b50);
    u16(out, 0);
    u16(out, 0);
    u16(out, files);
    u16(out, files);
    u32(out, (unsigned)central.n);
    u32(out, (unsigned)off);
    u16(out, 0);
    free(central.data);
}
static void gap(int id, int stream, i64 off, i64 bytes, const char *why) {
    fprintf(gaps.fp, "%d,%d,%lld,%lld,%s\n", id, stream, off, bytes, why);
    missing++;
}
static void rows(buffer *b, const char *query, int json) {
    sqlite3_stmt *stmt = NULL;
    CHECK(sqlite3_prepare_v2(db, query, -1, &stmt, NULL) == SQLITE_OK);
    int n = sqlite3_column_count(stmt);
    if (!json)
        for (int j = 0; j < n; j++)
            fprintf(b->fp, "%s%s", sqlite3_column_name(stmt, j), j + 1 == n ? "\n" : ",");
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        for (int j = 0; j < n; j++) {
            const char *s = (const char *)sqlite3_column_text(stmt, j);
            if (!s)
                s = "";
            if (json)
                fputs(s, b->fp);
            else {
                fputc('"', b->fp);
                while (*s) {
                    if (*s == '"')
                        fputc('"', b->fp);
                    fputc(*s++, b->fp);
                }
                fputc('"', b->fp);
            }
            fputc(j + 1 == n ? '\n' : ',', b->fp);
        }
    }
    CHECK(rc == SQLITE_DONE);
    sqlite3_finalize(stmt);
}
static void table(const char *path, const char *query, int json) {
    buffer b;
    begin(&b);
    rows(&b, query, json);
    add(path, &b);
}
static void artifact(int id, const char *name) {
    char src[256], dst[256];
    size_t n = 0;
    snprintf(src, sizeof src, "attempts/%d/%s", id, name);
    snprintf(dst, sizeof dst, "streams/%d/%s", id, name);
    char *s = ptm_read(src, 67108864, &n);
    if (s) {
        entry(dst, s, n);
        free(s);
    } else if (!access(src, F_OK))
        gap(id, -1, 0, -1, "artifact-unreadable");
}
static void metal_evidence(int id) {
    if (ptm_int("select reason='score.evidence.changed' from chosen where id=%d", id)) {
        gap(id, -1, 0, -1, "score-evidence-changed");
        return;
    }
    char src[PATH_MAX], dst[256];
    char sha[65];
    snprintf(src, sizeof src, "attempts/%d/metal-result.json", id);
    if (ptm_hash(src, sha) &&
        ptm_int("select proof_sha=%Q and exists(select 1 from prefix where attempt=%d and "
                "kind='metal-seal' and detail=%Q) from chosen where id=%d",
                sha, id, sha, id))
        artifact(id, "metal-result.json");
    else if (ptm_int("select arm_ok from chosen where id=%d", id))
        gap(id, -1, 0, -1, "metal-seal-unavailable");
    snprintf(src, sizeof src, "watch/windows/%d.jsonl", id);
    size_t count = 0;
    bool project = !private_data && ptm_int("select protocol=3 from control");
    char *windows = project ?
        ptm_public_windows(home, id, ptm_int("select clock_dev from runtime_bindings where attempt=%d",id),
                           ptm_int("select clock_inode from runtime_bindings where attempt=%d",id),&count)
        : ptm_read(src, 32 << 20, &count);
    if (windows) {
        entry(src, windows, count);
        free(windows);
    } else if (!access(src,F_OK))
        gap(id,-1,0,-1,"windows-unavailable");
    if (ptm_int("select protocol=3 from control") &&
        ptm_int("select count(*) from runtime_bindings b join chosen c on b.attempt=c.id "
                "where c.id=%d and c.arm_ok=1 and exists(select 1 from run_facts "
                "where key='window_queue')",id)) {
        snprintf(src,sizeof src,"watch/windows/%d.drain.json",id);
        char *drain=ptm_read(src,1024,&count);
        CHECK(drain && count>0 && !memchr(drain,0,count));
        entry(src,drain,count);
        free(drain);
    }
    const char *names[] = {"run.json", "steady.csv", "events.csv", NULL};
    for (int i = 0; names[i]; i++) {
        snprintf(src, sizeof src, "attempts/%d/raw/%s", id, names[i]);
        size_t n = 0;
        char *data = ptm_read(src, 67108864, &n);
        if (!data) {
            if (!access(src, F_OK))
                gap(id, -1, 0, -1, "raw-unreadable");
            continue;
        }
        snprintf(dst, sizeof dst, "streams/%d/%s", id, names[i]);
        if (!private_data && i == 0) {
            char *safe = NULL;
            if (ptm_score_sanitize(data, &safe) || !safe)
                gap(id, -1, 0, n, "run-json-private");
            else
                entry(dst, safe, strlen(safe));
            free(safe);
        } else if (private_data || simulated || ptm_int("select arm_ok from chosen where id=%d", id))
            entry(dst, data, n);
        else
            gap(id, -1, 0, n, "unverified-csv-private");
        free(data);
    }
    if (private_data || simulated) {
        if (private_data) {
            artifact(id, "metal-input.json");
            if (ptm_int("select protocol=3 from control")) {
                char note[80];
                snprintf(note, sizeof note, "verification-%lld.txt",
                         ptm_int("select verification from chosen where id=%d",id));
                artifact(id, note);
            }
        }
        artifact(id, "tests.xml");
    }
}
// Project the publication event at the requested cutoff. Range and single-arm
// views may carry an earlier source receipt, never a later assembly or proof.
static void assembly_evidence(int state, const ptm_assembly *a) {
    table("bindings.csv",
          "select b.attempt,b.role,b.source_sha,b.launch_sha,b.clock_sha,b.pck,"
          "b.export_attempt,b.assembly_sha,b.argv_sha from runtime_bindings b "
          "join chosen c on c.id=b.attempt where c.pid is not null order by b.attempt", 0);
    if (!state)
        return;
    if (state < 0) {
        gap(0, -1, 0, -1, "assembly-evidence-changed");
        return;
    }
    entry("assembly/manifest.json", a->manifest, strlen(a->manifest));
    entry("assembly/receipt.json", a->receipt, strlen(a->receipt));
    table("assembly/publication.csv",
          "select e.seq,e.wall_ns,e.mono_ns,b.sha,b.export_attempt,b.export_proof,b.pck "
          "from assembly b join events e on e.seq=b.published_seq", 0);
    char path[256];
    snprintf(path, sizeof path, "attempts/%d/metal-result.json", a->origin.attempt);
    size_t n = 0;
    char *bytes = ptm_read(path, 8192, &n);
    CHECK(bytes && n && !memchr(bytes, 0, n));
    entry("assembly/export-result.json", bytes, n);
    free(bytes);
    if (private_data)
        entry("assembly/identity.json", a->identities, strlen(a->identities));
}
static void watch_evidence(int m31) {
    size_t count = 0;
    char *first = ptm_read("watch/first-error.json", 65536, &count);
    if (first) {
        entry("watch/first-error.json", first, count);
        free(first);
    }
    const char *names[] = {"watch/events.jsonl", "watch/markers-a.jsonl", "watch/markers-b.jsonl",
                           "watch/archive.jsonl", NULL};
    if (m31 && ptm_int("select exists(select 1 from run_facts where key='observation_schema' and value='1')")) {
        size_t n = 0;
        char *records = ptm_read("watch/readers.jsonl", 16777216, &n);
        if (records) {
            entry("watch/readers.jsonl", records, n);
            free(records);
        } else
            gap(0, -1, 0, -1, "reader-evidence-unavailable");
    }
    for (int i = 0; names[i]; i++) {
        size_t n = 0;
        char *data = ptm_read(names[i], 16777216, &n);
        if (data) {
            entry(names[i], data, n);
            free(data);
        } else
            gap(0, -1, 0, -1, "watch-unavailable");
    }
}
static int mask(char *data, size_t n) {
    if (private_data)
        return 1;

    for (size_t i = 0; i < n; i++)
        if ((unsigned char)data[i] >= 127 ||
            ((unsigned char)data[i] < 32 && data[i] != '\n' && data[i] != '\r' && data[i] != '\t'))
            return 0;
    if (!simulated || metal_plan) {
        memset(data, '*', n);
        return 1;
    }
    // Parse entire prefixes before slicing. Preserve lengths so offset indexes
    // are valid even when a private region crosses lines, chunks or the cutoff.
    for (char *a = data; (a = strstr(a, "[PRIVATE]"));) {
        char *b = strstr(a, "[/PRIVATE]");
        size_t bytes = b ? (size_t)(b + 10 - a) : strlen(a);
        memset(a, '*', bytes);
        a += bytes;
    }
    return 1;
}
static void streams(int id, int complete, int text) {
    char path[256], dst[256];
    size_t sizes[2] = {0};
    char *data[2];
    int safe[2];
    snprintf(path, sizeof path, "attempts/%d/index.csv", id);
    char *index = ptm_read(path, 16777216, NULL);
    if (!index) {
        gap(id, -1, 0, -1, "index-unavailable");
        return;
    }
    buffer log[2], map;
    begin(&map);
    fputs("seq,wall_ns,mono_ns,stream,offset,length,stored,original_offset\n", map.fp);
    for (int i = 0; i < 2; i++) {
        snprintf(path, sizeof path, "attempts/%d/%s.log", id, i ? "stderr" : "stdout");
        data[i] = ptm_read(path, 67108864, &sizes[i]);
        safe[i] = data[i] && mask(data[i], sizes[i]);
        begin(&log[i]);
        if (!safe[i])
            gap(id, i, 0, sizes[i], "binary-or-oversize-private");
    }
    i64 pos[2] = {0};
    char *cursor = index, *line;
    while ((line = strsep(&cursor, "\n")) && cursor) {
        i64 seq, wall, mono, start;
        int k, n, ok;
        if (sscanf(line, "%lld,%lld,%lld,%d,%lld,%d,%d", &seq, &wall, &mono, &k, &start, &n, &ok) != 7)
            continue;
        if (wall < from_ns || wall > until_ns || k < 0 || k > 1 || !safe[k])
            continue;
        if (!ok || start < 0 || n < 0 || (uint64_t)start > sizes[k] ||
            (size_t)n > sizes[k] - (size_t)start) {
            gap(id, k, start, n, "stream-short");
            continue;
        }
        fwrite(data[k] + start, 1, n, log[k].fp);
        fprintf(map.fp, "%lld,%lld,%lld,%d,%lld,%d,1,%lld\n", seq, wall, mono, k, pos[k], n, start);
        pos[k] += n;
    }
    free(index);
    for (int i = 0; i < 2; i++) {
        free(data[i]);
        finish(&log[i]);
        snprintf(dst, sizeof dst, "streams/%d/%s.log", id, i ? "stderr" : "stdout");
        if (text) {
            fprintf(out, "\n[%s]\n", dst);
            if (log[i].n)
                fwrite(log[i].data, 1, log[i].n, out);
        } else
            entry(dst, log[i].data, log[i].n);
        free(log[i].data);
    }
    if (text) {
        finish(&map);
        free(map.data);
        return;
    }
    snprintf(dst, sizeof dst, "streams/%d/index.csv", id);
    add(dst, &map);
    if (complete && metal_plan && ptm_int("select phase='committed' from chosen where id=%d", id))
        metal_evidence(id);
    if (!metal_plan && complete && (private_data || simulated)) {
        const char *names[] = {"receipt",   "program.log",  "cleanup.log",  "replay.txt",
                               "tests.xml", "health-a.csv", "health-b.csv", "archive.csv",
                               "cache.txt", "pack.txt",     "frames.csv",   NULL};
        for (int i = 0; names[i]; i++)
            artifact(id, names[i]);
    }
}
static void samples(void) {
    FILE *f = fopen("samples.csv", "r");
    buffer b;
    begin(&b);
    if (f) {
        char *line = NULL;
        size_t cap = 0;
        ssize_t n;
        while ((n = getline(&line, &cap, f)) > 0 && line[n - 1] == '\n') {
            i64 t = strtoll(line, NULL, 10);
            if (!strncmp(line, "unix_ns,", 8) || (t >= from_ns && t <= until_ns))
                fwrite(line, 1, n, b.fp);
        }
        free(line);
        fclose(f);
    } else
        gap(0, -1, 0, -1, "samples-unavailable");
    add("samples.csv", &b);
}
// Restrict the explanation to the selected event prefix. Historical failures
// without corroboration stay unknown. Smoke checks never contribute scores.
static void smoke_report(void) {
    const char *query =
        "select a.id,coalesce(nullif(a.reason,''),'NA') process_symptom,"
        "coalesce(e.detail->>'scene_signature','NA') scene,"
        "case when e.seq is not null then e.detail->>'window_reason' "
        "when a.arm_ok=1 then 'verified' else 'NA' end window_status,0 scored "
        "from chosen a left join selected e on e.attempt=a.id and e.kind='scene-observation' "
        "where a.point like 'smoke-%' and a.phase='committed' order by a.id";
    table("smoke-observations.csv", query, 0);
    sqlite3_stmt *stmt = NULL;
    CHECK(sqlite3_prepare_v2(db, query, -1, &stmt, NULL) == SQLITE_OK);
    fputs("\n冒烟按进程症状累计重试。场景附注独立计数，不能授予窗口资格。"
          "NA 代表本次投影缺少该项证据。冒烟不计入性能成绩。\n\n"
          "|尝试|进程结果|场景证据|窗口资格或原因|计分|\n|---|---|---|---|---|\n", report.fp);
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW)
        fprintf(report.fp, "|%d|%s|%s|%s|否|\n", sqlite3_column_int(stmt, 0),
                sqlite3_column_text(stmt, 1), sqlite3_column_text(stmt, 2),
                sqlite3_column_text(stmt, 3));
    CHECK(rc == SQLITE_DONE);
    sqlite3_finalize(stmt);
}

// A retrospective snapshot cannot copy the current materialized result.
// Derive visible facts using the whole prefix, even when the requested
// lower bound excludes the original launch. Only modify the temporary view.
static void project_at_cutoff(void) {
    ptm_sql("create temp table prefix as select attempt,kind,wall_ns,detail from events "
            "where wall_ns<=%lld;create index at_point on prefix(attempt,kind)",
            until_ns);
    ptm_sql(
        "update chosen set phase=case "
        "when exists(select 1 from prefix where attempt=chosen.id and kind='commit') then 'committed' "
        "when phase='unknown' and exists(select 1 from prefix where attempt=chosen.id and kind='gap' "
        "and detail like 'parent lost%%') then 'unknown' "
        "when phase='cancelled' and end_ns<=%lld then 'cancelled' "
        "when exists(select 1 from prefix where attempt=chosen.id and kind in "
        "('tail','launch-failed')) then 'returned' "
        "when exists(select 1 from prefix where attempt=chosen.id and kind='waitpid') then 'reaped' "
        "when exists(select 1 from prefix where attempt=chosen.id and kind='launch') then 'live' "
        "when exists(select 1 from prefix where attempt=chosen.id and kind='claim') then 'claimed' "
        "else 'intent' end",
        until_ns);
    ptm_sql("update chosen set pid=null,parent=null,birth=null where phase in ('intent','claimed');"
            "update chosen set reason=null,result=null,eligible=0 where phase not in "
            "('committed','cancelled','unknown');"
            "update chosen set end_ns=null where end_ns>%lld;"
            "update chosen set raw=null,reaped_ns=null where not exists(select 1 from prefix where "
            "attempt=chosen.id and kind='waitpid');"
            "update chosen set raw=json_extract((select detail from prefix where attempt=chosen.id and "
            "kind='waitpid'),'$.raw') where phase='reaped';"
            "update chosen set cause=null where phase in ('intent','claimed','live','reaped');",
            until_ns);
    ptm_pair_project(until_ns);
}

int ptm_export(const char *dest, const char *scope, const char *mode) {
    private_data = SAME(mode, "private");
    int text = SAME(mode, "text"), csv = SAME(mode, "csv"), only = 0;
    if (*dest != '/' || (!text && !csv && !private_data && !SAME(mode, "safe")))
        ptm_die("导出参数无效");
    ptm_sql("begin");
    i64 cutoff = ptm_int("select max(seq) from events");
    until_ns = ptm_wall();
    if (SAME(scope, "recent"))
        from_ns = until_ns - 300000000000LL;
    else if (!strncmp(scope, "attempt:", 8)) {
        only = atoi(scope + 8);
        CHECK(only > 0 && ptm_int("select count(*) from attempts where id=%d", only));
    } else if (!strncmp(scope, "range:", 6)) {
        double a, b;
        CHECK(sscanf(scope + 6, "%lf:%lf", &a, &b) == 2 && a >= 0 && b >= a && b <= 9e9);
        from_ns = (i64)(a * 1e9);
        if (b * 1e9 < until_ns)
            until_ns = (i64)(b * 1e9);
    } else if (!SAME(scope, "all"))
        ptm_die("范围无效");
    ptm_sql("create temp table chosen as select * from attempts where (%d=0 or id=%d) and "
            "start_ns<=%lld and coalesce(end_ns,%lld)>=%lld",
            only, only, until_ns, until_ns, from_ns);
    if (only) {
        from_ns = ptm_int("select start_ns from chosen");
        until_ns = ptm_int("select max(coalesce(end_ns,%lld),coalesce((select max(wall_ns) from events "
                           "where attempt=%d),0)) from chosen",
                           until_ns, only);
    }
    ptm_sql("create temp table selected as select * from events where wall_ns between %lld and %lld "
            "and (%d=0 or attempt=%d)",
            from_ns, until_ns, only, only);
    if (!SAME(scope, "all"))
        cutoff = ptm_int("select max(seq) from selected");
    project_at_cutoff();
    ptm_assembly assembly;
    int m31 = metal_plan && ptm_int("select protocol=3 from control");
    int assembly_state = m31 ? ptm_assembly_project(until_ns, &assembly) : 0;
    if (metal_plan)
        CHECK(ptm_score_project(db) == 0);
    if (!private_data) {
        ptm_sql("create temp table sessions as select boot,row_number() over(order by min(seq)) n from "
                "events group by boot;"
                "update chosen set boot='session-'||(select n from sessions where "
                "sessions.boot=chosen.boot);"
                "update selected set boot='session-'||(select n from sessions where "
                "sessions.boot=selected.boot);"
                "update selected set detail=json_set(detail,'$.actor','operator-1') where "
                "kind='decision';");
    }
    char temp[PATH_MAX];
    CHECK(snprintf(temp, sizeof temp, "%s.XXXXXX", dest) < PATH_MAX);
    int fd = mkstemp(temp);
    CHECK(fd >= 0);
    out = fdopen(fd, "wb");
    CHECK(out);
    begin(&gaps);
    fputs("attempt,stream,offset,bytes,reason\n", gaps.fp);
    if (csv) {
        buffer b;
        begin(&b);
        rows(&b, "select * from chosen order by id", 0);
        finish(&b);
        fwrite(b.data, 1, b.n, out);
        free(b.data);
    } else {
        if (!text) {
            begin(&central);
            begin(&sums);
            begin(&report);
            fprintf(report.fp,
                    "# 梅花试验监测器 · 本地事实报告\n\n试验 %s，事件截止 "
                    "%lld。模拟与真实资格分列。\n\n|尝试|点位|前驱|PID|结果|依据|"
                    "\n|---|---|---|---|---|---|\n",
                    ptm_text("select run from control"), cutoff);
            table("attempts.csv",
                  "select c.*,s.unit,s.spec->>'side' as side,s.spec->>'mode' as mode,s.spec->>'stage' "
                  "as stage from chosen c join steps s on s.id=c.point order by c.id",
                  0);
            if (m31) {
                table("processes.csv",
                      "select a.id,a.pid,a.birth,a.boot,a.parent,a.image_sha sha,a.reaped_ns,a.raw,"
                      "a.phase,s.sha source_image_sha256,a.image_sha launch_image_sha256,"
                      "b.role,b.assembly_sha assembly_sha256,b.pck pck_sha256 from chosen a join steps s "
                      "on s.id=a.point left join runtime_bindings b on b.attempt=a.id where "
                      "a.pid is not null order by a.id", 0);
                assembly_evidence(assembly_state, &assembly);
            } else {
                table("processes.csv",
                      "select a.id,a.pid,a.birth,a.boot,a.parent,s.sha,a.reaped_ns,a.raw,a.phase from "
                      "chosen a join steps s on a.point=s.id where a.pid is not null order by a.id", 0);
            }
            const char *event =
                "select "
                "json_object('seq',seq,'wall_ns',wall_ns,'mono_ns',mono_ns,'offset_s',utc_offset,'boot'"
                ",boot,'source',source,'attempt',attempt,'kind',kind,'detail',detail) from selected";
            table("events.jsonl", ptm_text("select %Q||' order by seq'", event), 1);
            char *query = sqlite3_mprintf(
                "%s where kind in "
                "('decision','pending','reproduced','unconfirmed','handoff','protection') order by seq",
                event);
            table("decisions.jsonl", query, 1);
            sqlite3_free(query);
            table("evidence.csv", "select seq,attempt,kind,mono_ns from selected order by seq", 0);
            table("actions.csv",
                  "select seq,attempt,kind,detail from selected where kind in "
                  "('decision','signal.9','pending','protection') order by seq",
                  0);
            if (private_data ||
                (simulated && !ptm_int("select instr(body,'[PRIVATE]') or instr(body,'/Users/') or "
                                       "instr(body,'/Volumes/') from plan"))) {
                const char *p = ptm_text("select body from plan");
                entry("plan.json", p, strlen(p));
            } else if (metal_plan) {
                const char *summary =
                    ptm_text("select "
                             "json_object('version',1,'adapter',body->>'adapter','profile',json(body->'"
                             "profile'),'steps',(select "
                             "json_group_array(json_object('id',id,'mode',spec->>'mode','side',spec->>'"
                             "side','stage',spec->>'stage','unit',unit,'timeout_ms',spec->>'timeout_ms'"
                             ")) from steps order by ord)) from plan");
                entry("plan.json", summary, strlen(summary));
                gap(0, -1, 0, -1, "bindings-private");
            } else
                gap(0, -1, 0, -1, "plan-private");
            samples();
        }
        sqlite3_stmt *stmt;
        CHECK(sqlite3_prepare_v2(
                  db,
                  "select id,point,previous,pid,coalesce(result,'在途'),coalesce(reason,''),end_ns "
                  "from chosen order by id",
                  -1, &stmt, NULL) == SQLITE_OK);
        int rc;
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            int id = sqlite3_column_int(stmt, 0);
            if (!text)
                fprintf(report.fp, "|%d|%s|%d|%d|%s|%s|\n", id, sqlite3_column_text(stmt, 1),
                        sqlite3_column_int(stmt, 2), sqlite3_column_int(stmt, 3),
                        sqlite3_column_text(stmt, 4), sqlite3_column_text(stmt, 5));
            i64 end = sqlite3_column_int64(stmt, 6);
            if (ptm_int("select pid is not null from chosen where id=%d", id))
                streams(id, end && end <= until_ns && end >= from_ns, text);
        }
        CHECK(rc == SQLITE_DONE);
        sqlite3_finalize(stmt);
    }
    if (!text && !csv) {
        if (m31)
            smoke_report();
        table("pairs.csv", "select * from projected_pairs order by rowid", 0);
        if (!legacy) {
            table("signatures.csv",
                  "select f.* from failure_signatures f join chosen a on a.id=f.attempt where "
                  "a.phase='committed' order by f.attempt",
                  0);
            table("routing.csv",
                  "select key point,value reason from json_each((select detail from prefix where "
                  "kind='routing' order by wall_ns desc,rowid desc limit 1))",
                  0);
            table(
                "roles.csv",
                "select wall_ns,kind,detail from selected where kind in "
                "('role-start','role-exit','role-backoff','role-pending','role-approval') order by seq",
                0);
            fprintf(report.fp,
                    "\n已闭合合格对 %lld。单臂取证见 arm_ok，完整同代资格见 "
                    "eligible，未启动的伙伴不占物理尝试。\n",
                    ptm_int("select count(*)/2 from chosen where eligible=1 and pair_id is not null"));
            const char *blocked = ptm_text("select detail from prefix where kind='routing' order by "
                                           "wall_ns desc,rowid desc limit 1");
            if (*blocked && !SAME(blocked, "{}"))
                fprintf(report.fp, "\n尚未满足的条件见 routing.csv。\n\n%s\n", blocked);
        } else
            fprintf(report.fp, "\n旧版账本没有持久整对代次，配对资格未知。\n");
        if (metal_plan) {
            char *json = NULL;
            if (!ptm_score_report(db, &json) && json) {
                entry("score.json", json, strlen(json));
                fprintf(report.fp,
                        "\n%s。详见 score.json 的原始对、首试、最终、替代、共同集合和顺序效应。\n",
                        simulated ? "以下仅有演练数据，真实成绩为零"
                                  : "以已核验的整对为准，缺对不补齐");
            } else
                gap(0, -1, 0, -1, "score-unavailable");
            free(json);
            if (SAME(scope, "all") && !access("finish", F_OK))
                watch_evidence(m31);
        }
        int count = ptm_int("select count(*) from selected where kind='gap'");
        if (count) {
            sqlite3_stmt *loss = NULL;
            CHECK(sqlite3_prepare_v2(
                      db, "select attempt,detail from selected where kind='gap' order by seq", -1,
                      &loss, NULL) == SQLITE_OK);
            while (sqlite3_step(loss) == SQLITE_ROW) {
                int id = sqlite3_column_int(loss, 0);
                const char *value = (const char *)sqlite3_column_text(loss, 1);
                if (ptm_int("select json_valid(%Q)", value))
                    gap(id, ptm_int("select %Q->>'stream'", value),
                        ptm_int("select %Q->>'offset'", value), ptm_int("select %Q->>'length'", value),
                        ptm_text("select %Q->>'reason'", value));
                else
                    gap(id, -1, 0, -1, "see-gap-events");
            }
            sqlite3_finalize(loss);
        }
        add("gaps.csv", &gaps);
        fprintf(report.fp,
                "\n缺口 %d。详见 gaps.csv 和 events.jsonl。待决及干预按 decisions.jsonl "
                "序号核对。流内顺序见 index.csv，跨流仅表示观察顺序。系统崩溃栈未授权读取。\n",
                missing);
        add("report.md", &report);
        char os[128] = "unknown";
        size_t len = sizeof os;
        sysctlbyname("kern.osversion", os, &len, NULL, 0);
        const char *manifest =
            ptm_text("select "
                     "json_object('version',1,'run_id',run,'build',build,'plan_sha256',hash,'os_build',"
                     "%Q,'arch','arm64','scope',%Q,'from_ns',%lld,'until_ns',%lld,'cutoff',%lld,'"
                     "private',%d,'gaps',%d,'clock','unix_ns + "
                     "monotonic_raw','engine_scores',case when (select body->>'adapter' from "
                     "plan)='godot_metal_ac_v1' then (select count(*)/2 from chosen where eligible=1 "
                     "and pair_id is not null) else 0 end,'adapter',(select body->>'adapter' from "
                     "plan),'pair_schema',%d,'display','samples.csv','crash_index','not "
                     "collected') from control",
                     os, scope, from_ns, until_ns, cutoff, private_data, missing, legacy ? 1 : 2);
        if (m31)
            manifest = ptm_text("select json_set(%Q,'$.protocol',3,'$.window_queue',"
                                "exists(select 1 from run_facts where key='window_queue'),"
                                "'$.assembly_state',%d,"
                                "'$.assembly_sha256',%Q)", manifest, assembly_state,
                                assembly_state == 1 ? assembly.sha : NULL);
        if (m31 && ptm_int("select exists(select 1 from run_facts "
                           "where key='timing_schema' and value='1')"))
            manifest = ptm_text("select json_set(%Q,'$.timing_schema',1)", manifest);
        if (m31 && ptm_int("select exists(select 1 from run_facts "
                           "where key='front_schema' and value='2')"))
            manifest = ptm_text("select json_set(%Q,'$.front_schema',2)", manifest);
        if (m31 && ptm_int("select exists(select 1 from run_facts "
                           "where key='observation_schema' and value='1')"))
            manifest = ptm_text("select json_set(%Q,'$.observation_schema',1)", manifest);
        entry("manifest.json", manifest, strlen(manifest));
        seal();
    } else {
        finish(&gaps);
        free(gaps.data);
    }
    if (metal_plan) {
        // Detect replacement while preparing a report. The exclusive rename
        // is never reached for a mixed snapshot.
        int arms = ptm_int("select sum(arm_ok) from chosen");
        if ((m31 && ptm_assembly_project(until_ns, &assembly) != assembly_state) ||
            ptm_score_project(db) || arms != ptm_int("select sum(arm_ok) from chosen")) {
            fclose(out);
            unlink(temp);
            ptm_die("导出时原始帧发生变化，请核对原件");
        }
    }
    ptm_sql("commit");
    CHECK(!ferror(out) && !fflush(out) && !fsync(fd) && !fclose(out));
    CHECK(!renamex_np(temp, dest, RENAME_EXCL));
    char digest[65];
    CHECK(ptm_hash(dest, digest));
    printf("文件 %d · 缺口 %d · SHA256 %s\n", files ? files : 1, missing, digest);
    return 0;
}
