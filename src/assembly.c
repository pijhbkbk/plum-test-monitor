#include "assembly.h"
#include "pack_stage.h"
#include "score.h"
#include "watch.h"
#include <CommonCrypto/CommonDigest.h>
#include <spawn.h>

// A preparation is never an engine attempt. Only a PREPARED digest committed
// BEFORE the exclusive rename can authorize recovery of an unpublished pair.
void ptm_assembly_schema(void) {
    ptm_sql("update control set protocol=3;"
            "insert into run_facts values('window_queue','1');"
            "insert into run_facts values('timing_schema','1');"
            "insert into run_facts values('front_schema','2');"
            "insert into run_facts values('observation_schema','1');"
            "create index watch_launch_lookup on events(attempt) where kind='launch';"
            "create table assembly_jobs(job integer primary key, state text not null, "
            "supervisor integer,birth integer,boot text,started_ns integer,finished_ns integer,"
            "reason text,sha text,private_sha text,origin integer,proof text,pck text);"
            "create table assembly(singleton integer primary key check(singleton=1),job integer unique,"
            "run text,plan_hash text,export_attempt integer,export_proof text,pck text,"
            "sha text,private_sha text,manifest text,published_seq integer unique);"
            "create trigger job_start after insert on assembly_jobs begin insert or replace into "
            "run_facts values('assembly',json_object('job',new.job,'state',new.state)); end;"
            "create trigger job_change after update on assembly_jobs begin insert or replace into "
            "run_facts values('assembly',json_object('job',new.job,'state',new.state,"
            "'reason',new.reason,'export_attempt',new.origin,'sha256',"
            "case when new.state='published' then new.sha end)); end;"
            "create table runtime_bindings(attempt integer primary key,role text,source_sha text,"
            "launch_sha text,clock_sha text,pck text,export_attempt integer,assembly_sha text,"
            "argv_sha text,clock_dev integer,clock_inode integer);"
            "create trigger assembly_fixed before update on assembly begin "
            "select raise(abort,'sealed assembly'); end;"
            "create trigger assembly_keep before delete on assembly begin "
            "select raise(abort,'sealed assembly'); end;");
}

static bool row(sqlite3 *sql, char *query, char *out, size_t cap) {
    sqlite3_stmt *q = NULL;
    bool ok = query && sqlite3_prepare_v2(sql, query, -1, &q, NULL) == SQLITE_OK &&
              sqlite3_step(q) == SQLITE_ROW;
    if (ok && out) {
        const char *v = (const char *)sqlite3_column_text(q, 0);
        ok = v && strlen(v) == (size_t)sqlite3_column_bytes(q, 0) && strlcpy(out, v, cap) < cap;
    }
    ok = ok && sqlite3_step(q) == SQLITE_DONE;
    sqlite3_finalize(q);
    sqlite3_free(query);
    return ok;
}
static void sha_text(const char *text, char out[65]) {
    unsigned char raw[32];
    CC_SHA256(text, (CC_LONG)strlen(text), raw);
    for (int i = 0; i < 32; ++i)
        snprintf(out + 2 * i, 3, "%02x", raw[i]);
}
static bool join_path(char out[PATH_MAX], const char *root, const char *leaf) {
    int n = snprintf(out, PATH_MAX, "%s/%s", root, leaf);
    return n > 0 && n < PATH_MAX;
}
static bool exact_file(const char *file, const char *pin) {
    char real[PATH_MAX], hash[65];
    struct stat st;
    return realpath(file, real) && SAME(file, real) && !lstat(file, &st) && S_ISREG(st.st_mode) &&
           st.st_nlink == 1 && ptm_hash(file, hash) && SAME(hash, pin);
}
static bool write_new(const char *dir, const char *name, const char *text) {
    char path[PATH_MAX];
    if (!join_path(path, dir, name))
        return false;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return false;
    size_t n = strlen(text);
    bool ok = write(fd, text, n) == (ssize_t)n && !fsync(fd);
    return !close(fd) && ok;
}
static bool same_file(const char *dir, const char *name, const char *text) {
    char path[PATH_MAX], hash[65];
    sha_text(text, hash);
    return join_path(path, dir, name) && exact_file(path, hash);
}

static bool source(sqlite3 *sql, int fixture, int role, ptm_runtime *r) {
    r->role = role == 1 ? 'A' : 'C';
    const char *first = role == 1 ? "smoke-pace-A" : "smoke-pace-C";
    if (!ptm_metal_spec(sql, first, fixture))
        return false;
    if (fixture) {
        if (!ptm_fixture_source(role, r->source, r->source_sha))
            return false;
    } else {
        if (!row(sql, sqlite3_mprintf("select spec->>'image' from steps where id=%Q", first), r->source,
                 sizeof r->source))
            return false;
        strlcpy(r->source_sha, ptm_metal_pin(role), sizeof r->source_sha);
    }
    // Every use of this role must still select its original, pinned template.
    return row(sql,
               sqlite3_mprintf(
                   "select count(*) from steps s,plan p where ord>=6 and "
                   "(case when id='C-service' then 'C' else spec->>'side' end)=%Q "
                   "having count(*)=%d and sum(spec=json_extract(body,'$.steps['||(ord-1)||']') and "
                   "sha=%Q and spec->>'image'=%Q)=%d",
                   role == 1 ? "A" : "C", role == 1 ? 14 : 15, r->source_sha,
                   fixture ? "fixture" : r->source, role == 1 ? 14 : 15),
               NULL, 0);
}

// The public manifest uses a fixed order and only validated identifiers,
// numerics and fingerprints. Absolute paths and file IDs stay in identities.
static bool serialize(sqlite3 *sql, const char *root, int fixture, ptm_assembly *a) {
    char side[2][1400], local[2][7800], dir[PATH_MAX];
    if (!join_path(dir, root, "assembly"))
        return false;
    for (int i = 0; i < 2; ++i) {
        ptm_runtime *r = &a->side[i];
        int n = snprintf(side[i], sizeof side[i],
                         "{\"role\":\"%c\",\"source_image_sha256\":\"%s\","
                         "\"launch_image_sha256\":\"%s\",\"pck_sha256\":\"%s\","
                         "\"clock_sha256\":\"%s\",\"code_sha256\":\"%s\","
                         "\"plist_sha256\":\"%s\",\"resources_sha256\":\"%s\","
                         "\"identifier\":\"%s\",\"arch\":\"arm64\",\"adhoc\":true,"
                         "\"entitlements\":false,\"strict_nested\":true,"
                         "\"same_code\":true,\"unique_candidate\":true}",
                         r->role, r->source_sha, r->launch_sha, a->origin.pack, r->clock_sha,
                         r->code_sha, r->plist_sha, r->resources_sha, r->identifier);
        if (n <= 0 || (size_t)n >= sizeof side[i] || !ptm_app_paths(r, dir) ||
            !row(sql,
                 sqlite3_mprintf("select json_object('source',%Q,'app',%Q,'executable',%Q,"
                                 "'clock',%Q,'dev',%lld,'ino',%lld,'clock_dev',%lld,"
                                 "'clock_ino',%lld,'pck_dev',%lld,'pck_ino',%lld)",
                                 r->source, r->app, r->path, r->clock, r->dev, r->inode, r->clock_dev,
                                 r->clock_inode, r->pack_dev, r->pack_inode),
                 local[i], sizeof local[i]))
            return false;
    }
    int n = snprintf(a->manifest, sizeof a->manifest,
                     "{\"schema\":1,\"release_pack\":\"" PTM_PACK_POLICY "\",\"fixture\":%d,"
                     "\"run_id\":\"%s\",\"plan_sha256\":\"%s\",\"job\":%d,\"export_attempt\":%d,"
                     "\"export_proof_sha256\":\"%s\",\"pck_sha256\":\"%s\","
                     "\"A\":%s,\"C\":%s}\n",
                     fixture, a->origin.run, a->origin.plan, a->job, a->origin.attempt, a->origin.seal,
                     a->origin.pack, side[0], side[1]);
    if (n <= 0 || (size_t)n >= sizeof a->manifest)
        return false;
    n = snprintf(a->identities, sizeof a->identities, "{\"A\":%s,\"C\":%s}\n", local[0], local[1]);
    if (n <= 0 || (size_t)n >= sizeof a->identities)
        return false;
    sha_text(a->manifest, a->sha);
    sha_text(a->identities, a->private_sha);
    n = snprintf(a->receipt, sizeof a->receipt,
                 "{\"schema\":1,\"assembly_sha256\":\"%s\",\"identity_sha256\":\"%s\"}\n", a->sha,
                 a->private_sha);
    return n > 0 && (size_t)n < sizeof a->receipt;
}

static bool verify_files(sqlite3 *sql, const char *root, const char *dir, int fixture, int job,
                         ptm_assembly *a) {
    memset(a, 0, sizeof *a);
    a->job = job;
    if (job <= 0 || !ptm_metal_export_proof(sql, root, fixture, &a->origin))
        return false;
    for (int i = 0; i < 2; ++i)
        if (!source(sql, fixture, i + 1, &a->side[i]) || !ptm_app_paths(&a->side[i], dir) ||
            !ptm_check_runtime(fixture, &a->side[i], &a->origin))
            return false;
    return !SAME(a->side[0].launch_sha, a->side[1].launch_sha) &&
           a->side[0].clock_inode != a->side[1].clock_inode &&
           a->side[0].pack_inode != a->side[1].pack_inode && serialize(sql, root, fixture, a) &&
           same_file(dir, "manifest.json", a->manifest) &&
           same_file(dir, "identity.json", a->identities) && same_file(dir, "receipt.json", a->receipt);
}

bool ptm_assembly_read(sqlite3 *sql, const char *root, int fixture, ptm_assembly *a) {
    char dir[PATH_MAX], job[16];
    if (!join_path(dir, root, "assembly") ||
        !row(sql, sqlite3_mprintf("select job from assembly where singleton=1"), job, sizeof job) ||
        !verify_files(sql, root, dir, fixture, atoi(job), a))
        return false;
    return row(
        sql,
        sqlite3_mprintf(
            "select 1 from assembly b join assembly_jobs j using(job) join control c on "
            "c.run=b.run and c.hash=b.plan_hash join events e on e.seq=b.published_seq "
            "where b.job=%d and j.state='published' and b.sha=j.sha and b.private_sha=j.private_sha "
            "and b.export_attempt=j.origin and b.export_proof=j.proof and b.pck=j.pck "
            "and b.sha=%Q and b.private_sha=%Q and b.manifest=%Q and b.export_attempt=%d "
            "and b.export_proof=%Q and b.pck=%Q and e.kind='assembly-published' and "
            "e.detail->>'assembly_sha256'=b.sha and e.detail->>'identity_sha256'=b.private_sha "
            "and j.boot=c.boot and (%d or not exists(select 1 from live_gate) or "
            "exists(select 1 from live_gate where supervisor=j.supervisor and birth=j.birth and "
            "boot=j.boot and run=c.run and plan_hash=c.hash))",
            a->job, a->sha, a->private_sha, a->manifest, a->origin.attempt, a->origin.seal,
            a->origin.pack, fixture),
        NULL, 0);
}

static void elapsed(int job, char role, const char *op, i64 start, int failed) {
    ptm_event(0, "assembly-phase",
              ptm_text("select json_object('job',%d,'role','%c','op',%Q,'start_ns',%lld,"
                       "'elapsed_ns',%lld,'failed',%d)",
                       job, role, op, start, ptm_now() - start, failed));
}

#ifdef PTM_ASSEMBLY_TEST
// Only compiled into the separate test runner. No paths or commands are accepted.
static bool inject(int job, const char *name) {
    char key[96];
    if (!simulated)
        return false;
    if (ptm_test_hook("PTM_M31_FAULT", job, key, sizeof key))
        return SAME(key, name);
    return ptm_test_hook("PTM_M31_FAULT", 0, key, sizeof key) && SAME(key, name);
}
#else
#define inject(job, name) false
#endif

static bool admitted(void) {
    char why[128];
    int watch = ptm_watch_ready(home, simulated, why, sizeof why);
    bool budget = ptm_budget_available("smoke-pace-A");
#ifdef PTM_ASSEMBLY_TEST
    if (simulated && ptm_int("select count(*) from assembly_jobs where state='prepared'")) {
        int job = ptm_int("select job from assembly_jobs where state='prepared'");
        if (inject(job, "budget"))
            budget = false;
        if (inject(job, "watch-loss"))
            watch = 1;
        if (inject(job, "emergency"))
            watch = 2;
        if ((!budget || watch) &&
            !ptm_int("select count(*) from events where kind='fixture-assembly-cut'"))
            ptm_event(0, "fixture-assembly-cut",
                      !budget      ? "budget"
                      : watch == 2 ? "emergency"
                                   : "watch-loss");
    }
#endif
    return ptm_live_valid() && budget && !watch && access("finish", F_OK) &&
           ptm_int("select mode='running' and not exists(select 1 from commands where ack is null) "
                   "and not exists(select 1 from steps where state='active') from control");
}

// Always sign only the outer copy. Keep tool output private and wait for this
// direct child. No interpreter, environment-supplied arguments or PATH search.
static bool signature(int job, const ptm_runtime *r, bool verify) {
    if (!metal_plan || !ptm_pack_build_matches(simulated))
        return false;
    char *sign[] = {"/usr/bin/codesign", "--force",      "--sign", "-",
                    "--timestamp=none",  (char *)r->app, NULL};
    char *check[] = {"/usr/bin/codesign", "--verify",     "--deep", "--strict",
                     "--verbose=2",       (char *)r->app, NULL};
    char *env[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", NULL};
    char log[128];
    snprintf(log, sizeof log, "assembly-%d-%c-%s.log", job, r->role, verify ? "verify" : "sign");
    i64 start = ptm_now();
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    int rc = posix_spawn_file_actions_init(&actions);
    if (rc)
        return false;
    bool initialized = !posix_spawnattr_init(&attr);
    if (!initialized || posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT) ||
        posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0) ||
        posix_spawn_file_actions_addopen(&actions, 2, log, O_WRONLY | O_NOFOLLOW | O_CREAT | O_EXCL,
                                         0600) ||
        posix_spawn_file_actions_adddup2(&actions, 2, 1))
        rc = EIO;
    pid_t pid = 0;
    if (!rc)
        rc = posix_spawn(&pid, sign[0], &actions, &attr, verify ? check : sign, env);
    if (initialized)
        posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    int raw = -1;
    i64 birth = 0;
    if (!rc) {
        birth = ptm_birth(pid);
        ptm_event(0, "assembly-tool-start",
                  ptm_text("select json_object('job',%d,'role','%c','verify',%d,'pid',%d,"
                           "'birth_us',%lld)",
                           job, r->role, verify, pid, birth));
        pid_t waited;
        do {
            waited = waitpid(pid, &raw, 0);
        } while (waited < 0 && errno == EINTR);
        if (waited != pid)
            rc = errno ? errno : ECHILD;
    }
    char sha[65] = "";
    bool recorded = ptm_hash(log, sha);
    ptm_event(0, "assembly-tool-end",
              ptm_text("select json_object('job',%d,'role','%c','verify',%d,'pid',%d,"
                       "'birth_us',%lld,'rc',%d,'raw',%d,'elapsed_ns',%lld,'log_sha256',%Q)",
                       job, r->role, verify, pid, birth, rc, raw, ptm_now() - start, sha));
    return !rc && raw == 0 && recorded;
}

static void failed_job(int job, const char *reason) {
    ptm_sql("begin immediate;update assembly_jobs set state='failed',reason=%Q,finished_ns=%lld "
            "where job=%d and state in ('preparing','prepared')",
            reason, ptm_now(), job);
    CHECK(sqlite3_changes(db) == 1);
    int count =
        ptm_int("select count(*) from assembly_jobs where state='failed' and reason=%Q", reason);
    i64 delay = simulated ? 100000000LL : 60000000000LL;
    ptm_sql("update steps set state=%Q,next_ns=%lld,version=version+%d "
            "where id='smoke-pace-A' and state='ready'",
            count >= 3 ? "pending" : "ready", ptm_now() + delay, count >= 3);
    ptm_event(
        0,
        count >= 3   ? "assembly-pending"
        : count == 2 ? "assembly-reproduced"
                     : "assembly-failed",
        ptm_text("select json_object('job',%d,'point','smoke-pace-A','version',version,"
                 "'signature',%Q,'count',%d,'backoff_ns',%lld) from steps where id='smoke-pace-A'",
                 job, reason, count, delay));
    ptm_sql("commit");
}

static bool stage_name(int job, char dir[PATH_MAX]) {
    return snprintf(dir, PATH_MAX, "%s/.prepare-%d", home, job) < PATH_MAX;
}
static const char *build_pair(int job, const char *dir, ptm_assembly *a) {
    memset(a, 0, sizeof *a);
    a->job = job;
    if (lstat("assembly", &(struct stat){0}) == 0 || errno != ENOENT ||
        ptm_int("select count(*) from events where kind='assembly-published'"))
        return "publication.conflict";
    if (!ptm_metal_export_proof(db, home, simulated, &a->origin))
        return "export.unverified";
    if (mkdir(dir, 0700))
        return "staging.create";
    for (int i = 0; i < 2; ++i) {
        ptm_runtime *s = &a->side[i];
        i64 start = ptm_now();
        bool ok =
            source(db, simulated, i + 1, s) && ptm_app_paths(s, dir) && ptm_check_source(simulated, s);
        elapsed(job, s->role, "source", start, !ok);
        if (!ok)
            return i ? "C.source" : "A.source";
        start = ptm_now();
        ok = ptm_copy_bundle(s, &a->origin) && !inject(job, i ? "copy-C" : "copy-A");
        elapsed(job, s->role, "copy", start, !ok);
        if (!ok)
            return i ? "C.copy" : "A.copy";
        if (!ptm_pack_staged(home, job, simulated, s, &a->origin) || !ptm_live_valid())
            return "pre-sign.identity";
        if (inject(job, i ? "sign-C" : "sign-A") || !signature(job, s, false))
            return i ? "C.sign" : "A.sign";
        start = ptm_now();
        ok = signature(job, s, true) && ptm_check_runtime(simulated, s, &a->origin) &&
             !inject(job, i ? "verify-C" : "verify-A");
        elapsed(job, s->role, "verify", start, !ok);
        if (!ok)
            return i ? "C.verify" : "A.verify";
        if (!i && inject(job, "interrupt-copy"))
            _exit(81);
    }
    if (!serialize(db, home, simulated, a) || !write_new(dir, "manifest.json", a->manifest) ||
        !write_new(dir, "identity.json", a->identities) || !write_new(dir, "receipt.json", a->receipt))
        return "staging.receipt";
    return NULL;
}
static bool owned_job(int job) {
    return ptm_live_valid() &&
           ptm_int("select j.supervisor=%d and j.birth=%lld and j.boot=%Q from assembly_jobs j "
                   "where job=%d",
                   getppid(), ptm_birth(getppid()), session, job);
}
static bool prepared(int job, const ptm_assembly *a) {
    return ptm_int("select count(*)=1 from assembly_jobs where job=%d and state='prepared' "
                   "and sha=%Q and private_sha=%Q and origin=%d and proof=%Q and pck=%Q",
                   job, a->sha, a->private_sha, a->origin.attempt, a->origin.seal, a->origin.pack);
}
void ptm_assembly_prepare(void) {
    CHECK(sqlite3_get_autocommit(db));
    if (!metal_plan || !ptm_pack_build_matches(simulated) || !admitted() ||
        ptm_int("select count(*) from assembly"))
        return;
    char dir[PATH_MAX], destination[PATH_MAX];
    ptm_assembly a;
    int job = ptm_int("select job from assembly_jobs where state in ('preparing','prepared')");
    if (job && !owned_job(job)) {
        failed_job(job, "supervisor.changed");
        return;
    }
    if (job && ptm_int("select state='preparing' from assembly_jobs where job=%d", job)) {
        failed_job(job, "preparation.interrupted");
        return;
    }
    if (!job) {
        ptm_sql("begin immediate;insert into assembly_jobs(state,supervisor,birth,boot,started_ns) "
                "values('preparing',%d,%lld,%Q,%lld)",
                getppid(), ptm_birth(getppid()), session, ptm_now());
        job = (int)sqlite3_last_insert_rowid(db);
        ptm_event(0, "assembly-start", ptm_text("select json_object('job',%d)", job));
        ptm_sql("commit");
        const char *failure = stage_name(job, dir) ? build_pair(job, dir, &a) : "path.invalid";
        if (failure) {
            failed_job(job, failure);
            return;
        }
        ptm_sql("begin immediate;update assembly_jobs set state='prepared',sha=%Q,private_sha=%Q,"
                "origin=%d,proof=%Q,pck=%Q where job=%d and state='preparing'",
                a.sha, a.private_sha, a.origin.attempt, a.origin.seal, a.origin.pack, job);
        CHECK(sqlite3_changes(db) == 1);
        ptm_event(0, "assembly-prepared", ptm_text("select json_object('job',%d)", job));
        ptm_sql("commit");
        if (inject(job, "interrupt-before"))
            _exit(82);
    }
    if (!stage_name(job, dir) || !join_path(destination, home, "assembly")) {
        failed_job(job, "path.invalid");
        return;
    }
    if (!admitted())
        return;
    bool staged = !lstat(dir, &(struct stat){0});
    if (staged) {
        if (!verify_files(db, home, dir, simulated, job, &a) || !prepared(job, &a) || !owned_job(job) ||
            inject(job, "publish") || renamex_np(dir, destination, RENAME_EXCL)) {
            failed_job(job, "publish.conflict");
            return;
        }
        if (inject(job, "interrupt-after"))
            _exit(83);
    }
    // A crash after rename is recoverable only from the exact prepared record.
    if (!verify_files(db, home, destination, simulated, job, &a) || !prepared(job, &a) ||
        !owned_job(job)) {
        failed_job(job, "publish.binding");
        return;
    }
    if (!admitted())
        return;
    ptm_sql("begin immediate");
    if (!prepared(job, &a) || !owned_job(job) || inject(job, "commit")) {
        ptm_sql("rollback");
        failed_job(job, "publish.commit");
        return;
    }
    ptm_event(0, "assembly-published", a.receipt);
    i64 seq = sqlite3_last_insert_rowid(db);
    ptm_sql("insert into assembly values(1,%d,%Q,%Q,%d,%Q,%Q,%Q,%Q,%Q,%lld);"
            "update assembly_jobs set state='published',finished_ns=%lld where job=%d",
            job, a.origin.run, a.origin.plan, a.origin.attempt, a.origin.seal, a.origin.pack, a.sha,
            a.private_sha, a.manifest, seq, ptm_now(), job);
    ptm_sql("commit");
}

static const ptm_runtime *binding(sqlite3 *sql, int id, const ptm_assembly *a) {
    char point[64];
    if (!row(sql, sqlite3_mprintf("select point from attempts where id=%d", id), point, sizeof point))
        return NULL;
    int role = ptm_metal_role(point);
    return role > 0 ? &a->side[role - 1] : NULL;
}
bool ptm_bound_launch(sqlite3 *sql, int id, const ptm_assembly *a) {
    const ptm_runtime *r = binding(sql, id, a);
    if (!r || id <= a->origin.attempt)
        return false;
    return row(
        sql,
        sqlite3_mprintf(
            "select 1 from attempts t join steps s on t.point=s.id join runtime_bindings b "
            "on t.id=b.attempt join events e on e.attempt=t.id and e.kind='launch',control c "
            "where t.id=%d and t.boot=c.boot and e.boot=t.boot and t.input_hash=c.hash and "
            "c.run=%Q and c.hash=%Q and b.role='%c' and s.sha=b.source_sha and s.sha=%Q and "
            "b.launch_sha=t.image_sha and t.image_sha=%Q and b.assembly_sha=%Q and b.export_attempt=%d "
            "and b.pck=%Q and b.clock_sha=%Q and b.clock_dev=%lld and b.clock_inode=%lld and "
            "e.source=t.parent and e.detail->>'confirmed'=1 and e.detail->>'sha'=t.image_sha and "
            "e.detail->>'pid'=t.pid and e.detail->>'birth_us'=t.birth and e.detail->>'parent'=t.parent "
            "and e.detail->>'argv_sha256'=b.argv_sha and e.detail->>'assembly_sha256'=b.assembly_sha "
            "and e.seq>(select published_seq from assembly)",
            id, a->origin.run, a->origin.plan, r->role, r->source_sha, r->launch_sha, a->sha,
            a->origin.attempt, a->origin.pack, r->clock_sha, r->clock_dev, r->clock_inode),
        NULL, 0);
}
bool ptm_receipt_binding(sqlite3 *sql, const char *root, int id, const ptm_assembly *a, char *body,
                         size_t cap) {
    const ptm_runtime *r = binding(sql, id, a);
    size_t n = strlen(body);
    if (!r || n < 2 || !SAME(body + n - 2, "}\n"))
        return false;
    size_t count = 0;
    char windows[PATH_MAX], original[65], projected[65], drain[65];
    if (snprintf(windows,sizeof windows,"%s/watch/windows/%d.drain.json",root,id)>=PATH_MAX ||
        !ptm_hash(windows,drain))
        return false;
    if (snprintf(windows, sizeof windows, "%s/watch/windows/%d.jsonl", root, id) >= PATH_MAX ||
        !ptm_hash(windows, original))
        return false;
    char *public_rows = ptm_public_windows(root, id, r->clock_dev, r->clock_inode, &count);
    if (!public_rows)
        return false;
    bool complete = count && strlen(public_rows) == count;
    sha_text(public_rows, projected);
    free(public_rows);
    if (!complete)
        return false;
    n -= 2;
    int extra = snprintf(body + n, cap - n,
                         ",\"assembly_sha256\":\"%s\",\"export_attempt\":%d,"
                         "\"pck_sha256\":\"%s\",\"launch_image_sha256\":\"%s\","
                         "\"role\":\"%c\",\"pack_open_observed\":false,"
                         "\"windows_sha256\":\"%s\",\"public_windows_sha256\":\"%s\","
                         "\"drain_sha256\":\"%s\"}\n",
                         a->sha, a->origin.attempt, a->origin.pack, r->launch_sha, r->role, original,
                         projected,drain);
    return extra > 0 && (size_t)extra < cap - n;
}
bool ptm_bound_evidence(sqlite3 *sql, const char *root, int id, const ptm_assembly *a) {
    const ptm_runtime *r = binding(sql, id, a);
    if (!r || !ptm_bound_launch(sql, id, a))
        return false;
    char dir[PATH_MAX], file[PATH_MAX], pin[65];
    if (snprintf(dir, sizeof dir, "%s/attempts/%d", root, id) >= PATH_MAX ||
        !join_path(file, dir, "metal-result.json") ||
        !row(sql,
             sqlite3_mprintf(
                 "select t.proof_sha from attempts t join events e on "
                 "e.attempt=t.id and e.kind='metal-seal' and e.detail=t.proof_sha where t.id=%d "
                 "and t.stream_ok=1 and t.phase='committed' and t.raw=0 and t.cause='' and t.arm_ok=1 "
                 "and exists(select 1 from events where attempt=t.id and kind='waitpid' and "
                 "source=t.parent and detail->>'raw'=0) and exists(select 1 from events "
                 "where attempt=t.id and kind='tail' and detail='complete')",
                 id),
             pin, sizeof pin) ||
        !exact_file(file, pin))
        return false;
    char *b = ptm_read(file, 8192, NULL);
    char raw[PATH_MAX], asset[65], score[65] = "", stdout_hash[65], win[65], drain[65]="";
    bool required=row(sql,sqlite3_mprintf("select 1 from run_facts where key='window_queue'"),NULL,0);
    bool ok =
        b && (!required || (snprintf(file,sizeof file,"%s/watch/windows/%d.drain.json",root,id)<PATH_MAX &&
                           ptm_hash(file,drain) && exact_file(file,drain))) &&
        snprintf(file, sizeof file, "%s/watch/windows/%d.jsonl", root, id) < PATH_MAX &&
        ptm_hash(file, win) && join_path(raw, dir, "raw") && join_path(file, raw, "run.json") &&
        ptm_hash(file, asset) && join_path(file, dir, "stdout.log") && ptm_hash(file, stdout_hash) &&
        (row(sql,
             sqlite3_mprintf("select 1 from attempts where id=%d and "
                             "pair_id is null",
                             id),
             NULL, 0) ||
         !ptm_score_binding(raw, score)) &&
        row(sql,
            sqlite3_mprintf(
                "select 1 from attempts t,(select %Q body) where t.id=%d and "
                "body->>'run_id'=%Q and body->>'attempt'=t.id and body->>'pid'=t.pid and "
                "body->>'birth_us'=t.birth and body->>'point'=t.point and body->>'result'=0 and "
                "body->>'role'='%c' and body->>'launch_image_sha256'=%Q and "
                "body->>'assembly_sha256'=%Q "
                "and body->>'pck_sha256'=%Q and body->>'export_attempt'=%d and "
                "body->>'asset_sha256'=%Q and body->>'score_sha256'=%Q and body->>'stdout_sha256'=%Q "
                "and body->>'windows_sha256'=%Q and coalesce(body->>'drain_sha256','')=%Q",
                b, id, a->origin.run, r->role, r->launch_sha, a->sha, a->origin.pack, a->origin.attempt,
                asset, score, stdout_hash, win,drain),
            NULL, 0);
    free(b);
    return ok;
}
// This is the last potentially expensive check before entering the short
// pair commit transaction. Reload the first arm, never splice across groups.
bool ptm_assembly_pair(int id) {
    int first = ptm_int("select first_id from pair_groups where state='open' and second_id=%d", id);
    if (!first)
        return true;
    ptm_assembly a;
    return ptm_assembly_read(db, home, simulated, &a) && ptm_bound_evidence(db, home, first, &a) &&
           ptm_bound_launch(db, id, &a);
}

// 1 verified, 0 not yet published, -1 missing/changed. Never rewrite a
// historical decision. A damaged shared assembly invalidates every derived arm.
int ptm_assembly_project(i64 cutoff, ptm_assembly *a) {
    if (!ptm_int("select protocol=3 from control"))
        return 0;
    int published = ptm_int("select count(*) from events where kind='assembly-published' "
                            "and wall_ns<=%lld",
                            cutoff);
    if (!published && !ptm_int("select count(*) from chosen c join steps s on s.id=c.point "
                               "where s.ord>=6 and c.pid is not null"))
        return 0;
    bool valid = published == 1 && ptm_assembly_read(db, home, simulated, a);
    int id = 0;
    while ((id = ptm_int("select min(c.id) from chosen c join steps s on s.id=c.point "
                         "where c.arm_ok=1 and s.ord>=6 and c.id>%d",
                         id))) {
        if (valid && ptm_bound_evidence(db, home, id, a))
            continue;
        ptm_sql("update chosen set eligible=0 where (pair_id,pair_attempt) in "
                "(select pair_id,pair_attempt from chosen where id=%d);"
                "update chosen set arm_ok=0,eligible=0,reason='score.evidence.changed' where id=%d",
                id, id);
    }
    return valid ? 1 : -1;
}
