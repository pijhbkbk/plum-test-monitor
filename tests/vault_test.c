#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#include "vault.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static int checks;
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"vault test failed line %d: %s errno=%d\n",__LINE__,#x,errno); exit(1); } ++checks; } while(0)
static const char id[] = "fixture-archive";
static char primary[PATH_MAX], emergency[PATH_MAX];

static void event(sqlite3 *db, int seq) {
    char sql[256];
    snprintf(sql,sizeof sql,
             "insert into events values(%d,100,90,0,'isolated',5,1,'test','line%cnext')",seq,'\n');
    CHECK(sqlite3_exec(db,sql,NULL,NULL,NULL)==SQLITE_OK);
}

static void write_file(const char *path, const char *content) {
    FILE *file = fopen(path,"wx");
    CHECK(file && fputs(content,file)>=0 && !fclose(file));
}

static int sync_now(sqlite3 *db) {
    return ptm_vault_sync(primary,emergency,id,db);
}

static void validate(const char *dir, int count) {
    for (int seq=1; seq<=count; ++seq) {
        char path[PATH_MAX], reference[256], obtained[256];
        snprintf(path,sizeof path,"%s/session/%020d.jsonl",dir,seq);
        snprintf(reference,sizeof reference,
            "{\"seq\":%d,\"wall_ns\":100,\"mono_ns\":90,\"offset_s\":0,\"boot\":\"isolated\","
            "\"source\":5,\"attempt\":1,\"kind\":\"test\",\"detail\":\"line\\nnext\"}\n",seq);
        FILE *file = fopen(path,"r");
        CHECK(file && fgets(obtained,sizeof obtained,file) && !strcmp(reference,obtained));
        CHECK(fgetc(file)==EOF && !ferror(file) && !fclose(file));
    }
}

static int parts(const char *dir, off_t size) {
    DIR *listing = opendir(dir);
    CHECK(listing);
    struct dirent *item;
    int count = 0;
    while ((item=readdir(listing))) {
        if (!strstr(item->d_name,".part")) continue;
        struct stat info;
        CHECK(!fstatat(dirfd(listing),item->d_name,&info,AT_SYMLINK_NOFOLLOW) && info.st_size==size);
        ++count;
    }
    CHECK(!closedir(listing));
    return count;
}

int main(int argc, char **argv) {
    umask(077);
    char work[PATH_MAX];
    const char *out = argc==2 ? argv[1] : getenv("TMPDIR");
    CHECK(out && *out=='/' && snprintf(work,sizeof work,"%s/vault-XXXXXX",out)<PATH_MAX);
    CHECK(mkdtemp(work) && !chdir(work));
    CHECK(!mkdir("primary",0700) && !mkdir("spool",0700));
    CHECK(realpath("primary",primary) && realpath("spool",emergency));
    write_file("primary/.ptm-volume-id","fixture-archive\n");
    sqlite3 *db;
    CHECK(sqlite3_open(":memory:",&db)==SQLITE_OK);
    CHECK(sqlite3_exec(db,"create table control(run);insert into control values('session');"
        "create table events(seq integer primary key,wall_ns,mono_ns,utc_offset,boot,source,attempt,kind,detail);",
        NULL,NULL,NULL)==SQLITE_OK);
    event(db,1);
    CHECK(ptm_vault_sync(NULL,NULL,NULL,NULL)==PTM_VAULT_SYNCED);
    CHECK(access("primary/session",F_OK) && access("spool/session",F_OK));
    CHECK(sync_now(db)==PTM_VAULT_SYNCED);
    validate("primary",1);
    CHECK(!rename("primary","absent"));
    event(db,2);
    CHECK(sync_now(db)==PTM_VAULT_EMERGENCY);
    validate("spool",2);
    CHECK(!mkdir("primary",0700));
    write_file("primary/.ptm-volume-id","wrong-volume\n");
    event(db,3);
    CHECK(sync_now(db)==PTM_VAULT_WRONG_VOLUME);
    CHECK(access("primary/session",F_OK) && errno==ENOENT);
    validate("spool",3);
    CHECK(!rename("primary","wrong") && !rename("absent","primary"));
    CHECK(sync_now(db)==PTM_VAULT_SYNCED);
    validate("primary",3);
    struct stat before, after;
    const char *first = "primary/session/00000000000000000001.jsonl";
    CHECK(!stat(first,&before));
    CHECK(sync_now(db)==PTM_VAULT_SYNCED);
    CHECK(!stat(first,&after) && before.st_ino==after.st_ino &&
          before.st_mtimespec.tv_sec==after.st_mtimespec.tv_sec &&
          before.st_mtimespec.tv_nsec==after.st_mtimespec.tv_nsec);
    validate("spool",3);
    printf("PTM-21 seq=1 primary, 2 offline, 3 wrong-marker; wrong_written=0 restored=1..3 replay_unchanged=1 checks=%d\n",checks);
    int start = checks;
    event(db,4);
    /* Process-local short write. Neither the filesystem nor the parent process
       has a reduced quota. No other writer or target participates. */
    struct rlimit original;
    CHECK(!getrlimit(RLIMIT_FSIZE,&original));
    struct rlimit tiny = original;
    tiny.rlim_cur = 12;
    void (*previous)(int) = signal(SIGXFSZ,SIG_IGN);
    CHECK(previous!=SIG_ERR);
    CHECK(!fflush(stdout) && !setrlimit(RLIMIT_FSIZE,&tiny));
    int limited = sync_now(db);
    CHECK(!setrlimit(RLIMIT_FSIZE,&original));
    CHECK(signal(SIGXFSZ,previous)!=SIG_ERR);
    CHECK(limited==PTM_VAULT_ERROR);
    CHECK(parts("primary/session",12)==1 && parts("spool/session",12)==1);
    CHECK(access("primary/session/00000000000000000004.jsonl",F_OK) && errno==ENOENT);
    validate("primary",3);
    CHECK(sync_now(db)==PTM_VAULT_SYNCED);
    validate("primary",4);
    CHECK(parts("primary/session",12)==1 && parts("spool/session",12)==1);
    /* A gap or an unrelated file at the final name must remain visible. */
    event(db,6);
    CHECK(sync_now(db)==PTM_VAULT_ERROR);
    CHECK(access("primary/session/00000000000000000006.jsonl",F_OK) && errno==ENOENT);
    event(db,5);
    const char *wrong = "primary/session/00000000000000000005.jsonl";
    write_file(wrong,"different");
    CHECK(sync_now(db)==PTM_VAULT_ERROR);
    CHECK(!stat(wrong,&after) && after.st_size==9);
    CHECK(!rename(wrong,"preserved-conflict"));
    CHECK(sync_now(db)==PTM_VAULT_SYNCED);
    validate("primary",6);
    CHECK(sqlite3_close(db)==SQLITE_OK);
    printf("PTM-22 soft_file_limit=12 partial_primary=1 partial_spool=1 last_valid=3 "
           "missing_seq=5 blocked=6 conflict_preserved=1 recovered=1..6 checks=%d\n",checks-start);
    return 0;
}
