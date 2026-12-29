#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#include "vault.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <uuid/uuid.h>

/* Each complete event has one immutable final name. New writes become visible
   only after flushing the staging file. Power loss may leave .part files.
   They are preserved as evidence and never treated as complete events. */
static const char event_query[] =
    "select seq,json_object('seq',seq,'wall_ns',wall_ns,'mono_ns',mono_ns,"
    "'offset_s',utc_offset,'boot',boot,'source',source,'attempt',attempt,"
    "'kind',kind,'detail',detail)||char(10) from events where seq<=? order by seq";

static bool valid_id(const char *value) {
    const char *allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.";
    return value && *value && value[0]!='.' && strlen(value)<=96 && !value[strspn(value,allowed)];
}

static int directory(int parent, const char *path) {
    struct stat st;
    int fd = openat(parent,path,O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return -1;
    if (fstat(fd,&st) || st.st_uid!=getuid() || (st.st_mode & 077)) {
        close(fd);
        errno = EACCES;
        return -1;
    }
    return fd;
}

static int root(const char *path) {
    char canonical[PATH_MAX];
    if (!path || path[0]!='/' || !realpath(path,canonical) || strcmp(path,canonical)) return -1;
    return directory(AT_FDCWD,path);
}

static int run_directory(int parent, const char *run) {
    if (mkdirat(parent,run,0700) && errno!=EEXIST) return -1;
    return directory(parent,run);
}

enum { CONFLICT = -1, ABSENT = 0, IDENTICAL = 1 };
static int compare(int parent, const char *name, const void *data, size_t length) {
    int fd = openat(parent,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (fd<0) return errno==ENOENT ? ABSENT : CONFLICT;
    struct stat st;
    bool ok = !fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_uid==getuid() &&
              st.st_size==(off_t)length;
    char buffer[8192];
    for (size_t pos=0; ok && pos<length;) {
        size_t left = length-pos;
        ssize_t n = read(fd,buffer,left<sizeof buffer ? left : sizeof buffer);
        if (n<0 && errno==EINTR) continue;
        if (n<=0 || memcmp(buffer,(const char *)data+pos,(size_t)n)) { ok=false; break; }
        pos += (size_t)n;
    }
    close(fd);
    return ok ? IDENTICAL : CONFLICT;
}

static int publish(int dir, const char *name, const void *data, size_t n) {
    int previous = compare(dir,name,data,n);
    if (previous==IDENTICAL) return 0;
    if (previous==CONFLICT) return -1;
    uuid_t id;
    char uuid[37], partial[160];
    uuid_generate(id);
    uuid_unparse_lower(id,uuid);
    snprintf(partial,sizeof partial,".%s.%s.part",name,uuid);
    int fd = openat(dir,partial,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0) return -1;
    size_t written = 0;
    while (written<n) {
        ssize_t count = write(fd,(const char *)data+written,n-written);
        if (count<0 && errno==EINTR) continue;
        if (count<=0) break;
        written += (size_t)count;
    }
    bool saved = written==n && !fsync(fd);
    if (close(fd) || !saved) return -1;
    if (renameatx_np(dir,partial,dir,name,RENAME_EXCL)) return -1;
    return fsync(dir);
}

/* A validated marker binds the first successful mount. Pin the filesystem
   UUID in the emergency area as well so copying the marker to a different
   APFS volume cannot change the destination during this run. */
static bool volume_matches(int primary, int spool, const char *identity) {
    char marker[100], pin[152];
    snprintf(marker,sizeof marker,"%s\n",identity);
    if (compare(primary,".ptm-volume-id",marker,strlen(marker))!=IDENTICAL &&
        compare(primary,".ptm-volume-id",identity,strlen(identity))!=IDENTICAL) return false;
    struct attrlist attrs = {.bitmapcount=ATTR_BIT_MAP_COUNT,.volattr=ATTR_VOL_INFO|ATTR_VOL_UUID};
    struct { uint32_t size; uuid_t uuid; } data;
    if (fgetattrlist(primary,&attrs,&data,sizeof data,0) || data.size!=sizeof data ||
        uuid_is_null(data.uuid)) return false;
    char uuid[37];
    uuid_unparse_lower(data.uuid,uuid);
    snprintf(pin,sizeof pin,"%s %s\n",identity,uuid);
    return !publish(spool,".volume",pin,strlen(pin));
}

static int copy_events(sqlite3 *db, sqlite3_int64 cutoff, int primary, int spool, int result) {
    sqlite3_stmt *query = NULL;
    if (sqlite3_prepare_v2(db,event_query,-1,&query,NULL)!=SQLITE_OK) return PTM_VAULT_ERROR;
    sqlite3_bind_int64(query,1,cutoff);
    sqlite3_int64 previous = 0;
    int step;
    while ((step=sqlite3_step(query))==SQLITE_ROW) {
        sqlite3_int64 seq = sqlite3_column_int64(query,0);
        const unsigned char *json = sqlite3_column_text(query,1);
        int size = sqlite3_column_bytes(query,1);
        if (!json || size<2 || size>4*1024*1024 || seq<=0 || seq-1!=previous) break;
        char name[48];
        snprintf(name,sizeof name,"%020lld.jsonl",seq);
        /* The authoritative ledger and every previously spooled byte must
           agree. Different content at the same sequence number is not a retry. */
        int pending = compare(spool,name,json,(size_t)size);
        if (pending==CONFLICT) break;
        if (result==PTM_VAULT_SYNCED) {
            int existing = compare(primary,name,json,(size_t)size);
            if (existing==CONFLICT) {
                if (pending==ABSENT) (void)publish(spool,name,json,(size_t)size);
                break;
            }
            if (existing==ABSENT && publish(primary,name,json,(size_t)size))
                result = PTM_VAULT_EMERGENCY;
        }
        if (result!=PTM_VAULT_SYNCED && pending==ABSENT && publish(spool,name,json,(size_t)size)) break;
        previous = seq;
    }
    int finalized = sqlite3_finalize(query);
    return step==SQLITE_DONE && previous==cutoff && finalized==SQLITE_OK ? result : PTM_VAULT_ERROR;
}

int ptm_vault_sync(const char *primary, const char *emergency, const char *identity, sqlite3 *db) {
    if (!primary || !*primary) return PTM_VAULT_SYNCED;
    if (!db || !valid_id(identity) || !emergency || !strcmp(primary,emergency)) return PTM_VAULT_ERROR;
    sqlite3_stmt *meta = NULL;
    const char *get_meta = "select run,coalesce((select max(seq) from events),0) from control";
    if (sqlite3_prepare_v2(db,get_meta,-1,&meta,NULL)!=SQLITE_OK) return PTM_VAULT_ERROR;
    char run[100] = "";
    sqlite3_int64 cutoff = 0;
    if (sqlite3_step(meta)==SQLITE_ROW) {
        const char *value = (const char *)sqlite3_column_text(meta,0);
        if (valid_id(value) && (int)strlen(value)==sqlite3_column_bytes(meta,0)) strlcpy(run,value,sizeof run);
        cutoff = sqlite3_column_int64(meta,1);
    }
    if (sqlite3_finalize(meta)!=SQLITE_OK || !*run || cutoff<0) return PTM_VAULT_ERROR;
    int backup = root(emergency);
    if (backup<0) return PTM_VAULT_ERROR;
    int spool = run_directory(backup,run);
    close(backup);
    if (spool<0) return PTM_VAULT_ERROR;
    if (flock(spool,LOCK_EX|LOCK_NB)) { close(spool); return PTM_VAULT_ERROR; }
    int source = root(primary), target = -1, result = PTM_VAULT_EMERGENCY;
    if (source>=0) {
        if (!volume_matches(source,spool,identity)) result = PTM_VAULT_WRONG_VOLUME;
        else if ((target=run_directory(source,run))>=0) result = PTM_VAULT_SYNCED;
        close(source);
    }
    result = copy_events(db,cutoff,target,spool,result);
    if (target>=0) close(target);
    close(spool);
    return result;
}
