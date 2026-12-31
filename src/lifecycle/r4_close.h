#pragma once
#include <errno.h>
#include <sqlite3.h>
#include <unistd.h>

/* The service owns the last writer, PID marker and exclusive lock.
 * A closed lifecycle row can precede SQLite's natural WAL close. Do not
 * release either observer barrier while the connection can still write.
 * Never touch WAL or SHM directly, or request a checkpoint. */
static inline int r4_close_owner(sqlite3 **writer,int lock) {
    if (!writer || !*writer || lock<0)return SQLITE_MISUSE;
    int rc=sqlite3_close(*writer);
    if (rc!=SQLITE_OK)return rc;
    *writer=NULL;
    if (unlink("pids.txt") && errno!=ENOENT)return SQLITE_IOERR_DELETE;
    if (close(lock))return SQLITE_IOERR_CLOSE;
    return SQLITE_OK;
}
