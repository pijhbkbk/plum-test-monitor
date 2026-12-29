#pragma once
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sqlite3.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PTM_BUILD
#define PTM_BUILD "local"
#endif

typedef long long i64;
extern sqlite3 *db;
extern char home[PATH_MAX], bin[PATH_MAX], session[128];
extern int simulated;
extern int metal_plan;
extern int legacy;
int ptm_live_valid(void);
int ptm_budget_available(const char *point);
int ptm_budget_fits(const char *point, i64 left);
bool ptm_entry_allowed(int metal, int fixture, int live, int tty, int resume);
bool ptm_same_confirmation(const char *expected, const char *response, const char *preview,
                           size_t size, const char *readback, size_t bytes);
int ptm_test_hook(const char *role, int id, char *out, size_t cap);
#define SAME(a, b) (strcmp((a), (b)) == 0)
#define CHECK(x)                                                                                       \
    do {                                                                                               \
        if (!(x))                                                                                      \
            ptm_die(#x);                                                                               \
    } while (0)
_Noreturn void ptm_die(const char *message);
i64 ptm_wall(void);
i64 ptm_now(void);
i64 ptm_birth(int pid);
int ptm_owns(pid_t pid, i64 birth, const char *boot);
int ptm_lock(const char *path);
void ptm_save(const char *path, const char *data);
char *ptm_read(const char *path, size_t limit, size_t *length); // caller frees
int ptm_hash(const char *path, char out[65]);
void ptm_db(const char *name);
void ptm_sql(const char *query, ...);
i64 ptm_int(const char *query, ...);
// Borrowed text until 32 further calls on the same thread. Main loop only.
const char *ptm_text(const char *query, ...);
void ptm_event(int attempt, const char *kind, const char *detail);
void ptm_plan(const char *data);
int ptm_image(const char *image, const char *hash, char path[PATH_MAX]);
void ptm_executor(void);
void ptm_host(void);
int ptm_export(const char *dest, const char *scope, const char *mode);
int ptm_emergency(const char *event);
int ptm_drain(int attempt, pid_t pid, i64 birth, int pipes[2], int timeout_ms, int stall_ms,
              int *status, const char **cause);
