#ifndef PTM_WATCH_INTERNAL_H
#define PTM_WATCH_INTERNAL_H

#include "adapter.h"
#include <sqlite3.h>
#include <sys/types.h>

enum { PTM_WAITING = 1, PTM_EMERGENCY = 2, PTM_MARKS = 8, PTM_LANES = 5 };

typedef struct {
    char run[37];
    int fixture, worker, condition;
    long long birth, committed, generation;
    char reason[64];
} ptm_snapshot;

typedef struct {
    char run[37];
    int attempt, fixture, pid;
    long long birth_us, launch_ns, end_ns;
} ptm_instance;

typedef struct {
    ptm_instance owner;
    long long mono_ns;
    int focused, permission, display, onsite, window_id, x, y, width, height;
    unsigned long long clock_device, clock_inode;
} ptm_observation;

typedef struct {
    int screen, unlocked, ac, lid, low_power, thermal, pressure, permission;
    long long idle_ms, swapouts, swap_bytes;
    int ws;
    long long ws_birth;
} ptm_conditions;

typedef struct {
    unsigned masks[PTM_LANES];
    int invalid;
} ptm_delivery;

typedef struct {
    ptm_watch health;
    ptm_delivery delivery;
    int points;
    long long first_ns, stable_ns;
    bool qualified;
} ptm_readiness;

long long ptm_watch_time(void);
long long ptm_watch_birth(pid_t pid);
int ptm_write_status(const char *root, const ptm_snapshot *state);
int ptm_write_window(const char *root, const ptm_observation *row);
int ptm_record_marker(ptm_delivery *delivery, int lane, int number);
int ptm_received(const ptm_delivery *delivery);
int ptm_ready_update(ptm_readiness *state, const ptm_gate *core, bool protected, bool qualified);
int ptm_instance_lookup(sqlite3 *reader, int id, ptm_instance *instance);
int ptm_verify_windows(const char *root, const ptm_instance *instance, long long draw_ns,
                       const char *clock_path, char *why, size_t cap);
void ptm_watch_environment(ptm_conditions *conditions);
void ptm_watch_desktop(ptm_observation *row);
int ptm_screen_permission(void);
int ptm_watch_mapping(pid_t pid, const char *name, unsigned long long *dev, unsigned long long *ino);
enum {
    PTM_LOG_IGNORE,
    PTM_LOG_WARNING,
    PTM_LOG_FAULT,
    PTM_LOG_HEARTBEAT,
    PTM_LOG_WS,
    PTM_LOG_MARKER,
    PTM_LOG_FOOTER,
    PTM_LOG_INVALID
};
typedef struct {
    int kind, number, count, ws, pid;
    long long wall_ns;
} ptm_log_row;
ptm_log_row ptm_watch_parse(const char *line, size_t size, const char *nonce, int pid, int ws);
int ptm_watch_worker(const char *root);
#ifdef PTM_WATCH_TEST
int ptm_watch_channel_test(const char *root);
#endif

#endif
