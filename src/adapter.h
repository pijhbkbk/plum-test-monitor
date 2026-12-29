#ifndef PTM_ADAPTER_H
#define PTM_ADAPTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Names and paths are borrowed for the duration of the call. All calls return
 * zero on success, nonzero on missing / invalid evidence or I/O failure.
 * No function here starts a process or grants a live measurement. */
int ptm_adapter_plan(const char *json);
int ptm_adapter_emit(const char *plan_path, const char *step_id, const char *attempt_dir);
int ptm_adapter_verify(const char *plan_path, const char *step_id, const char *attempt_dir);

#define PTM_MS INT64_C(1000000)
#define PTM_SECOND INT64_C(1000000000)
#define PTM_HEALTH_PERIOD_NS (4800 * PTM_MS)
#define PTM_HEALTH_LIMIT_NS (5500 * PTM_MS)

/* Serialized on the caller's event loop. Absolute timestamps are nanoseconds
 * in one clock domain. Zero means missing, including for clock origins. */
typedef enum {
    PTM_HANDSHAKE, PTM_REQUEST, PTM_TABLE, PTM_R10_TABLE, PTM_CORE, PTM_HEALTH
} ptm_channel;
typedef enum {
    PTM_WAIT, PTM_ACCEPT, PTM_EXPIRED, PTM_CANCELLED, PTM_LOST
} ptm_status;
typedef enum {
    PTM_NO_CHANGE, PTM_TABLE_GAP, PTM_PROTECTION_GAP, PTM_R10_STOP
} ptm_impact;

typedef struct {
    uint64_t request, generation;
    int64_t queued_ns, created_ns, first_ns, last_ns, decoded_ns, identity_ns, committed_ns;
    bool valid, complete;
} ptm_reply;

typedef struct {
    uint64_t request, generation;
    ptm_channel channel;
    int64_t deadline_ns, queued_ns, created_ns, terminal_ns, cleanup_ns;
    ptm_status status;
} ptm_gate;

/* sample_ns and health_ns impose any applicable earlier absolute caps.
 * R10 uses create return as local origin. Other channels use queue time
 * (request), sampling start (core), or last accepted commit (health). */
ptm_gate ptm_gate_new(ptm_channel channel, uint64_t request, uint64_t generation,
                      int64_t queued_ns, int64_t created_ns, int64_t sample_ns, int64_t health_ns);
ptm_status ptm_gate_update(ptm_gate *gate, int64_t now_ns, const ptm_reply *reply, ptm_status event);
bool ptm_gate_cleanup(ptm_gate *gate, const ptm_reply *reply, int64_t now_ns);
ptm_impact ptm_gate_impact(const ptm_gate *gate);

typedef struct {
    int64_t last_ns, blind_from_ns, blind_until_ns, held_at_ns;
    uint64_t generation;
    bool held;
} ptm_watch;
bool ptm_watch_update(ptm_watch *watch, const ptm_gate *core, bool protection);

/* A contaminated interval remains ineligible even if focus later returns. */
typedef struct {
    int64_t launch_ns, draw_ns, proof_ns, lost_ns, last_ns;
} ptm_window;
ptm_status ptm_window_update(ptm_window *window, int64_t now_ns,
                             bool focus, bool first_draw, bool proof);

typedef struct {
    size_t count, long_count;
    uint64_t duration_ns, p99_ns, max_ns;
    double fps, low_fps;
} ptm_score;
/* The interval array remains in the original observation order. CPU values
 * are observations only and never enter the distribution. */
int ptm_score_frames(const uint64_t *interval_ns, size_t count, ptm_score *out);
#endif
