#pragma once
#ifdef PTM_WATCH_INTERNAL_H
#error "Do not mix the legacy and R4 layouts in one translation unit"
#endif
#define PTM_WATCH_INTERNAL_H

#include "adapter.h"
#include "r1_probe.h"
#include "r2_watch_scope.h"
#ifdef PTM_R4
#include "r4_joint.h"
#endif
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
    int attempt, fixture, pid, front_schema, slot, generation;
    long long birth_us, launch_ns, end_ns;
} ptm_instance;

typedef struct {
    ptm_instance owner;
    long long mono_ns;
    int focused, permission, display, onsite, window_id, x, y, width, height;
    // focused is the historical compatibility bit, never a key-window attestation.
    int front_schema, foreground, key_window;
    unsigned front_seq;
    long long begin_ns, front_ns;
    unsigned long long clock_device, clock_inode;
    // R1 adds a source bracket, exact prior-window existence and queue arrival.
    // -1 unavailable; 0 verified absent; 1 eligible instance; 2 still exists.
    long long cg_begin_ns, cg_end_ns, arrived_ns, permission_generation;
    int prior_id, surface, level_zero;
    int slot,generation,query,scanned,target_windows,prior_exists,access_state;
    int first_id,first_x,first_y,first_width,first_height;
    int scene_focus,scene_drawable,scale,front_value;
    long long display_id,birth_before,birth_after,identity_ns,front_call_ns,front_return_ns;
    long long panel_begin_ns,panel_end_ns,console_end_ns,list_return_ns;
    long long lookup_begin_ns,lookup_end_ns,front_cpu_ns,observer_cpu_ns;
    long long due_ns,wake_ns,located_ns;
    r1_probe split;
    int front_group,permit_start,permit_end;
    long long permit_end_gen,permit_start_stamp,permit_end_stamp;
    long long topology_before,topology_after;
    long long permission_epoch,permission_end_epoch;
    long long front_requested_ns;
#if PTM_WATCH_SCHEMA >= 5
    /* -1 means no defensible geometric overlap count. Window pixels include
     * any title bar. Rendering dimensions are attested by the scene. */
    int occlusion,window_owner_pid,window_pixels_w,window_pixels_h;
#endif
#ifdef PTM_R4
    r4_rect precise;
    long long publish_ns;
    int lookup_coalesced; /* diagnostic only, recorded in the timing journal */
#endif
} ptm_observation;

typedef struct {
    int screen, unlocked, ac, lid, low_power, thermal, pressure, permission;
    long long idle_ms, swapouts, swap_bytes;
    int ws;
    long long ws_birth;
    long long probe_ns[6];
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

int ptm_record_marker(ptm_delivery *delivery, int lane, int number);
int ptm_received(const ptm_delivery *delivery);
int ptm_ready_update(ptm_readiness *state, const ptm_gate *core, bool protected, bool qualified);
enum { PTM_WINDOW_SLOTS = 128, PTM_WINDOW_LINE = 4096 };
int ptm_window_line(const ptm_observation *, char *, size_t);
bool ptm_r4_replay(const char *,const ptm_instance *,const r4_message *,long long);
bool ptm_r3_span(const char *,const ptm_instance *,long long,long long);
