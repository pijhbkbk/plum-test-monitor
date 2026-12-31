#pragma once
#include "adapter.h"
#include "r2_watch_scope.h"
#include <limits.h>
#include <stdatomic.h>
/* The decision vocabulary is part of the frozen diagnostic policy. No PID,
 * errno, signal number, thread name or packet number is a symptom class. */
enum ptm33_cause {
    M33_OK, M33_EMERGENCY, M33_OWNER, M33_GATE, M33_STOP, M33_WATCH,
    M33_CORE, M33_HEALTH, M33_TRANSPORT, M33_ENV, M33_INTEGRITY,
    M33_REQUIRED_ACCESS, M33_FIRST_DRAW, M33_TARGET_TIMEOUT, M33_PERMISSION, M33_PERMISSION_ZERO,
    M33_WINDOW, M33_FOCUS, M33_PAGING, M33_INPUT, M33_TABLE, M33_TELEMETRY,
    M33_JOIN_UNKNOWN, M33_CAUSES
};
static inline const char *ptm33_reason(int c) {
    static const char *const labels[M33_CAUSES] = {
        "ok","device.emergency","target.identity","gate.unavailable","operator.stop","watch.unavailable",
        "core.timeout","health.expired","transport.unavailable","device.conditions","evidence.critical",
        "permission.required","draw.timeout","target.timeout","permission.expired","permission.zero","window.missing",
        "scene.focus","paging.change","input.activity","table.missing","telemetry.gap","concurrent.unknown"
    };
    return c>=0&&c<M33_CAUSES?labels[c]:"unknown-critical";
}
typedef enum { M33_CONTINUE, M33_NOTE, M33_REJECT, M33_RECLAIM, M33_PROTECT } ptm33_action;
static inline ptm33_action ptm33_decision(int reason,bool verified_independent,bool measuring) {
    if(reason==M33_EMERGENCY)return M33_PROTECT;
    if(!verified_independent)return M33_RECLAIM;
    switch(reason) {
    case M33_OK:return M33_CONTINUE;
    case M33_TABLE:case M33_TELEMETRY:return M33_NOTE;
    case M33_PERMISSION:case M33_PERMISSION_ZERO:case M33_WINDOW:case M33_FOCUS:
    case M33_PAGING:case M33_INPUT:return measuring?M33_REJECT:M33_NOTE;
    default:return M33_RECLAIM;
    }
}
static inline long long ptm33_next(long long due,long long now,unsigned long long *skipped) {
    const long long period=PTM_HEALTH_PERIOD_NS;
    *skipped=0;
    if(due<=0||now<due||now>LLONG_MAX-period)return 0;
    *skipped=(unsigned long long)((now-due)/period);
    return due+((long long)*skipped+1)*period;
}
/* The isolated test owns these stop timestamps. No shared memory. */
enum { M33_ATTEMPTS = 4 };
typedef struct {
    atomic_llong emergency_ns, operator_stop_ns;
    atomic_int active;
    struct {
        atomic_llong at[M33_CAUSES], published[M33_CAUSES];
    } notices[M33_ATTEMPTS];
} ptm33_bus;
static inline int ptm33_session_stop(const ptm33_bus *b) {
    if(!b)return M33_INTEGRITY;
    if(atomic_load(&b->emergency_ns))return M33_EMERGENCY;
#if PTM_WATCH_SCHEMA >= 5
    if(atomic_load(&b->operator_stop_ns))return M33_STOP;
#endif
    return M33_OK;
}
