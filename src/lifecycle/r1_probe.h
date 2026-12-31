#pragma once
#include <time.h>
#include <stdbool.h>
#include <stddef.h>
#include "r2_watch_scope.h"

// Only scalar timings cross the service boundary. No display objects, input
// values, foreign identities or cached configuration are retained.
enum {R1_QUERY_START,R1_ONLINE,R1_ROLE,R1_BOUNDS,R1_MODE,R1_IDENTITY,R1_SINGLE,R1_PROBES};
#if PTM_WATCH_SCHEMA >= 5
typedef struct { long long begin_ns,end_ns,cpu_ns; } r2_display_call;
#endif
typedef struct {
    long long ns[R1_PROBES],cpu[R1_PROBES];
#if PTM_WATCH_SCHEMA >= 5
    int panels;
    long long topology_begin,topology_end;
    r2_display_call mode[2],identity[2];
#endif
} r1_probe;
typedef struct {
    void *bytes;
    size_t capacity;
    unsigned allocations;
} r1_scratch;
static inline void r1_stamp(r1_probe *r,unsigned k) {
    if(!r||k>=R1_PROBES)return;
    struct timespec ts;
    r->ns[k]=(long long)clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    r->cpu[k]=clock_gettime(CLOCK_THREAD_CPUTIME_ID,&ts)?-1:
        (long long)ts.tv_sec*1000000000LL+ts.tv_nsec;
}

#if PTM_WATCH_SCHEMA >= 5
static inline long long r2_probe_cpu(void) {
    struct timespec ts;
    return clock_gettime(CLOCK_THREAD_CPUTIME_ID,&ts)?-1:
        (long long)ts.tv_sec*1000000000LL+ts.tv_nsec;
}
static inline void r2_probe_begin(r2_display_call *t) {
    if(!t)return;
    t->cpu_ns=r2_probe_cpu();
    t->begin_ns=(long long)clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
}
static inline void r2_probe_end(r2_display_call *t) {
    if(!t)return;
    t->end_ns=(long long)clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    long long cpu=r2_probe_cpu();
    t->cpu_ns=t->cpu_ns>=0&&cpu>=t->cpu_ns?cpu-t->cpu_ns:-1;
}
#endif
