#pragma once
#include <stdatomic.h>
#include <stdint.h>
#include <stdbool.h>
#include "adapter.h"
#include "r2_watch_scope.h"

// One producer owns the emission bins. One consumer owns the duplicate
// history. Published progress crosses threads by value, never by pointer.
typedef struct {
    atomic_ullong sent,consumed;
    atomic_llong first_raw,last_raw,last_ack,last_confirmed,oldest_pending;
    atomic_uint last_generation,last_sequence;
    unsigned long long high,peak_age,seen,filtered,invalid,duplicates,unkeyed;
    unsigned long long parse_ns,send_ns;
    unsigned generation;
    long long bin;
    unsigned count[10];
#if PTM_WATCH_SCHEMA >= 5
    /* One stable cell per lane and worker. Encoded generation plus state
     * prevents a previous close claimant from taking a replacement. */
    atomic_ullong phase;
    atomic_uint completion;
    atomic_llong object_ns;
    atomic_int first_error;
    atomic_ullong acknowledged;
#endif
} r1_flow;
typedef struct {
    long long stamp;
    uint64_t trace;
    int pid,kind,route;
} r1_event_key;
enum {R1_DEDUP=256};
typedef struct {
    r1_event_key records[R1_DEDUP];
    unsigned used;
} r1_recent;
static inline bool r1_seen(r1_recent *set,r1_event_key k) {
    if(!k.trace||k.stamp<=0)return false;
    for(unsigned i=0;i<R1_DEDUP&&i<set->used;i++){
        r1_event_key x=set->records[i];
        if(x.stamp==k.stamp&&x.trace==k.trace&&x.pid==k.pid&&x.kind==k.kind&&x.route!=k.route)return true;
    }
    set->records[set->used++%R1_DEDUP]=k;
    return false;
}
static inline int r1_lanes_valid(long long now,long long a,long long b,long long archive) {
    return a>0&&b>0&&archive>0&&now>=a&&now>=b&&now>=archive&&
        now-a<7*PTM_SECOND&&now-b<9*PTM_SECOND&&now-archive<=45*PTM_SECOND;
}
static inline bool r1_progress(unsigned generation,unsigned sequence,unsigned *previous,unsigned *number){
    if(!generation||!sequence||generation<*previous||
       (generation==*previous&&sequence<=*number))return false;
    *previous=generation;*number=sequence;return true;
}
