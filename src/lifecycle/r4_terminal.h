
#pragma once
#include "m33_window.h"
#include <stdatomic.h>
/* The regular enumeration remains on its old phase. If the same underlying
 * ID is already being queried, report an unresolved interval, not a second
 * concurrent query or a borrowed answer. */
static inline bool r4_claim_lookup(atomic_int *busy,int original) {
    int empty=0;
    return original>0 && atomic_compare_exchange_strong(busy,&empty,original);
}
static inline bool r4_finish_lookup(atomic_int *busy,int original) {
    return original>0 && atomic_compare_exchange_strong(busy,&original,0);
}
/* This signal can explain a later transition. It cannot change any field
 * of the original periodic line, the vote, coverage or wait time. */
enum r4_status { R4_END_UNKNOWN=-1, R4_END_NO_ID, R4_END_EXISTS, R4_END_REPLACED };
typedef struct {
    int pid,attempt,window,sequence,slot,generation;
    long long birth,present,receipt,due,latest,topology,access,grant;
} r4_followup;
static inline bool r4_tail_plan(const ptm_observation *v,const ptm_observation *off,
                                long long receipt, long long now, r4_followup *out) {
    if(receipt<=0 || !ptm33_present(v) || v->begin_ns<=receipt ||
       v->front_value!=1 || v->foreground!=1 || !v->display || !v->permission ||
       off->query!=M33_NO_TARGET || off->scanned<=0 || off->level_zero || off->onsite ||
       off->surface!=2 || off->prior_exists!=1 || off->prior_id!=v->window_id ||
       off->front_seq!=v->front_seq+1 || off->display_id!=v->display_id ||
       off->owner.attempt!=v->owner.attempt || off->owner.birth_us!=v->owner.birth_us ||
       off->owner.pid!=v->owner.pid || off->generation!=v->generation || off->slot!=v->slot ||
       !off->permission || !off->display || off->topology_before!=v->topology_after ||
       off->topology_before!=off->topology_after || off->permission_epoch!=v->permission_end_epoch ||
       off->permission_epoch!=off->permission_end_epoch || off->lookup_begin_ns<=receipt ||
       off->lookup_end_ns<off->lookup_begin_ns || now<off->lookup_end_ns ||
       off->due_ns<=0 || off->due_ns>LLONG_MAX-50*PTM_MS ||
       off->begin_ns<=0 || off->begin_ns>LLONG_MAX-240*PTM_MS)return false;
    long long phase=off->due_ns+50*PTM_MS;
    long long last=off->begin_ns+240*PTM_MS;
    if(phase<last)last=phase;
    if(last-now<4*PTM_MS)return false;
    *out=(r4_followup){off->owner.pid,off->owner.attempt,off->prior_id,(int)off->front_seq,
        off->slot,off->generation,off->owner.birth_us,off->lookup_end_ns,receipt,
        now+(last-now)/2,last,off->topology_after,off->permission_end_epoch,off->permit_end_gen};
    return true;
}
static inline int r4_tail_fact(const r4_followup *p,int value,long long before,long long after,
                               long long reaped,bool identity,bool continuous) {
    if (!identity || !continuous || before<p->due || before<=p->present ||
        after<before || after>=p->latest || (reaped && after>=reaped) ||
        (value!=R4_END_NO_ID && value!=R4_END_EXISTS))return R4_END_UNKNOWN;
    return value;
}
int ptm_r4_prior_lookup(const r4_followup *q);
