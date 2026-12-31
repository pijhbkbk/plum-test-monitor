#pragma once
/* All state belongs to the current isolated process. The only child is
 * a second copy of the test executable. The recorder borrows the host
 * until its join. There is no shared control service or signal sender. */
#if !defined(PG_TEST) || defined(PTM_FIELD_ONLY)
#error "Isolated recorder only"
#endif
#include "m33_policy.h"
#include "r1_wait.h"
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
typedef long long i64;
typedef struct {
    pthread_mutex_t lock;
    int initialized, id;
    atomic_int done;
    atomic_llong draw;
    ptm33_bus *bus;
    i64 waiter_start, waiter_end;
} ptm33_host;
extern ptm33_bus *ptm_formal_bus;
_Noreturn void ptm_die(const char *);
#define CHECK(x) do { if (!(x)) ptm_die(#x); } while (0)
i64 ptm_now(void);
const char *ptm_text(const char *query,...);
void ptm_formal_poll(int id,i64 stamp);
void ptm_event(int attempt,const char *kind,const char *detail);

static inline long long ptm_meter_now(void) {
    return (long long)clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
}
static inline void ptm33_first(atomic_llong *place,long long when) {
    long long old=atomic_load(place);
    while((!old||when<old)&&!atomic_compare_exchange_weak(place,&old,when)){}
}
static inline void ptm33_mark(ptm33_bus *b,int id,int reason,long long when) {
    if(!b||reason<=M33_OK||reason>=M33_CAUSES||when<=0)return;
    if(id>0&&id<M33_ATTEMPTS){
        ptm33_first(&b->notices[id].at[reason],when);
        ptm33_first(&b->notices[id].published[reason],ptm_meter_now());
    }
}
static inline pid_t ptm33_wait4(ptm33_host *s,pid_t pid,int *status,struct rusage *ru) {
    if(!s->initialized)return wait4(pid,status,WNOHANG,ru);
    pthread_mutex_lock(&s->lock);
    s->waiter_start=ptm_meter_now();
    pid_t w=wait4(pid,status,WNOHANG,ru);
    int err=errno;
    s->waiter_end=ptm_meter_now();
    if(w==pid || (w<0&&err!=EINTR)){
        atomic_store(&s->done,1);
        int id=s->id;
        atomic_compare_exchange_strong(&s->bus->active,&id,0);
    }
    pthread_mutex_unlock(&s->lock);
    errno=err;
    return w;
}
