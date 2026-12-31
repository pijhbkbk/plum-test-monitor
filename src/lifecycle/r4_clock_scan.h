#pragma once
#include "watch_internal.h"
#include <libproc.h>
#include <errno.h>
#include <mach/vm_prot.h>
#include <string.h>

/* Only the observation thread owns a walk. No VM region, path or descriptor
 * survives a step. The cursor records only how far a negative search got.
 * Partial results never attest a mapping. The owner is verified before and
 * after each sample by the observer, and again at a positive publication. */
enum { PTM_MAP_LIMIT=16384, PTM_MAP_WORK_NS=8000000 };
enum ptm_scan_result { PTM_SCAN_ERROR=-1, PTM_SCAN_EMPTY, PTM_SCAN_MATCH,
                       PTM_SCAN_CONTINUE, PTM_SCAN_LIMIT, PTM_SCAN_CHANGED };
typedef struct {
    ptm_instance owner;
    uint64_t address;
    unsigned count;
} ptm_scan_cursor;
typedef struct {
    long long began,ended;
    unsigned prior,queries;
    int result,error;
} ptm_scan_slice;

static inline bool ptm_scan_same(const ptm_instance *a,const ptm_instance *b) {
    return a->attempt==b->attempt && a->slot==b->slot && a->generation==b->generation &&
        a->fixture==b->fixture && a->pid==b->pid && a->birth_us==b->birth_us &&
        a->launch_ns==b->launch_ns && !a->end_ns && !b->end_ns &&
        a->run[0] && memcmp(a->run,b->run,sizeof a->run)==0;
}
static inline void ptm_scan_bind(ptm_scan_cursor *s,const ptm_instance *owner) {
    if(!s->count || !ptm_scan_same(&s->owner,owner))
        *s=(ptm_scan_cursor){.owner=*owner};
}
/* A process may map a library BEHIND an in-progress negative search.
 * Its first matched clock-backed request permits exactly one new traversal.
 * The caller must still verify the actual executable device and inode. */
static inline unsigned ptm_scan_after_request(ptm_scan_cursor *cursor,const ptm_instance *owner,
                                               long long request,long long now,long long *seen) {
    if(*seen || !request || request<=owner->launch_ns || request>now || owner->end_ns ||
       (cursor->count && !ptm_scan_same(&cursor->owner,owner)))return 0;
    *seen=request;
    unsigned previous=cursor->count;
    *cursor=(ptm_scan_cursor){.owner=*owner};
    return previous;
}
/* This is a cooperative work slice, not an acceptance deadline. The real
 * sample and identity timestamps, including the final system call, are still
 * checked against the original 240 ms limit. */
static inline bool ptm_scan_yield(long long start,long long now) {
    return start<=0 || now<start || now-start>=PTM_MAP_WORK_NS;
}
static inline int ptm_scan_region(pid_t pid,const char *name,uint64_t *address,
                                  unsigned long long *dev,unsigned long long *ino,int *error) {
    struct proc_regionwithpathinfo info;
    errno=0;
    int read_bytes=proc_pidinfo(pid,PROC_PIDREGIONPATHINFO,*address,&info,sizeof info);
    if(read_bytes!=(int)sizeof info){
        int rc=errno;
        if(error)*error=rc;
        return !read_bytes && (!rc||rc==EINVAL||rc==ENOENT)?PTM_SCAN_EMPTY:PTM_SCAN_ERROR;
    }
    const struct proc_regioninfo *v=&info.prp_prinfo;
    uint64_t next=v->pri_address+v->pri_size;
    if(!v->pri_size||next<=*address||next<v->pri_address)return PTM_SCAN_ERROR;
    *address=next;
    const char *path=info.prp_vip.vip_path;
    if(!(v->pri_protection&VM_PROT_EXECUTE) || !memchr(path,0,sizeof info.prp_vip.vip_path) ||
       !*path)return PTM_SCAN_CONTINUE;
    const char *base=strrchr(path,'/');
    if(!base||strcmp(base+1,name))return PTM_SCAN_CONTINUE;
    unsigned long long d=info.prp_vip.vip_vi.vi_stat.vst_dev;
    unsigned long long i=info.prp_vip.vip_vi.vi_stat.vst_ino;
    if(!d||!i)return PTM_SCAN_ERROR;
    *dev=d;*ino=i;
    return PTM_SCAN_MATCH;
}
static inline int ptm_mapping_full(pid_t pid,const char *name,
                                   unsigned long long *dev,unsigned long long *ino) {
    uint64_t address=0;
    for(unsigned i=0;i<PTM_MAP_LIMIT;i++){
        int r=ptm_scan_region(pid,name,&address,dev,ino,NULL);
        if(r!=PTM_SCAN_CONTINUE)return r==PTM_SCAN_MATCH;
    }
    return 0;
}
static inline ptm_scan_slice ptm_scan_clock(ptm_scan_cursor *s,const ptm_instance *owner,
                                            unsigned long long *dev,unsigned long long *ino) {
    *dev=*ino=0;
    ptm_scan_bind(s,owner);
    ptm_scan_slice t={.began=ptm_watch_time(),.prior=s->count,.result=PTM_SCAN_CHANGED};
    unsigned long long d=0,i=0;
    if(owner->pid>1 && owner->birth_us>0 && !owner->end_ns && owner->attempt>0 &&
       owner->launch_ns>0 && owner->launch_ns<=t.began && owner->run[0] &&
       ptm_watch_birth(owner->pid)==owner->birth_us) {
        while(s->count<PTM_MAP_LIMIT){
            ++s->count;++t.queries;
            t.result=ptm_scan_region(owner->pid,"libplum_clock.dylib",&s->address,&d,&i,&t.error);
            if(t.result!=PTM_SCAN_CONTINUE)break;
            if(s->count==PTM_MAP_LIMIT){t.result=PTM_SCAN_LIMIT;break;}
            if(ptm_scan_yield(t.began,ptm_watch_time()))break;
        }
        if(ptm_watch_birth(owner->pid)!=owner->birth_us)t.result=PTM_SCAN_CHANGED;
    }
    t.ended=ptm_watch_time();
    if(t.result==PTM_SCAN_MATCH){*dev=d;*ino=i;}
    if(t.result!=PTM_SCAN_CONTINUE)*s=(ptm_scan_cursor){0};
    return t;
}
