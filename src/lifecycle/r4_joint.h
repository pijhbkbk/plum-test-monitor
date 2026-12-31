
#pragma once
/* Passive pre-draw data only. A ticket is never authority to spawn, signal,
 * extend a deadline, clear a finding, release a guard or commit a score. */
#include <limits.h>
#include "r4_panel.h"
#include <math.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <string.h>
#include <stdint.h>
enum { R4_PHASE_NS=50000000, R4_MIN_SPAN=50000000, R4_FRESH_NS=240000000,
       R4_VERSION=4304, R4_REQUEST=1, R4_TICKET=2, R4_COMMIT=3 };
typedef long long r4_word;
_Static_assert(sizeof(r4_word)==8 && sizeof(double)==8,"64 bit wire required");
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "R4 native wire is little endian only"
#endif

enum { R4_BOUNDS=1, R4_WIDTH=2, R4_HEIGHT=4, R4_X=8, R4_Y=16, R4_H=32,
       R4_INSIDE=64, R4_ALL=127 };
typedef struct { r4_word x,y,w,h; int mask,failed,layer; } r4_rect;
static inline r4_word r4_bits(double value) {
    r4_word bits;
    memcpy(&bits,&value,sizeof bits);
    return bits;
}
static inline double r4_exact(r4_word bits) {
    double n;
    memcpy(&n,&bits,sizeof n);
    return n;
}
static inline r4_rect r4_rect_check(double x,double y,double w,double h,bool contains) {
    r4_rect r={.x=r4_bits(x),.y=r4_bits(y),.w=r4_bits(w),.h=r4_bits(h)};
    if (!isfinite(x)||!isfinite(y)||!isfinite(w)||!isfinite(h)||
        fabs(x)>INT_MAX||fabs(y)>INT_MAX||fabs(w)>INT_MAX||fabs(h)>INT_MAX) {
        r.failed=R4_BOUNDS;return r;
    }
    r.mask=R4_BOUNDS|(w==640?R4_WIDTH:0)|(h>=400 && h<=460?R4_HEIGHT:0)|
        (trunc(x)==x?R4_X:0)|(trunc(y)==y?R4_Y:0)|(trunc(h)==h?R4_H:0)|
        (contains?R4_INSIDE:0);
    r.failed=!contains?R4_INSIDE:w!=640?R4_WIDTH:h<400||h>460?R4_HEIGHT:
        trunc(x)!=x?R4_X:trunc(y)!=y?R4_Y:trunc(h)!=h?R4_H:0;
    return r;
}

typedef struct {
    r4_word attempt,slot,generation,pid,birth,launch;
    r4_word seq,due,begin,front,cg_begin,cg_end,complete,publish;
    r4_word display,topology,permission,epoch,window,x,y,w,h,valid;
} r4_sample;
enum { R4_WORDS = sizeof(r4_sample)/sizeof(r4_word) };
_Static_assert(sizeof(r4_sample)==24*sizeof(r4_word),"no aggregate padding");
typedef struct {
    atomic_ullong revision;
    atomic_llong word[R4_WORDS];
} r4_mailbox;

/* Single writer. Revoke the last sample before the new call. No spin on
 * readers. If a worker stops midway its replacement starts another epoch. */
static inline void r4_revoke(r4_mailbox *mail) {
    unsigned long long n=atomic_load(&mail->revision);
    atomic_store(&mail->revision,n+1+(n&1));
}
static inline void r4_publish(r4_mailbox *mail,const r4_sample *value) {
    r4_word word[R4_WORDS];
    memcpy(word,value,sizeof word);
    for (unsigned i=0;i<R4_WORDS;i++) atomic_store(&mail->word[i],word[i]);
    atomic_fetch_add(&mail->revision,1);
}
static inline bool r4_read(const r4_mailbox *mail,r4_sample *out) {
    unsigned long long n=atomic_load(&mail->revision);
    if (!n || (n&1)) return false;
    r4_word word[R4_WORDS];
    for (unsigned i=0;i<R4_WORDS;i++) word[i]=atomic_load(&mail->word[i]);
    if (n!=atomic_load(&mail->revision)) return false;
    memcpy(out,word,sizeof word);
    return true;
}

enum { R4_VER,R4_KIND,R4_ATTEMPT,R4_SLOT,R4_GEN,R4_PID,R4_BIRTH,R4_LAUNCH,
       R4_RUN0,R4_RUN1,R4_RUN2,R4_RUN3,R4_MAIN,R4_POLL,R4_FOCUS,R4_CANDIDATE,
       R4_ID,R4_SEQ,R4_ISSUED,R4_UNTIL,R4_LEFT,R4_TOP,R4_PX_W,R4_PX_H,
       R4_FROM,R4_PANEL,R4_PERMIT,R4_ACCESS,R4_CONSUMED,R4_REVIEWED,R4_LOCK,R4_LOOP,
       R4_LENGTH };
typedef struct { r4_word a[R4_LENGTH]; } r4_message;
_Static_assert(sizeof(r4_message)==256,"R4 frame length");

typedef struct { r4_sample first,last; unsigned count; } r4_span;
static inline bool r4_owner(const r4_sample *p,const r4_message *m) {
    return p->attempt==m->a[R4_ATTEMPT] && p->slot==m->a[R4_SLOT] &&
        p->generation==m->a[R4_GEN] && p->pid==m->a[R4_PID] &&
        p->birth==m->a[R4_BIRTH] && p->launch==m->a[R4_LAUNCH];
}
static inline bool r4_same(const r4_sample *p,const r4_sample *q) {
    return p->window==q->window && p->display==q->display && p->topology==q->topology &&
        p->permission==q->permission && p->epoch==q->epoch && p->x==q->x && p->y==q->y &&
        p->w==q->w && p->h==q->h && p->attempt==q->attempt && p->pid==q->pid &&
        p->birth==q->birth && p->slot==q->slot && p->generation==q->generation &&
        p->launch==q->launch;
}
static inline bool r4_extend(r4_span *s,const r4_sample *p,const r4_message *candidate) {
    if (!r4_owner(p,candidate) || !p->valid || p->seq<=0 || p->due<=0 ||
        p->begin<p->due || p->begin<=candidate->a[R4_CANDIDATE] ||
        p->front<p->begin || p->cg_begin<p->front || p->cg_end<p->cg_begin ||
        p->complete<p->cg_end || p->publish<p->complete || p->publish-p->begin>R4_FRESH_NS ||
        p->window<=0 || p->display<=0 || p->topology<=0 || p->permission<=0 ||
        p->epoch<0 || p->w!=640 || p->h<400 || p->h>460 ||
#ifdef PTM_R4_DUAL
        p->display!=R2_TARGET_ID ||
#endif
        !r4_inside_panel(p->x,p->y,p->w,p->h)) {
        *s=(r4_span){0};return false;
    }
    if (!s->count || !r4_same(&s->last,p) || p->seq-1!=s->last.seq ||
        p->due-s->last.due!=R4_PHASE_NS || p->begin<=s->last.complete ||
        p->complete-s->last.complete>R4_FRESH_NS)
        *s=(r4_span){.first=*p};
    s->last=*p;
    ++s->count;
    return s->count>=2 && p->cg_begin-s->first.cg_end>=R4_MIN_SPAN;
}
static inline bool r4_issue(const r4_span *s,const r4_message *candidate,r4_word now,
                            r4_message *ticket) {
    const r4_sample *p=&s->last;
    if (s->count<2 || !r4_owner(p,candidate) ||
        p->cg_begin-s->first.cg_end<R4_MIN_SPAN || now<p->publish ||
        p->due>LLONG_MAX-R4_PHASE_NS || now>=p->due+R4_PHASE_NS ||
        now-p->begin>R4_FRESH_NS) return false;
    *ticket=*candidate;
    r4_word *t=ticket->a;
    t[R4_KIND]=R4_TICKET;t[R4_ID]=p->window;t[R4_SEQ]=p->seq;
    t[R4_ISSUED]=now;
    /* A credential expires before the next scheduled observation starts. */
    t[R4_UNTIL]=p->due+R4_PHASE_NS;
    t[R4_LEFT]=p->x*2;t[R4_TOP]=p->y*2;t[R4_PX_W]=p->w*2;t[R4_PX_H]=p->h*2;
    t[R4_FROM]=s->first.seq;t[R4_PANEL]=p->topology;t[R4_PERMIT]=p->permission;
    t[R4_ACCESS]=p->epoch;
    return true;
}
static inline bool r4_committed(const r4_message *ticket,const r4_message *reply,r4_word received) {
    for (int i=0;i<R4_CONSUMED;i++)
        if (i!=R4_KIND && reply->a[i]!=ticket->a[i]) return false;
    const r4_word *a=reply->a;
    return ticket->a[R4_VER]==R4_VERSION && ticket->a[R4_KIND]==R4_TICKET &&
        a[R4_KIND]==R4_COMMIT && a[R4_ISSUED]<a[R4_CONSUMED] &&
        a[R4_CONSUMED]<a[R4_REVIEWED] && a[R4_REVIEWED]<a[R4_LOCK] &&
        a[R4_LOCK]<a[R4_UNTIL] && a[R4_LOCK]<received &&
        a[R4_CANDIDATE]>a[R4_LAUNCH] && a[R4_LOCK]>a[R4_CANDIDATE] &&
        a[R4_LOCK]-a[R4_CANDIDATE]>=150000000 &&
        a[R4_LOCK]-a[R4_LAUNCH]<=20000000000LL && a[R4_POLL]>0 &&
        a[R4_LOOP]>a[R4_POLL] && a[R4_LOOP]-a[R4_POLL]>=3;
}
