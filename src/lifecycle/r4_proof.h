
#pragma once
#include "r4_wire.h"
#include "r3_gate.h"
#include <stdlib.h>

/* Both directions are ordered independently. A reset may cross an old
 * credential in transit. Only the last, acknowledged candidate is usable. */
static inline bool r4_pair_logs(const char *host,size_t nh,const char *scene,size_t ns,
                                const r4_message *owner,const r3_gate *g,r4_message *commit) {
    if (!host || !scene || !nh || !ns || !r3_accepted(g)) return false;
    const char *h=host,*s=scene;
    r4_line *lines=calloc(R4_MESSAGES,sizeof *lines);
    if(!lines)return false;
    unsigned n=0;
    r4_message request={0},ticket={0};
    r4_word last=0,seq=0;
    bool ack=false,ok=false;
    while(h<host+nh) {
        if(ack || n==R4_MESSAGES || !r4_decode_message(&h,host+nh,&lines[n])) goto done;
        r4_message *m=&lines[n].data;
        const r4_word *a=m->a;
        r4_word when=lines[n].observed;
        if(!r4_prefix(m,owner) || when<=last || when>g->terminal) goto done;
        switch (a[R4_KIND]) {
        case R4_REQUEST:
            if(!r4_new_attempt(m,owner,&request,when))goto done;
            request=*m;ticket=(r4_message){0};
            break;
        case R4_TICKET:
            if(!request.a[R4_VER] || a[R4_FROM]<=0 || a[R4_FROM]>=a[R4_SEQ] ||
               a[R4_SEQ]<=seq || a[R4_ID]<=0 || a[R4_PANEL]<=0 || a[R4_PERMIT]<=0 ||
               a[R4_ISSUED]<last || a[R4_ISSUED]>when ||
               a[R4_UNTIL]<=a[R4_ISSUED] || a[R4_UNTIL]-a[R4_ISSUED]>R4_PHASE_NS ||
               a[R4_PX_W]!=1280 || a[R4_PX_H]<800 || a[R4_PX_H]>920 ||
               /* The issuer serializes integral global CG points at 2x. */
               (a[R4_LEFT]|a[R4_TOP]|a[R4_PX_H])&1 ||
               !r4_inside_panel(a[R4_LEFT]/2,a[R4_TOP]/2,a[R4_PX_W]/2,a[R4_PX_H]/2))goto done;
            for(int i=R4_MAIN;i<R4_ID;i++)if(a[i]!=request.a[i])goto done;
            for(int i=R4_CONSUMED;i<R4_LENGTH;i++)if(a[i])goto done;
            seq=a[R4_SEQ];ticket=*m;
            break;
        case R4_COMMIT:
            if(!r4_committed(&ticket,m,when) || a[R4_LOCK]!=g->locked ||
               a[R4_CANDIDATE]!=g->start || a[R4_FOCUS]!=g->epoch ||
               a[R4_LOOP]!=g->poll || a[R4_LOOP]-a[R4_POLL]+1!=g->fresh ||
               a[R4_CONSUMED]<=last)goto done;
            *commit=*m;
            ack=true;
            break;
        default:goto done;
        }
        last=when;
        n++;
    }
    if (!ack) goto done;
    unsigned at[4]={0},k=0;
    last=0;
    r4_word consumed=0;
    while(s<scene+ns) {
        r4_line x;
        if (++k>n || !r4_decode_message(&s,scene+ns,&x) ||
            x.observed<=last || x.observed>=g->step)goto done;
        r4_word type=x.data.a[R4_KIND];
        if(type<1 || type>3)goto done;
        unsigned i=at[type];
        while(i<n && lines[i].data.a[R4_KIND]!=type)i++;
        if (i==n || memcmp(&lines[i].data,&x.data,sizeof x.data))goto done;
        at[type]=i+1;
        if (type==R4_REQUEST && (x.observed<x.data.a[R4_CANDIDATE] ||
                                  x.observed>=lines[i].observed))goto done;
        if (type==R4_TICKET) {
            if (x.observed<=lines[i].observed)goto done;
            consumed=x.observed;
        }
        if (type==R4_COMMIT && (x.observed<=g->locked || k!=n ||
            consumed!=x.data.a[R4_CONSUMED]))goto done;
        last=x.observed;
    }
    ok=k==n && at[R4_COMMIT]==n;
done:
    free(lines);
    return ok;
}
