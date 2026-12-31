
#pragma once
#include "r4_joint.h"
#include <stdio.h>
#include <uuid/uuid.h>
enum { R4_MESSAGES=1536 };
typedef struct { r4_message data; r4_word observed; } r4_line;

static inline bool r4_binding(r4_message *m,const char *run,r4_word id,r4_word slot,
                              r4_word gen,r4_word pid,r4_word birth,r4_word launch) {
    uuid_t u;
    if (!run || uuid_parse(run,u) || id<1 || slot<6 || gen<1 || pid<=1 || birth<1 || launch<1)
        return false;
    *m=(r4_message){{R4_VERSION,R4_REQUEST,id,slot,gen,pid,birth,launch}};
    for(int i=0;i<16;i++)
        m->a[R4_RUN0+i/4]=256*m->a[R4_RUN0+i/4]+u[i];
    return true;
}
static inline bool r4_prefix(const r4_message *m,const r4_message *binding) {
    for (int i=0;i<R4_MAIN;i++)
        if(i!=R4_KIND && m->a[i]!=binding->a[i])return false;
    return true;
}
static inline bool r4_new_attempt(const r4_message *m,const r4_message *binding,
                                   const r4_message *previous,r4_word received) {
    const r4_word *a=m->a;
    if (!r4_prefix(m,binding) || a[R4_KIND]!=R4_REQUEST || a[R4_MAIN]<=0 ||
        a[R4_POLL]<=previous->a[R4_POLL] || a[R4_FOCUS]<previous->a[R4_FOCUS] ||
        a[R4_CANDIDATE]<=previous->a[R4_CANDIDATE] ||
        a[R4_CANDIDATE]<=a[R4_LAUNCH] || a[R4_CANDIDATE]>=received ||
        received-a[R4_LAUNCH]>20000000000LL ||
        (previous->a[R4_MAIN] && a[R4_MAIN]!=previous->a[R4_MAIN])) return false;
    for(int i=R4_ID;i<R4_LENGTH;i++)if(a[i])return false;
    return true;
}
static inline bool r4_store_message(FILE *f,const r4_message *m,r4_word observed) {
    for (int i=0;i<R4_LENGTH;i++) if (fprintf(f,"%lld,",m->a[i])<0) return false;
    return fprintf(f,"%lld\n",observed)>0;
}
static inline bool r4_decode_message(const char **cursor,const char *end,r4_line *line) {
    const char *p=*cursor;
    for (int i=0;i<=R4_LENGTH;i++) {
        if (p==end || *p<'0' || *p>'9') return false;
        r4_word x=0;
        const char *start=p;
        do {
            int d=*p++-'0';
            if (x>(LLONG_MAX-d)/10) return false;
            x=x*10+d;
        } while(p<end && *p>='0' && *p<='9');
        if (p==end || (p-start>1 && *start=='0') || *p++!=(i==R4_LENGTH?'\n':',')) return false;
        if(i==R4_LENGTH) line->observed=x;
        else line->data.a[i]=x;
    }
    *cursor=p;
    return true;
}
