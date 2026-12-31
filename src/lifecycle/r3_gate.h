#pragma once
/* R3 evidence is a separate, finite input. The engine's scoring clock, frame
 * records and the monitor's launch/endpoint clocks are never reassigned. */
#include <stdbool.h>
#include <stdint.h>
#include <limits.h>
#include <stddef.h>

enum { R3_IN=1, R3_OUT, R3_GOOD, R3_RESET, R3_LOCK, R3_STEP, R3_DRAW, R3_DONE, R3_PAUSE };
enum { R3_STABLE=150000000, R3_FRESH=240000000, R3_MIN_UPDATES=3, R3_ROWS=32768 };
#define R3_DRAW_NS 20000000000LL
typedef struct {
    long long launch, draw, terminal, last, start, locked, step, first, end;
    long long epoch, poll, process, rendered;
    unsigned rows, fresh, resets;
    bool eligible_next, after_sample, failed;
} r3_gate;

/* Strict unsigned decimal columns, no JSON coercion, empty cells or trailing bytes. */
static inline bool r3_numbers(const char **cursor, const char *end, long long row[9]) {
    const char *s=*cursor;
    for(int j=0;j<9;j++) {
        if(s>=end || *s<'0' || *s>'9')return false;
        long long x=0;
        const char *begin=s;
        do {
            int d=*s++-'0';
            if (x>(LLONG_MAX-d)/10)return false;
            x=x*10+d;
        } while(s<end && *s>='0' && *s<='9');
        if(s>=end || (s-begin>1 && *begin=='0') || *s++!=(j==8?'\n':','))return false;
        row[j]=x;
    }
    *cursor=s;
    return true;
}
static inline void r3_break_candidate(r3_gate *g) {
    if(g->fresh)g->resets++;
    g->start=0;
    g->fresh=0;
    g->eligible_next=false;
    g->after_sample=false;
}
/* A completed sample at the threshold only arms a future loop. */
static inline bool r3_observe(r3_gate *g,const long long a[9]) {
    const long long code=a[0],now=a[1],poll=a[2],process=a[3],draw=a[4],epoch=a[5];
    if(g->failed || g->end || ++g->rows>R3_ROWS || g->launch<=0 ||
       now<=g->launch || now<=g->last || now>g->terminal ||
       a[7]!=1 || a[6]>1 || a[8]>1 || poll<g->poll || poll>g->poll+1 ||
       process<g->process || draw<g->rendered ||
       (!g->first && (now>g->draw || now-g->launch>R3_DRAW_NS)))return false;
    const long long prev=g->last;
    g->last=now;
    if(code==R3_IN || code==R3_OUT || code==R3_PAUSE) {
        if(g->locked || epoch!=g->epoch+1 || a[6]!=(code==R3_IN) || a[8])return false;
        g->epoch=epoch;
        r3_break_candidate(g);
        return true;
    }
    if(epoch!=g->epoch || a[8]!=1)return false;
    if(code==R3_RESET) {
        if(g->locked || a[6] || !poll ||
           (poll==g->poll && !(g->after_sample || !g->fresh)))return false;
        r3_break_candidate(g);
        g->poll=poll;
        g->process=process;
        g->rendered=draw;
        return true;
    }
    if(a[6]!=1)return false;
    if(code==R3_GOOD) {
        if(g->locked ||
#ifndef PTM_R4
           g->after_sample ||
#endif
           poll!=g->poll+1 || (g->poll && process<=g->process))return false;
        if(g->fresh && (now-prev>R3_FRESH || process-g->process!=1))r3_break_candidate(g);
        if(!g->fresh)g->start=now;
        g->after_sample=g->eligible_next;
        g->fresh++;
        g->eligible_next=g->fresh>=R3_MIN_UPDATES && now-g->start>=R3_STABLE;
        g->poll=poll;g->process=process;g->rendered=draw;
        return true;
    }
    if(poll!=g->poll)return false;
    if(code==R3_DONE) {
        if(!g->first || now<g->draw)return false;
        g->end=now;
        return true;
    }
    if(process!=g->process || draw!=g->rendered)return false;
    if(code==R3_LOCK && !g->locked && g->after_sample && now-prev<=R3_FRESH) {
        g->locked=now;
        return true;
    }
    if(code==R3_STEP && g->locked && !g->step) {
        g->step=now;
        return true;
    }
    if(code==R3_DRAW && g->step && !g->first) {
        g->first=now;
        return true;
    }
    return false;
}
static inline bool r3_feed(r3_gate *g,const long long row[9]) {
    if(!r3_observe(g,row))g->failed=true;
    return !g->failed;
}
static inline bool r3_accepted(const r3_gate *g) {
    return !g->failed && g->locked && g->step && g->first && g->end &&
           g->draw>=g->first && g->terminal>=g->end && g->draw-g->launch<=R3_DRAW_NS;
}
