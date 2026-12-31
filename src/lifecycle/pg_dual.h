#pragma once
#include <stdbool.h>
#include "r1_probe.h"
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <CoreGraphics/CoreGraphics.h>
typedef struct {
    unsigned id; char identity[48]; bool internal,active,main,asleep,mirror;
    CGRect frame; size_t width,height;double hz;
} pg_display;
typedef struct { pg_display internal,external; unsigned active,online; } pg_pair;
static inline bool pg_two(const pg_pair *p, const pg_pair *bound, CGRect *visible) {
    const pg_display *a=&p->internal,*b=&p->external;
    bool ok=p->active==2 && p->online==2 && a->id && b->id && a->id!=b->id &&
        a->id==bound->internal.id && b->id==bound->external.id && *a->identity && *b->identity &&
        strcmp(a->identity,b->identity) && !strcmp(a->identity,bound->internal.identity) &&
        !strcmp(b->identity,bound->external.identity) && a->internal && !b->internal && a->active && b->active &&
        !a->main && b->main && !a->asleep && !b->asleep && !a->mirror && !b->mirror &&
        a->width==2880 && a->height==1800 && b->width==3840 && b->height==2160 &&
        CGRectEqualToRect(a->frame,bound->internal.frame) && CGRectEqualToRect(b->frame,CGRectMake(0,0,1920,1080)) &&
        a->frame.size.width==1440 && a->frame.size.height==900 &&
        fabs(a->hz-60)<0.01 && fabs(b->hz-60)<0.01;
    if(ok && visible)*visible=b->frame;
    return ok;
}
/* Compare two already acquired snapshots. No display access here. */
#if !defined(PTM_R4_DUAL) || !defined(PTM_PANEL_TEST)
#error "Dual panel snapshot comparisons require a synthetic test profile"
#endif
static inline const pg_display *pg_target_display(const pg_pair *p) {
    return R2_PANEL_INDEX==1?&p->internal:&p->external;
}
static inline bool pg_match_profile(const pg_pair *p,const pg_pair *bound,CGRect *visible) {
    if(!pg_two(p,bound,NULL) || CGRectIntersectsRect(p->internal.frame,p->external.frame))return false;
    const pg_display *d=pg_target_display(p);
    if(d->id!=R2_TARGET_ID || !CGRectEqualToRect(d->frame,
        CGRectMake(R4_PANEL_X,R4_PANEL_Y,R4_PANEL_W,R4_PANEL_H)))return false;
    if(visible)*visible=d->frame;
    return true;
}
static inline bool pg_bound_window_id(const pg_pair *bound,long long observed) {
    const pg_display *selected=pg_target_display(bound);
    return selected->id && selected->id==observed;
}
