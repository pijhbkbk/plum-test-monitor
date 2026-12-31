#ifndef PTM_M33_WINDOW_H
#define PTM_M33_WINDOW_H
#include "watch_internal.h"
#include "front_sample.h"
#include <limits.h>
#if defined(PTM_FIELD_ONLY) && (defined(PTM_PG_DUAL_PRIMARY) || defined(PTM_PG_INTERNAL_ONLY))
#include "pg_dual.h"
#endif

/* A positive enum is an observed query outcome; all-zero structures have
 * no interpretation. A surface of zero needs a successful second lookup. */
enum ptm33_query {
    M33_UNSET, M33_SKIPPED, M33_NULL_LIST, M33_EMPTY_LIST, M33_NO_TARGET,
    M33_OTHER_LAYER, M33_FILTERED, M33_MULTIPLE, M33_UNIQUE, M33_INCONSISTENT
};
static inline void ptm33_window_init(ptm_observation *p) {
    p->surface=-1;
    p->key_window=p->scene_focus=p->scene_drawable=-1;
    p->foreground=p->front_value=PTM_FRONT_UNKNOWN;
    p->front_cpu_ns=p->observer_cpu_ns=-1;
    p->query=M33_SKIPPED;
    p->prior_exists=-1;
#if PTM_WATCH_SCHEMA >= 5
    p->occlusion=-1;
#endif
}
static inline int ptm33_query_code(int executed,int success,int scanned,int target,int zero,int fits) {
    if(!executed)return M33_SKIPPED;
    if(!success)return M33_NULL_LIST;
    if(fits<0 || fits>zero || zero>target || target>scanned)return M33_INCONSISTENT;
    if(!scanned)return M33_EMPTY_LIST;
    if(!target)return M33_NO_TARGET;
    if(!zero)return M33_OTHER_LAYER;
    if(zero>1)return M33_MULTIPLE;
    return fits==1?M33_UNIQUE:M33_FILTERED;
}
static inline bool ptm33_compact_age(long long begin,long long end,long long t) {
    return begin>0&&end>=begin&&end<=t;
}
static inline bool ptm33_contained(int x,int y,int w,int h,int left,int top,int width,int height) {
    long long dx=(long long)x-left,dy=(long long)y-top;
    return w>0&&h>0&&dx>=0&&dy>=0&&dx+w<=width&&dy+h<=height;
}
static inline bool ptm33_present(const ptm_observation *a) {
#ifdef PTM_R4_DUAL
    const int width=R4_PANEL_W,height=R4_PANEL_H;
#elif defined(PTM_PG_DUAL_PRIMARY)
    const int width=1920,height=1080;
#else
    const int width=1440,height=900;
#endif
    return a->query==M33_UNIQUE && a->surface==1 && a->level_zero==1 && a->onsite==1 &&
          a->window_id>0 && a->width==640 && a->height>=400 && a->height<=460 &&
#ifdef PTM_R4_DUAL
          ptm33_contained(a->x,a->y,a->width,a->height,R4_PANEL_X,R4_PANEL_Y,width,height);
#else
          ptm33_contained(a->x,a->y,a->width,a->height,0,0,width,height);
#endif
}
static inline bool ptm33_absent(const ptm_observation *a) {
    if(a->front_schema>=5&&(a->query!=M33_NO_TARGET||a->scanned<=0||a->target_windows))
        return false;
    return a->surface==0 && a->prior_id>0 && a->prior_exists==0 && !a->level_zero &&
        !a->onsite&&!a->window_id&&a->query>=M33_EMPTY_LIST&&a->query<=M33_OTHER_LAYER &&
        a->lookup_begin_ns>=a->cg_begin_ns && a->cg_begin_ns>0 &&
        ptm33_compact_age(a->lookup_begin_ns,a->lookup_end_ns,a->cg_end_ns);
}
#if PTM_WATCH_SCHEMA >= 5
static inline bool r2_panel_trace(const ptm_observation *a) {
    const r1_probe *p=&a->split;
#ifdef PTM_PG_DUAL_PRIMARY
    const int expected=2;
#else
    const int expected=1;
#endif
    if(p->panels<0||p->panels>2)return false;
#if defined(PTM_PG_INTERNAL_ONLY) || defined(PTM_R4_DUAL)
    if(p->panels>expected||(a->display&&p->panels!=expected))return false;
#else
    if(a->display&&(!a->owner.fixture||p->panels)&&p->panels!=expected)return false;
#endif
    for(int stage=0;stage<2;stage++){
        long long low=p->ns[stage?R1_MODE:R1_BOUNDS],high=p->ns[stage?R1_IDENTITY:R1_MODE];
        for(int i=0;i<2;i++){
            r2_display_call b=stage?p->identity[i]:p->mode[i];
            if(!b.begin_ns&&!b.end_ns){
                if((i<p->panels&&a->display)||b.cpu_ns)return false;
                continue;
            }
            if(i>=p->panels||!low||b.begin_ns<low||b.end_ns<b.begin_ns||
               b.end_ns>high||b.cpu_ns< -1)return false;
            low=b.end_ns;
        }
    }
    return true;
}
static inline bool r2_same_observation(const ptm_observation *prior,const ptm_observation *row) {
    if(!prior->front_seq)return true;
    return row->prior_id==prior->window_id&&row->topology_before==prior->topology_after&&
        row->permission_epoch==prior->permission_end_epoch&&
        row->permission_generation>=prior->permit_end_gen&&
        row->permission_generation-prior->permit_end_gen<=1&&
        row->permit_start_stamp>=prior->permit_end_stamp&&
        row->display_id==prior->display_id;
}
#endif
static inline bool ptm33_window_valid(const ptm_observation *a) {
#if PTM_WATCH_SCHEMA >= 5
    if(a->front_schema>=5){
        if(a->occlusion< -1||a->occlusion>a->scanned||
           a->window_owner_pid!=(a->target_windows>0?a->owner.pid:0)||
           a->window_pixels_w!=(a->window_id>0?(long long)a->width*a->scale:0)||
           a->window_pixels_h!=(a->window_id>0?(long long)a->height*a->scale:0)||
           a->wake_ns<a->due_ns||(a->display&&a->topology_before<=0)||!r2_panel_trace(a))
            return false;
        if(a->query==M33_UNIQUE&&a->prior_id==a->window_id&&a->prior_exists==0)return false;
    }
#endif
#if defined(PTM_FIELD_ONLY) && (defined(PTM_PG_DUAL_PRIMARY) || defined(PTM_PG_INTERNAL_ONLY))
    if(a->display&&!pg_bound_window_id(&locked_screens,a->display_id))return false;
#endif
    if(a->front_schema>=4){
        if(a->front_group<0||a->front_group>4||
           (a->front_value==1)!=(a->front_group==1)||
           (a->front_value<0 && a->front_group!=0)||
           a->front_requested_ns<a->begin_ns||a->front_requested_ns>a->front_return_ns||
           a->permit_start<0||a->permit_start>7||a->permit_end<0||a->permit_end>7||
           a->permission_epoch<0||a->permission_end_epoch<a->permission_epoch)return false;
        if(a->permission && (a->permit_start||a->permit_end||a->permission_end_epoch!=a->permission_epoch||
             a->permit_end_gen<a->permission_generation||a->permit_end_gen-a->permission_generation>1||
             a->permit_start_stamp<=0||a->permit_start_stamp>a->begin_ns||
             a->permit_end_stamp<a->permit_start_stamp||a->permit_end_stamp>a->identity_ns||
             a->begin_ns-a->permit_start_stamp>PTM_HEALTH_LIMIT_NS||
             a->identity_ns-a->permit_end_stamp>PTM_HEALTH_LIMIT_NS))return false;
        if(a->display&&(a->topology_before<0||a->topology_after!=a->topology_before))return false;
        long long prev=a->panel_begin_ns;
        for(unsigned i=0;i<R1_PROBES;i++){
            long long t=a->split.ns[i];
            if(!t){if(a->display&&!a->owner.fixture)return false;continue;}
            if(t<prev||t>a->panel_end_ns)return false;
            prev=t;
        }
    }
    if(a->front_schema<3||a->front_schema>PTM_WATCH_SCHEMA||a->generation<1||
       (a->front_schema>=5?!ptm_watch_slot_visible(a->slot):a->slot<1||a->slot>7)||
       a->birth_before!=a->owner.birth_us||a->birth_after!=a->owner.birth_us||
       a->birth_before<=0||a->identity_ns<a->mono_ns||a->identity_ns>a->arrived_ns||
       a->scene_focus!=-1||a->scene_drawable!=-1||a->query==M33_UNSET||
       a->level_zero<0||a->onsite<0||a->target_windows<0||a->scanned<0||
       a->surface< -1||a->surface>2||a->prior_exists< -1||a->prior_exists>1||
       a->front_value< -2 || a->front_value>1 || a->front_cpu_ns< -1||a->observer_cpu_ns< -1||
       (a->foreground!=-2 && a->foreground!=a->front_value))return false;
    if(a->due_ns<=0||a->wake_ns<=0||a->located_ns<a->wake_ns||a->begin_ns<a->located_ns||
       (a->query==M33_UNIQUE&&(a->first_id!=a->window_id||a->first_x!=a->x||a->first_y!=a->y||
             a->first_width!=a->width||a->first_height!=a->height)))return false;
    if(a->front_ns && (!ptm33_compact_age(a->front_call_ns,a->front_ns,a->front_return_ns) ||
       a->front_call_ns<a->begin_ns))return false;
    if(a->front_return_ns<a->begin_ns || a->front_return_ns>a->panel_begin_ns||
       a->panel_end_ns<a->panel_begin_ns||a->console_end_ns<a->panel_end_ns||
       a->console_end_ns>a->mono_ns||a->display_id<0||a->scale<0)return false;
    if(a->display && (a->display_id==0 || a->scale!=2))return false;
    if(a->permission&&(!a->permission_generation || a->access_state))return false;
    if(a->query==M33_SKIPPED){
        return !a->cg_begin_ns&&!a->cg_end_ns&&!a->scanned&&!a->target_windows&&
          !a->level_zero&&!a->onsite&&a->surface==-1&&a->prior_exists==-1&&!a->window_id;
    }
    if(!ptm33_compact_age(a->cg_begin_ns,a->cg_end_ns,a->mono_ns)||
       a->cg_begin_ns<a->console_end_ns||a->list_return_ns<a->cg_begin_ns||
       a->list_return_ns>a->cg_end_ns)return false;
    if(a->query==M33_NULL_LIST && (a->scanned||a->target_windows||a->level_zero||a->onsite||
          a->window_id||a->prior_exists!=-1||a->surface!=-1))return false;
    if(a->query!=M33_INCONSISTENT &&
       a->query!=ptm33_query_code(1,a->query!=M33_NULL_LIST,a->scanned,a->target_windows,
                                 a->level_zero,a->onsite))return false;
    if(a->prior_exists>=0 && (!a->prior_id||a->lookup_begin_ns<a->list_return_ns||
       !ptm33_compact_age(a->lookup_begin_ns,a->lookup_end_ns,a->cg_end_ns)))return false;
    if(a->surface==0 && !ptm33_absent(a))return false;
    if(a->surface==2 && a->prior_exists!=1)return false;
    if(a->surface==1 && !ptm33_present(a))return false;
    if(a->query==M33_UNIQUE&&!ptm33_present(a))return false;
    return true;
}
#endif
