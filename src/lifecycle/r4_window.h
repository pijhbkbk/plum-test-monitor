
#pragma once
#include "m33_window.h"
#include "r4_joint.h"
static inline bool r4_rect_truth(const ptm_observation *a) {
    r4_rect v=a->precise;
    if (!a->first_id) return !v.mask && !v.x && !v.y && !v.w && !v.h;
    double x=r4_exact(v.x),y=r4_exact(v.y),w=r4_exact(v.w),h=r4_exact(v.h);
    r4_rect r=r4_rect_check(x,y,w,h,r4_inside_panel(x,y,w,h));
    return (r.mask&R4_BOUNDS) && r.mask==v.mask && r.failed==v.failed && v.layer==0 &&
        (int)x==a->first_x && (int)y==a->first_y && (int)w==a->first_width && (int)h==a->first_height &&
        (a->query==M33_INCONSISTENT || a->level_zero!=1 ||
         ((r.mask==R4_ALL)==(a->onsite==1)));
}
static inline r4_sample r4_observed(const ptm_observation *a) {
    ptm_observation check=*a;
    check.arrived_ns=a->publish_ns;
    bool ok=ptm33_window_valid(&check) && ptm33_present(a) && r4_rect_truth(a) &&
        a->precise.mask==R4_ALL && a->foreground==1 && a->front_value==1 &&
        a->focused==1 && a->permission==1 && a->display==1 &&
        a->permission_generation==a->permit_end_gen &&
        a->permission_epoch==a->permission_end_epoch &&
        a->topology_before==a->topology_after &&
        a->identity_ns>=a->mono_ns && a->publish_ns>=a->identity_ns;
    return (r4_sample){a->owner.attempt,a->slot,a->generation,a->owner.pid,
        a->owner.birth_us,a->owner.launch_ns,a->front_seq,a->due_ns,a->begin_ns,a->front_ns,
        a->cg_begin_ns,a->cg_end_ns,a->identity_ns,a->publish_ns,
        a->display_id,a->topology_before,a->permission_generation,a->permission_epoch,
        a->window_id,a->x,a->y,a->width,a->height,ok};
}
