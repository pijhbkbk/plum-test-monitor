/* Offline replay and typed window rows. No process control or system query. */
#include "watch_internal.h"
#include "watch_endpoint.h"
#include "r4_window.h"
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <uuid/uuid.h>
int ptm_record_marker(ptm_delivery *d, int lane, int number) {
    if (lane < 0 || lane >= PTM_LANES || number < 0 || number >= PTM_MARKS || d->invalid ||
        (d->masks[lane] & (1U << number)) ||
        ((lane == 1 || lane == 3) && !(d->masks[lane - 1] & (1U << number)))) {
        d->invalid = 1;
        return -1;
    }
    d->masks[lane] |= 1U << number;
    return 0;
}

int ptm_received(const ptm_delivery *d) {
    if (d->invalid)
        return -1;
    int total = 0;
    for (int i = 0; i < PTM_LANES; ++i)
        total += __builtin_popcount(d->masks[i]);
    return total;
}

int ptm_ready_update(ptm_readiness *r, const ptm_gate *core, bool protected, bool qualified) {
    if (core->channel != PTM_CORE && core->channel != PTM_HEALTH)
        return 0;
    if (core->status == PTM_WAIT ||
        (core->channel == PTM_CORE && core->generation <= r->health.generation))
        return 0;
    bool fresh = ptm_watch_update(&r->health, core, protected);
    if (!fresh && !r->health.held)
        return 0;
    if (!fresh || !qualified || ptm_received(&r->delivery) != PTM_LANES * PTM_MARKS) {
        r->points = 0;
        r->first_ns = r->stable_ns = 0;
        r->qualified = false;
        return 0;
    }
    if (!r->points)
        r->first_ns = r->health.last_ns;
    if (r->points < 5)
        ++r->points;
    if (r->points == 5 && !r->stable_ns && r->health.last_ns - r->first_ns >= 16 * PTM_SECOND)
        r->stable_ns = r->health.last_ns;
    if (r->stable_ns && r->health.last_ns - r->stable_ns >= 180 * PTM_SECOND)
        r->qualified = true;
    return r->qualified;
}

static bool valid_fields(const ptm_observation *r) {
    if ((r->focused != 0 && r->focused != 1) ||
        (r->permission != 0 && r->permission != 1) ||
        (r->display != 0 && r->display != 1) || r->onsite < 0)
        return false;
    if (!r->front_schema)
        return true; // Original M3.1 shape.
    return (r->front_schema == 2 || (r->front_schema>=3 && ptm33_window_valid(r))) && r->front_seq && r->begin_ns > 0 &&
           r->begin_ns <= r->mono_ns && r->foreground >= PTM_FRONT_LATE &&
           r->foreground <= PTM_FRONT_TARGET && r->key_window == PTM_FRONT_UNKNOWN &&
           (r->front_ns ? r->front_ns >= r->begin_ns && r->front_ns <= r->mono_ns
                        : r->foreground < 0) &&
           (r->foreground == PTM_FRONT_LATE) == (r->mono_ns - r->begin_ns > 240 * PTM_MS) &&
           r->focused == (r->foreground == PTM_FRONT_TARGET);
}

int ptm_window_line(const ptm_observation *r, char *text, size_t cap) {
    if (!valid_fields(r))
        return -1;
    char extra[PTM_WINDOW_LINE] = "";
    if (r->front_schema) {
        int n = snprintf(extra, sizeof extra,
                         ",\"front_schema\":%d,\"front_seq\":%u,\"begin_ns\":%lld,"
                         "\"front_ns\":%lld,\"foreground\":%d,\"key_window\":%d,"
                         "\"cg_begin_ns\":%lld,\"cg_end_ns\":%lld,\"prior_id\":%d,"
                         "\"surface\":%d,\"level_zero\":%d,\"arrived_ns\":%lld,\"permission_gen\":%lld",
                         r->front_schema, r->front_seq, r->begin_ns, r->front_ns, r->foreground, r->key_window,
                         r->cg_begin_ns,r->cg_end_ns,r->prior_id,r->surface,r->level_zero,
                         r->arrived_ns,r->permission_generation);
        if (n < 0 || (size_t)n >= sizeof extra)
            return -1;
        if(r->front_schema>=3){
            int extended=snprintf(extra+n,sizeof extra-(size_t)n,
              ",\"slot\":%d,\"generation\":%d,\"query\":%d,\"scanned\":%d"
              ",\"target_windows\":%d,\"prior_exists\":%d,\"access_state\":%d,\"first_id\":%d"
              ",\"first_x\":%d,\"first_y\":%d,\"first_width\":%d,\"first_height\":%d"
              ",\"scene_focus\":%d,\"scene_drawable\":%d,\"scale\":%d,\"front_value\":%d"
              ",\"display_id\":%lld,\"birth_before\":%lld,\"birth_after\":%lld,\"identity_ns\":%lld"
              ",\"front_call_ns\":%lld,\"front_return_ns\":%lld,\"panel_begin_ns\":%lld,\"panel_end_ns\":%lld"
              ",\"console_end_ns\":%lld,\"list_return_ns\":%lld,\"lookup_begin_ns\":%lld,\"lookup_end_ns\":%lld"
              ",\"front_cpu_ns\":%lld,\"observer_cpu_ns\":%lld,\"due_ns\":%lld,\"wake_ns\":%lld"
              ",\"located_ns\":%lld",
              r->slot,r->generation,r->query,r->scanned,
              r->target_windows,r->prior_exists,r->access_state,r->first_id,
              r->first_x,r->first_y,r->first_width,r->first_height,
              r->scene_focus,r->scene_drawable,r->scale,r->front_value,
              r->display_id,r->birth_before,r->birth_after,r->identity_ns,
              r->front_call_ns,r->front_return_ns,r->panel_begin_ns,r->panel_end_ns,
              r->console_end_ns,r->list_return_ns,r->lookup_begin_ns,r->lookup_end_ns,
              r->front_cpu_ns,r->observer_cpu_ns,r->due_ns,r->wake_ns,
              r->located_ns);
            if(extended<0||(size_t)extended>=sizeof extra-(size_t)n)return -1;
            if(r->front_schema>=4){
                n+=extended;
                int length=snprintf(extra+n,sizeof extra-(size_t)n,
                ",\"front_owner\":%d"",\"requested_ns\":%lld"",\"permit_before\":%d"
                ",\"permit_after\":%d"",\"permit_gen_after\":%lld"",\"permit_stamp\":%lld"
                ",\"permit_stamp_after\":%lld"",\"access_epoch\":%lld"",\"access_after\":%lld"
                ",\"topology_begin\":%lld"",\"topology_end\":%lld"",\"display_t0\":%lld"
                ",\"display_t1\":%lld"",\"display_t2\":%lld"",\"display_t3\":%lld"
                ",\"display_t4\":%lld"",\"display_t5\":%lld"",\"display_t6\":%lld"
                ",\"display_cpu0\":%lld"",\"display_cpu1\":%lld"",\"display_cpu2\":%lld"
                ",\"display_cpu3\":%lld"",\"display_cpu4\":%lld"",\"display_cpu5\":%lld"
                ",\"display_cpu6\":%lld",
                r->front_group,r->front_requested_ns,r->permit_start,r->permit_end,
                r->permit_end_gen,r->permit_start_stamp,r->permit_end_stamp,r->permission_epoch,
                r->permission_end_epoch,r->topology_before,r->topology_after,r->split.ns[0],
                r->split.ns[1],r->split.ns[2],r->split.ns[3],r->split.ns[4],
                r->split.ns[5],r->split.ns[6],r->split.cpu[0],r->split.cpu[1],
                r->split.cpu[2],r->split.cpu[3],r->split.cpu[4],r->split.cpu[5],
                r->split.cpu[6]);
                if(length<0||(size_t)length>=sizeof extra-(size_t)n)return -1;
#if PTM_WATCH_SCHEMA >= 5
                if(r->front_schema>=5){
                    n+=length;
                    int detail=snprintf(extra+n,sizeof extra-(size_t)n,
                        ",\"window_owner_pid\":%d,\"window_pixels_w\":%d,\"window_pixels_h\":%d,"
                        "\"occlusion\":%d,\"panels\":%d,"
                        "\"mode0_begin\":%lld,\"mode0_end\":%lld,\"mode0_cpu\":%lld,"
                        "\"mode1_begin\":%lld,\"mode1_end\":%lld,\"mode1_cpu\":%lld,"
                        "\"identity0_begin\":%lld,\"identity0_end\":%lld,\"identity0_cpu\":%lld,"
                        "\"identity1_begin\":%lld,\"identity1_end\":%lld,\"identity1_cpu\":%lld",
                        r->window_owner_pid,r->window_pixels_w,r->window_pixels_h,r->occlusion,r->split.panels,
                        r->split.mode[0].begin_ns,r->split.mode[0].end_ns,r->split.mode[0].cpu_ns,
                        r->split.mode[1].begin_ns,r->split.mode[1].end_ns,r->split.mode[1].cpu_ns,
                        r->split.identity[0].begin_ns,r->split.identity[0].end_ns,r->split.identity[0].cpu_ns,
                        r->split.identity[1].begin_ns,r->split.identity[1].end_ns,r->split.identity[1].cpu_ns);
                    if(detail<0||(size_t)detail>=sizeof extra-(size_t)n)return -1;
#ifdef PTM_R4
                    if(r->publish_ns<r->identity_ns || r->publish_ns>r->arrived_ns ||
                       !r4_rect_truth(r)) return -1;
                    n+=detail;
                    int joint=snprintf(extra+n,sizeof extra-(size_t)n,
                        ",\"r4_schema\":1,\"publish_ns\":%lld,\"layer\":%d,"
                        "\"x_bits\":%lld,\"y_bits\":%lld,\"w_bits\":%lld,\"h_bits\":%lld,"
                        "\"filter_mask\":%d,\"first_filter\":%d",
                        r->publish_ns,r->precise.layer,r->precise.x,r->precise.y,
                        r->precise.w,r->precise.h,r->precise.mask,r->precise.failed);
                    if(joint<0||(size_t)joint>=sizeof extra-(size_t)n)return -1;
#endif
                }
#endif
            }
        }
    }
    int len = snprintf(text, cap,
                       "{\"run\":\"%s\",\"attempt\":%d,\"fixture\":%d,\"pid\":%d,\"birth_us\":%lld,"
                       "\"mono_ns\":%lld,\"focused\":%d,\"permission\":%d,\"screen_ok\":%d,"
                       "\"onscreen\":%d,\"window_id\":%d,\"x\":%d,\"y\":%d,"
                       "\"width\":%d,\"height\":%d%s,\"clock_dev\":%llu,\"clock_ino\":%llu}\n",
                       r->owner.run, r->owner.attempt, r->owner.fixture, r->owner.pid,
                       r->owner.birth_us, r->mono_ns, r->focused, r->permission, r->display,
                       r->onsite, r->window_id, r->x, r->y, r->width, r->height, extra,
                       r->clock_device, r->clock_inode);
    return len > 0 && (size_t)len < cap ? len : -1;
}

static bool number(const char **at, const char *key, long long low, long long high, long long *v) {
    size_t n = strlen(key);
    if (strncmp(*at, key, n))
        return false;
    const char *start = *at + n;
    char *end;
    errno = 0;
    long long x = strtoll(start, &end, 10);
    if (errno || end == start || x < low || x > high)
        return false;
    *at = end;
    *v = x;
    return true;
}

static int decode(const char *line, ptm_observation *r) {
    int used = 0;
    uuid_t uuid;
    if (sscanf(line, "{\"run\":\"%36[0-9a-f-]\"%n", r->owner.run, &used) != 1 ||
        !used || uuid_parse(r->owner.run, uuid))
        return -1;
    const char *at = line + used;
    long long value;
#define FIELD(key, member, low, high)                                    \
    do {                                                                 \
        if (!number(&at, ",\"" #key "\":", low, high, &value))           \
            return -1;                                                   \
        r->member = value;                                               \
    } while (0)
    FIELD(attempt, owner.attempt, 1, INT_MAX);
    FIELD(fixture, owner.fixture, 0, 1);
    FIELD(pid, owner.pid, 2, INT_MAX);
    FIELD(birth_us, owner.birth_us, 1, LLONG_MAX);
    FIELD(mono_ns, mono_ns, 1, LLONG_MAX);
    FIELD(focused, focused, 0, 1);
    FIELD(permission, permission, 0, 1);
    FIELD(screen_ok, display, 0, 1);
    FIELD(onscreen, onsite, 0, INT_MAX);
    FIELD(window_id, window_id, INT_MIN, INT_MAX);
    FIELD(x, x, INT_MIN, INT_MAX);
    FIELD(y, y, INT_MIN, INT_MAX);
    FIELD(width, width, INT_MIN, INT_MAX);
    FIELD(height, height, INT_MIN, INT_MAX);
    if (!strncmp(at, ",\"front_schema\":", sizeof ",\"front_schema\":" - 1)) {
        FIELD(front_schema, front_schema, 2, PTM_WATCH_SCHEMA);
        FIELD(front_seq, front_seq, 1, UINT_MAX);
        FIELD(begin_ns, begin_ns, 1, LLONG_MAX);
        FIELD(front_ns, front_ns, 0, LLONG_MAX);
        FIELD(foreground, foreground, PTM_FRONT_LATE, PTM_FRONT_TARGET);
        FIELD(key_window, key_window, PTM_FRONT_UNKNOWN, PTM_FRONT_UNKNOWN);
        FIELD(cg_begin_ns, cg_begin_ns, 0, LLONG_MAX);
        FIELD(cg_end_ns, cg_end_ns, 0, LLONG_MAX);
        FIELD(prior_id, prior_id, 0, INT_MAX);
        FIELD(surface, surface, -1, 2);
        FIELD(level_zero, level_zero, 0, INT_MAX);
        FIELD(arrived_ns, arrived_ns, 1, LLONG_MAX);
        FIELD(permission_gen, permission_generation, 0, LLONG_MAX);
        if(r->front_schema>=3){
            FIELD(slot,slot,1,r->front_schema>=5?PTM_WATCH_SLOT_COUNT:7);
            FIELD(generation,generation,1,INT_MAX);
            FIELD(query,query,1,9);
            FIELD(scanned,scanned,0,INT_MAX);
            FIELD(target_windows,target_windows,0,INT_MAX);
            FIELD(prior_exists,prior_exists,-1,1);
            FIELD(access_state,access_state,0,INT_MAX);
            FIELD(first_id,first_id,0,INT_MAX);
            FIELD(first_x,first_x,INT_MIN,INT_MAX);
            FIELD(first_y,first_y,INT_MIN,INT_MAX);
            FIELD(first_width,first_width,INT_MIN,INT_MAX);
            FIELD(first_height,first_height,INT_MIN,INT_MAX);
            FIELD(scene_focus,scene_focus,-1,-1);
            FIELD(scene_drawable,scene_drawable,-1,-1);
            FIELD(scale,scale,0,2);
            FIELD(front_value,front_value,-2,1);
            FIELD(display_id,display_id,0,LLONG_MAX);
            FIELD(birth_before,birth_before,0,LLONG_MAX);
            FIELD(birth_after,birth_after,0,LLONG_MAX);
            FIELD(identity_ns,identity_ns,0,LLONG_MAX);
            FIELD(front_call_ns,front_call_ns,0,LLONG_MAX);
            FIELD(front_return_ns,front_return_ns,0,LLONG_MAX);
            FIELD(panel_begin_ns,panel_begin_ns,0,LLONG_MAX);
            FIELD(panel_end_ns,panel_end_ns,0,LLONG_MAX);
            FIELD(console_end_ns,console_end_ns,0,LLONG_MAX);
            FIELD(list_return_ns,list_return_ns,0,LLONG_MAX);
            FIELD(lookup_begin_ns,lookup_begin_ns,0,LLONG_MAX);
            FIELD(lookup_end_ns,lookup_end_ns,0,LLONG_MAX);
            FIELD(front_cpu_ns,front_cpu_ns,-1,LLONG_MAX);
            FIELD(observer_cpu_ns,observer_cpu_ns,-1,LLONG_MAX);
            FIELD(due_ns,due_ns,0,LLONG_MAX);
            FIELD(wake_ns,wake_ns,0,LLONG_MAX);
            FIELD(located_ns,located_ns,0,LLONG_MAX);
            if(r->front_schema>=4){
                FIELD(front_owner,front_group,0,4);
                FIELD(requested_ns,front_requested_ns,1,LLONG_MAX);
                FIELD(permit_before,permit_start,0,7);
                FIELD(permit_after,permit_end,0,7);
                FIELD(permit_gen_after,permit_end_gen,0,LLONG_MAX);
                FIELD(permit_stamp,permit_start_stamp,0,LLONG_MAX);
                FIELD(permit_stamp_after,permit_end_stamp,0,LLONG_MAX);
                FIELD(access_epoch,permission_epoch,0,LLONG_MAX);
                FIELD(access_after,permission_end_epoch,0,LLONG_MAX);
                FIELD(topology_begin,topology_before,-1,LLONG_MAX);
                FIELD(topology_end,topology_after,-1,LLONG_MAX);
                FIELD(display_t0,split.ns[0],0,LLONG_MAX);
                FIELD(display_t1,split.ns[1],0,LLONG_MAX);
                FIELD(display_t2,split.ns[2],0,LLONG_MAX);
                FIELD(display_t3,split.ns[3],0,LLONG_MAX);
                FIELD(display_t4,split.ns[4],0,LLONG_MAX);
                FIELD(display_t5,split.ns[5],0,LLONG_MAX);
                FIELD(display_t6,split.ns[6],0,LLONG_MAX);
                FIELD(display_cpu0,split.cpu[0],-1,LLONG_MAX);
                FIELD(display_cpu1,split.cpu[1],-1,LLONG_MAX);
                FIELD(display_cpu2,split.cpu[2],-1,LLONG_MAX);
                FIELD(display_cpu3,split.cpu[3],-1,LLONG_MAX);
                FIELD(display_cpu4,split.cpu[4],-1,LLONG_MAX);
                FIELD(display_cpu5,split.cpu[5],-1,LLONG_MAX);
                FIELD(display_cpu6,split.cpu[6],-1,LLONG_MAX);
#if PTM_WATCH_SCHEMA >= 5
                if(r->front_schema>=5){
                    FIELD(window_owner_pid,window_owner_pid,0,INT_MAX);
                    FIELD(window_pixels_w,window_pixels_w,0,INT_MAX);
                    FIELD(window_pixels_h,window_pixels_h,0,INT_MAX);
                    FIELD(occlusion,occlusion,-1,INT_MAX);
                    FIELD(panels,split.panels,0,2);
                    FIELD(mode0_begin,split.mode[0].begin_ns,0,LLONG_MAX);
                    FIELD(mode0_end,split.mode[0].end_ns,0,LLONG_MAX);
                    FIELD(mode0_cpu,split.mode[0].cpu_ns,-1,LLONG_MAX);
                    FIELD(mode1_begin,split.mode[1].begin_ns,0,LLONG_MAX);
                    FIELD(mode1_end,split.mode[1].end_ns,0,LLONG_MAX);
                    FIELD(mode1_cpu,split.mode[1].cpu_ns,-1,LLONG_MAX);
                    FIELD(identity0_begin,split.identity[0].begin_ns,0,LLONG_MAX);
                    FIELD(identity0_end,split.identity[0].end_ns,0,LLONG_MAX);
                    FIELD(identity0_cpu,split.identity[0].cpu_ns,-1,LLONG_MAX);
                    FIELD(identity1_begin,split.identity[1].begin_ns,0,LLONG_MAX);
                    FIELD(identity1_end,split.identity[1].end_ns,0,LLONG_MAX);
                    FIELD(identity1_cpu,split.identity[1].cpu_ns,-1,LLONG_MAX);
#ifdef PTM_R4
                    if(!number(&at,",\"r4_schema\":",1,1,&value))return -1;
                    FIELD(publish_ns,publish_ns,1,LLONG_MAX);
                    FIELD(layer,precise.layer,INT_MIN,INT_MAX);
                    FIELD(x_bits,precise.x,LLONG_MIN,LLONG_MAX);
                    FIELD(y_bits,precise.y,LLONG_MIN,LLONG_MAX);
                    FIELD(w_bits,precise.w,LLONG_MIN,LLONG_MAX);
                    FIELD(h_bits,precise.h,LLONG_MIN,LLONG_MAX);
                    FIELD(filter_mask,precise.mask,0,R4_ALL);
                    FIELD(first_filter,precise.failed,0,R4_ALL);
#endif
                }
#endif
            }
        }
        if(r->arrived_ns<r->mono_ns || (r->cg_begin_ns && (r->cg_begin_ns<r->begin_ns ||
           r->cg_end_ns<r->cg_begin_ns || r->cg_end_ns>r->mono_ns)) ||
           (!r->cg_begin_ns && r->cg_end_ns))return -1;
    }
#undef FIELD
    const char *keys[] = {",\"clock_dev\":", ",\"clock_ino\":"};
    unsigned long long *fields[] = {&r->clock_device, &r->clock_inode};
    for (int i = 0; i < 2; ++i) {
        size_t n = strlen(keys[i]);
        if (strncmp(at, keys[i], n))
            return -1;
        at += n;
        char *end;
        errno = 0;
        *fields[i] = strtoull(at, &end, 10);
        if (errno || end == at)
            return -1;
        at = end;
    }
    if (strcmp(at, "}\n"))
        return -1;
    char exact[PTM_WINDOW_LINE];
    return ptm_window_line(r, exact, sizeof exact) > 0 && !strcmp(line, exact) ? 0 : -1;
}

#ifdef PTM_R3_HANDOFF
/* Cover the committed pre-draw interval without moving the protocol draw
 * edge. A crossing poll cannot certify a fresh reading at either edge.
 * Scene focus, raw foreground, projected result and visibility stay distinct. */
#ifdef PTM_R4
#include "r4_replay.inc"
#endif
bool ptm_r3_span(const char *root,const ptm_instance *id,long long locked,long long draw) {
    char path[PATH_MAX],line[PTM_WINDOW_LINE];
    if(!id || id->fixture || locked<=id->launch_ns || locked>=draw || draw>id->end_ns ||
       snprintf(path,sizeof path,"%s/watch/windows/%d.jsonl",root,id->attempt)>=PATH_MAX)return false;
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return false;
    FILE *f=fdopen(fd,"r");
    if(!f){close(fd);return false;}
    bool bound=false;
    long long last=locked;
    ptm_observation anchor={0},prior={0};
    while(fgets(line,sizeof line,f)) {
        ptm_observation a={0};
        if(decode(line,&a) || strcmp(id->run,a.owner.run) || id->attempt!=a.owner.attempt ||
           id->pid!=a.owner.pid || id->birth_us!=a.owner.birth_us || a.owner.fixture ||
           a.slot!=id->slot || a.generation!=id->generation || a.front_schema!=5)break;
        if(a.mono_ns<locked || (a.front_ns>0 && a.front_ns<locked && a.cg_begin_ns<locked))continue;
        if(a.front_ns<locked || a.cg_begin_ns<locked || a.mono_ns<=last || a.mono_ns-last>240*PTM_MS ||
           a.identity_ns-a.begin_ns>240*PTM_MS || a.foreground!=PTM_FRONT_TARGET ||
           a.front_value!=PTM_FRONT_TARGET || a.focused!=1 || !a.display || !a.permission ||
           !ptm33_window_valid(&a) || !ptm33_present(&a) || !r2_same_observation(&prior,&a))break;
        if(!anchor.window_id)anchor=a;
        if(a.window_id!=anchor.window_id || a.x!=anchor.x || a.y!=anchor.y ||
           a.width!=anchor.width || a.height!=anchor.height)break;
        last=a.mono_ns;
        prior=a;
        if(a.front_ns>=draw && a.cg_begin_ns>=draw){bound=true;break;}
    }
    bool ok=bound && !ferror(f);
    return !fclose(f) && ok;
}
#endif
