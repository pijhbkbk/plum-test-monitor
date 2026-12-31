#ifndef PTM_WATCH_ENDPOINT_H
#define PTM_WATCH_ENDPOINT_H
#include "watch_internal.h"
#include "front_sample.h"
#include "m33_window.h"
#include <string.h>

/* All values are on the same CLOCK_MONOTONIC_RAW timeline. receipt_ns
 * is only an upper bound on completion of the required frame and readback.
 * A CG poll brackets a transition; the last POSITIVE snapshot must itself
 * start after that upper bound. Onscreen==0 alone is insufficient. */
typedef struct {
    long long draw_ns, receipt_ns, reap_ns;
    long long endpoint_lower_ns,loss_lower_ns,loss_upper_ns,screen;
    int schema,scene_focus,scene_drawable;
    long long proof_ns, previous_ns, good_ns, positive_lower_ns;
    long long bad_begin_ns, bad_end_ns, absent_ns, writer_ns;
    unsigned count, bad_sequence;
    int id,x,y,width,height;
    bool invalid, before, crossed, candidate, different, evidence, abnormal;
#if PTM_WATCH_SCHEMA >= 5
    long long last_due_ns,missed_phases,first_focus_loss_ns;
    long long topology_epoch,permission_epoch,last_grant,last_grant_stamp;
    int owner_pid,owner_slot,owner_gen,owner_attempt;
    long long owner_birth;
#endif
} ptm_segment;
// Schema 3 never converts a receipt upper bound into a source time.
// Changes are bounded by [last qualifying query begin, first loss end].
// Dropped or unexecuted queries are gaps, not direct proof of a change.
static inline void ptm33_sample_interval(ptm_segment *s,const ptm_observation *a) {
    const long long t=a->mono_ns,previous=s->previous_ns;
    ++s->count;
    if(a->front_schema!=s->schema || a->front_seq!=s->count || !ptm33_window_valid(a) ||
       a->begin_ns<=previous || t<a->begin_ns || t>s->reap_ns ||
       a->arrived_ns<t || a->arrived_ns<s->writer_ns)s->invalid=true;
#if PTM_WATCH_SCHEMA >= 5
    if(s->schema>=5){
        if(s->count==1){
            s->owner_pid=a->owner.pid;s->owner_slot=a->slot;s->owner_gen=a->generation;
            s->owner_attempt=a->owner.attempt;s->owner_birth=a->owner.birth_us;
        }
        if(s->owner_pid!=a->owner.pid||s->owner_birth!=a->owner.birth_us||
           s->owner_slot!=a->slot||s->owner_gen!=a->generation||s->owner_attempt!=a->owner.attempt)
            s->invalid=true;
        if(s->last_due_ns>0){
            if(a->due_ns<=s->last_due_ns||(a->due_ns-s->last_due_ns)%(50*PTM_MS))
                s->invalid=true;
            else s->missed_phases+=(a->due_ns-s->last_due_ns)/(50*PTM_MS)-1;
        }
        s->last_due_ns=a->due_ns;
    }
#endif
    s->previous_ns=t;s->writer_ns=a->arrived_ns;
    if(t<s->draw_ns)return;
    long long prior=s->id?previous:s->draw_ns;
    bool timely=t-a->begin_ns<=240*PTM_MS && t>=prior && t-prior<=240*PTM_MS;
    bool attention=a->foreground==PTM_FRONT_TARGET && a->front_value==PTM_FRONT_TARGET &&
                   a->key_window!=0 && a->permission==1 && a->display==1;
#if PTM_WATCH_SCHEMA >= 5
    if(s->schema>=5){
        timely=timely&&a->identity_ns-a->begin_ns<=240*PTM_MS;
        if(timely&&!s->first_focus_loss_ns&&a->front_ns>=s->draw_ns&&a->permission==1&&
           a->foreground==PTM_FRONT_OTHER&&a->front_value==PTM_FRONT_OTHER)
            s->first_focus_loss_ns=a->front_ns;
        /* A returned positive cannot repair a discontinuity. Keep the same
         * permission history and the same original display through lookup. */
        if(s->id&&(a->prior_id!=s->id||a->topology_before!=s->topology_epoch||
           a->permission_epoch!=s->permission_epoch||a->permission_generation<s->last_grant||
           a->permission_generation-s->last_grant>1||a->permit_start_stamp<s->last_grant_stamp||
           (!a->owner.fixture&&a->permission_generation==s->last_grant&&
            a->permit_start_stamp!=s->last_grant_stamp)))attention=false;
        if(!s->id){
            s->topology_epoch=a->topology_before;
            s->permission_epoch=a->permission_epoch;
        }
        s->last_grant=a->permit_end_gen;s->last_grant_stamp=a->permit_end_stamp;
    }
#endif
    bool same=!s->id || (a->window_id==s->id && a->x==s->x && a->y==s->y &&
          a->width==s->width && a->height==s->height && a->display_id==s->screen);
    bool good=timely && attention && same && ptm33_present(a);
    if(good&&!s->bad_sequence){
        s->id=a->window_id;s->x=a->x;s->y=a->y;s->width=a->width;s->height=a->height;
        s->screen=a->display_id;s->good_ns=t;
        // A pre-draw positive cannot sign the first proof.
        if(!s->proof_ns&&a->front_ns>=s->draw_ns&&a->cg_begin_ns>=s->draw_ns&&
           t-s->draw_ns<=8*PTM_SECOND && a->arrived_ns-s->draw_ns<=8*PTM_SECOND)s->proof_ns=t;
        s->positive_lower_ns=a->begin_ns;
        return;
    }
    bool gone=timely && attention && s->id>0 && a->prior_id==s->id &&
              a->display_id==s->screen && ptm33_absent(a);
    if(!s->bad_sequence) {
        s->bad_sequence=a->front_seq;
        s->bad_begin_ns=a->begin_ns;s->bad_end_ns=t;
        s->loss_lower_ns=s->positive_lower_ns;
        s->loss_upper_ns=gone?a->lookup_end_ns:t;
        bool conflict=timely && a->permission==1 && (
            (a->front_ns>=s->draw_ns&&a->front_value==PTM_FRONT_OTHER) ||
            (a->cg_begin_ns>=s->draw_ns &&
            (gone || a->surface==2 || a->query==M33_MULTIPLE || a->query==M33_FILTERED ||
             (ptm33_present(a)&&!same))));
        s->before=conflict && s->endpoint_lower_ns>0 && s->loss_upper_ns<s->endpoint_lower_ns;
        s->crossed=a->begin_ns<=s->receipt_ns && t>=s->receipt_ns;
        s->candidate=gone && s->proof_ns>0 && s->positive_lower_ns>s->receipt_ns &&
                     a->begin_ns>s->receipt_ns && a->lookup_begin_ns>s->receipt_ns;
        if(gone)s->absent_ns=a->lookup_end_ns;
    }
    if(!gone || a->begin_ns<=s->receipt_ns)s->different=true;
}
static inline const char *ptm33_close_class(const ptm_segment *s,const char *measurement,int drained) {
    if(!drained)return "missing-drain";
    if(!s->draw_ns)return "no-first-draw";
    if(!strcmp(measurement,"post-measurement-close"))return "post-measurement-close";
    if(!strcmp(measurement,"full"))return "observed-through-wait";
    if(s->before)return "loss-in-measurement";
    if(s->crossed)return "straddled-boundary";
    if(s->absent_ns>0)return "absence-insufficient";
    return "unproven";
}

static inline void ptm_segment_sample(ptm_segment *s,const ptm_observation *a) {
    if(s->schema>=3){ptm33_sample_interval(s,a);return;}
    const long long t=a->mono_ns;
    const bool qualified=a->foreground==PTM_FRONT_TARGET && a->focused==1 &&
        a->permission==1 && a->display==1 && a->key_window==PTM_FRONT_UNKNOWN;
    const bool interval=a->begin_ns>0 && t>=a->begin_ns && t-a->begin_ns<=240*PTM_MS;
    if(a->front_seq!=++s->count || a->begin_ns<=s->previous_ns || t>s->reap_ns ||
       a->arrived_ns<t || a->arrived_ns<s->writer_ns) s->invalid=true;
    s->writer_ns=a->arrived_ns;
    if(t<s->draw_ns){s->previous_ns=t;return;}
    bool contiguous=s->id ? t-s->previous_ns<=240*PTM_MS : t-s->draw_ns<=240*PTM_MS;
    s->previous_ns=t;
    bool present=a->onsite==1 && a->window_id>0 && a->width==640 &&
        a->height>=400 && a->height<=460 && a->surface==1 &&
        a->cg_begin_ns>=a->begin_ns && a->cg_end_ns>=a->cg_begin_ns && a->cg_end_ns<=t;
    bool same=!s->id || (s->id==a->window_id && s->x==a->x && s->y==a->y &&
                           s->width==a->width && s->height==a->height);
    bool active=qualified && interval && contiguous && present && same;
    if(active && !s->bad_sequence){
        s->id=a->window_id;s->x=a->x;s->y=a->y;s->width=a->width;s->height=a->height;
        if(!s->proof_ns && a->front_ns>=s->draw_ns && t-s->draw_ns<=8*PTM_SECOND)
            s->proof_ns=t;
        s->positive_lower_ns=a->cg_begin_ns;
        s->good_ns=t;
        return;
    }
    bool gone=qualified && interval && contiguous && a->onsite==0 && a->window_id==0 &&
        s->id>0 && a->prior_id==s->id && a->surface==0 && a->level_zero==0 &&
        a->cg_begin_ns>=a->begin_ns && a->cg_end_ns>=a->cg_begin_ns && a->cg_end_ns<=t;
    if(!s->bad_sequence){
        s->bad_sequence=a->front_seq;s->bad_begin_ns=a->begin_ns;s->bad_end_ns=t;
        s->before=t<s->receipt_ns;
        s->crossed=a->begin_ns<=s->receipt_ns && t>=s->receipt_ns;
        s->candidate=gone && s->positive_lower_ns>s->receipt_ns &&
                     a->begin_ns>s->receipt_ns;
        if(gone)s->absent_ns=a->cg_end_ns;
    }
    if(!gone)s->different=true;
}
static inline const char *ptm_segment_class(const ptm_segment *s,bool full) {
#if PTM_WATCH_SCHEMA >= 5
    if(s->schema>=5&&(s->endpoint_lower_ns<=0||s->endpoint_lower_ns<s->draw_ns||
       (s->first_focus_loss_ns>s->receipt_ns&&s->candidate)))return "unproven";
#endif
    if(s->schema>=3 && (s->scene_focus!=1||s->scene_drawable!=1||
        s->endpoint_lower_ns<0 || s->endpoint_lower_ns>s->receipt_ns))return "unproven";
    if(!s->evidence || s->invalid || s->draw_ns<=0 || s->receipt_ns<s->draw_ns ||
       s->receipt_ns>s->reap_ns || s->reap_ns<s->previous_ns)return "unproven";
    if(s->before)return "measurement-loss";
    if(s->crossed || !s->proof_ns || s->proof_ns>s->receipt_ns ||
       s->reap_ns-s->previous_ns>240*PTM_MS)return "unproven";
    if(!s->bad_sequence && full)return "full";
    if(!full && !s->abnormal && s->candidate && !s->different && s->good_ns>s->receipt_ns &&
       s->absent_ns>=s->bad_begin_ns && s->bad_begin_ns>s->receipt_ns)return "post-measurement-close";
    return "unproven";
}
const char *ptm_segment_replay(const char *,const ptm_instance *,ptm_segment *,bool);
#endif
