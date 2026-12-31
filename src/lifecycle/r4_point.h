#pragma once
#include "watch_internal.h"

/* The controller is the only writer. Both transitions stay local, with the
 * public epoch odd, until the clock is sampled AFTER the state changes.
 * A delayed transition must not publish a fresh safety point or a G0 vote.
 * The original absolute cap already includes the prior live health bound. */
typedef struct {
    ptm_watch safety;
    ptm_readiness qualification;
    ptm_gate hardware, core;
    bool protected, ready;
} r4_point;

static inline r4_point r4_stage_point(ptm_gate origin,ptm_reply answer,
                                      ptm_watch safety,ptm_readiness state,
                                      bool safe,bool complete,bool clean_paging) {
    r4_point p={.hardware=origin,.core=origin,.safety=safety,.qualification=state};
    long long at=answer.committed_ns;
    ptm_gate_update(&p.hardware,at,&answer,safe?PTM_WAIT:PTM_LOST);
    ptm_gate_update(&p.core,at,&answer,complete?PTM_WAIT:PTM_LOST);
    if(p.hardware.status==PTM_WAIT)ptm_gate_update(&p.hardware,at,NULL,PTM_LOST);
    if(p.core.status==PTM_WAIT)ptm_gate_update(&p.core,at,NULL,PTM_LOST);
    p.protected=ptm_watch_update(&p.safety,&p.hardware,safe);
    p.ready=ptm_ready_update(&p.qualification,&p.core,complete,clean_paging);
    return p;
}
static inline void r4_seal_point(r4_point *p,ptm_gate origin,ptm_watch prior,
                                 ptm_readiness before,bool clean_paging,long long settled) {
    if(p->hardware.status!=PTM_ACCEPT && p->core.status!=PTM_ACCEPT)return;
    if(settled>origin.deadline_ns || settled<p->hardware.terminal_ns) {
        /* Never expose the tentative state, even briefly. Reapply only
         * the failed transition to the original private copies. */
        p->core=origin;
        if(settled<p->hardware.terminal_ns)settled=p->hardware.terminal_ns;
        ptm_gate_update(&p->core,settled,NULL,PTM_LOST);
        p->hardware=p->core;
        p->safety=prior;
        p->qualification=before;
        p->protected=ptm_watch_update(&p->safety,&p->hardware,false);
        p->ready=ptm_ready_update(&p->qualification,&p->core,false,false);
        return;
    }
    if(p->hardware.status==PTM_ACCEPT) {
        p->hardware.terminal_ns=settled;
        if(p->protected) {
            p->safety.last_ns=settled;
            if(prior.held)p->safety.blind_until_ns=settled;
        }
    }
    if(p->core.status==PTM_ACCEPT) {
        p->core.terminal_ns=settled;
        /* Re-project the single vote from its predecessor so the 5-point,
         * 16 s and 180 s comparisons all use the same final timestamp.
         * No extra sample or extra elapsed allowance. */
        p->qualification=before;
        p->ready=ptm_ready_update(&p->qualification,&p->core,true,clean_paging);
    }
}
