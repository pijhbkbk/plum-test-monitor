/* Synthetic clocks and records. No desktop queries or launch capability. */
#if !defined(PTM_R4) || !defined(PG_TEST) || defined(PTM_FIELD_ONLY)
#error "fixture vectors only"
#endif
#include "window_trace.c"
#include "m33_policy.h"
#include "r4_proof.h"
#include "r4_idle.h"
#include "r4_point.h"
#include "r4_close.h"
#include <fcntl.h>
#include <sys/file.h>
#include "r4_terminal.h"
#include "watch_permission.h"
#include "r1_focus.h"
#include "r1_flow.h"
#include "watch_trace.h"

#define CHECK4(x) do{if(!(x)){fprintf(stderr,"VECTOR_FAILURE %s %d %s\n",group,__LINE__,#x);exit(87);}cases++;}while(0)
static unsigned cases;
static const char *group="setup";
static void section(const char *name) {
    if(cases)printf("PASS %s %u\n",group,cases);
    group=name;
    cases=0;
}
static const long long T=60000000000LL;
static const long long M=1000000LL;
#include "clock_cases.inc"
#include "transfer_cases.inc"

static ptm_observation full_row(long long begin,int number) {
    ptm_observation a={0};
    ptm33_window_init(&a);
    strlcpy(a.owner.run,"11111111-1111-4111-8111-111111111111",sizeof a.owner.run);
    a.owner.attempt=19;a.owner.pid=234;a.owner.fixture=1;
    a.slot=a.owner.slot=7;a.generation=a.owner.generation=4;
    a.owner.birth_us=a.birth_before=a.birth_after=999;a.owner.launch_ns=T-M;
    a.mono_ns=begin+30;a.front_seq=number;a.begin_ns=begin;a.front_schema=5;
    a.front_value=a.foreground=a.focused=1;a.front_group=1;a.front_requested_ns=begin;
    a.front_call_ns=begin+1;a.front_ns=begin+2;a.front_return_ns=begin+3;
    a.panel_begin_ns=begin+4;a.panel_end_ns=begin+5;a.console_end_ns=begin+6;
    a.cg_begin_ns=begin+7;a.list_return_ns=begin+8;a.cg_end_ns=begin+18;
    a.identity_ns=begin+31;a.publish_ns=begin+32;a.arrived_ns=begin+33;
    a.display=a.display_id=a.permission=a.permission_generation=1;a.scale=2;
    a.permit_start_stamp=a.permit_end_stamp=begin-1;a.permit_end_gen=1;
    a.topology_before=a.topology_after=11;
    a.window_id=a.first_id=6;a.width=a.first_width=640;a.height=a.first_height=432;
    a.level_zero=a.target_windows=a.onsite=1;a.scanned=6;a.surface=1;a.prior_id=number==1?0:6;
    a.query=M33_UNIQUE;a.clock_device=a.clock_inode=1;a.window_owner_pid=a.owner.pid;
    a.due_ns=T+(number-1)*50*M;a.wake_ns=a.located_ns=begin;
    a.precise=r4_rect_check(0,0,640,432,true);
    a.window_pixels_w=1280;a.window_pixels_h=864;
    a.split.panels=1;
    for(int k=0;k<R1_PROBES;k++)a.split.ns[k]=a.panel_begin_ns;
    a.split.mode[0]=(r2_display_call){a.panel_begin_ns,a.panel_begin_ns,0};
    a.split.identity[0]=a.split.mode[0];
    return a;
}
static void removed(ptm_observation *a,int exists) {
    a->level_zero=a->target_windows=a->onsite=0;
    a->window_id=a->width=a->height=a->window_pixels_w=a->window_pixels_h=a->window_owner_pid=0;
    a->first_id=a->first_width=a->first_height=0;
    a->query=M33_NO_TARGET;a->prior_exists=exists;a->surface=exists?2:0;
    a->lookup_begin_ns=a->begin_ns+12;a->lookup_end_ns=a->begin_ns+17;
    a->precise=(r4_rect){0};
}
static ptm_segment fold(ptm_observation *rows,int n,long long end,long long reap) {
    ptm_segment s={.schema=5,.draw_ns=T-100,.endpoint_lower_ns=T+10*M,.receipt_ns=end,.reap_ns=reap,
                   .scene_focus=1,.scene_drawable=1,.evidence=true};
    for(int i=0;i<n;i++)ptm_segment_sample(&s,rows+i);
    return s;
}
static void terminal(void) {
    section("END01-05");
    ptm_observation r[4]={full_row(T,1),full_row(T+50*M,2),full_row(T+100*M,3),full_row(T+150*M,4)};
    ptm_segment s=fold(r,3,T+40*M,T+120*M);
    CHECK4(!strcmp(ptm_segment_class(&s,true),"full"));
    removed(r+2,1);
    r4_followup follow;
    CHECK4(r4_tail_plan(r+1,r+2,T+40*M,T+100*M+80,&follow));
    CHECK4(!r4_tail_plan(r+1,r+2,T+40*M,T+149*M,&(r4_followup){0}));
    CHECK4(!r4_tail_plan(r+1,r+2,T+50*M,T+101*M,&(r4_followup){0}));
    s=fold(r,3,T+40*M,T+134*M);
    CHECK4(!ptm33_absent(r+2) && !strcmp(ptm_segment_class(&s,false),"unproven"));
    removed(r+3,0);
    s=fold(r,4,T+40*M,T+180*M);
    CHECK4(!strcmp(ptm_segment_class(&s,false),"unproven"));
    removed(r+2,0);
    s=fold(r,3,T+40*M,T+120*M);
    CHECK4(!strcmp(ptm_segment_class(&s,false),"post-measurement-close"));
    s=fold(r,3,T+50*M,T+120*M);
    CHECK4(!strcmp(ptm_segment_class(&s,false),"unproven"));
    r[3]=full_row(T+150*M,4);
    s=fold(r,4,T+120*M,T+190*M);
    CHECK4(strcmp(ptm_segment_class(&s,false),"post-measurement-close"));
    section("END06-08-13-16");
    atomic_int busy=0;
    CHECK4(r4_claim_lookup(&busy,6));
    CHECK4(!r4_claim_lookup(&busy,6));
    CHECK4(!r4_finish_lookup(&busy,7) && atomic_load(&busy)==6);
    CHECK4(r4_finish_lookup(&busy,6) && !atomic_load(&busy));
    CHECK4(!r4_finish_lookup(&busy,6));
    for(int j=0;j<10;j++){
        ptm_observation bad=r[2];
        switch(j) {
            case 0:bad.query=M33_EMPTY_LIST;break;
            case 1:bad.query=M33_NULL_LIST;break;
            case 2:bad.query=M33_INCONSISTENT;break;
            case 3:bad.prior_exists=-1;break;
            case 4:bad.permission=0;break;
            case 5:bad.owner.birth_us++;break;
            case 6:bad.prior_id++;break;
            case 7:bad.topology_after++;break;
            case 8:bad.owner.generation++;bad.generation++;break;
            case 9:bad.lookup_end_ns=T+250*M;break;
        }
        s=fold(r,2,T+40*M,T+120*M);
        ptm_segment_sample(&s,&bad);
        CHECK4(strcmp(ptm_segment_class(&s,false),"post-measurement-close"));
    }
    CHECK4(r4_tail_fact(&follow,0,follow.due,follow.due+1,follow.due+2,true,true)==0);
    CHECK4(r4_tail_fact(&follow,0,follow.due,follow.due+1,follow.due+1,true,true)==-1);
    CHECK4(r4_tail_fact(&follow,1,follow.due,follow.due+1,0,true,true)==1);
    CHECK4(r4_tail_fact(&follow,0,follow.due,follow.latest,0,true,true)==-1);
    CHECK4(r4_tail_fact(&follow,0,follow.due,follow.due+1,0,false,true)==-1);
    CHECK4(r4_tail_fact(&follow,0,follow.due,follow.due+1,0,true,false)==-1);
    CHECK4(r4_tail_fact(&follow,2,follow.due,follow.due+1,0,true,true)==-1);
    CHECK4(r4_tail_fact(&follow,-1,follow.due,follow.due+1,0,true,true)==-1);
    section("END09-12-15");
    long long late[]={3011000,38195000,5463000};
    for(unsigned j=0;j<3;j++){
        s=fold(r,2,T+95*M+late[j],T+95*M);
        CHECK4(!strcmp(ptm_segment_class(&s,true),"unproven"));
    }
    for(int i=-1;i<=1;i++){
        s=fold(r,2,T+40*M,r[1].mono_ns+240*M+i);
        CHECK4((strcmp(ptm_segment_class(&s,true),"full")==0)==(i<=0));
    }
    s=fold(r,2,T+40*M,r[1].mono_ns+270224000);
    CHECK4(!strcmp(ptm_segment_class(&s,true),"unproven"));
    s=fold(r,3,T+40*M,T+120*M);
    s.abnormal=true;
    CHECK4(!strcmp(ptm_segment_class(&s,false),"unproven"));
    CHECK4(!strcmp(ptm33_close_class(&s,"full",false),"missing-drain"));
    s=fold(r,2,T+40*M,T+120*M);ptm_segment_sample(&s,r+1);
    CHECK4(!strcmp(ptm_segment_class(&s,true),"unproven"));
}
static void geometry(void) {
    section("GEO03-06");
    r4_rect good=r4_rect_check(800,440,640,460,true);
    CHECK4(good.mask==127 && !good.failed);
    for(int width=639;width<=641;width++)
        CHECK4((r4_rect_check(0,0,width,432,true).mask==127)==(width==640));
    CHECK4(r4_rect_check(-1,0,640,432,false).failed==R4_INSIDE);
    CHECK4(r4_rect_check(0.125,0,640,432,true).failed==R4_X);
    CHECK4(r4_rect_check(0,0,640,432.5,true).failed==R4_H);
    /* The reason and each filter bit are independent observations. A correct
     * first reason cannot compensate for an incorrectly positive bit. */
    for(int i=0;i<3;i++){
        const int flags[]={R4_X,R4_Y,R4_H};
        r4_rect sub=r4_rect_check(i==0?0.125:0,i==1?0.125:0,640,i==2?432.5:432,true);
        CHECK4(sub.failed==flags[i]);
        CHECK4(sub.mask==(R4_ALL & ~flags[i]));
    }
    r4_rect triple=r4_rect_check(0.125,0.25,640,432.5,true);
    CHECK4(triple.failed==R4_X && triple.mask==(R4_ALL & ~(R4_X|R4_Y|R4_H)));
    CHECK4(r4_rect_check(0,0,640,399,true).failed==R4_HEIGHT);
    CHECK4(r4_rect_check(0,0,NAN,432,true).failed==R4_BOUNDS);
    CHECK4(ptm33_query_code(1,1,7,0,0,0)==M33_NO_TARGET);
    CHECK4(ptm33_query_code(1,1,7,1,0,0)==M33_OTHER_LAYER);
    CHECK4(ptm33_query_code(1,1,7,2,2,1)==M33_MULTIPLE);
    CHECK4(ptm33_query_code(1,1,7,1,1,1)==M33_UNIQUE);
    ptm_observation a=full_row(T+30*M,1),b=full_row(T+77*M,2),c=full_row(T+124*M,3);
    CHECK4(ptm33_window_valid(&a));
    char line[PTM_WINDOW_LINE];
    CHECK4(ptm_window_line(&a,line,sizeof line)>0);
    ptm_observation decoded={0};
    CHECK4(!decode(line,&decoded)&&decoded.precise.h==a.precise.h);
    a.precise.x=r4_bits(0.25);
    CHECK4(ptm_window_line(&a,line,sizeof line)<0);
    a.precise.x=0;
    r4_message req;
    CHECK4(r4_binding(&req,a.owner.run,19,7,4,234,999,T-M));
    req.a[R4_CANDIDATE]=T-1;req.a[R4_FOCUS]=2;req.a[R4_MAIN]=1;req.a[R4_POLL]=5;
    r4_span span={0};r4_sample p=r4_observed(&a),q=r4_observed(&b),z=r4_observed(&c);
    CHECK4(p.valid && q.valid && z.valid);
    section("GEO07-10");
    CHECK4(!r4_extend(&span,&p,&req));
    CHECK4(!r4_extend(&span,&q,&req) && span.count==2);
    CHECK4(r4_extend(&span,&z,&req) && span.count==3);
    r4_sample short_row=q;short_row.cg_begin=p.cg_end+23400000;short_row.begin=short_row.front=short_row.cg_begin;
    span=(r4_span){0};
    r4_extend(&span,&p,&req);
    CHECK4(!r4_extend(&span,&short_row,&req));
    for(int i=-1;i<=1;i++) {
        r4_sample exact=q;
        exact.cg_begin=p.cg_end+R4_MIN_SPAN+i;
        exact.cg_end=exact.complete=exact.publish=exact.cg_begin+10;
        span=(r4_span){0};
        r4_extend(&span,&p,&req);
        CHECK4(r4_extend(&span,&exact,&req)==(i>=0));
    }
    for(int i=0;i<14;i++){
        r4_sample x=z;
        switch(i){
            case 0:x.attempt++;break;case 1:x.birth++;break;case 2:x.window++;break;
            case 3:x.w++;break;case 4:x.x++;break;case 5:x.seq++;break;
            case 6:x.due--;break;case 7:x.permission++;break;case 8:x.topology++;break;
            case 9:x.epoch++;break;case 10:x.display++;break;case 11:x.generation++;break;
            case 12:x.publish=x.begin+R4_FRESH_NS+1;break;case 13:x.valid=0;break;
        }
        span=(r4_span){0};r4_extend(&span,&p,&req);r4_extend(&span,&q,&req);
        CHECK4(!r4_extend(&span,&x,&req) && span.count<=1);
    }
    section("GEO11-13-16-18");
    r4_mailbox box={0};
    r4_sample out;
    CHECK4(!r4_read(&box,&out));
    r4_revoke(&box);r4_publish(&box,&p);CHECK4(r4_read(&box,&out)&&out.seq==1);
    r4_revoke(&box);CHECK4(!r4_read(&box,&out));
    r4_publish(&box,&q);CHECK4(r4_read(&box,&out)&&out.seq==2);
    span=(r4_span){0};r4_extend(&span,&p,&req);r4_extend(&span,&q,&req);
    CHECK4(r4_extend(&span,&z,&req));
    r4_message ticket;
    CHECK4(r4_issue(&span,&req,z.publish+1,&ticket));
    CHECK4(!r4_issue(&span,&req,z.due+R4_PHASE_NS,&ticket));
    r4_message ack=ticket;
    ack.a[R4_KIND]=R4_COMMIT;ack.a[R4_LOOP]=8;
    ack.a[R4_CONSUMED]=T+130*M;ack.a[R4_REVIEWED]=T+140*M;
    ack.a[R4_LOCK]=T+150*M-1;
    CHECK4(r4_committed(&ticket,&ack,T+151*M));
    for(int j=0;j<R4_CONSUMED;j++){
        r4_message fake=ack;fake.a[j]++;
        CHECK4(!r4_committed(&ticket,&fake,T+151*M));
    }
    ack.a[R4_LOCK]++;
    CHECK4(!r4_committed(&ticket,&ack,T+151*M));
    for(int i=-2;i<=1;i++){
        ptm_observation o=a;
        o.foreground=i;o.focused=i==1;
        CHECK4(r4_observed(&o).valid==(i==1));
    }
}
static void activation(void) {
    section("GEO14-15-17");
    r3_gate g={.launch=T,.draw=T+500*M,.terminal=T+900*M};
    for(int i=1;i<=12;i++) {
        long long row[9]={3,T+i*20*M,i,i+4,i+3,0,1,1,1};
        CHECK4(r3_feed(&g,row));
        CHECK4(!g.locked && !g.step && !g.first);
        if (i==4) {
            r3_gate early=g;
            row[0]=5;row[1]++;
            CHECK4(!r3_feed(&early,row));
        }
        if (i==9) {
            r3_gate same=g;
            row[0]=5;row[1]++;
            CHECK4(!r3_feed(&same,row));
        }
    }
    r3_gate lost=g,changed=g;
    long long lock[9]={5,T+240*M+5,12,16,15,0,1,1,1};
    long long out[9]={2,T+240*M+1,12,16,15,1,0,1,0};
    long long back[9]={1,T+240*M+2,12,16,15,2,1,1,0};
    CHECK4(r3_feed(&lost,out) && r3_feed(&lost,back) && !r3_feed(&lost,lock));
    lock[4]++;
    CHECK4(!r3_feed(&changed,lock));lock[4]--;
    CHECK4(r3_feed(&g,lock));
    changed=g;out[1]+=10;
    CHECK4(!r3_feed(&changed,out));
    changed=g;
    CHECK4(!r3_feed(&changed,lock));
    for(int k=6;k<=8;k++){
        lock[0]=k;lock[1]=k==8?T+800*M:lock[1]+100;
        CHECK4(r3_feed(&g,lock));
    }
    CHECK4(r3_accepted(&g));
    r3_gate short_update={.launch=T,.draw=T+600*M,.terminal=T+900*M};
    long long a[9]={3,T+1,1,1,1,0,1,1,1};
    CHECK4(r3_feed(&short_update,a));
    a[1]=T+160*M;a[2]=2;a[3]=2;a[4]=2;
    CHECK4(r3_feed(&short_update,a) && !short_update.eligible_next);
    a[0]=5;a[1]++;
    CHECK4(!r3_feed(&short_update,a));
}
static bool readiness(ptm_delivery observed) {
    ptm_readiness initial={.delivery=observed};
    bool ok=false;
    for(int i=1;i<=43;i++) {
        long long point=T+(i-1)*PTM_HEALTH_PERIOD_NS;
        ptm_gate g=ptm_gate_new(PTM_CORE,i,i,point,0,point,initial.health.last_ns);
        ptm_reply v={i,i,point,point,point,point,point,point,point,true,true};
        CHECK4(ptm_gate_update(&g,point,&v,PTM_WAIT)==PTM_ACCEPT);
        ok=ptm_ready_update(&initial,&g,true,true);
        if(i<43)CHECK4(!ok);
    }
    return ok;
}
static void timing(void) {
    section("TIME01-05");
    ptm_gate table=ptm_gate_new(PTM_TABLE,7,8,T+150000,0,T,0);
    CHECK4(table.deadline_ns==T+230*M&&table.queued_ns==T+150000);
    CHECK4(ptm_gate_update(&table,T+230050000,NULL,PTM_WAIT)==PTM_EXPIRED);
    CHECK4(ptm_gate_impact(&table)==PTM_TABLE_GAP);
    table=ptm_gate_new(PTM_TABLE,7,8,T+230*M,0,T,0);
    CHECK4(ptm_gate_update(&table,T+230*M,NULL,PTM_WAIT)==PTM_EXPIRED);
    const ptm_channel channels[]={PTM_TABLE,PTM_CORE,PTM_HANDSHAKE,PTM_REQUEST,PTM_HEALTH};
    const long long limits[]={230*M,320*M,240*M,240*M,5500*M};
    for(int k=0;k<5;k++)for(int d=-1;d<=1;d++)for(int complete=0;complete<2;complete++){
        long long end=T+limits[k]+d;
        ptm_gate g=ptm_gate_new(channels[k],7,8,T,0,k<2?T:0,k==4?T:0);
        ptm_reply r={7,8,T,T,T+10,end-2,end-1,end,end,true,complete};
        CHECK4(g.deadline_ns==T+limits[k]);
        ptm_status expect=d>0?PTM_EXPIRED:complete?PTM_ACCEPT:d?PTM_WAIT:PTM_EXPIRED;
        CHECK4(ptm_gate_update(&g,end,&r,PTM_WAIT)==expect);
        if(expect==PTM_EXPIRED) {
            r.complete=true;
            CHECK4(ptm_gate_update(&g,end+1,&r,PTM_WAIT)==PTM_EXPIRED);
        }
    }
    for(int d=-1;d<=1;d++){
        ptm_permission_slot p={0};ptm_permission_view v;
        CHECK4(ptm_access_start(&p,1,T,T));
        CHECK4(!ptm_access_start(&p,2,T,T));
        CHECK4(ptm_access_publish(&p,1,T+239*M,1,1,T+240*M+d));
        CHECK4((ptm_access_read(&p,T+240*M+2,&v)==PTM_ACCESS_OK)==(d<=0));
        ptm_permission_slot a={0};CHECK4(ptm_access_start(&a,1,T,T));
        CHECK4(ptm_access_expire(&a,1,T+240*M+d)==(d>=0));
        CHECK4(ptm_access_publish(&a,1,T+239*M,1,1,T+240*M+d));
        CHECK4((ptm_access_read(&a,T+240*M+2,&v)==PTM_ACCESS_OK)==(d<0));
    }
    ptm_watch health={.last_ns=T,.generation=1};
    ptm_gate later=ptm_gate_new(PTM_TABLE,8,2,T+1,0,T,0);
    later.status=PTM_ACCEPT;later.terminal_ns=T+5;
    CHECK4(!ptm_watch_update(&health,&later,true)&&health.last_ns==T);
    ptm_gate cap=ptm_gate_new(PTM_TABLE,1,3,T+1,0,T,T-5400*M);
    CHECK4(cap.deadline_ns==T+100*M);
    section("TIME06-09");
    unsigned long long skipped=0;
    CHECK4(ptm33_next(T,T+10000*M,&skipped)==T+14400*M && skipped==2);
    CHECK4(r1_window_deadline(T,T+112*M)==T+150*M);
    CHECK4(r1_lanes_valid(T,T-7*PTM_SECOND+1,T-9*PTM_SECOND+1,T-45*PTM_SECOND));
    CHECK4(!r1_lanes_valid(T,T-7*PTM_SECOND,T-4*PTM_SECOND,T-45*PTM_SECOND));
    CHECK4(!r1_lanes_valid(T,T-1,T-9*PTM_SECOND,T-1));
    CHECK4(r4_idle_limit(T,T+10*M,T+6*M,T+1,T,T,T,T,T)==T+1);
    CHECK4(r4_idle_limit(T,T+10*M,0,0,T-5500*M,T,T,T,T)==T+1);
    ptm_window w={.launch_ns=T};
    CHECK4(ptm_window_update(&w,T+20*PTM_SECOND,true,true,false)==PTM_WAIT);
    CHECK4(ptm_window_update(&w,T+28*PTM_SECOND,true,false,true)==PTM_ACCEPT);
    w=(ptm_window){.launch_ns=T};
    CHECK4(ptm_window_update(&w,T+20*PTM_SECOND,false,false,false)==PTM_EXPIRED);
    ptm_delivery delivered={0};
    for(int k=0;k<5;k++)for(int m=0;m<8;m++)
        if(k!=4||m!=7)CHECK4(!ptm_record_marker(&delivered,k,m));
    CHECK4(ptm_received(&delivered)==39 && !readiness(delivered));
    CHECK4(!ptm_record_marker(&delivered,4,7)&&ptm_received(&delivered)==40);
    CHECK4(readiness(delivered));
    CHECK4(ptm_record_marker(&delivered,4,7)!=0);
    section("TIME04-05-commit");
    for(int cap=0;cap<2;cap++)for(int d=-1;d<=1;d++) {
        long long prior=cap?T-5300*M:T-1;
        ptm_gate q=ptm_gate_new(PTM_CORE,30,10,T,0,T,prior);
        CHECK4(q.deadline_ns==T+(cap?200:320)*M);
        ptm_reply a={30,10,T,T,T+11,T+12,T+13,T+14,T+15,true,true};
        ptm_watch h={.last_ns=prior,.generation=9};
        ptm_readiness before={.health=h};
        for(int i=0;i<PTM_LANES;i++)before.delivery.masks[i]=255;
        r4_point v=r4_stage_point(q,a,h,before,true,true,true);
        CHECK4(v.protected && v.qualification.points==1 && h.last_ns==prior && !before.points);
        long long settled=q.deadline_ns+d;
        r4_seal_point(&v,q,h,before,true,settled);
        if(d<=0) {
            CHECK4(v.protected && !v.safety.held && v.hardware.status==PTM_ACCEPT);
            CHECK4(v.safety.last_ns==settled && v.qualification.health.last_ns==settled);
            CHECK4(v.qualification.points==1 && v.qualification.first_ns==settled);
        }else{
            CHECK4(!v.protected && v.safety.held && !v.ready && !v.qualification.points);
            CHECK4(v.core.status==PTM_EXPIRED && v.hardware.status==PTM_EXPIRED);
            CHECK4(v.safety.last_ns==prior && v.qualification.health.last_ns==prior);
        }
        r4_point limited=r4_stage_point(q,a,h,before,true,false,true);
        r4_seal_point(&limited,q,h,before,true,settled);
        CHECK4(limited.protected==(d<=0) && !limited.qualification.points);
        CHECK4(limited.qualification.health.last_ns==prior && limited.core.status!=PTM_ACCEPT);
        r4_point recovering=r4_stage_point(q,a,h,before,true,true,true);
        r4_seal_point(&recovering,q,h,before,true,T+14);
        CHECK4(!recovering.protected && !recovering.qualification.points);
    }
}
static void closure(void) {
    section("READ09-owner");
    const char *root=getenv("TMPDIR");
    char dest[PATH_MAX];
    CHECK4(root && *root=='/' && snprintf(dest,sizeof dest,"%s/owner.XXXXXXXX",root)<(int)sizeof dest);
    int saved=open(".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    CHECK4(saved>=0 && mkdtemp(dest) && !chdir(dest));
    int lock=open("service.lock",O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);
    CHECK4(lock>=0 && !flock(lock,LOCK_EX|LOCK_NB));
    int pidfile=open("pids.txt",O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);
    CHECK4(pidfile>=0 && !close(pidfile));
    sqlite3 *writer=NULL;
    sqlite3_stmt *held=NULL;
    CHECK4(sqlite3_open("ledger.sqlite",&writer)==SQLITE_OK);
    CHECK4(sqlite3_exec(writer,"PRAGMA journal_mode=WAL; CREATE TABLE t(value); INSERT INTO t VALUES(1);",
                        NULL,NULL,NULL)==SQLITE_OK);
    CHECK4(!access("ledger.sqlite-wal",F_OK) && !access("ledger.sqlite-shm",F_OK));
    CHECK4(sqlite3_prepare_v2(writer,"SELECT value FROM t",-1,&held,NULL)==SQLITE_OK);
    CHECK4(sqlite3_step(held)==SQLITE_ROW && sqlite3_column_int(held,0)==1);
    CHECK4(r4_close_owner(&writer,lock)==SQLITE_BUSY);
    CHECK4(writer && !access("pids.txt",F_OK) && fcntl(lock,F_GETFD)>=0);
    CHECK4(sqlite3_finalize(held)==SQLITE_OK);
    CHECK4(r4_close_owner(&writer,lock)==SQLITE_OK);
    CHECK4(!writer && access("pids.txt",F_OK) && errno==ENOENT);
    CHECK4(fcntl(lock,F_GETFD)<0 && errno==EBADF);
    CHECK4(r4_close_owner(&writer,lock)==SQLITE_MISUSE);
    CHECK4(!fchdir(saved) && !close(saved));
}
#include "transcript.inc"
int main(int argc, char **argv) {
    if (argc > 2) return 64;
    setbuf(stdout,NULL);
    geometry();
    activation();
    terminal();
    timing();
    closure();
    mapping_checks();
    publication_checks();
    if(argc==2) transcript(argv[1]);
    section("done");
    return 0;
}
