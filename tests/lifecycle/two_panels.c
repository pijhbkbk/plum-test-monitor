/* Pure inputs, no CoreGraphics enumeration, screen capture or monitor entry. */
#if !defined(PTM_PANEL_TEST) || !defined(PTM_R4_DUAL) || !defined(PG_TEST) || defined(PTM_FIELD_ONLY)
#error "synthetic dual-panel unit only"
#endif
#include "pg_dual.h"
#include "r4_proof.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned checks;
#define CHECK_PANEL(name,expr) do { ++checks; if(!(expr)){fprintf(stderr,"dual %s failed at %d\n", name,__LINE__);return 87;} }while(0)
static r4_sample sample(int i) {
    const r4_word t=1000000000LL+(i-1)*R4_PHASE_NS;
    return (r4_sample){.attempt=6,.slot=6,.generation=1,.pid=87,.birth=42,.launch=15,
        .seq=i,.due=t,.begin=t+1,.front=t+2,.cg_begin=t+3,.cg_end=t+6,.complete=t+8,
        .publish=t+9,.display=R2_TARGET_ID,.topology=25,.permission=7,.epoch=14,
        .window=82,.x=R4_PANEL_X+30,.y=R4_PANEL_Y+30,.w=640,.h=432,.valid=1};
}
/* Exercise both halves of the drawing handoff. Producer-only tests cannot
 * detect a consumer interpreting global pixel offsets as local coordinates. */
static bool proof_at(r4_message request,r4_message ticket,r4_word left,r4_word top,
                     r4_word w,r4_word height) {
    request.a[R4_MAIN]=ticket.a[R4_MAIN]=8;
    request.a[R4_POLL]=ticket.a[R4_POLL]=3;
    request.a[R4_FOCUS]=ticket.a[R4_FOCUS]=2;
    ticket.a[R4_LEFT]=left;ticket.a[R4_TOP]=top;
    ticket.a[R4_PX_W]=w;ticket.a[R4_PX_H]=height;
    r4_word now=ticket.a[R4_ISSUED];
    r4_message ack=ticket,checked={0};
    ack.a[R4_KIND]=R4_COMMIT;
    ack.a[R4_CONSUMED]=now+3;ack.a[R4_REVIEWED]=now+4;
    ack.a[R4_LOCK]=now+5;ack.a[R4_LOOP]=9;
    const r3_gate g={.launch=request.a[R4_LAUNCH],.start=request.a[R4_CANDIDATE],
        .locked=now+5,.step=now+8,.first=now+9,.draw=now+10,.end=now+11,
        .terminal=now+12,.epoch=2,.poll=9,.fresh=7};
    char *host=NULL,*scene=NULL;
    size_t hn=0,sn=0;
    FILE *h=open_memstream(&host,&hn),*s=open_memstream(&scene,&sn);
    if(!h||!s)exit(88);
    if(!r4_store_message(h,&request,300)||!r4_store_message(s,&request,200)||
       !r4_store_message(h,&ticket,now+1)||!r4_store_message(s,&ticket,now+3)||
       !r4_store_message(h,&ack,now+7)||!r4_store_message(s,&ack,now+6))exit(88);
    if(fclose(h)||fclose(s))exit(88);
    bool ok=r4_pair_logs(host,hn,scene,sn,&request,&g,&checked)&&!memcmp(&checked,&ack,sizeof ack);
    free(host);free(scene);
    return ok;
}
int main(void) {
    pg_pair pinned={.active=2,.online=2,
       .internal={.id=71,.identity="built-in",.main=false,.internal=true,.active=true,
                  .width=2880,.height=1800,.frame={{256,1080},{1440,900}},.hz=60},
       .external={.id=91,.identity="external",.main=true,.internal=false,.active=true,
                  .width=3840,.height=2160,.frame={{0,0},{1920,1080}},.hz=60}};
    pg_pair p=pinned;
    CGRect visible=CGRectZero;
    CHECK_PANEL("identity",pg_match_profile(&p,&pinned,&visible));
    CHECK_PANEL("selected",pg_target_display(&p)->id==R2_TARGET_ID);
    CHECK_PANEL("rect",CGRectEqualToRect(visible,CGRectMake(R4_PANEL_X,R4_PANEL_Y,R4_PANEL_W,R4_PANEL_H)));
    CHECK_PANEL("wrong id",!pg_bound_window_id(&pinned,R2_PANEL_INDEX?91:71));
#define REJECT(key,val) do { p=pinned;p.key=(val);CHECK_PANEL(#key,!pg_match_profile(&p,&pinned,NULL)); }while(0)
    REJECT(online,1);REJECT(online,3);REJECT(active,0);REJECT(active,1);
    REJECT(internal.id,91);REJECT(external.id,71);REJECT(external.id,17);REJECT(internal.id,56);
    REJECT(internal.frame.origin.x,255);REJECT(internal.frame.origin.y,1079);
    REJECT(external.frame.origin.x,1);REJECT(external.frame.origin.y,-1);
    REJECT(internal.mirror,true);REJECT(external.mirror,true);
    REJECT(internal.main,true);REJECT(external.main,false);
    REJECT(external.asleep,true);REJECT(internal.asleep,true);
    REJECT(internal.active,false);REJECT(external.active,false);
    REJECT(internal.hz,59.94);REJECT(external.hz,59.94);
    REJECT(internal.width,1440);REJECT(external.height,1080);
    p=pinned;p.external.identity[0]='?';
    CHECK_PANEL("wrong external identity",!pg_match_profile(&p,&pinned,NULL));
    p=pinned;p.internal.identity[0]='?';
    CHECK_PANEL("wrong internal identity",!pg_match_profile(&p,&pinned,NULL));
    CHECK_PANEL("top corner",r4_inside_panel(R4_PANEL_X,R4_PANEL_Y,640,400));
    CHECK_PANEL("bottom corner",r4_inside_panel(R4_PANEL_X+R4_PANEL_W-640,R4_PANEL_Y+R4_PANEL_H-460,640,460));
    CHECK_PANEL("past left",!r4_inside_panel(R4_PANEL_X-.25,R4_PANEL_Y,640,400));
    CHECK_PANEL("past top",!r4_inside_panel(R4_PANEL_X,R4_PANEL_Y-.25,640,400));
    CHECK_PANEL("past right",!r4_inside_panel(R4_PANEL_X+R4_PANEL_W-639.5,R4_PANEL_Y,640,400));
    CHECK_PANEL("past bottom",!r4_inside_panel(R4_PANEL_X,R4_PANEL_Y+R4_PANEL_H-399.5,640,400));
    CHECK_PANEL("wrong display rectangle",!r4_inside_panel(R2_PANEL_INDEX?0:256,R2_PANEL_INDEX?0:1080,640,400));
    CHECK_PANEL("nonfinite",!r4_inside_panel(NAN,R4_PANEL_Y,640,400));
    r4_message m={.a={[R4_VER]=R4_VERSION,[R4_KIND]=R4_REQUEST,[R4_ATTEMPT]=6,[R4_SLOT]=6,
        [R4_GEN]=1,[R4_PID]=87,[R4_BIRTH]=42,[R4_LAUNCH]=15,[R4_CANDIDATE]=100}};
    r4_span span={0};
    r4_sample a=sample(1),b=sample(2),c=sample(3);
    CHECK_PANEL("first",!r4_extend(&span,&a,&m) && span.count==1);
    CHECK_PANEL("short",!r4_extend(&span,&b,&m) && span.count==2);
    CHECK_PANEL("third",r4_extend(&span,&c,&m));
    r4_message ticket={0};
    CHECK_PANEL("issue",r4_issue(&span,&m,c.publish+1,&ticket));
    CHECK_PANEL("global coordinates",ticket.a[R4_LEFT]==2*c.x && ticket.a[R4_TOP]==2*c.y &&
                   ticket.a[R4_PX_W]==1280 && ticket.a[R4_PX_H]==864);
    CHECK_PANEL("expiry",!r4_issue(&span,&m,c.due+R4_PHASE_NS,&ticket));
    r4_sample d=sample(4);d.display=R2_PANEL_INDEX?91:71;
    CHECK_PANEL("foreign display",!r4_extend(&span,&d,&m)&&span.count==0);
    d=sample(4);d.x=R2_PANEL_INDEX?0:256;d.y=R2_PANEL_INDEX?0:1080;
    CHECK_PANEL("foreign corner",!r4_extend(&span,&d,&m)&&span.count==0);
    r4_word x=2*R4_PANEL_X,y=2*R4_PANEL_Y;
    r4_word right=x+2*R4_PANEL_W-1280,bottom=y+2*R4_PANEL_H-864;
    CHECK_PANEL("proof roundtrip",proof_at(m,ticket,ticket.a[R4_LEFT],ticket.a[R4_TOP],1280,864));
    CHECK_PANEL("proof corner",proof_at(m,ticket,x,y,1280,864));
    CHECK_PANEL("proof far edge",proof_at(m,ticket,right,bottom,1280,864));
    CHECK_PANEL("proof left",!proof_at(m,ticket,x-2,y,1280,864));
    CHECK_PANEL("proof above",!proof_at(m,ticket,x,y-2,1280,864));
    CHECK_PANEL("proof right",!proof_at(m,ticket,right+2,y,1280,864));
    CHECK_PANEL("proof below",!proof_at(m,ticket,x,bottom+2,1280,864));
    CHECK_PANEL("proof shifted",!proof_at(m,ticket,R2_PANEL_INDEX?0:512,R2_PANEL_INDEX?0:2160,1280,864));
    CHECK_PANEL("proof subpoint x",!proof_at(m,ticket,x+1,y,1280,864));
    CHECK_PANEL("proof subpoint y",!proof_at(m,ticket,x,y+1,1280,864));
    CHECK_PANEL("proof subpoint h",!proof_at(m,ticket,x,y,1280,863));
    CHECK_PANEL("proof max left",!proof_at(m,ticket,LLONG_MAX-1,y,1280,864));
    CHECK_PANEL("proof max top",!proof_at(m,ticket,x,LLONG_MAX-1,1280,864));
    CHECK_PANEL("proof height high",!proof_at(m,ticket,x,y,1280,922));
    CHECK_PANEL("proof height low",!proof_at(m,ticket,x,y,1280,798));
    CHECK_PANEL("proof wrong width",!proof_at(m,ticket,x,y,1278,864));
    CHECK_PANEL("proof tall",proof_at(m,ticket,x,y,1280,920));
    CHECK_PANEL("proof short",proof_at(m,ticket,x,y,1280,800));
    CHECK_PANEL("profile",R4_TEST_PROFILE==101+2*(R2_PANEL_INDEX==0)
#ifndef PTM_R4_SHORT
        +1
#endif
    );
    printf("index=%d checks=%u profile=%d synthetic no entries\n",R2_PANEL_INDEX,checks,R4_TEST_PROFILE);
    return 0;
}
