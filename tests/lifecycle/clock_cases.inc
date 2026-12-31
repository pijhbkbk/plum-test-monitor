/* Supply only the three platform operations. No inspection of another
 * application or modification of the production walk. */
#include <mach/vm_prot.h>
static struct {
    long long now,cost,birth;
    int queries,found_at,change,denied,empty,no_exec,wrap;
    uint64_t first_address;
} sample_map;
static long long scan_fake_now(void){return sample_map.now;}
static long long scan_fake_birth(pid_t p){
    CHECK4(p==201);
    return sample_map.birth+(sample_map.change && sample_map.queries>0);
}
static int scan_fake_read(pid_t p,int operation,uint64_t addr,void *dst,int size){
    struct proc_regionwithpathinfo *v=dst;
    CHECK4(p==201&&operation==PROC_PIDREGIONPATHINFO&&size==(int)sizeof *v);
    if(!sample_map.queries)sample_map.first_address=addr;
    sample_map.queries++;
    sample_map.now+=sample_map.cost;
    if(sample_map.denied){errno=EPERM;return 0;}
    if(sample_map.empty)return 0;
    memset(v,0,sizeof *v);
    v->prp_prinfo.pri_address=sample_map.wrap?UINT64_MAX-3:addr;
    v->prp_prinfo.pri_size=4096;
    v->prp_prinfo.pri_protection=sample_map.no_exec?VM_PROT_READ:VM_PROT_EXECUTE;
    const char *item=sample_map.queries==sample_map.found_at?
        "/fixture/libplum_clock.dylib":"/fixture/libplum_clock.dylib.old";
    strlcpy(v->prp_vip.vip_path,item,sizeof v->prp_vip.vip_path);
    v->prp_vip.vip_vi.vi_stat.vst_dev=7;
    v->prp_vip.vip_vi.vi_stat.vst_ino=1234;
    return size;
}
#define proc_pidinfo scan_fake_read
#define ptm_watch_birth scan_fake_birth
#define ptm_watch_time scan_fake_now
#include "r4_clock_scan.h"
#undef ptm_watch_time
#undef ptm_watch_birth
#undef proc_pidinfo

static void scan_reset(void){
    memset(&sample_map,0,sizeof sample_map);
    sample_map.now=T;sample_map.cost=2*M;sample_map.birth=121;
}

static void mapping_checks(void) {
    section("CLOCK-lookup");
    ptm_instance a={.slot=6,.generation=1,.attempt=9,.launch_ns=T-M,.pid=201,
        .birth_us=121,.fixture=1,.run="example"};
    ptm_scan_cursor position={0};
    unsigned long long dev=71,ino=42;
    scan_reset();sample_map.found_at=7;
    ptm_scan_slice x=ptm_scan_clock(&position,&a,&dev,&ino);
    CHECK4(x.began==T && x.ended==T+8*M && x.result==PTM_SCAN_CONTINUE);
    CHECK4(x.queries==4 && !x.prior && !dev && !ino && position.address==16384 && position.count==4);
    sample_map.now+=42*M;
    x=ptm_scan_clock(&position,&a,&dev,&ino);
    CHECK4(x.prior==4 && x.queries==3 && x.result==PTM_SCAN_MATCH && !position.count);
    CHECK4(dev==7 && ino==1234);
    for(int m=0;m<8;m++){
        ptm_instance other=a;
        switch(m){
            case 0:other.slot++;break;
            case 1:other.generation++;break;
            case 2:other.attempt++;break;
            case 3:other.launch_ns++;break;
            case 4:other.birth_us++;break;
            case 5:other.run[2]='Z';break;
            case 6:other.fixture=0;break;
            default:other.pid++;break;
        }
        position=(ptm_scan_cursor){.owner=a,.address=65536,.count=16};
        ptm_scan_bind(&position,&other);
        CHECK4(!position.address && !position.count && ptm_scan_same(&position.owner,&other));
    }
    scan_reset();sample_map.found_at=1;sample_map.change=1;
    x=ptm_scan_clock(&position,&a,&dev,&ino);
    CHECK4(x.result==PTM_SCAN_CHANGED && !dev && !ino && !position.count);
    scan_reset();sample_map.denied=1;
    x=ptm_scan_clock(&position,&a,&dev,&ino);
    CHECK4(x.result==PTM_SCAN_ERROR && x.error==EPERM && !dev && !ino);
    scan_reset();sample_map.empty=1;
    x=ptm_scan_clock(&position,&a,&dev,&ino);
    CHECK4(x.result==PTM_SCAN_EMPTY && !dev && !ino && !position.count);
    scan_reset();sample_map.found_at=1;sample_map.no_exec=1;
    x=ptm_scan_clock(&position,&a,&dev,&ino);
    CHECK4(x.result==PTM_SCAN_CONTINUE && !dev && !ino);
    scan_reset();sample_map.wrap=1;
    x=ptm_scan_clock(&position,&a,&dev,&ino);
    CHECK4(x.result==PTM_SCAN_ERROR && !dev && !ino && !position.count);
    scan_reset();sample_map.cost=241*M;
    x=ptm_scan_clock(&position,&a,&dev,&ino);
    CHECK4(x.result==PTM_SCAN_CONTINUE && !dev && !ino && x.queries==1 && x.ended-x.began>240*M);
    position=(ptm_scan_cursor){.owner=a,.address=65536,.count=PTM_MAP_LIMIT-1};
    scan_reset();x=ptm_scan_clock(&position,&a,&dev,&ino);
    CHECK4(x.result==PTM_SCAN_LIMIT && !position.count && !dev && !ino && x.queries==1);
    /* Initial traversal was negative. The library arrives at a lower
     * address before the authenticated request. A retry of that request
     * cannot repeatedly cause the same prefix to be walked. */
    section("CLOCK-start");
    scan_reset();
    position=(ptm_scan_cursor){.owner=a,.address=16384,.count=4};
    long long seen=0;
    CHECK4(ptm_scan_after_request(&position,&a,T+1,T,&seen)==0 && !seen && position.count==4);
    CHECK4(ptm_scan_after_request(&position,&a,T-M,T,&seen)==0 && !seen && position.count==4);
    ptm_instance other=a;other.generation++;
    CHECK4(!ptm_scan_after_request(&position,&other,T,T+1,&seen) && !seen && position.count==4);
    CHECK4(ptm_scan_after_request(&position,&a,T,T+1,&seen)==4 && !position.address && seen==T);
    sample_map.found_at=1;
    x=ptm_scan_clock(&position,&a,&dev,&ino);
    CHECK4(!sample_map.first_address && x.result==PTM_SCAN_MATCH && dev==7 && ino==1234);
    position=(ptm_scan_cursor){.owner=a,.address=4096,.count=1};
    CHECK4(!ptm_scan_after_request(&position,&a,T+1,T+2,&seen) && seen==T && position.count==1);
    scan_reset();sample_map.found_at=1;a.end_ns=T-1;
    x=ptm_scan_clock(&position,&a,&dev,&ino);
    CHECK4(!x.queries && x.result==PTM_SCAN_CHANGED && !dev && !ino);
}
