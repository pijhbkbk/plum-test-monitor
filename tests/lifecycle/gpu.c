#define PTM_METRIC_TEST 1
#include "gpu_number.h"
#include "m33_policy.h"
#include <assert.h>
#include <float.h>
#undef assert
#define assert(x) do{if(!(x)){fprintf(stderr,"GPU_FAILURE line %d %s\n",__LINE__,#x);exit(87);}}while(0)

int main(void) {
    r4_gpu_point a={.source=9,.epoch=1,.device=7,.unit=R4_PERCENT,.status=R4_OK};
    for(int i=0;i<=100;i++) {
        for(int kind=0;kind<2;kind++) {
            double d=i;
            CFNumberRef z=CFNumberCreate(NULL,kind?kCFNumberIntType:kCFNumberDoubleType,
                                         kind?(void*)&i:(void*)&d);
            r4_gpu_sample s={.point=a};
            r4_number(&s,z);
            assert(s.type==CFNumberGetType(z) && strtod(s.raw,NULL)==d);
            assert(r4_gpu_convert(NULL,&s.point,false).percent==d);
            CFRelease(z);
        }
    }
    puts("GPU01 percent sign integer/float 202");
    double bad[]={-DBL_MIN,101,NAN,INFINITY,-INFINITY};
    for(unsigned i=0;i<sizeof bad/sizeof bad[0];i++) {
        r4_gpu_sample s={.point=a};
        CFNumberRef z=CFNumberCreate(NULL,kCFNumberDoubleType,&bad[i]);
        r4_number(&s,z);CFRelease(z);
        r4_gpu_value v=r4_gpu_convert(NULL,&s.point,false);
        assert(*s.raw && v.status==R4_RANGE && isnan(v.percent));
    }
    r4_gpu_sample s={.point=a};
    r4_number(&s,NULL);assert(s.point.status==R4_ABSENT);
    r4_number(&s,CFSTR("1"));assert(s.point.status==R4_TYPE && !strcmp(s.raw,"31"));
    r4_number(&s,kCFBooleanTrue);assert(s.point.status==R4_TYPE && s.type==-2);
    s.point.status=R4_DENIED;assert(isnan(r4_gpu_convert(&a,&s.point,true).percent));
    puts("GPU02 missing/type/nonfinite/denied");
    assert(r4_match_device(2,2,1,1)==R4_AMBIGUOUS);
    for(unsigned i=0;i<2;i++) {
        unsigned id[]={2,2};id[i]=7;
        assert(r4_match_device(2,(id[0]==7)+(id[1]==7),7,7)==R4_OK);
    }
    assert(r4_match_device(1,1,3,4)==R4_WRONG);
    assert(r4_match_device(1,0,4,4)==R4_WRONG);
    puts("GPU03 ordering/duplicate/mismatch");
    a.number=0.25;
    assert(r4_gpu_convert(NULL,&a,false).percent==0.25);
    a.unit=R4_FRACTION;assert(r4_gpu_convert(NULL,&a,false).percent==25);
    a.unit=R4_BUSY_NS;a.stamp=500;a.stamped=true;a.counter=900;
    r4_gpu_point b=a;b.stamp+=40;b.counter+=10;
    assert(r4_gpu_convert(&a,&b,true).percent==25);
    assert(r4_gpu_convert(&a,&a,true).status==R4_STALE);
    assert(r4_gpu_convert(&a,&b,false).status==R4_RESET);
    ++b.epoch;assert(r4_gpu_convert(&a,&b,true).status==R4_RESET);
    --b.epoch;b.counter-=11;assert(r4_gpu_convert(&a,&b,true).status==R4_RESET);
    puts("GPU04 disjoint units/epoch/denominator/rollback");
    a.unit=R4_PERCENT;b=a;
    assert(r4_gpu_convert(&a,&b,true).freshness==0 && isnan(r4_gpu_convert(&a,&b,true).percent));
    b.stamped=false;assert(r4_gpu_convert(&a,&b,true).freshness==-1);
    b.stamped=true;++b.stamp;
    assert(r4_gpu_convert(&a,&b,true).freshness==1 && r4_gpu_convert(&a,&b,true).repeated);
    puts("GPU05 freshness independent of equality");
    b=a;assert(!r4_gpu_cross(&a,&b,0,0));++b.source;
    assert(r4_gpu_cross(&a,&b,0,0));puts("GPU06 counter family");
    assert(!r4_gpu_cross(&a,&b,0,1));++b.stamp;assert(!r4_gpu_cross(&a,&b,0,0));
    puts("GPU07 compare only matched source windows");
    ++b.device;assert(!r4_gpu_convert(&a,&b,true).comparable);
    assert(!r4_gpu_convert(&a,&a,false).comparable);
    assert(!ptm_metrics_interval(10,500000010,10,100000010));
    puts("GPU09 new device and sleep break continuity");
    for(int i=0;i<2;i++) {
        ptm33_bus bus={0};
        a.number=i?100:NAN;
        assert((i!=0)==isfinite(r4_gpu_convert(NULL,&a,false).percent));
        assert(ptm33_session_stop(&bus)==M33_OK);
        assert(ptm33_decision(M33_TELEMETRY,true,true)==M33_NOTE);
        atomic_store(&bus.emergency_ns,1);
        assert(ptm33_decision(ptm33_session_stop(&bus),true,true)==M33_PROTECT);
    }
    puts("GPU10 emergency independent");
    return 0;
}
