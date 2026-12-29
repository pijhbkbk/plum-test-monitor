#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#include "metrics.h"
#include <inttypes.h>
#include <libproc.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

static int checks;
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"PTM-30 failed at %d: %s\n",__LINE__,#x); return 1; } ++checks; } while(0)

int main(void) {
    extern int ptm_metric_missing_test(void);
    CHECK(!ptm_metric_missing_test());
    const ptm_counters first = {.pid=99,.birth_us=500,.raw_birth=889,.mono_ns=800000000,
        .awake_ns=700000000,.user_ns=100,.system_ns=50,.read_bytes=55,.written_bytes=23,.wakes=5};
    const ptm_counters next = {.pid=99,.birth_us=500,.raw_birth=889,.mono_ns=1300000000,
        .awake_ns=1200000000,.user_ns=600000100,.system_ns=50000050,.read_bytes=100,.written_bytes=25,.wakes=7};
    ptm_difference d;
    CHECK(ptm_metrics_delta(&first,&next,&d));
    CHECK(d.cpu_percent == 130.0 && d.elapsed_ns == 500000000);
    CHECK(d.wakes==2 && d.read_bytes==45 && d.written_bytes==2);
    printf("PTM-30 counters dt=%" PRIu64 " cpu=%.1f read=%" PRIu64 " write=%" PRIu64 "\n",
           d.elapsed_ns,d.cpu_percent,d.read_bytes,d.written_bytes);
    ptm_counters changed = next;
    changed.awake_ns -= 300000000;
    CHECK(!ptm_metrics_delta(&first,&changed,&d) && isnan(d.cpu_percent));
    changed = next;
    changed.system_ns = 49;
    CHECK(!ptm_metrics_delta(&first,&changed,&d) && isnan(d.cpu_percent));
    changed = next;
    ++changed.birth_us;
    CHECK(!ptm_metrics_delta(&first,&changed,&d));
    changed = next;
    ++changed.raw_birth;
    CHECK(!ptm_metrics_delta(&first,&changed,&d));
    changed = next;
    ++changed.pid;
    CHECK(!ptm_metrics_delta(&first,&changed,&d));
    changed = next;
    changed.read_bytes = 12;
    changed.wakes = PTM_NO_READING;
    CHECK(ptm_metrics_delta(&first,&changed,&d) && d.read_bytes==PTM_NO_READING &&
          d.wakes==PTM_NO_READING && d.written_bytes==2);
    CHECK(!ptm_metrics_interval(1,1,1,2));
    CHECK(!ptm_metrics_interval(100,10,1,2));
    CHECK(!ptm_metrics_interval(1,1000000001,1,1000000001));
    printf("PTM-30 sleep=300ms gap=1s rollback/system=49 pid/birth/start switched cpu=NA\n");
    double gpu = 0;
    CHECK(!ptm_gpu_percent(1,false,0,&gpu) && isnan(gpu));
    CHECK(!ptm_gpu_percent(2,true,50,&gpu) && isnan(gpu));
    CHECK(!ptm_gpu_percent(1,true,NAN,&gpu) && isnan(gpu));
    CHECK(!ptm_gpu_percent(1,true,101,&gpu) && isnan(gpu));
    CHECK(ptm_gpu_percent(1,true,0,&gpu) && gpu==0);
    CHECK(ptm_gpu_percent(1,true,84.5,&gpu) && gpu==84.5);
    printf("PTM-30 GPU unavailable/ambiguous/out-of-range=NA valid=0.0,84.5\n");
    /* Independent check of Mach tick conversion against getrusage microseconds. */
    volatile uint32_t work = 0;
    for (uint32_t i=0; i<4000000; ++i) work ^= i;
    struct rusage before, after;
    struct rusage_info_v4 counters;
    CHECK(!getrusage(RUSAGE_SELF,&before));
    CHECK(!proc_pid_rusage(getpid(),RUSAGE_INFO_V4,(rusage_info_t*)&counters));
    CHECK(!getrusage(RUSAGE_SELF,&after));
    uint64_t low_ns = ((uint64_t)before.ru_utime.tv_sec*1000000 + before.ru_utime.tv_usec)*1000;
    uint64_t high_ns = ((uint64_t)after.ru_utime.tv_sec*1000000 + after.ru_utime.tv_usec)*1000;
    uint64_t user_ns = ptm_mach_ns(counters.ri_user_time);
    printf("PTM-30 user_ns=%" PRIu64 " independent_getrusage_ns=[%" PRIu64 ",%" PRIu64 "]\n",
           user_ns,low_ns,high_ns);
    CHECK(user_ns+1000 >= low_ns && user_ns <= high_ns+1000 && low_ns>0);
    printf("PTM-30 checks=%d\n",checks);
    return 0;
}
