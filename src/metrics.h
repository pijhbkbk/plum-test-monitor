#ifndef PTM_METRICS_H
#define PTM_METRICS_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#define PTM_PERIOD_NS UINT64_C(500000000)
#define PTM_NO_READING UINT64_MAX

/* Values are snapshots owned by the caller. The sampler runs on one thread.
   Missing counters are never eligible for a difference, even across two misses. */
typedef struct {
    pid_t pid;
    uint64_t birth_us, raw_birth, mono_ns, awake_ns;
    uint64_t user_ns, system_ns, read_bytes, written_bytes, wakes;
} ptm_counters;

typedef struct {
    uint64_t elapsed_ns, user_ns, system_ns, read_bytes, written_bytes, wakes;
    double cpu_percent;
} ptm_difference;

bool ptm_metrics_delta(const ptm_counters *before, const ptm_counters *now,
                       ptm_difference *out);
bool ptm_metrics_interval(uint64_t t0, uint64_t t1, uint64_t awake0, uint64_t awake1);
bool ptm_gpu_percent(int drivers, bool available, double value, double *out);
uint64_t ptm_mach_ns(uint64_t ticks);
/* Main-thread Cocoa bridge. A negative PID or thermal state means unavailable. */
void ptm_environment(pid_t *front_pid, int *thermal);
int ptm_sampler_main(int argc, char **argv);

#endif
