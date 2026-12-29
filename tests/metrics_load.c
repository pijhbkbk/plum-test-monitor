#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

/* Same finite CPU work and sleep request in every frame. The clock belongs to
   the fixture, independent of the sampler. Write results only after the loop. */
int ptm_load(void) {
    enum { FRAMES = 180 };
    const char *path = getenv("PTM_LOAD_FILE");
    if (!path || *path != '/') return 64;
    FILE *output = fopen(path, "wx");
    if (!output) return 73;
    uint64_t start[FRAMES], end[FRAMES], work_end[FRAMES], cpu[FRAMES];
    uint32_t checksum[FRAMES], value = 20261226;
    for (int i = 0; i < FRAMES; ++i) {
        start[i] = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
        for (int j = 0; j < 250000; ++j) {
            value ^= value << 13;
            value ^= value >> 17;
            value ^= value << 5;
        }
        checksum[i] = value;
        work_end[i] = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
        struct timespec delay = {0, 15000000}, left;
        while (nanosleep(&delay, &left)) {
            if (errno != EINTR) { fclose(output); return 74; }
            delay = left;
        }
        end[i] = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
        cpu[i] = clock_gettime_nsec_np(CLOCK_PROCESS_CPUTIME_ID);
    }
    fprintf(output,"frame,pid,start_ns,work_end_ns,end_ns,cpu_ns,checksum\n");
    for (int i = 0; i < FRAMES; ++i)
        fprintf(output,"%d,%d,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%u\n",
                i, getpid(), start[i], work_end[i], end[i], cpu[i], checksum[i]);
    int failed = ferror(output);
    if (fclose(output) || failed) return 74;
    puts("load complete");
    return 0;
}
