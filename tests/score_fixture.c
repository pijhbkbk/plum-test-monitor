#include "score.h"
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Deterministic, synthetic microsecond timestamps. The artificial CPU clocks
 * share the fixture marker and never qualify as live measurements. */
static void endpoint(FILE *file, const char *key, int pid, int frame, int64_t us) {
    fprintf(file,
            ",\"%s\":{\"frame\":%d,\"event_us\":%" PRId64 ",\"entry_us\":%" PRId64
            ",\"after_us\":%" PRId64 ",\"begin_ns\":%" PRId64 ",\"end_ns\":%" PRId64
            ",\"ok\":1,\"error\":0,\"pid\":%d,\"tid\":23,\"is_main\":1"
            ",\"main_cpu_ns\":%" PRId64 ",\"process_cpu_ns\":%" PRId64 "}",
            key, frame, us, us + 1, us + 4, us * 1000 + 1000, us * 1000 + 2000, pid, us * 125,
            us * 260);
}

int ptm_score_fixture(const char *dir, const char *point, const char *mode, int pid, char **fields,
                      int *events) {
    int pace = !strcmp(mode, "pace"), smoke = !strncmp(point, "smoke-", 6);
    int service = !strcmp(point, "C-service"), measure = !service && !smoke;
    int n = 0, start = -1, pair = 0;
    char side = 0;
    char path[PATH_MAX];
    if (!dir || pid <= 0 || !fields || !events || (!pace && strcmp(mode, "free")) ||
        snprintf(path, sizeof path, "%s/events.csv", dir) >= (int)sizeof path)
        return -1;
    if (measure && (sscanf(point, "%*[^-]-%1d-%c", &pair, &side) != 2 || pair < 1 || pair > 6 ||
                    (side != 'A' && side != 'C')))
        return -1;
    *fields = NULL;
    FILE *file = fopen(path, "wx");
    if (!file)
        return -1;
    fprintf(file, "%s\n", PTM_EVENT_HEADER);
    int64_t us = 200000, opening = 0;
    for (; n < PTM_FRAME_CAPACITY; n++) {
        fprintf(file, "%d,%" PRId64 ",%d,1,4096,4096,4,8192,%" PRId64 ",12,8,20500,%d,%d\n", n, us,
                n % 240, ptm_score_logic(n % 240), n + 7, n + 8);
        if (service && n == 32)
            break;
        if (smoke && n == 240)
            break;
        if (measure && start < 0 && us >= 10200000 && !(n % 240)) {
            start = n;
            opening = us;
        }
        if (start >= 0 && (pace ? us - opening >= 120000000 : n - start == 6000))
            break;
        int delta =
            (pace ? 17000 : 8100) + (n * 37 + pair * 47) % 613 + (side == 'C' ? pair * 72 - 231 : 0);
        if (start >= 0 && n - start == 40)
            delta = 50000;
        if (start >= 0 && n - start == 41)
            delta = 50001;
        if (start >= 0 && n - start == 179 + pair)
            delta = 199000;
        us += delta;
    }
    int bad = ferror(file);
    if (fclose(file) || bad || n >= PTM_FRAME_CAPACITY)
        return -1;
    size_t length = 0;
    FILE *meta = open_memstream(fields, &length);
    if (!meta)
        return -1;
    fprintf(meta,
            "\"score_source\":\"PTM-ISOLATED-1\",\"first_frame\":0,\"boundary_frame\":%d,"
            "\"last_frame\":%d,\"clock_present\":true,\"cycle_logic\":[",
            start, n);
    for (int j = 0; j < 240; ++j)
        fprintf(meta, "%s%" PRId64, j ? "," : "", ptm_score_logic(j));
    fputc(']', meta);
    if (measure) {
        endpoint(meta, "cpu_open", pid, start, opening);
        endpoint(meta, "cpu_close", pid, n, us);
    } else
        fputs(",\"cpu_open\":{},\"cpu_close\":{}", meta);
    *events = n + 1;
    bad = ferror(meta);
    if (fclose(meta) || bad || !length) {
        free(*fields);
        *fields = NULL;
        return -1;
    }
    return 0;
}
