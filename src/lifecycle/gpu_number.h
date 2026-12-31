#pragma once
#include <CoreFoundation/CoreFoundation.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "r4_gpu.h"

typedef struct {
    r4_gpu_point point;
    r4_gpu_value result;
    uint64_t start, end;
    unsigned nodes, matches;
    long type;
    int rc;
    char raw[160];
} r4_gpu_sample;

static void r4_number(r4_gpu_sample *read, CFTypeRef value) {
    if (!value) { read->point.status=R4_ABSENT; return; }
    read->point.status=R4_TYPE;
    if (CFGetTypeID(value) == CFBooleanGetTypeID()) {
        read->type=-2;
        strlcpy(read->raw,CFBooleanGetValue(value)?"true":"false",sizeof read->raw);
        return;
    }
    if (CFGetTypeID(value) == CFStringGetTypeID()) {
        /* Only this specific field. Hex keeps invalid text out of CSV syntax. */
        read->type=-3;
        char bytes[74];
        if (CFStringGetCString(value,bytes,sizeof bytes,kCFStringEncodingUTF8)) {
            size_t i;
            for (i=0; bytes[i]; ++i)
                snprintf(read->raw+2*i,3,"%02x",(unsigned char)bytes[i]);
            read->raw[i*2]=0;
        } else strlcpy(read->raw,"oversize",sizeof read->raw);
        return;
    }
    if (CFGetTypeID(value)!=CFNumberGetTypeID()) { read->type=-1; return; }
    read->type=CFNumberGetType(value);
    if (!CFNumberIsFloatType(value)) {
        int64_t z;
        if (!CFNumberGetValue(value,kCFNumberSInt64Type,&z)) return;
        snprintf(read->raw,sizeof read->raw,"%" PRId64,z);
        read->point.number=(double)z;
    } else {
        if (!CFNumberGetValue(value,kCFNumberDoubleType,&read->point.number)) return;
        snprintf(read->raw,sizeof read->raw,"%.17g",read->point.number);
    }
    read->point.status=R4_OK;
}

#define PTM_PERIOD_NS UINT64_C(500000000)
static inline bool ptm_metrics_interval(uint64_t t0, uint64_t t1, uint64_t awake0, uint64_t awake1) {
    if (!t0 || t1 <= t0 || awake1 <= awake0) return false;
    uint64_t elapsed = t1 - t0, active = awake1 - awake0;
    uint64_t drift = elapsed > active ? elapsed - active : active - elapsed;
    /* Do not bridge a missed full sampling period or a sleep/wake transition. */
    return elapsed < PTM_PERIOD_NS * 2 && drift < UINT64_C(10000000);
}
