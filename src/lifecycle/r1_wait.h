#pragma once
#include <os/os_sync_wait_on_address.h>
#include <stdatomic.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>

// Never use an IPC receipt as authority. Check the actual state after every
// return, including EINTR, spurious or missing notifications. The absolute
// limit is always kept in the original continuous monotonic nanosecond domain.
static inline void r1_wake(atomic_uint *word,int shared){
    int saved=errno;
    atomic_fetch_add_explicit(word,1,memory_order_release);
    (void)os_sync_wake_by_address_any(word,sizeof(*word),
        shared?OS_SYNC_WAKE_BY_ADDRESS_SHARED:OS_SYNC_WAKE_BY_ADDRESS_NONE);
    errno=saved;
}
static inline int r1_wait_until(atomic_uint *word,unsigned sequence,long long deadline,int shared){
    long long now=(long long)clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
    if(now>=deadline)return ETIMEDOUT;
    int result=os_sync_wait_on_address_with_timeout(word,sequence,sizeof *word,
        shared?OS_SYNC_WAIT_ON_ADDRESS_SHARED:OS_SYNC_WAIT_ON_ADDRESS_NONE,
        OS_CLOCK_MACH_ABSOLUTE_TIME,(uint64_t)(deadline-now));
    if(result>=0)return 0;
    int err=errno;
    if(err!=ETIMEDOUT && err!=EINTR && err!=EAGAIN){
        // Preserve the existing bounded fallback even when OS waiting fails.
        now=(long long)clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
        if(deadline-now>=1000)usleep((useconds_t)((deadline-now)/1000));
    }
    return err;
}
