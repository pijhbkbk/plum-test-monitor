
#pragma once
#include "adapter.h"
#include <limits.h>
/* Exact strictness of the original counter: a point completed at its
 * inclusive deadline can be valid. Route ages 7/9 are strict. */
static inline long long r4_nearer(long long now,long long due,long long proposed) {
    return proposed>now && proposed<due ? proposed:due;
}
static inline long long r4_expiry(long long base,long long age) {
    return base>0 && base<LLONG_MAX-age ? base+age:LLONG_MAX;
}
static inline long long r4_idle_limit(long long now,long long cap,long long phase,
                                      long long permission,long long core,long long grant,
                                      long long primary,long long secondary,long long archive) {
    long long due=r4_nearer(now,cap,phase);
    due=r4_nearer(now,due,permission);
    due=r4_nearer(now,due,r4_expiry(core,PTM_HEALTH_LIMIT_NS+1));
    due=r4_nearer(now,due,r4_expiry(grant,PTM_HEALTH_LIMIT_NS+1));
    due=r4_nearer(now,due,r4_expiry(primary,7*PTM_SECOND));
    due=r4_nearer(now,due,r4_expiry(secondary,9*PTM_SECOND));
    return r4_nearer(now,due,r4_expiry(archive,45*PTM_SECOND+1));
}
