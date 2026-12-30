#pragma once

#include <stdbool.h>

// Metal packaging is a compile-time choice. No runtime switch, plan or receipt
// can turn a fixture build into a field build. These checks grant no authority.
#if defined(PTM_FIELD_ONLY) && (defined(PTM_FIXTURE_PINS) || defined(PTM_ASSEMBLY_TEST) || \
    defined(PTM_METAL_UNIT) || defined(PTM_WATCH_TEST) || defined(PTM_FRONT_TEST) || \
    defined(PTM_METRIC_TEST))
#error "Field programs cannot include test switches or fixture pins"
#endif
#if defined(PTM_ASSEMBLY_TEST) && !defined(PTM_FIXTURE_PINS)
#error "Assembly tests require sealed fixture pins"
#endif

static inline bool ptm_pack_build_matches(int fixture) {
#if defined(PTM_FIELD_ONLY)
    return fixture == 0;
#elif defined(PTM_FIXTURE_PINS)
    return fixture == 1;
#else
    (void)fixture;
    return false; // Unit and read-only tools have no assembly capability.
#endif
}

// Preview and read-only export do not grant an execution capability.
// Ordinary non-Metal tests retain the native-bound control in integration.py.
static inline bool ptm_pack_execution_matches(int metal, int fixture) {
    if (metal == 1)
        return ptm_pack_build_matches(fixture);
#if defined(PTM_FIELD_ONLY)
    return false;
#else
    return metal == 0 && (fixture == 0 || fixture == 1);
#endif
}
