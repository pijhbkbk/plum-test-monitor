#pragma once
#if !defined(PTM_R4) || !defined(PTM_R2_FORMAL) || defined(PTM_FIELD_ONLY) || !defined(PG_TEST)
#error "The lifecycle reader requires an isolated R4 build"
#endif
#define PTM_WATCH_SCHEMA 5
#ifdef PTM_R4_SHORT
#define PTM_WATCH_SLOT_COUNT 9
#else
#define PTM_WATCH_SLOT_COUNT 34
#endif
#include "r4_panel.h"

static inline int ptm_watch_slot_valid(int slot) {
    return slot >= 1 && slot <= PTM_WATCH_SLOT_COUNT;
}
static inline int ptm_watch_slot_visible(int slot) {
#if defined(PTM_R2_FORMAL)
    return ptm_watch_slot_valid(slot) && slot > 5;
#else
    return ptm_watch_slot_valid(slot);
#endif
}
