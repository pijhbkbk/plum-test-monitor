#pragma once
/* Screen roles are fixed per build. Coordinates are expressed in global CG
 * points; no window, process or caller can select a panel at runtime. */
#if defined(PTM_R4_DUAL)
#if !defined(PTM_R4) || !defined(PTM_R2_FORMAL) || !defined(PTM_PG_DUAL_PRIMARY) || defined(PTM_PG_INTERNAL_ONLY)
#error "Dual R4 scope requires a two-display binding"
#endif
#if !defined(PTM_PANEL_TEST) || !defined(PG_TEST) || defined(PTM_FIELD_ONLY)
#error "Only isolated, synthetic panel profiles are supplied"
#endif
#if !defined(R2_PANEL_INDEX) || !defined(R2_PANEL_X) || !defined(R2_PANEL_Y) || !defined(R2_TARGET_ID)
#error "Missing pinned panel parameters"
#endif
#if R2_TARGET_ID <= 0 || R2_PANEL_X < 0 || R2_PANEL_Y < 0 || R2_PANEL_X > 8192 || R2_PANEL_Y > 8192
#error "Unsupported display space"
#endif
#if R2_PANEL_INDEX == 1
#define R4_PANEL_W 1440
#define R4_PANEL_H 900
#ifdef PTM_R4_SHORT
#define R4_TEST_PROFILE 101
#else
#define R4_TEST_PROFILE 102
#endif
#elif R2_PANEL_INDEX == 0
#if R2_PANEL_X != 0 || R2_PANEL_Y != 0
#error "Main display origin is not zero"
#endif
#define R4_PANEL_W 1920
#define R4_PANEL_H 1080
#ifdef PTM_R4_SHORT
#define R4_TEST_PROFILE 103
#else
#define R4_TEST_PROFILE 104
#endif
#else
#error "Unregistered display index"
#endif
#define R4_PANEL_X R2_PANEL_X
#define R4_PANEL_Y R2_PANEL_Y
#else
#define R4_PANEL_X 0
#define R4_PANEL_Y 0
#ifdef PTM_PG_DUAL_PRIMARY
#define R4_PANEL_W 1920
#define R4_PANEL_H 1080
#else
#define R4_PANEL_W 1440
#define R4_PANEL_H 900
#endif
#endif

static inline int r4_inside_panel(double x,double y,double width,double height) {
    return x >= R4_PANEL_X && y >= R4_PANEL_Y && width > 0 && height > 0 &&
        width <= R4_PANEL_W && height <= R4_PANEL_H &&
        x - R4_PANEL_X <= R4_PANEL_W - width && y - R4_PANEL_Y <= R4_PANEL_H - height;
}
