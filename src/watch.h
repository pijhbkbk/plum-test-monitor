#ifndef PTM_WATCH_H
#define PTM_WATCH_H

#include <stddef.h>

/* Borrow root for this call. fixture is exactly 1 for metal_fixture, 0 for
 * godot_metal_ac_v1. Unknown is never a successful observation. The first two
 * calls only read small local snapshots. Return 0 ready, 1 hold, 2 emergency.
 * No routine in this file starts processes, signs or grants authorization. */
int ptm_watch_ready(const char *root, int fixture, char *why, size_t cap);
int ptm_watch_check(const char *root, int id, int fixture, char *why, size_t cap);

/* Joint verification outside ledger write transactions, after wait and drain.
 * draw_ns is the arrival of the first-draw line on CLOCK_MONOTONIC_RAW.
 * clock_path must refer to the independently verified frozen extension. */
int ptm_watch_window(const char *root, int id, int fixture, long long draw_ns, char *why, size_t cap);
int ptm_watch_clock(const char *root, int id, int fixture, const char *clock_path, char *why,
                    size_t cap);

// Redacted projection of a complete window stream. Caller frees the result.
// It contains a clock match status only, never the raw device or file number.
char *ptm_public_windows(const char *root, int id, long long dev, long long ino, size_t *count);

#endif
