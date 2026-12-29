#pragma once
#include "watch_internal.h"
#include <stdatomic.h>

// One producer per watch instance. Submissions are by value. Disk I/O and
// waiting for the consumer never run under the queue mutex. The caller owns
// 'failed' and must keep it alive through ptm_window_stop and join.
typedef struct ptm_window_writer ptm_window_writer;
enum { PTM_WINDOW_SLOTS = 128 };
ptm_window_writer *ptm_window_start(const char *root, atomic_int *failed);
int ptm_window_offer(ptm_window_writer *writer, const ptm_observation *sample, unsigned number);
int ptm_window_end(ptm_window_writer *writer, const ptm_instance *owner, unsigned count);
int ptm_window_stop(ptm_window_writer *writer);
int ptm_window_line(const ptm_observation *row, char *text, size_t cap);
// Only the normal post-return verifier waits for the signed-off prefix.
// No new time allowance: use the remaining original output-tail budget.
int ptm_window_drained(const char *root, const ptm_instance *id, int wait_for_file, char *why,
                       size_t cap);
#ifdef PTM_WATCH_TEST
void ptm_window_test_delay(ptm_window_writer *writer, unsigned usec);
#endif
