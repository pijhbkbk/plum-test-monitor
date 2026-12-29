#ifndef PTM_SCORE_H
#define PTM_SCORE_H

#include <sqlite3.h>
#include <stddef.h>
#include <stdint.h>

#define PTM_EVENT_HEADER                                                                               \
    "frame,t_us,phase,steps,units,bars,batches,visible,logic,draw_calls,objects,primitives,process_"   \
    "frame,draw_frame"
#define PTM_SCORE_PERIOD 240
#define PTM_FRAME_CAPACITY 65536

/* All inputs borrowed for the duration of a call. Returned JSON and fixture
 * fields are newly allocated with malloc, caller frees. Zero means success.
 * The fixture writer is defined only in tests/score_fixture.c. */
int64_t ptm_score_logic(unsigned phase);
int ptm_score_fixture(const char *dir, const char *point, const char *mode, int pid, char **fields,
                      int *events);
int ptm_score_verify(const char *dir, const char *point, const char *mode, int pid, int fixture,
                     char *why, size_t cap);
int ptm_score_sanitize(const char *raw, char **json);
int ptm_score_binding(const char *raw_dir, char digest[65]);
/* Revalidate committed frame evidence. Only temp.chosen is changed. */
int ptm_score_project(sqlite3 *db);
int ptm_score_report(sqlite3 *db, char **json);

/* Exposed for offline numeric regression. Entries are in frozen schedule
 * order, '1' = AC and '0' = CA. At most six pairs. */
int ptm_score_effects(const double *effects, const int *ac, size_t n, char **json);
#endif
