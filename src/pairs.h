#pragma once
// All mutations run in the executor transaction. The host only writes the
// direct wait and stream facts. Projection builds connection-local TEMP tables.
void ptm_pairs_init(void);
void ptm_pair_assign(int id);
void ptm_pair_finish(int id);
void ptm_pair_end(const char *point);
void ptm_pair_project(long long cutoff_ns);
void ptm_route(void);
