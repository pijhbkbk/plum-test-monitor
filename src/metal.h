#ifndef PTM_METAL_H
#define PTM_METAL_H
#include <stddef.h>
#include <limits.h>
#include <stdint.h>
#include <stdbool.h>
#include <math.h>
/* All paths borrowed for the duration of a call. No function starts a target.
 * Return 0 for verified, 1 for completed negative and 2 for unavailable proof.
 * Caller owns why and must pass an attempt with an immutable ledger identity.
 * Run prepare before spawning, verify after wait and EOF outside transactions. */
int ptm_metal_plan(const char *data, int fixture, char *why, size_t cap);
int ptm_metal_prepare(const char *run, int id, int fixture, char *why, size_t cap);
/* Secondary, non-scoring evidence for interrupted smoke runs. This is not
 * proof of a drawable window, GPU submission, a crash, or a cause. */
typedef enum {
    PTM_SMOKE_UNCLASSIFIED,
    PTM_SMOKE_DRAW_MISMATCH,
    PTM_SMOKE_FOCUS_DRIFT
} ptm_smoke_kind;
typedef struct {
    ptm_smoke_kind kind;
    int last_frame;
    bool end_focus_lost;
    bool window_rejected;
    char window_reason[96];
} ptm_smoke_note;
int ptm_metal_verify_noted(const char *run, int id, int fixture, char *why, size_t cap,
                           ptm_smoke_note *note);
int ptm_metal_verify(const char *run, int id, int fixture, char *why, size_t cap);
int ptm_metal_path(const char *run, int id, const char *original, char path[PATH_MAX]);
bool ptm_metal_short(const char *stage, int visible, int adopted, long long generation,
                     long long reply_generation, long long request, long long reply_request,
                     int path_result, int path_errno, long long reply_ns, long long deadline_ns,
                     long long wait_ns, int raw);
int ptm_metal_fixture(int argc, char **argv);
#define PTM_METAL_CACHE "home/Library/Caches/Godot/editor_doc_cache-4.8.res"
#define PTM_METAL_FILTER                                                                                \
    "--test-case=*[MetalFence]*,*[MetalTextureReadback]*,*[RenderingDevice]*,*[MultiMesh]*,*[JSON]*,*[" \
    "Viewport]*,*[PG-011]*"
#define PTM_METAL_A "6b1d9928daae3867beddb1110a99468b4b09cf34"
#define PTM_METAL_C "911a4edfb802214309f399b276a48dcd1e76cf40"
/* Reference centers are frame-space, in physical pixels. */
static inline void ptm_metal_center(int phase, uint32_t *state, int unit, int *x, int *y) {

    *state = *state * 1664525u + 1013904223u;
    int q = (phase + (*state / 256) % 240) % 240;
    double wave = round(256 * sin(q * 3.141592653589793 / 120));
    double ahead = round(256 * sin(((q + 60) % 240) * 3.141592653589793 / 120));
    int dx = (int)round((phase ? 640 : 0) + ahead * .375);
    *x = (int)floor(34 + 19 * (unit % 32) + 623 * (unit / 2048) + (unit < 2048 ? dx : -dx) / 64.0 +
                    (phase ? 9 : 0));
    *y = (int)floor(60 + 11 * ((unit % 2048) / 32) + round(.1875 * wave) / 64 + (phase ? 0 : 5));
}
#endif
