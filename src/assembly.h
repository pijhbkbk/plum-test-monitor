#pragma once

#include "ptm.h"

#define PTM_PACK_NAME "PlumRTS.pck"
#define PTM_PACK_POLICY "bundle_resources_v1"
#define PTM_BUNDLE_EXE "Contents/MacOS/PlumRTS"
#define PTM_BUNDLE_PCK "Contents/Resources/" PTM_PACK_NAME
#define PTM_BUNDLE_LIB "Contents/Frameworks/libplum_clock.dylib"
#define PTM_BUNDLE_INFO "Contents/Info.plist"
#define PTM_BUNDLE_SEAL "Contents/_CodeSignature/CodeResources"

// All paths are canonical, caller-owned values. No borrowed SQLite strings.
typedef struct {
    int attempt;
    char run[37], plan[65], seal[65], pack[65], file[PATH_MAX];
} ptm_export_proof;
typedef struct {
    char role, source[PATH_MAX], app[PATH_MAX], path[PATH_MAX], clock[PATH_MAX];
    char source_sha[65], launch_sha[65], code_sha[65], clock_sha[65], plist_sha[65];
    char resources_sha[65], identifier[128];
    i64 dev, inode, clock_dev, clock_inode, pack_dev, pack_inode;
} ptm_runtime;
typedef struct {
    ptm_export_proof origin;
    ptm_runtime side[2];
    int job;
    char sha[65], private_sha[65], manifest[4096], identities[16384], receipt[512];
} ptm_assembly;

// Only reads a successful, committed C-export and its current, verified assets.
bool ptm_metal_export_proof(sqlite3 *sql, const char *root, int fixture, ptm_export_proof *out);
const char *ptm_metal_pin(int role);
const char *ptm_clock_pin(void);
int ptm_metal_role(const char *point);
bool ptm_metal_spec(sqlite3 *sql, const char *point, int fixture);
// Bundle I/O, signing and verification. No writes to source apps or ledger.
bool ptm_fixture_source(int role, char path[PATH_MAX], char sha[65]);
bool ptm_check_source(int fixture, ptm_runtime *app);
bool ptm_copy_bundle(ptm_runtime *app, const ptm_export_proof *origin);
bool ptm_check_runtime(int fixture, ptm_runtime *app, const ptm_export_proof *origin);
bool ptm_app_paths(ptm_runtime *app, const char *parent);
bool ptm_executable(const char *path, char code[65]);

// Only the executor publishes. Host, verifier and exporter read through this API.
void ptm_assembly_schema(void);
void ptm_assembly_prepare(void);
bool ptm_assembly_read(sqlite3 *sql, const char *root, int fixture, ptm_assembly *a);
bool ptm_receipt_binding(sqlite3 *sql, const char *root, int id, const ptm_assembly *a, char *body,
                         size_t cap);
bool ptm_bound_launch(sqlite3 *sql, int id, const ptm_assembly *a);
bool ptm_bound_evidence(sqlite3 *sql, const char *root, int id, const ptm_assembly *a);
bool ptm_assembly_pair(int id);
int ptm_assembly_project(i64 cutoff, ptm_assembly *a);
