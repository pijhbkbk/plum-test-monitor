#pragma once

#include <limits.h>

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
    long long dev, inode, clock_dev, clock_inode, pack_dev, pack_inode;
} ptm_runtime;
