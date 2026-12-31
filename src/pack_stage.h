#pragma once

#include "bundle_types.h"
#include "pack_scope.h"
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// Implementation in common.c. The portable test links its own SHA-256 reader.
int ptm_hash(const char *path, char out[65]);

static inline bool ptm_bundle_exact(const char *p, bool directory, struct stat *s) {
    char buf[PATH_MAX];
    return *p == '/' && realpath(p, buf) && !strcmp(buf, p) && !lstat(p, s) && s->st_uid == getuid() &&
           !(s->st_mode & 022) &&
           (directory ? S_ISDIR(s->st_mode) : (S_ISREG(s->st_mode) && s->st_nlink == 1));
}
static inline bool ptm_bundle_subpath(char out[PATH_MAX], const char *root, const char *name) {
    int n = snprintf(out, PATH_MAX, "%s/%s", root, name);
    return n > 0 && n < PATH_MAX;
}
// The R10 layout has exactly these entries. In particular do not clone an
// arbitrary tree, traverse a link, or accept an additional pack or override.
static inline bool ptm_bundle_layout(const char *app, bool sealed) {
    const struct {
        const char *name;
        int count;
    } dirs[] = {{"", 1},
                {"Contents", sealed ? 5 : 4},
                {"Contents/MacOS", 1},
                {"Contents/Resources", 1},
                {"Contents/Frameworks", 1},
                {"Contents/_CodeSignature", 1}};
    const char *files[] = {PTM_BUNDLE_EXE, PTM_BUNDLE_PCK, PTM_BUNDLE_LIB, PTM_BUNDLE_INFO,
                           PTM_BUNDLE_SEAL};
    struct stat st;
    char path[PATH_MAX];
    // The signature directory and seal file are the last entries of each list.
    const size_t omit = sealed ? 0 : 1;
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs - omit; i++) {
        if (i && !ptm_bundle_subpath(path, app, dirs[i].name))
            return false;
        const char *root = i ? path : app;
        if (!ptm_bundle_exact(root, true, &st))
            return false;
        DIR *d = opendir(root);
        if (!d)
            return false;
        int count = 0;
        errno = 0;
        struct dirent *e;
        while ((e = readdir(d)))
            if (strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))
                count++;
        int err = errno;
        if (closedir(d) || err || count != dirs[i].count)
            return false;
    }
    for (size_t i = 0; i < sizeof files / sizeof *files - omit; i++)
        if (!ptm_bundle_subpath(path, app, files[i]) || !ptm_bundle_exact(path, false, &st))
            return false;
    return true;
}

// Read-only content check shared by the two adapters. Expects canonical paths.
// Callers validate the source, role-to-directory mapping and job separately.
static inline bool ptm_pack_copy_matches(const char *app, const char *image, const char *clock,
                                         const char *plist, const char *pack) {
    if (!app || !ptm_bundle_layout(app, false))
        return false;
    const char *leaves[] = {PTM_BUNDLE_EXE, PTM_BUNDLE_LIB, PTM_BUNDLE_INFO, PTM_BUNDLE_PCK};
    const char *pins[] = {image, clock, plist, pack};
    char path[PATH_MAX], actual[65];
    for (size_t i = 0; i < sizeof leaves / sizeof *leaves; ++i) {
        if (!pins[i] || !ptm_bundle_subpath(path, app, leaves[i]) ||
            !ptm_hash(path, actual) || strcmp(actual, pins[i]))
            return false;
    }
    return true;
}

// Only the new, unsealed per-job copy is eligible. ptm_check_source pinned
// the code and clock, and ptm_metal_export_proof validated the committed PCK.
// Compare the actual inputs again after copying, before invoking codesign.
// This is a consistency check, not a substitute for post-sign verification.
static inline bool ptm_pack_staged(const char *root, int job, int fixture, const ptm_runtime *r,
                                   const ptm_export_proof *origin) {
    if (!root || !r || !origin || job <= 0 || origin->attempt <= 0 ||
        !ptm_pack_build_matches(fixture) || (r->role != 'A' && r->role != 'C'))
        return false;
    const char *identifier = "local.plum.r4lab";
    if (fixture)
        identifier = r->role == 'A' ? "org.plumlab.fixture.A" : "org.plumlab.fixture.C";
    char path[PATH_MAX], stage[PATH_MAX], side[PATH_MAX];
    struct stat st;
    int n = snprintf(stage, sizeof stage, "%s/.prepare-%d", root, job);
    if (n <= 0 || (size_t)n >= sizeof stage || strcmp(r->identifier, identifier) ||
        !ptm_bundle_exact(root, true, &st) || (st.st_mode & 077) ||
        !ptm_bundle_exact(stage, true, &st) || (st.st_mode & 077) ||
        !ptm_bundle_subpath(side, stage, r->role == 'A' ? "A" : "C") ||
        !ptm_bundle_exact(side, true, &st) || (st.st_mode & 077) ||
        !ptm_bundle_subpath(path, side, "PlumRTS.app") || strcmp(path, r->app) ||
        !ptm_bundle_subpath(path, r->app, PTM_BUNDLE_EXE) || strcmp(path, r->path) ||
        !ptm_bundle_subpath(path, r->app, PTM_BUNDLE_LIB) || strcmp(path, r->clock))
        return false;
    return ptm_pack_copy_matches(r->app, r->source_sha, r->clock_sha, r->plist_sha, origin->pack);
}
