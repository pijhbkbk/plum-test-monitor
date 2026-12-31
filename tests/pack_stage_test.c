// This driver creates only text samples inside a fresh temporary directory.
// It has no signer, launcher, live plans or ledger.
#include "pack_stage.h"
#include <fcntl.h>

#if !defined(__APPLE__)
#include <openssl/evp.h>
int ptm_hash(const char *path, char out[65]) {
    unsigned char bytes[256], digest[EVP_MAX_MD_SIZE];
    unsigned n = 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return 0;
    ssize_t count = read(fd, bytes, sizeof bytes);
    if (close(fd) || count <= 0 || (size_t)count >= sizeof bytes ||
        !EVP_Digest(bytes, (size_t)count, digest, &n, EVP_sha256(), NULL) || n != 32)
        return 0;
    for (unsigned i = 0; i < n; ++i)
        snprintf(out + 2 * i, 3, "%02x", digest[i]);
    return 1;
}
#endif

static int checks;
#define REQUIRE(x) do { ++checks; if (!(x)) { fprintf(stderr, "%d: %s\n", __LINE__, #x); exit(1); } } while (0)
static void create(const char *path, const char *contents) {
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    REQUIRE(fd >= 0);
    REQUIRE(write(fd, contents, strlen(contents)) == (ssize_t)strlen(contents));
    REQUIRE(!close(fd));
}
static void test_side(char role, int fixture) {
    ptm_runtime r = {.role = role};
    ptm_export_proof proof = {.attempt = 7};
    char root[PATH_MAX], path[PATH_MAX], other[PATH_MAX];
    REQUIRE(getcwd(root, sizeof root));
    const char *side = role == 'A' ? ".prepare-5/A" : ".prepare-5/C";
    REQUIRE(!mkdir(side, 0700));
    REQUIRE(ptm_bundle_subpath(path, root, side));
    REQUIRE(ptm_bundle_subpath(r.app, path, "PlumRTS.app"));
    REQUIRE(!mkdir(r.app, 0700));
    const char *dirs[] = {"Contents", "Contents/Resources", "Contents/Frameworks", "Contents/MacOS"};
    for (int i = 0; i < 4; ++i) {
        REQUIRE(ptm_bundle_subpath(path, r.app, dirs[i]));
        REQUIRE(!mkdir(path, 0700));
    }
    const char *files[] = {PTM_BUNDLE_EXE, PTM_BUNDLE_LIB, PTM_BUNDLE_INFO, PTM_BUNDLE_PCK};
    char *pins[] = {r.source_sha, r.clock_sha, r.plist_sha, proof.pack};
    for (int i = 0; i < 4; ++i) {
        REQUIRE(ptm_bundle_subpath(path, r.app, files[i]));
        create(path, files[i]);
        REQUIRE(ptm_hash(path, pins[i]));
    }
    REQUIRE(ptm_bundle_subpath(r.path, r.app, PTM_BUNDLE_EXE));
    REQUIRE(ptm_bundle_subpath(r.clock, r.app, PTM_BUNDLE_LIB));
    const char *id = role == 'A' ? "org.plumlab.fixture.A" : "org.plumlab.fixture.C";
    strcpy(r.identifier, fixture ? id : "local.plum.r4lab");
#define STAGED() ptm_pack_staged(root, 5, fixture, &r, &proof)
    REQUIRE(STAGED());
    REQUIRE(!ptm_pack_staged(root, 5, !fixture, &r, &proof));
    ptm_runtime misplaced = r;
    REQUIRE(ptm_bundle_subpath(misplaced.app, root, "PlumRTS.app"));
    REQUIRE(ptm_bundle_subpath(misplaced.path, misplaced.app, PTM_BUNDLE_EXE));
    REQUIRE(ptm_bundle_subpath(misplaced.clock, misplaced.app, PTM_BUNDLE_LIB));
    REQUIRE(!rename(r.app, misplaced.app));
    REQUIRE(ptm_bundle_layout(misplaced.app, false));
    REQUIRE(!ptm_pack_staged(root, 5, fixture, &misplaced, &proof));
    REQUIRE(!rename(misplaced.app, r.app));
    REQUIRE(STAGED());
    REQUIRE(!ptm_pack_staged(root, 6, fixture, &r, &proof));
    REQUIRE(!ptm_pack_staged(root, 0, fixture, &r, &proof));
    REQUIRE(!ptm_pack_staged("/invalid", 5, fixture, &r, &proof));
    REQUIRE(!ptm_bundle_layout(r.app, true));
    strcpy(r.identifier, !fixture ? id : "local.plum.r4lab");
    REQUIRE(!STAGED());
    strcpy(r.identifier, fixture ? id : "local.plum.r4lab");
    r.role = 'F';
    REQUIRE(!STAGED());
    r.role = role == 'A' ? 'C' : 'A';
    REQUIRE(!STAGED());
    r.role = role;
    proof.attempt = 0;
    REQUIRE(!STAGED());
    proof.attempt = 7;
    r.clock[0] = 'x';
    REQUIRE(!STAGED());
    r.clock[0] = '/';
    r.path[0] = 'x';
    REQUIRE(!STAGED());
    r.path[0] = '/';
    REQUIRE(!chmod(side, 0755));
    REQUIRE(!STAGED());
    REQUIRE(!chmod(side, 0700));
    REQUIRE(STAGED());
    REQUIRE(ptm_bundle_subpath(other, root, "outside"));
    for (int i = 0; i < 4; ++i) {
        REQUIRE(ptm_bundle_subpath(path, r.app, files[i]));
        REQUIRE(!rename(path, other));
        create(path, "different bytes");
        REQUIRE(!STAGED());
        REQUIRE(!unlink(path));
        REQUIRE(!symlink(other, path));
        REQUIRE(!STAGED());
        REQUIRE(!unlink(path));
        REQUIRE(!link(other, path));
        REQUIRE(!STAGED());
        REQUIRE(!unlink(path));
        REQUIRE(!rename(other, path));
        REQUIRE(STAGED());
    }
    REQUIRE(ptm_bundle_subpath(path, r.app, "Contents/Resources/extra.pck"));
    create(path, "extra");
    REQUIRE(!STAGED());
    REQUIRE(!unlink(path));
    REQUIRE(ptm_bundle_subpath(path, r.app, "Contents/_CodeSignature"));
    REQUIRE(!mkdir(path, 0700));
    REQUIRE(!STAGED());
    REQUIRE(!ptm_bundle_layout(r.app, true));
    REQUIRE(ptm_bundle_subpath(path, r.app, PTM_BUNDLE_SEAL));
    create(path, "shape only, no signature");
    REQUIRE(!STAGED());
    REQUIRE(ptm_bundle_layout(r.app, true));
    REQUIRE(!unlink(path));
    REQUIRE(ptm_bundle_subpath(path, r.app, "Contents/_CodeSignature"));
    REQUIRE(!rmdir(path));
    for (int i = 0; i < 4; ++i) {
        REQUIRE(ptm_bundle_subpath(path, r.app, files[i]));
        REQUIRE(!unlink(path));
    }
    for (int i = 3; i >= 0; --i) {
        REQUIRE(ptm_bundle_subpath(path, r.app, dirs[i]));
        REQUIRE(!rmdir(path));
    }
    REQUIRE(!rmdir(r.app));
    REQUIRE(!rmdir(side));
#undef STAGED
}

int main(void) {
    umask(077);
    int expected = EXPECTED_DOMAIN;
    for (int f = -1; f <= 2; ++f) {
        bool allowed = f >= 0 && f <= 1 && f == expected;
        REQUIRE(ptm_pack_build_matches(f) == allowed);
        REQUIRE(ptm_pack_execution_matches(1, f) == allowed);
        REQUIRE(!ptm_pack_execution_matches(2, f));
    }
    REQUIRE(ptm_pack_execution_matches(0, 0) == (expected != 0));
    REQUIRE(ptm_pack_execution_matches(0, 1) == (expected != 0));
    if (expected >= 0) {
        char dir[] = "sample-XXXXXX";
        REQUIRE(mkdtemp(dir) && !chdir(dir));
        REQUIRE(!mkdir(".prepare-5", 0700));
        test_side('A', expected);
        test_side('C', expected);
        REQUIRE(!rmdir(".prepare-5"));
        REQUIRE(!chdir("..") && !rmdir(dir));
    }
    printf("domain=%d checks=%d external_signatures=0 launches=0\n", expected, checks);
    return 0;
}
