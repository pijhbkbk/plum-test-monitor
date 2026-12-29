#include "assembly.h"
#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <dirent.h>
#include <mach-o/loader.h>
#ifdef PTM_FIXTURE_PINS
#include "fixture_pins.h"
#endif

// The two domains have disjoint roots of trust. Synthetic inputs come from
// this build's sealed helpers, never from plan-supplied paths or environment.
bool ptm_fixture_source(int role, char path[PATH_MAX], char sha[65]) {
#ifdef PTM_FIXTURE_PINS
    char base[PATH_MAX];
    if ((role != 1 && role != 2) || strlcpy(base, bin, sizeof base) >= sizeof base)
        return false;
    char *end = strrchr(base, '/');
    if (!end || !SAME(end, "/MacOS"))
        return false;
    *end = '\0';
    strlcpy(sha, role == 1 ? PTM_FIXTURE_A : PTM_FIXTURE_C, 65);
    return snprintf(path, PATH_MAX, "%s/Helpers/PTM-%c.app/" PTM_BUNDLE_EXE, base,
                    role == 1 ? 'A' : 'C') < PATH_MAX;
#else
    (void)role;
    (void)path;
    (void)sha;
    return false;
#endif
}

static bool exact(const char *p, bool directory, struct stat *s) {
    char buf[PATH_MAX];
    return *p == '/' && realpath(p, buf) && SAME(buf, p) && !lstat(p, s) && s->st_uid == getuid() &&
           !(s->st_mode & 022) &&
           (directory ? S_ISDIR(s->st_mode) : (S_ISREG(s->st_mode) && s->st_nlink == 1));
}
static bool subpath(char out[PATH_MAX], const char *root, const char *name) {
    int n = snprintf(out, PATH_MAX, "%s/%s", root, name);
    return n > 0 && n < PATH_MAX;
}
// The R10 layout has exactly these entries. In particular do not clone an
// arbitrary tree, traverse a link, or accept an additional pack or override.
static bool layout(const char *app) {
    static const struct {
        const char *name;
        int count;
    } dirs[] = {{"", 1},
                {"Contents", 5},
                {"Contents/MacOS", 1},
                {"Contents/Resources", 1},
                {"Contents/Frameworks", 1},
                {"Contents/_CodeSignature", 1}};
    const char *files[] = {PTM_BUNDLE_EXE, PTM_BUNDLE_PCK, PTM_BUNDLE_LIB, PTM_BUNDLE_INFO,
                           PTM_BUNDLE_SEAL};
    struct stat st;
    char path[PATH_MAX];
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) {
        if (i && !subpath(path, app, dirs[i].name))
            return false;
        const char *root = i ? path : app;
        if (!exact(root, true, &st))
            return false;
        DIR *d = opendir(root);
        if (!d)
            return false;
        int count = 0;
        errno = 0;
        struct dirent *e;
        while ((e = readdir(d)))
            if (!SAME(e->d_name, ".") && !SAME(e->d_name, ".."))
                count++;
        int err = errno;
        if (closedir(d) || err || count != dirs[i].count)
            return false;
    }
    for (size_t i = 0; i < sizeof files / sizeof *files; i++)
        if (!subpath(path, app, files[i]) || !exact(path, false, &st))
            return false;
    return true;
}
static bool prefix_digest(int fd, size_t n, char hex[65]) {
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    unsigned char buf[65536], raw[32];
    if (lseek(fd, 0, SEEK_SET))
        return false;
    while (n) {
        ssize_t bytes = read(fd, buf, n < sizeof buf ? n : sizeof buf);
        if (bytes <= 0)
            return false;
        CC_SHA256_Update(&ctx, buf, (CC_LONG)bytes);
        n -= (size_t)bytes;
    }
    CC_SHA256_Final(raw, &ctx);
    for (size_t i = 0; i < sizeof raw; ++i)
        snprintf(hex + 2 * i, 3, "%02x", raw[i]);
    return true;
}
// R10 macOS has no OS::get_embedded_pck_offset override. Reject a GDPC
// footer (even malformed), a pack section or trailing bytes. Require the
// full Mach-O prefix, including every load command and UUID, to be identical.
// Nothing except the terminal LC_CODE_SIGNATURE blob may change.
bool ptm_executable(const char *path, char code[65]) {
    struct stat st;
    struct mach_header_64 h;
    if (!exact(path, false, &st) || access(path, X_OK) || st.st_size < 64 ||
        st.st_size > 512 * 1024 * 1024)
        return false;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return false;
    struct stat file;
    uint32_t tail = 0;
    bool ok = !fstat(fd, &file) && file.st_dev == st.st_dev && file.st_ino == st.st_ino &&
              file.st_size == st.st_size && pread(fd, &tail, 4, st.st_size - 4) == 4 &&
              tail != 0x43504447 && read(fd, &h, sizeof h) == sizeof h && h.magic == MH_MAGIC_64 &&
              h.cputype == CPU_TYPE_ARM64 && h.filetype == MH_EXECUTE && h.ncmds > 0 &&
              h.ncmds <= 4096 && h.sizeofcmds < 1024 * 1024 &&
              sizeof h + h.sizeofcmds < (uint64_t)st.st_size;
    uint64_t end = ok ? sizeof h + h.sizeofcmds : 0, pos = sizeof h, offset = 0;
    for (unsigned i = 0; ok && i < h.ncmds; ++i) {
        struct load_command lc;
        if (pos + sizeof lc > end || pread(fd, &lc, sizeof lc, pos) != sizeof lc ||
            lc.cmdsize < sizeof lc || pos + lc.cmdsize > end) {
            ok = false;
            break;
        }
        if (lc.cmd == LC_CODE_SIGNATURE) {
            struct linkedit_data_command sig;
            ok = !offset && lc.cmdsize == sizeof sig &&
                 pread(fd, &sig, sizeof sig, pos) == sizeof sig && sig.dataoff >= end && sig.datasize &&
                 (uint64_t)sig.dataoff + sig.datasize == (uint64_t)st.st_size;
            if (ok)
                offset = sig.dataoff;
        } else if (lc.cmd == LC_SEGMENT_64) {
            struct segment_command_64 seg;
            ok = lc.cmdsize >= sizeof seg && pread(fd, &seg, sizeof seg, pos) == sizeof seg &&
                 seg.nsects <= (lc.cmdsize - sizeof seg) / sizeof(struct section_64);
            for (unsigned k = 0; ok && k < seg.nsects; ++k) {
                struct section_64 sec;
                ok = pread(fd, &sec, sizeof sec, pos + sizeof seg + k * sizeof sec) == sizeof sec &&
                     strncmp(sec.sectname, "pck", 16) && strncmp(sec.sectname, "__pck", 16);
            }
        }
        pos += lc.cmdsize;
    }
    ok = ok && pos == end && offset && prefix_digest(fd, offset, code);
    close(fd);
    return ok;
}
static bool signed_item(const char *path, const char *identifier) {
    bool bundle = identifier != NULL;
    CFURLRef url =
        CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, strlen(path), bundle);
    SecStaticCodeRef code = NULL;
    CFDictionaryRef info = NULL;
    bool ok = url && SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code) == errSecSuccess &&
              SecStaticCodeCheckValidity(code,
                                         kSecCSStrictValidate | kSecCSCheckAllArchitectures |
                                             (bundle ? kSecCSCheckNestedCode : 0),
                                         NULL) == errSecSuccess;
    if (ok && bundle) {
        CFStringRef expected = CFStringCreateWithCString(NULL, identifier, kCFStringEncodingUTF8);
        ok = expected &&
             SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info) == errSecSuccess &&
             info && CFDictionaryContainsKey(info, kSecCodeInfoIdentifier) &&
             CFEqual(CFDictionaryGetValue(info, kSecCodeInfoIdentifier), expected) &&
             !CFDictionaryContainsKey(info, kSecCodeInfoEntitlements) &&
             !CFDictionaryContainsKey(info, kSecCodeInfoEntitlementsDict);
        CFNumberRef flags = ok ? CFDictionaryGetValue(info, kSecCodeInfoFlags) : NULL;
        int value = 0;
        ok = flags && CFNumberGetValue(flags, kCFNumberIntType, &value) &&
             value == kSecCodeSignatureAdhoc;
        if (expected)
            CFRelease(expected);
    }
    if (info)
        CFRelease(info);
    if (code)
        CFRelease(code);
    if (url)
        CFRelease(url);
    return ok;
}
static bool plist_ok(const char *path, const char *identifier) {
    size_t n;
    char *bytes = ptm_read(path, 65536, &n);
    if (!bytes)
        return false;
    CFDataRef data = CFDataCreate(NULL, (const UInt8 *)bytes, n);
    free(bytes);
    CFPropertyListRef value =
        data ? CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL) : NULL;
    CFStringRef id = CFStringCreateWithCString(NULL, identifier, kCFStringEncodingUTF8);
    bool ok = value && id && CFGetTypeID(value) == CFDictionaryGetTypeID();
    if (ok) {
        CFDictionaryRef d = value;
        CFTypeRef exe = CFDictionaryGetValue(d, CFSTR("CFBundleExecutable"));
        CFTypeRef app = CFDictionaryGetValue(d, CFSTR("CFBundleIdentifier"));
        CFTypeRef type = CFDictionaryGetValue(d, CFSTR("CFBundlePackageType"));
        ok = exe && app && type && CFEqual(exe, CFSTR("PlumRTS")) && CFEqual(app, id) &&
             CFEqual(type, CFSTR("APPL"));
    }
    if (id)
        CFRelease(id);
    if (value)
        CFRelease(value);
    if (data)
        CFRelease(data);
    return ok;
}
bool ptm_check_source(int fixture, ptm_runtime *app) {
    const char *suffix = "/" PTM_BUNDLE_EXE;
    size_t n = strlen(app->source), m = strlen(suffix);
    char path[PATH_MAX], root[PATH_MAX], pin[65], hash[65];
    int role = app->role == 'A' ? 1 : app->role == 'C' ? 2 : 0;
    if (!role || n <= m || !SAME(app->source + n - m, suffix))
        return false;
    strlcpy(root, app->source, n - m + 1);
    if (n - m < 5 || !SAME(root + n - m - 4, ".app") || !layout(root))
        return false;
    if (!fixture && (strstr(root, "/assembly/A/") || strstr(root, "/assembly/C/")))
        return false;
    if (fixture) {
#ifdef PTM_FIXTURE_PINS
        if (!ptm_fixture_source(role, path, pin) || !SAME(path, app->source))
            return false;
        strlcpy(app->clock_sha, PTM_FIXTURE_CLOCK, sizeof app->clock_sha);
        snprintf(app->identifier, sizeof app->identifier, "org.plumlab.fixture.%c", app->role);
#else
        return false;
#endif
    } else {
        strlcpy(pin, ptm_metal_pin(role), sizeof pin);
        strlcpy(app->clock_sha, ptm_clock_pin(), sizeof app->clock_sha);
        strlcpy(app->identifier, "local.plum.r4lab", sizeof app->identifier);
    }
    return SAME(pin, app->source_sha) && ptm_hash(app->source, hash) && SAME(pin, hash) &&
           ptm_executable(app->source, app->code_sha) && subpath(path, root, PTM_BUNDLE_INFO) &&
           ptm_hash(path, app->plist_sha) && plist_ok(path, app->identifier) &&
           subpath(path, root, PTM_BUNDLE_LIB) && ptm_hash(path, hash) && SAME(hash, app->clock_sha) &&
           signed_item(path, NULL) && signed_item(root, app->identifier);
}
bool ptm_app_paths(ptm_runtime *app, const char *parent) {
    int n = snprintf(app->app, PATH_MAX, "%s/%c/PlumRTS.app", parent, app->role);
    return n > 0 && n < PATH_MAX && subpath(app->path, app->app, PTM_BUNDLE_EXE) &&
           subpath(app->clock, app->app, PTM_BUNDLE_LIB);
}
static bool copy_pinned(const char *source, const char *dest, const char *pin, mode_t mode) {
    struct stat st, original;
    if (!exact(source, false, &st))
        return false;
    int in = open(source, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (in < 0)
        return false;
    int out = open(dest, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    bool ok = out >= 0 && !fstat(in, &original) && original.st_ino == st.st_ino &&
              original.st_dev == st.st_dev && original.st_nlink == 1;
    unsigned char buf[65536];
    while (ok) {
        ssize_t n = read(in, buf, sizeof buf);
        if (!n)
            break;
        if (n < 0) {
            if (errno == EINTR)
                continue;
            ok = false;
            break;
        }
        for (ssize_t pos = 0; pos < n;) {
            ssize_t k = write(out, buf + pos, n - pos);
            if (k < 0 && errno == EINTR)
                continue;
            if (k <= 0) {
                ok = false;
                break;
            }
            pos += k;
        }
    }
    if (ok)
        ok = !fsync(out);
    if (out >= 0 && close(out))
        ok = false;
    close(in);
    char hash[65];
    return ok && exact(dest, false, &st) && st.st_dev == original.st_dev &&
           st.st_ino != original.st_ino && ptm_hash(dest, hash) && SAME(hash, pin);
}
bool ptm_copy_bundle(ptm_runtime *app, const ptm_export_proof *origin) {
    char path[PATH_MAX], source[PATH_MAX], root[PATH_MAX];
    strlcpy(path, app->app, sizeof path);
    char *part = strrchr(path, '/');
    if (!part)
        return false;
    *part = 0;
    if (mkdir(path, 0700) || mkdir(app->app, 0700))
        return false;
    const char *dirs[] = {"Contents", "Contents/MacOS", "Contents/Resources", "Contents/Frameworks"};
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; ++i)
        if (!subpath(path, app->app, dirs[i]) || mkdir(path, 0700))
            return false;
    size_t n = strlen(app->source);
    if (n <= sizeof PTM_BUNDLE_EXE)
        return false;
    strlcpy(root, app->source, n - sizeof PTM_BUNDLE_EXE + 1);
    char hash[65];
    return subpath(source, root, PTM_BUNDLE_INFO) && subpath(path, app->app, PTM_BUNDLE_INFO) &&
           copy_pinned(source, path, app->plist_sha, 0600) && subpath(source, root, PTM_BUNDLE_LIB) &&
           copy_pinned(source, app->clock, app->clock_sha, 0700) && signed_item(app->clock, NULL) &&
           subpath(path, app->app, PTM_BUNDLE_PCK) &&
           copy_pinned(origin->file, path, origin->pack, 0600) &&
           copy_pinned(app->source, app->path, app->source_sha, 0700) &&
           ptm_executable(app->path, hash) && SAME(hash, app->code_sha);
}
bool ptm_check_runtime(int fixture, ptm_runtime *app, const ptm_export_proof *origin) {
    if (!ptm_check_source(fixture, app) || !layout(app->app))
        return false;
    struct stat exe, clock, pack, src;
    char path[PATH_MAX], hash[65];
    if (!exact(app->path, false, &exe) || !exact(app->clock, false, &clock) ||
        !subpath(path, app->app, PTM_BUNDLE_PCK) || !exact(path, false, &pack) ||
        !exact(origin->file, false, &src) || pack.st_dev != src.st_dev || pack.st_ino == src.st_ino ||
        !ptm_hash(path, hash) || !SAME(hash, origin->pack) ||
        !subpath(path, app->app, PTM_BUNDLE_INFO) || !ptm_hash(path, hash) ||
        !SAME(hash, app->plist_sha) || !plist_ok(path, app->identifier) ||
        !ptm_executable(app->path, hash) || !SAME(hash, app->code_sha) || !ptm_hash(app->clock, hash) ||
        !SAME(hash, app->clock_sha) || !signed_item(app->clock, NULL) ||
        !signed_item(app->app, app->identifier) || !ptm_hash(app->path, app->launch_sha) ||
        !subpath(path, app->app, PTM_BUNDLE_SEAL) || !ptm_hash(path, app->resources_sha))
        return false;
    app->dev = (uint32_t)exe.st_dev;
    app->inode = exe.st_ino;
    app->clock_dev = (uint32_t)clock.st_dev;
    app->clock_inode = clock.st_ino;
    app->pack_dev = (uint32_t)pack.st_dev;
    app->pack_inode = pack.st_ino;
    return true;
}
