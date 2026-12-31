#include "metal.h"
#include "assembly.h"
#include "window_io.h"
#include "ptm.h"
#include "score.h"
#include "watch.h"
#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CoreGraphics.h>
#include <ImageIO/ImageIO.h>
#include <Security/Security.h>
#include <copyfile.h>
#include <ctype.h>
#include <dirent.h>
#include <libxml/parser.h>
#include <mach-o/loader.h>
#include <math.h>

// Immutable input fingerprints. Test names are compared as complete UTF-8
// strings via their digests. No engine code or machine paths are embedded.
typedef struct {
    const char *group, *digest;
    int assertions;
} test_spec;
static const test_spec cases[] = {
    {"JSON", "26b1f6cd8eb63562941cd15a83d6ff9fd6b58c5d5f4518e27d66303928276fae", 8},
    {"JSON", "99fdb516b4cdee1a83d360802e6dc56be3b4b9e3606d3eae4878892d0d765ca3", 3},
    {"JSON", "0572aa19262fc649fa29150aec05220eaa7dc90b2c3f21df16a4ec1af1647f74", 2},
    {"JSON", "a454536682e4b2fc17556309fee300290e2ac1605c53c157fc6aa50229476e44", 9},
    {"JSON", "0f7d3da79257fbb6029c420207dda2708885b235a3990a0012878d8e05539455", 3},
    {"JSON", "a50483960bb800493072cae6eb29b165e1f6d1ead981bd7b69d7c04bce782d85", 7},
    {"JSON", "0fa6832ca7606ee8969ed72ab1f1cb0ba1641c213c310730ff864607fd41cca0", 11},
    {"JSON", "4852522c6e760e516161bdb2e26972ce585406d1b6e5ec1f4819b500c2a4c993", 11},
    {"JSON", "7106b7bd838f1f71d1be96deb6fe99baf5d4f1a556b4f86ae7446ec498fbb509", 12},
    {"JSON", "1b6aa7a8e2a1a7581f5ae93e6b9e1ef019a56c35613b4d5f68d79b2b187a0118", 6},
    {"JSON", "eb5c1b9d1202bf70541f8d57b3972ea2add143f866fcb021fe3a7cf53b028f6a", 5},
    {"JSON", "2f369bdec923956f8988884bd1389b51a9434c2f0a74f1d649222bc89e48203b", 138},
    {"JSON", "8d9f2ec69310c12462c7fe237fdb9de2a7ba75d30c04f17756090e254977a571", 27},
    {"JSON", "dba8542756bf0725c0ea65d12d656eed051bc01819d2a6d1fa4fd6e7cdfb7be2", 112},
    {"MetalFence", "e16989ab2271179c49a6f7fbb859bcad0b94977dfaa7a56c89ab828af921c1f5", 33},
    {"MetalFence", "70d1ffc350ced636ae1c2ab51bc40a6357a9615800b064a564344a6ebc119772", 5},
    {"MetalFence", "57030b01bd9b825857f9420739ef8095f1555135df4fa7a8c326a216558f74d0", 6},
    {"MetalFence", "1cd1e26b417d69738c0a91c95bac11671c6d7fab4fea01c7467cc8a83cfb0a67", 8},
    {"MetalTextureReadback", "3e1e9e3d7766331fd434e4259dd64881f42a288296bb758aa56f1622ed801965", 32},
    {"MetalTextureReadback", "5f31e1d1aef2f7ffc6e0384b5d6c408528dbe68890a59d9885819afa032dfcf4", 14},
    {"MetalTextureReadback", "b93574635af314e93c075e63492e8e26898695352ce0a059eab0e5d8e895c993", 9},
    {"MultiMesh", "17934ca24ad5a4779a232944fe5341805419e283e26a8669d98c26950f1ed58e", 12},
    {"PG-011", "b2dd33dbbedac1278d4f51770c1a435e7e973366924b8b0116befe8676abb25a", 30},
    {"PG-011", "9acc997ffb81c18b5b82ebd936de142fe78f3fea42a87865121da09f6553bd6b", 5},
    {"RenderingDevice", "69d28643f253f3b46e38afaed9089d63847718438649194d2c3d8299a3fc09fb", 21},
    {"RenderingDevice", "35e69ee6b6921cc86a0f8f38f00279883887eea8e8213bd7648d73a0c9f91443", 14},
    {"RenderingDevice", "a342a2dd5961f9f76af814c9e340c058f71a01d06c86d7e9278766e97fc05523", 6},
    {"RenderingDevice", "6ea46316314d3f25aa72ef00c90ca1c27f4c4f2cbc0ac47a278930ccdbd52061", 6},
    {"RenderingDevice", "0481a41264f654a13cbcd29c1ac354531a8f9876bfb66b8aae78929d33327517", 49},
    {"RenderingDevice", "fd31349aae7443987a1dc4e4511c1a2ae0a4d5f3745d7bb77fb3fd1ea30e7fe4", 17},
    {"RenderingDevice", "c5dca95551cd4b1ae74109e46875c8c5ed49e169a5e7834fe952cd0fe5e7b501", 11},
    {"RenderingDevice", "ba7f065c5ad682fe30aedb8059ba183b2e8039980d66919b276172de8b9e0ef9", 4},
    {"RenderingDevice", "350ea1b1c5402e8705b97bf5aed871c703d1cb656ec55fc7498da997e9ca90aa", 366},
    {"Viewport", "3a88aa35f0810c53130a0c734952933240a6c7c5c8f78a2f18b127400e850ca2", 459},
    {"Viewport", "7078588d2d4f7a0bc631c6cbe6c1c7f2c68f3bbcdcd99a8ce1b86dbb02943dc1", 1},
    {"Viewport", "70fb29d692eaeec44903031f1ee3d5188e583f3e29108d2f681a2e4b12f864c2", 144},
    {"Viewport", "8ad613ca894e54f3cc9235b4027cf77a5ff7a95365dc85f77fd9d9444d0f09be", 8},
    {"Viewport", "927b17cafc5a02a386719db847e3d0ea25bc254bc9f1523d8c7677a636e1cbcb", 15},
    {"Viewport", "f3ba0b05be04f94785a7854670447963b1a345f9367bd7ac2111124715878f48", 142},
    {"Viewport", "630d8a26e18c5d8f3e8165300c479e2f490546469650bae0604a56ac3fed0f47", 406},
};
static const char *const resources[][2] = {
    {"arena.gd", "a364945d68c0417b23cc20745a4517518ae3bf17c63366390663070c736f38fa"},
    {"arena.tscn", "048fd9a6d50844a9928a2554ed8878b507734657715d89ba4e866f4aebbc2e50"},
    {"export_presets.cfg", "71040caf919fdef7b28bfaa49730dd3c4472b8596d8f2bdb7d81922f4c12057a"},
    {"libplum_clock.dylib", "e241902e0cce57de37cf3cbd1c3f7c567a17dfde204b0a9c92324ac0239abfde"},
    {"plum_clock.gdextension", "87a5a7f3d40db9928bba72e2201a13b4dfe9c8f36b28a0ee90f1c726b89f1ce7"},
    {"project.godot", "249f8984aae1aaa8a5638faa05c432fd658b370d75a763dc85076b4550f3b559"},
    {"replay.gd", "d8fb2d82d3c752dd682ae3e3d5a3d134ff5bf13f94d01af5a189c1344dc8672e"},
    {"service.gd", "4b255f3ed9dd015014a4f762d15fb1e46a2c553a570cb367d819fbb2e5dba95f"},
};
static const char *const test_files[][2] = {
    {"crypto/in.crt", "1ef6fe0b03486a12b99b20e1812f2c39ef61d433afdd5f8da86aeff4e9f393ee"},
    {"crypto/in.key", "5f8d72ce4842991318f8460c903bb31c9b8cfcc7a950d958138e051ff6ff66f3"},
    {"crypto/in.prime256v1.key", "44645b49f8d506dae9619fa57b90af4d021e4369d83d451a62defa4aac944337"},
    {"crypto/in.prime256v1.pub", "935190e7702975e6c824446cdef561a3522985c83161d6d5002035d15b4196d9"},
    {"crypto/in.pub", "df25de6d9bd1b48ca50df498eb6e48139ed95e52e68a3c74696605df58145bf0"},
    {"exactly_4096_bytes_fastlz.bin",
     "e0ebf057a3a08fdbc194e9683c363c990ee585f4b115b6b25bd10466d0d1543a"},
    {"floating_point_big_endian.bin",
     "37e7b38b691e1c271b157734d680e151b5bd709d307c2a698775587f6c4b3d9a"},
    {"floating_point_little_endian.bin",
     "aa08341991b7a2bcb495d6da8660f878ba71bdf2508e87aaa6d944c2e4d0bb09"},
    {"fuzzy_search/project_dir_tree.txt",
     "32151befe748e84e16ccd641937ee46fe79a4a4c3720c57a72094cabf3c742e8"},
    {"half_precision_floating_point_big_endian.bin",
     "e96216b4c7721542f420b88c5fa17322f305ec1040f4d47bc34012ac5c23df1e"},
    {"half_precision_floating_point_little_endian.bin",
     "da34151d9ba2e5894be2fc39ca4c4daf7af4912cf2e02fb1c8bd1b4e548f3c80"},
    {"images/embedded_jpg.svg", "d7eff6d8794f7a54986fb17312dcaa7861eb058fa2d96a879281ac8b330208aa"},
    {"images/grayscale.jpg", "b6d49e1d2959dcd0cea6df96668637fe68427600446ff3779131725903d7cab7"},
    {"images/icon.bmp", "718a71b784ab77455b75b2d5e180e6e0678ffc08b50a556c768f69f9ef5a00f0"},
    {"images/icon.exr", "2a5c1ee3ba7b285dc2c2f44db2cf9b040cb3c4ca7ef257e8914a49206d95713f"},
    {"images/icon.jpg", "f80203390563c58a2280a1f75e26cbd9ebfcdab1d4cbcd648093ea34184d87bc"},
    {"images/icon.png", "b139ce049f6211e5e39b7a1056fbba063de7360df224e89890c51b3af2e57c39"},
    {"images/icon.tga", "33680aded48fbecb2644b39393a01afe56ef06ae3b4bc734d422b3b38799d4d7"},
    {"images/icon.webp", "1303cd939fdb4467f977c709e0171abd6a121f0428e1416c3c5fb0d05de60ede"},
    {"line_endings_cr.test.txt", "89cf5488db8f64d85e1bec0c5e79a624abf83b6aabe4caf2c3032bcbc2d47c23"},
    {"line_endings_crlf.test.txt", "cc2727e5872397a2d7a796c021237b75c12e637016ba5633c15c925d2dd5095b"},
    {"line_endings_lf.test.txt", "5ca55e52c3d46c5360344a8e69cff826832b9f0cf0dee84444b8653f702efd21"},
    {"line_endings_mixed.test.txt", "7c570628b72d30c4cbb3de5201a40ef55aa32ecd8183f00204b3964c194c7cf5"},
    {"models/cube.bin", "dcbf157a5033b91519d2899d2114790f52d4b2d69a4e699daeb708c7c471b535"},
    {"models/cube.gltf", "b3842a111c4cb099ae76e039d7fdc9b1d0c0ee1f3c31d0419404bfed2ebe2c87"},
    {"models/suzanne.glb", "732a267f0e06004a2e3780a58834e22ab6ab45b577a75c5d95744225559ea2d2"},
    {"testdata.csv", "5d6f184d88413218ffbffbb7b6e0bc9991540388cb1562d28f92af3834a4a786"},
    {"translations.csv", "754b7f01654e0da2d463bf02c701161fc7c4896419cb2950e56587ca3c8c11ec"},
};
#define COUNT(x) (sizeof(x) / sizeof((x)[0]))
#define REQUIRE(cond, msg)                                                                             \
    do {                                                                                               \
        if (!(cond)) {                                                                                 \
            snprintf(c->why, c->cap, "%s", msg);                                                       \
            return 2;                                                                                  \
        }                                                                                              \
    } while (0)
static const char *const binaries[] = {
    "4be83ab8d419f259f9e85ec472e917f758411b2eadcd90f32f1244eea799748a",
    "30f6cf308f9a9ed3a8d89a677153684aa8fea7392a2cc2bafc90ae6da9adb0b9",
    "08163721a1981c90423892923f78fafeaef87d4e6fe8b4fed983550d38182f77"};
static const char *const initial[] = {"C-tests",      "cold",         "warm",         "repeat",
                                      "C-export",     "smoke-pace-A", "smoke-pace-C", "smoke-free-A",
                                      "smoke-free-C", "C-service"};
static const char *const dirs[] = {"home", "cache", "data", "tmp", "state", "runtime", "config"};
typedef struct {
    sqlite3 *sql;
    int fixture, id, n, pid, raw;
    char root[PATH_MAX], dir[PATH_MAX], point[64], run[64], image[PATH_MAX];
    i64 birth, end, started, reaped;
    ptm_assembly assembly;
    const ptm_runtime *runtime;
    char *why;
    size_t cap;
    ptm_smoke_note *note;
} context;

static bool join(char dst[PATH_MAX], const char *base, const char *name) {
    int n = snprintf(dst, PATH_MAX, "%s/%s", base, name);
    return n > 0 && n < PATH_MAX;
}
static bool canonical(const char *p) {
    char resolved[PATH_MAX];
    return *p == '/' && realpath(p, resolved) && SAME(p, resolved);
}
static bool directory(const char *path, bool owned) {
    struct stat s;
    return canonical(path) && !lstat(path, &s) && S_ISDIR(s.st_mode) &&
           (!owned || (s.st_uid == getuid() && !(s.st_mode & 077)));
}
static bool regular(const char *p) {
    struct stat s;
    return canonical(p) && !lstat(p, &s) && S_ISREG(s.st_mode);
}
static void digest(const void *ptr, size_t n, char out[65]) {
    unsigned char bytes[32];
    CC_SHA256(ptr, (CC_LONG)n, bytes);
    for (int i = 0; i < 32; ++i)
        snprintf(out + 2 * i, 3, "%02x", bytes[i]);
}
static bool pinned(const char *path, const char *pin) {
    char hash[65];
    return regular(path) && ptm_hash(path, hash) && SAME(pin, hash);
}
static bool signed_code(const char *path, int type, const char *pin) {
    if (!pinned(path, pin))
        return false;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return false;
    struct mach_header_64 h;
    bool ok = read(fd, &h, sizeof h) == sizeof h && h.magic == MH_MAGIC_64 &&
              h.cputype == CPU_TYPE_ARM64 && h.filetype == (unsigned)type;
    close(fd);
    if (!ok)
        return false;
    CFURLRef url =
        CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, strlen(path), false);
    SecStaticCodeRef code = NULL;
    ok = url && SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code) == errSecSuccess &&
         SecStaticCodeCheckValidity(code, kSecCSStrictValidate | kSecCSCheckAllArchitectures, NULL) ==
             errSecSuccess;
    if (code)
        CFRelease(code);
    if (url)
        CFRelease(url);
    return ok;
}
static bool load(sqlite3 *db, const char *query, const char *data, char *out, size_t cap) {
    sqlite3_stmt *s = NULL;
    if (cap)
        *out = 0;
    bool ok = sqlite3_prepare_v2(db, query, -1, &s, NULL) == SQLITE_OK &&
              (!data || sqlite3_bind_text(s, 1, data, -1, SQLITE_STATIC) == SQLITE_OK) &&
              sqlite3_step(s) == SQLITE_ROW;
    const unsigned char *v = ok ? sqlite3_column_text(s, 0) : NULL;
    ok = v && strlen((const char *)v) == (size_t)sqlite3_column_bytes(s, 0) &&
         strlcpy(out, (const char *)v, cap) < cap;
    sqlite3_finalize(s);
    return ok;
}
static bool field(sqlite3 *db, const char *data, const char *key, char *out, size_t cap) {
    char *q = sqlite3_mprintf("select json_extract(?1,%Q)", key);
    bool ok = q && load(db, q, data, out, cap);
    sqlite3_free(q);
    return ok;
}
static bool condition(sqlite3 *db, const char *data, const char *expr) {
    char out[8];
    char *query = sqlite3_mprintf("select case when (%s) then 1 else 0 end", expr);
    bool ok = query && load(db, query, data, out, sizeof out) && SAME(out, "1");
    sqlite3_free(query);
    return ok;
}
static bool valid_json(sqlite3 *db, const char *s) {
    return s && !strstr(s, "\\u0000") &&
           condition(db, s,
                     "json_valid(?1) and json_type(?1)='object' and not exists(select 1 from "
                     "json_tree(?1) where key is not null group by parent,key having count(*)>1)");
}
static const char *mode(int n) { return (n == 7 || n == 8 || n >= 22) ? "free" : "pace"; }
static const char *kind(int n) { return n < 9 ? "smoke" : n == 9 ? "service" : "measure"; }
static void name_at(int i, char name[64]) {
    static const char pattern[] = "ACCACAACACCA"
                                  "CAACACCACAAC";
    if (i < 10)
        strlcpy(name, initial[i], 64);
    else
        snprintf(name, 64, "%s-%d-%c", mode(i), 1 + (i - 10) % 12 / 2, pattern[i - 10]);
}
static int index_of(const char *point) {
    char expected[64];
    for (int i = 0; i < 34; ++i) {
        name_at(i, expected);
        if (SAME(point, expected))
            return i;
    }
    return -1;
}
// Select a role only after proving that stage and point agree. Never
// index an unchecked identifier or use a role error as an array index.
static int image_index(int n, const char *point) {
    if (n < 0 || n >= 34 || !point || !*point || index_of(point) != n)
        return -1;
    if (n < 5)
        return 0;
    return n == 9 || point[strlen(point) - 1] == 'C' ? 2 : 1;
}
int ptm_metal_role(const char *point) {
    return point ? image_index(index_of(point), point) : -1;
}
const char *ptm_metal_pin(int role) {
    return role >= 0 && role <= 2 ? binaries[role] : "";
}
const char *ptm_clock_pin(void) { return resources[3][1]; }

static int limits(int n) { return n < 5 ? 180 : n < 10 ? 95 : n < 22 ? 210 : 300; }
static bool shape(sqlite3 *db, const char *spec, int i, bool fixture, char *image, char *pin,
                  int *first_diff) {
    char name[64], previous[64] = "", unit[32] = "point", dep[128] = "[]", args[768];
    name_at(i, name);
    if (i)
        name_at(i - 1, previous);
    if (i >= 10) {
        snprintf(unit, sizeof unit, "%s-%d", mode(i), 1 + (i - 10) % 12 / 2);
        if (i % 2)
            snprintf(dep, sizeof dep, "[\"C-service\",\"%s\"]", previous);
        else
            strlcpy(dep, "[\"C-service\"]", sizeof dep);
    } else if (i)
        snprintf(dep, sizeof dep, "[\"%s\"]", previous);
    if (!i)
        strlcpy(args,
                "[\"--headless\",\"--test\",\"" PTM_METAL_FILTER
                "\",\"--reporters=xml\",\"--out={attempt}/tests.xml\",\"--no-colors\"]",
                sizeof args);
    else if (i < 5)
        snprintf(args, sizeof args, "[\"--headless\",%s\"--path\",\"{attempt}/project\",%s]",
                 i == 2 || i == 3 ? "\"--verbose\"," : "",
                 i == 4 ? "\"--export-pack\",\"macOS\",\"{attempt}/PlumRTS.pck\"" : "\"--import\"");
    else
        snprintf(args, sizeof args,
                 "[\"--rendering-method\",\"mobile\",\"--rendering-driver\",\"metal\",\"--"
                 "audio-driver\",\"Dummy\",\"--screen\",\"0\",\"--windowed\",\"--resolution\","
                 "\"1280x800\",%s,\"--\",\"--out={attempt}/raw\",\"--mode=%s\",\"--kind=%s\"]",
                 SAME(mode(i), "pace") ? "\"--max-fps\",\"60\""
                                       : "\"--disable-vsync\",\"--max-fps\",\"0\"",
                 mode(i), kind(i));
    // Report one-based positions excluding argv[0], including a missing last element.
    *first_diff = 0;
    char *cmp = sqlite3_mprintf(
        "with want as (select key,value from json_each(%Q)), "
        "got as (select key,value,type from json_each(?1,'$.args')) "
        "select coalesce(min(coalesce(w.key,g.key))+1,0) from want w full outer join got g "
        "on w.key=g.key where w.value is not g.value or g.type!='text'", args);
    char bad[32];
    bool compared = cmp && load(db, cmp, spec, bad, sizeof bad);
    sqlite3_free(cmp);
    if (!compared)
        return false;
    *first_diff = atoi(bad);
    bool visual = i >= 5 && i != 9;
    char side[2] = {visual ? name[strlen(name) - 1] : 0, 0};
    char *expr = sqlite3_mprintf(
        "?1->>'id'=%Q and ?1->>'stage'=%Q and ?1->>'unit'=%Q and ?1->>'resource'='serial' and "
        "?1->>'timeout_ms'=%d and ?1->>'input'=%Q and ?1->>'success'='metal' and ?1->>'cwd'='attempt' "
        "and ?1->'args'=%Q and ?1->'depends'=%Q and coalesce(?1->>'side','')=%Q and "
        "coalesce(?1->>'mode','')=%Q and json_type(?1,'$.after_attempts') is null and "
        "json_type(?1,'$.stall_ms') is null and json_type(?1,'$.timeout_ms')='integer' and "
        "(select count(*) from json_each(?1))=%d and "
        "(json_type(?1,'$.side') is not null)=%d and (json_type(?1,'$.mode') is not null)=%d",
        name, name, unit, limits(i) * 1000, fixture ? "isolated-v1" : "registered-metal-v1", args, dep,
        side, visual ? mode(i) : "", 11 + !fixture + 2 * visual, visual, visual);
    bool ok = !*first_diff && expr && condition(db, spec, expr);
    sqlite3_free(expr);
    if (!field(db, spec, "$.image", image, PATH_MAX))
        return false;
    if (fixture)
        return ok && SAME(image, "fixture");
    return ok && field(db, spec, "$.sha256", pin, 65);
}
bool ptm_metal_spec(sqlite3 *sql, const char *point, int fixture) {
    if (!sql || !point || (fixture != 0 && fixture != 1))
        return false;
    int n = index_of(point), first;
    int role = image_index(n, point);
    if (role < 0 || (size_t)role >= COUNT(binaries))
        return false;
    char q[512], spec[8192], path[PATH_MAX], pin[65] = "";
    snprintf(q, sizeof q, "select spec from steps,plan where ord=%d and id='%s' and "
             "spec=json_extract(body,'$.steps[%d]') and body->>'$.profile.revision'='r10-ptm-2' "
             "and body->>'$.profile.release_pack'='bundle_resources_v1'", n + 1, point, n);
    return load(sql, q, NULL, spec, sizeof spec) &&
           shape(sql, spec, n, fixture, path, pin, &first) &&
           (fixture || SAME(pin, binaries[role]));
}

static bool release_paths(const char *image, char *clock) {
    const char *suffix = "/MacOS/PlumRTS";
    size_t n = strlen(image), m = strlen(suffix);
    if (n < m || !SAME(image + n - m, suffix))
        return false;
    return snprintf(clock, PATH_MAX, "%.*s/Frameworks/libplum_clock.dylib", (int)(n - m), image) <
           PATH_MAX;
}
static bool signed_release(const char *image) {
    const char *suffix = "/Contents/MacOS/PlumRTS";
    size_t n = strlen(image), tail = strlen(suffix);
    if (n <= tail || !SAME(image + n - tail, suffix))
        return false;
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)image, n - tail, true);
    SecStaticCodeRef code = NULL;
    bool ok = url && SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code) == errSecSuccess &&
              SecStaticCodeCheckValidity(
                  code, kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSCheckNestedCode,
                  NULL) == errSecSuccess;
    if (code)
        CFRelease(code);
    if (url)
        CFRelease(url);
    return ok;
}
static bool check_files(const char *root, const char *const files[][2], size_t n, bool scene) {
    if (!directory(root, false))
        return false;
    for (size_t i = 0; i < n; i++) {
        if (scene && SAME(files[i][0], "libplum_clock.dylib"))
            continue;
        char p[PATH_MAX];
        if (!join(p, root, files[i][0]) || !pinned(p, files[i][1]))
            return false;
    }
    return true;
}

int ptm_metal_plan(const char *data, int fixture, char *why, size_t cap) {
    sqlite3 *db = NULL;
    int errors = 0;
    char image[3][PATH_MAX] = {{0}};
    if (!why || !cap || (fixture != 0 && fixture != 1))
        return 2;
    *why = 0;
#define ISSUE(msg)                                                                                     \
    do {                                                                                               \
        strlcat(why, msg "\n", cap);                                                                   \
        ++errors;                                                                                      \
    } while (0)
    if (sqlite3_open(":memory:", &db) != SQLITE_OK || !valid_json(db, data) ||
        !condition(db, data,
                   fixture ? "?1->>'adapter'='metal_fixture'" : "?1->>'adapter'='godot_metal_ac_v1'")) {
        ISSUE("计划域或 JSON 无效。");
        goto done;
    }
    if (!condition(
            db, data,
            "?1->>'version'=1 and json_array_length(?1,'$.steps')=34 and "
            "json_type(?1,'$.allow_missing_pairs')='true' and json_type(?1,'$.live_score') is null and "
            "json_type(?1,'$.profile.live_score') is null and json_type(?1,'$.profile.source') is null "
            "and ?1->>'$.profile.revision'='r10-ptm-2' and ?1->>'$.profile.seed'=20261226 and "
            "?1->>'$.profile.release_pack'='bundle_resources_v1' and "
            "(select count(*) from json_each(?1,'$.profile'))=18 and not exists("
            "select 1 from json_each(?1,'$.profile') where key not in "
            "('revision','renderer','driver','audio','release_pack') and type!='integer') and "
            "?1->>'$.profile.units'=4096 and ?1->>'$.profile.bars'=4096 and ?1->>'$.profile.uploads'=4 "
            "and ?1->>'$.profile.visible'=8192 and ?1->>'$.profile.phases'=240 and "
            "?1->>'$.profile.renderer'='mobile' and ?1->>'$.profile.driver'='metal' and "
            "?1->>'$.profile.audio'='Dummy' and ?1->>'$.profile.warmup_us'=10000000 and "
            "?1->>'$.profile.pace_us'=120000000 and ?1->>'$.profile.free_intervals'=6000 and "
            "?1->>'$.profile.screen'=0 and ?1->>'$.profile.width'=1280 and ?1->>'$.profile.height'=800 "
            "and ?1->>'$.profile.refresh_hz'=60"))
        ISSUE("需要 r10-ptm-2 / bundle_resources_v1，场景协议、工作量、顺序或步骤数不符。");
    if (!condition(db, data,
                   "not exists(select 1 from json_each(?1) where key not in "
                   "('version','adapter','budget','steps','name','profile','allow_missing_pairs',"
                   "'bindings','until_utc_s')) and json_type(?1,'$.version')='integer' and "
                   "(select count(*) from json_each(?1,'$.budget'))=4 and not exists("
                   "select 1 from json_each(?1,'$.budget') where type!='integer')") ||
        !condition(db, data, fixture ? "json_type(?1,'$.bindings') is null"
                                     : "(select count(*) from json_each(?1,'$.bindings'))=10"))
        ISSUE("不支持的配置、绑定或预算字段。");
    if (!condition(db, data,
                   "?1->>'$.budget.total_s'=7200 and ?1->>'$.budget.preflight_s'=600 and "
                   "?1->>'$.budget.tail_s'=30 and ?1->>'$.budget.recovery_s'=60"))
        ISSUE("总时段、预检、回收或收尾余量不足，拒绝更改冻结预算。");
    bool valid[3] = {true, true, true};
    for (int i = 0; i < 34; i++) {
        char key[64], spec[8192], path[PATH_MAX], pin[65], name[64];
        name_at(i, name);
        int type = image_index(i, name);
        if (type < 0) {
            ISSUE("点位与镜像身份不符。");
            break;
        }
        snprintf(key, sizeof key, "$.steps[%d]", i);
        int mismatch = 0;
        if (!field(db, data, key, spec, sizeof spec) ||
            !shape(db, spec, i, fixture, path, pin, &mismatch)) {
            char line[512];
            const char *role = type == 0 ? "C Editor" : type == 1 ? "A Release" : "C Release";
            if (mismatch && i >= 5)
                snprintf(line, sizeof line,
                         "%s %s · 参数 #%d 不兼容。Release 禁止 --main-pack 和 --path，"
                         "请按 M3.1 模板使用本场包内资源并核对完整参数顺序。未启动。\n",
                         role, name, mismatch);
            else
                snprintf(line, sizeof line, "%s %s · 阶段、参数、时限、依赖或角色不符，"
                         "请恢复冻结模板。未启动。\n", role, name);
            strlcat(why, line, cap);
            errors++;
            valid[type] = false;
            continue;
        }
        if (!fixture) {
            if (!*image[type])
                strlcpy(image[type], path, PATH_MAX);
            if (!SAME(image[type], path) || !SAME(pin, binaries[type])) {
                char line[256];
                snprintf(line, sizeof line, "%s %s · 镜像身份未知，请绑定对应的已登记源。未启动。\n",
                         type == 0 ? "C Editor" : type == 1 ? "A Release" : "C Release", name);
                strlcat(why, line, cap);
                valid[type] = false;
            }
        }
    }
    if (!fixture) {
        const char *errors_by_role[] = {"C Editor 缺少已登记 ARM64 镜像、摘要或有效签名。\n",
                                        "A Release 的签名镜像或包内时钟未通过核对。\n",
                                        "C Release 的签名镜像或包内时钟未通过核对。\n"};
        char path[PATH_MAX];
        for (int t = 0; t < 3; t++) {
            ptm_runtime app = {.role = t == 1 ? 'A' : 'C'};
            strlcpy(app.source, image[t], sizeof app.source);
            strlcpy(app.source_sha, binaries[t], sizeof app.source_sha);
            if (!valid[t] || !signed_code(image[t], MH_EXECUTE, binaries[t]) ||
                (t && (!signed_release(image[t]) || !release_paths(image[t], path) ||
                       !signed_code(path, MH_DYLIB, resources[3][1]) || !ptm_check_source(0, &app)))) {
                strlcat(why, errors_by_role[t], cap);
                errors++;
            }
        }
        if (!field(db, data, "$.bindings.scene", path, sizeof path) ||
            !check_files(path, resources, COUNT(resources), true))
            ISSUE("场景目录的 7 个冻结输入缺失或已变化。");
        if (!field(db, data, "$.bindings.clock", path, sizeof path) ||
            !signed_code(path, MH_DYLIB, resources[3][1]))
            ISSUE("同批原生时钟扩展未绑定或签名不符。");
        if (!field(db, data, "$.bindings.tests_data", path, sizeof path) ||
            !check_files(path, test_files, COUNT(test_files), false))
            ISSUE("缺少对应的 28 份测试数据。");
        if (!field(db, data, "$.bindings.output", path, sizeof path) || !directory(path, true) ||
            access(path, W_OK | X_OK))
            ISSUE("缺少本人独占且可写的绝对输出目录。");
        if (!condition(db, data,
                       "json_type(?1,'$.until_utc_s')='integer' and ?1->>'until_utc_s'>unixepoch()+270 "
                       "and ?1->>'until_utc_s'<=unixepoch()+7200"))
            ISSUE("缺少本场有效的截止时段，既有时段不能复用。");
        if (!condition(db, data, "json_type(?1,'$.bindings.watch')='true'"))
            ISSUE("缺少双路看护能力。");
        if (!condition(db, data, "json_type(?1,'$.bindings.archive')='true'"))
            ISSUE("缺少独立归档能力。");
        if (!condition(db, data, "json_type(?1,'$.bindings.window')='true'"))
            ISSUE("未核实窗口观察与焦点能力。");
        if (!condition(db, data, "json_type(?1,'$.bindings.power')='true'"))
            ISSUE("未核实交流供电。");
        if (!condition(db, data, "json_type(?1,'$.bindings.display')='true'"))
            ISSUE("未核实唯一内屏 60 Hz 与当前登录会话。");
        if (!condition(db, data, "json_type(?1,'$.bindings.exclusive')='true'"))
            ISSUE("未核实独占试验条件。");
    }
    strlcat(why,
            "总预算 7200 秒，预检 600 秒，收尾 30 秒，恢复至少 60 秒。目标上限合计 7495 "
            "秒，不能保证整场最慢情形。每组须复核剩余时段。",
            cap);
done:
    sqlite3_close(db);
    return errors ? 2 : 0;
#undef ISSUE
}

static bool open_instance(context *c, const char *root, int id, int fixture, char *why, size_t cap) {
    *c = (context){.fixture = fixture, .id = id, .why = why, .cap = cap};
    if (!why || !cap || id < 1 || !root || (fixture != 0 && fixture != 1))
        return false;
    snprintf(why, cap, "试验身份或账本不可读");
    char path[PATH_MAX];
    if (strlcpy(c->root, root, sizeof c->root) >= sizeof c->root || !directory(root, true) ||
        snprintf(c->dir, sizeof c->dir, "%s/attempts/%d", root, id) >= PATH_MAX ||
        !directory(c->dir, true) || !join(path, root, "ledger.sqlite") || !regular(path) ||
        sqlite3_open_v2(path, &c->sql, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW, NULL) != SQLITE_OK)
        return false;
    sqlite3_busy_timeout(c->sql, 1000);
    sqlite3_stmt *s = NULL;
    const char *q = "select "
                    "a.point,c.run,a.pid,a.birth,a.raw,a.end_ns,a.started_mono,a.reaped_ns,p.body->>'"
                    "adapter',s.spec->>'image',a.image_sha=s.sha,a.stream_ok,c.hash,c.boot=a.boot from "
                    "attempts a join steps s on a.point=s.id,control c,plan p where a.id=?";
    if (sqlite3_prepare_v2(c->sql, q, -1, &s, NULL) != SQLITE_OK)
        return false;
    sqlite3_bind_int(s, 1, id);
    bool ok = sqlite3_step(s) == SQLITE_ROW;
    if (ok)
        ok = sqlite3_column_text(s, 0) && sqlite3_column_text(s, 1) && sqlite3_column_text(s, 8) &&
             sqlite3_column_text(s, 9) && sqlite3_column_text(s, 12);
    if (ok) {
        strlcpy(c->point, (const char *)sqlite3_column_text(s, 0), sizeof c->point);
        strlcpy(c->run, (const char *)sqlite3_column_text(s, 1), sizeof c->run);
        c->n = index_of(c->point);
        c->pid = sqlite3_column_int(s, 2);
        c->birth = sqlite3_column_int64(s, 3);
        c->raw = sqlite3_column_int(s, 4);
        c->end = sqlite3_column_int64(s, 5);
        c->started = sqlite3_column_int64(s, 6);
        c->reaped = sqlite3_column_int64(s, 7);
        const char *adapter = (const char *)sqlite3_column_text(s, 8);
        strlcpy(c->image, (const char *)sqlite3_column_text(s, 9), sizeof c->image);
        ok = c->n >= 0 && strlen(c->run) == 36 &&
             SAME(adapter, fixture ? "metal_fixture" : "godot_metal_ac_v1") &&
             (!c->pid || ((c->n >= 5 || sqlite3_column_int(s, 10)) && sqlite3_column_int(s, 11))) &&
             sqlite3_column_int(s, 13) && join(path, root, "plan.json") &&
             pinned(path, (const char *)sqlite3_column_text(s, 12));
    }
    sqlite3_finalize(s);
    if (ok)
        ok = ptm_metal_spec(c->sql, c->point, fixture);
    if (ok && c->n >= 5) {
        int role = image_index(c->n, c->point);
        ok = role > 0 && ptm_assembly_read(c->sql, root, fixture, &c->assembly) &&
             (!c->pid || ptm_bound_launch(c->sql, id, &c->assembly));
        if (ok) {
            c->runtime = &c->assembly.side[role - 1];
            strlcpy(c->image, c->runtime->path, sizeof c->image);
        } else
            snprintf(why, cap, "运行包、启动关联或导出证明失效");
    }
    if (ok)
        *why = 0;
    return ok;
}
static bool bound(context *c, const char *name, char path[PATH_MAX]) {
    char q[256];
    snprintf(q, sizeof q, "select body->>'$.bindings.%s' from plan", name);
    return load(c->sql, q, NULL, path, PATH_MAX);
}
static bool create_dir(const char *base, const char *name) {
    char p[PATH_MAX];
    if (!join(p, base, name))
        return false;
    for (char *pos = p + strlen(base) + 1; *pos; ++pos)
        if (*pos == '/') {
            *pos = 0;
            if ((mkdir(p, 0700) && errno != EEXIST) || !directory(p, true))
                return false;
            *pos = '/';
        }
    return (!mkdir(p, 0700) || errno == EEXIST) && directory(p, true);
}
static bool empty(const char *path) {
    DIR *d = opendir(path);
    if (!d)
        return false;
    struct dirent *e;
    bool ok = true;
    while ((e = readdir(d)))
        if (!SAME(e->d_name, ".") && !SAME(e->d_name, "..")) {
            ok = false;
            break;
        }
    closedir(d);
    return ok;
}
static bool copy_into(const char *src, const char *dst, const char *name) {
    char p[PATH_MAX];
    return regular(src) && join(p, dst, name) &&
           !copyfile(src, p, NULL, COPYFILE_DATA | COPYFILE_EXCL | COPYFILE_NOFOLLOW) && regular(p);
}
static bool store_file(const char *dir, const char *name, const char *data) {
    char path[PATH_MAX];
    if (!join(path, dir, name))
        return false;
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0600);
    if (fd < 0) {
        if (errno != EEXIST || !regular(path))
            return false;
        char pin[65];
        digest(data, strlen(data), pin);
        return pinned(path, pin);
    }
    size_t n = strlen(data);
    bool ok = write(fd, data, n) == (ssize_t)n && !fsync(fd);
    return close(fd) == 0 && ok;
}
static bool tree(const char *root, CC_SHA256_CTX *sum, int depth) {
    if (depth > 12 || !directory(root, false))
        return false;
    struct dirent **list = NULL;
    int n = scandir(root, &list, NULL, alphasort);
    if (n < 0)
        return false;
    bool ok = n < 4096;
    for (int j = 0; j < n; j++) {
        const char *key = list[j]->d_name;
        if (ok && !SAME(key, ".") && !SAME(key, "..")) {
            char path[PATH_MAX], hash[65];
            struct stat st;
            CC_SHA256_Update(sum, key, (CC_LONG)strlen(key) + 1);
            if (!join(path, root, key) || lstat(path, &st))
                ok = false;
            else if (S_ISDIR(st.st_mode))
                ok = tree(path, sum, depth + 1);
            else if (S_ISREG(st.st_mode) && ptm_hash(path, hash))
                CC_SHA256_Update(sum, hash, 64);
            else
                ok = false;
        }
        free(list[j]);
    }
    free(list);
    CC_SHA256_Update(sum, "/", 1);
    return ok;
}
static bool project_tree(const char *dir, char hash[65]) {
    char project[PATH_MAX];
    CC_SHA256_CTX sum;
    CC_SHA256_Init(&sum);
    if (!join(project, dir, "project") || !tree(project, &sum, 0))
        return false;
    unsigned char bytes[32];
    CC_SHA256_Final(bytes, &sum);
    for (int i = 0; i < 32; i++)
        snprintf(hash + 2 * i, 3, "%02x", bytes[i]);
    return true;
}
static bool resource_check(const char *project, int fixture) {
    if (!fixture)
        return check_files(project, resources, COUNT(resources), false);
    for (size_t i = 0; i < COUNT(resources); i++) {
        char expected[160], hash[65], path[PATH_MAX];
        snprintf(expected, sizeof expected, "PTM isolated resource %s\n", resources[i][0]);
        digest(expected, strlen(expected), hash);
        if (!join(path, project, resources[i][0]) || !pinned(path, hash))
            return false;
    }
    return true;
}
static bool prior(context *c, int n, char old[PATH_MAX], char asset[65]) {
    char query[1024], path[PATH_MAX], seal[65];
    snprintf(query, sizeof query,
             "select a.id from attempts a where a.id<%d and point='%s' and phase='committed' and raw=0 "
             "and result='已完成' and stream_ok=1 order by id desc limit 1",
             c->id, initial[n]);
    char text[32];
    if (!load(c->sql, query, NULL, text, sizeof text))
        return false;
    int id = atoi(text);
    if (id <= 0 || snprintf(old, PATH_MAX, "%s/attempts/%d", c->root, id) >= PATH_MAX ||
        !join(path, old, "metal-result.json") || !regular(path))
        return false;
    snprintf(query, sizeof query, "select detail from events where attempt=%d and kind='metal-seal'",
             id);
    if (!load(c->sql, query, NULL, seal, sizeof seal) || !pinned(path, seal))
        return false;
    char *s = ptm_read(path, 8192, NULL), hash[65], record[65];
    bool ok = s && field(c->sql, s, "$.asset_sha256", asset, 65) &&
              field(c->sql, s, "$.stdout_sha256", record, 65) && join(path, old, "stdout.log") &&
              pinned(path, record);
    if (ok && n >= 1 && n <= 3)
        ok = field(c->sql, s, "$.project_sha256", record, 65) && project_tree(old, hash) &&
             SAME(hash, record) && join(path, old, PTM_METAL_CACHE) && pinned(path, asset);
    free(s);
    return ok;
}

int ptm_metal_path(const char *root, int id, const char *original, char path[PATH_MAX]) {
    char local[PATH_MAX];
    if (!pinned(original, binaries[0]) ||
        snprintf(local, sizeof local, "%s/attempts/%d/tests/PlumEditor", root, id) >= PATH_MAX)
        return 2;
    if (access(local, F_OK) == 0) {
        if (!pinned(original, binaries[0]) || !signed_code(local, MH_EXECUTE, binaries[0]))
            return 2;
        original = local;
    }
    return strlcpy(path, original, PATH_MAX) < PATH_MAX ? 0 : 2;
}
static int prepare(context *c) {
    char p[PATH_MAX], src[PATH_MAX], dst[PATH_MAX], project[PATH_MAX], old[PATH_MAX], asset[65] = "",
                                                                                      manifest[65] = "";
    REQUIRE(!c->pid && !c->end, "尝试已启动");
    for (size_t i = 0; i < COUNT(dirs); ++i)
        REQUIRE(create_dir(c->dir, dirs[i]) && join(p, c->dir, dirs[i]) && empty(p),
                "隔离目录非空或不安全");
    if (!c->fixture) {
        REQUIRE(bound(c, "output", p) && !strncmp(c->root, p, strlen(p)) && c->root[strlen(p)] == '/',
                "试验路径不在冻结输出目录内");
        int role = image_index(c->n, c->point);
        REQUIRE(role == 0 ? signed_code(c->image, MH_EXECUTE, binaries[0])
                          : (role > 0 && c->runtime && signed_release(c->image)),
                "启动镜像签名或内容不符");
    }
    if (c->n == 0) {
        REQUIRE(create_dir(c->dir, "home/Library/Caches") && create_dir(c->dir, "tests/data"),
                "缺少隔离测试目录");
        if (!c->fixture) {
            REQUIRE(bound(c, "tests_data", src) &&
                        check_files(src, test_files, COUNT(test_files), false) &&
                        copy_into(c->image, c->dir, "tests/PlumEditor") &&
                        join(p, c->dir, "tests/PlumEditor") && !chmod(p, 0700),
                    "编辑器准备失败");
            for (size_t i = 0; i < COUNT(test_files); ++i) {
                const char *file = test_files[i][0];
                char rel[PATH_MAX];
                char *slash;
                REQUIRE(join(rel, "tests/data", file) && join(p, src, file), "测试数据路径过长");
                if ((slash = strrchr(rel, '/'))) {
                    *slash = 0;
                    REQUIRE(create_dir(c->dir, rel), "测试数据目录");
                    *slash = '/';
                }
                REQUIRE(copy_into(p, c->dir, rel), "测试数据未能复制");
            }
            REQUIRE(join(p, c->dir, "tests/data") &&
                        check_files(p, test_files, COUNT(test_files), false),
                    "测试数据复核");
        }
    } else if (c->n <= 4) {
        REQUIRE(join(project, c->dir, "project"), "工程路径");
        if (c->n == 1 || c->n == 2) {
            REQUIRE(!mkdir(project, 0700), "必须使用全新工程");
            if (!c->fixture)
                REQUIRE(bound(c, "scene", src), "场景路径");
            for (size_t i = 0; i < COUNT(resources); i++) {
                const char *name = resources[i][0];
                if (c->fixture) {
                    char content[160];
                    snprintf(content, sizeof content, "PTM isolated resource %s\n", name);
                    REQUIRE(store_file(project, name, content), "夹具输入");
                } else {
                    REQUIRE((i == 3 ? bound(c, "clock", p) : join(p, src, name)) &&
                                copy_into(p, project, name),
                            "场景或时钟尚未准备");
                }
            }
        }
        if (c->n == 2) {
            REQUIRE(prior(c, 1, old, asset) && join(src, old, PTM_METAL_CACHE) &&
                        create_dir(c->dir, "home/Library/Caches/Godot") &&
                        copy_into(src, c->dir, PTM_METAL_CACHE) && join(dst, c->dir, PTM_METAL_CACHE) &&
                        pinned(dst, asset),
                    "冷缓存来源或摘要不符");
        }
        if (c->n >= 3) {
            REQUIRE(prior(c, 2, old, asset) && (c->n != 4 || prior(c, 3, old, asset)) &&
                        prior(c, 1, old, asset) && join(src, old, "project") &&
                        !copyfile(src, project, NULL,
                                  COPYFILE_DATA | COPYFILE_RECURSIVE | COPYFILE_NOFOLLOW) &&
                        project_tree(old, manifest) && project_tree(c->dir, asset) &&
                        SAME(asset, manifest),
                    "导入成果未验证或工程漂移");
        }
        REQUIRE(resource_check(project, c->fixture) && project_tree(c->dir, manifest),
                "输入摘要不匹配");
    } else {
        REQUIRE(c->runtime && c->id > c->assembly.origin.attempt && join(p, c->dir, PTM_PACK_NAME) &&
                    lstat(p, &(struct stat){0}) && errno == ENOENT, "本场装配缺失或有散放包");
        strlcpy(asset, c->assembly.origin.pack, sizeof asset);
        REQUIRE(join(p, c->dir, "raw") && !mkdir(p, 0700), "场景要求独立空输出目录");
    }
    char body[1024];
    snprintf(
        body, sizeof body,
        "{\"attempt\":%d,\"point\":\"%s\",\"run_id\":\"%s\",\"fixture\":%d,\"input_sha256\":\"%s\","
        "\"project_sha256\":\"%s\"}\n",
        c->id, c->point, c->run, c->fixture, asset, manifest);
    REQUIRE(store_file(c->dir, "metal-input.json", body), "输入清单写入失败");
    return 0;
}
int ptm_metal_prepare(const char *run, int id, int fixture, char *why, size_t cap) {
    context c;
    int result = open_instance(&c, run, id, fixture, why, cap) ? prepare(&c) : 2;
    sqlite3_close(c.sql);
    return result;
}

static bool attr(xmlNode *node, const char *key, char *dst, size_t cap) {
    xmlChar *value = xmlGetProp(node, (const xmlChar *)key);
    bool ok = value && strlcpy(dst, (char *)value, cap) < cap;
    xmlFree(value);
    return ok;
}
static int number_attr(xmlNode *node, const char *key) {
    char v[8];
    if (!attr(node, key, v, sizeof v) || !*v || v[strspn(v, "0123456789")])
        return -1;
    return atoi(v);
}
static bool tag(xmlNode *node, const char *name) {
    return node && node->type == XML_ELEMENT_NODE && !node->ns && SAME((const char *)node->name, name);
}
static int validate_xml(xmlDoc *doc, int fixture, const char *binary) {
    xmlNode *root = xmlDocGetRootElement(doc);
    char text[PATH_MAX];
    if (!tag(root, "doctest") || !attr(root, "binary", text, sizeof text) || !SAME(text, binary) ||
        !attr(root, "version", text, sizeof text) || !SAME(text, fixture ? "PTM-Fixture" : "2.5.3"))
        return 2;
    bool seen[COUNT(cases)] = {false};
    int hits = 0, failed = 0, total = -1, passed = 0;
    for (xmlNode *s = root->children; s; s = s->next) {
        if (tag(s, "OverallResultsAsserts")) {
            if (total != -1)
                return 2;
            total = number_attr(s, "failures");
            passed = number_attr(s, "successes");
            continue;
        }
        if (!tag(s, "TestSuite"))
            continue;
        for (xmlNode *j = s->children; j; j = j->next) {
            if (!tag(j, "TestCase"))
                continue;
            char name[2048], hash[65];
            if (!attr(j, "name", name, sizeof name))
                return 2;
            digest(name, strlen(name), hash);
            bool skipped = attr(j, "skipped", text, sizeof text) && SAME(text, "true");
            int selected = -1;
            for (size_t i = 0; i < COUNT(cases); ++i) {
                char expected[128];
                snprintf(expected, sizeof expected, "[%s] PTM fixture %zu", cases[i].group, i);
                if (fixture ? SAME(name, expected) : SAME(hash, cases[i].digest))
                    selected = (int)i;
                snprintf(expected, sizeof expected, "[%s]", cases[i].group);
                if (skipped && strstr(name, expected))
                    return 2;
            }
            if (skipped) {
                for (xmlNode *r = j->children; r; r = r->next)
                    if (tag(r, "OverallResultsAsserts") &&
                        (number_attr(r, "successes") || number_attr(r, "failures")))
                        return 2;
                continue;
            }
            if (selected < 0 || seen[selected])
                return 2;
            int ok = -1, bad = -1;
            for (xmlNode *r = j->children; r; r = r->next) {
                if (tag(r, "Exception"))
                    return 2;
                if (tag(r, "OverallResultsAsserts")) {
                    if (ok != -1)
                        return 2;
                    ok = number_attr(r, "successes");
                    bad = number_attr(r, "failures");
                }
            }
            if (ok < 0 || bad < 0 || ok + bad != cases[selected].assertions)
                return 2;
            hits++;
            seen[selected] = true;
            failed += bad;
        }
    }
    return hits != 40 || total != failed || passed + total != 2177 ? 2 : failed ? 1 : 0;
}
static int xml_results(const char *path, int fixture, const char *binary) {
    size_t len = 0;
    char *raw = ptm_read(path, 16 * 1024 * 1024, &len);
    if (!raw)
        return 2;
    xmlDoc *doc = NULL;
    if (len == strlen(raw) && !strstr(raw, "<!DOCTYPE") && !strstr(raw, "<!ENTITY"))
        doc = xmlReadMemory(raw, (int)len, NULL, "UTF-8",
                            XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
    int result = doc ? validate_xml(doc, fixture, binary) : 2;
    if (doc)
        xmlFreeDoc(doc);
    free(raw);
    return result;
}
static bool fresh(context *c, const char *file) {
    struct stat s;
    if (!regular(file) || stat(file, &s) || s.st_size <= 0 || s.st_nlink != 1)
        return false;
    i64 m = s.st_mtimespec.tv_sec * 1000000000LL + s.st_mtimespec.tv_nsec;
    return c->birth > 0 && c->birth <= INT64_MAX / 1000 && m >= c->birth * 1000 && m <= c->end;
}
static bool registration(const char *path) {
    char *data = ptm_read(path, 1024, NULL);
    bool ok = data && SAME(data, "res://plum_clock.gdextension\n");
    free(data);
    return ok;
}
static bool scanned(context *c, const char *base) {
    char dir[PATH_MAX], file[PATH_MAX];
    if (!join(dir, base, ".godot/editor") || !directory(dir, false))
        return false;
    DIR *d = opendir(dir);
    if (!d)
        return false;
    int count = 0;
    struct dirent *e;
    while ((e = readdir(d)))
        if (!strncmp(e->d_name, "filesystem_cache", 16)) {
            if (!join(file, dir, e->d_name)) {
                count = 2;
                break;
            }
            ++count;
        }
    closedir(d);
    if (count != 1 || !regular(file) || (c->n != 3 && !fresh(c, file)))
        return false;
    char *data = ptm_read(file, 2 * 1024 * 1024, NULL);
    if (!data)
        return false;
    const char *tokens[] = {"\narena.gd::", "\nreplay.gd::", "\nservice.gd::", "\narena.tscn::",
                            "\nplum_clock.gdextension::"};
    bool ok = true;
    for (size_t i = 0; i < COUNT(tokens); i++)
        ok = ok && strstr(data, tokens[i]);
    free(data);
    return ok;
}
bool ptm_metal_short(const char *stage, int visible, int adopted, long long generation,
                     long long reply_generation, long long request, long long reply_request,
                     int path_result, int path_errno, long long reply_ns, long long deadline_ns,
                     long long wait_ns, int raw) {
    return stage && (SAME(stage, "cold") || SAME(stage, "warm") || SAME(stage, "repeat")) &&
           visible == 0 && adopted == 1 && generation > 0 && generation == reply_generation &&
           request > 0 && request == reply_request && path_result == 0 && path_errno == ESRCH &&
           reply_ns > 0 && wait_ns >= reply_ns && wait_ns - reply_ns < 50000000LL &&
           wait_ns < deadline_ns && raw == 0;
}
static bool short_evidence(context *c) {
    sqlite3_stmt *s = NULL;
    const char *q =
        "select "
        "detail->>'visible',detail->>'adopted',detail->>'reply_generation',detail->>'reply_"
        "request',detail->>'path_result',detail->>'path_errno',detail->>'reply_ns',detail->>"
        "'deadline_ns',detail->>'wait_ns',source=a.parent from events e join attempts a on "
        "e.attempt=a.id where e.attempt=?1 and kind='import-esrch'";
    if (sqlite3_prepare_v2(c->sql, q, -1, &s, NULL) != SQLITE_OK)
        return false;
    sqlite3_bind_int(s, 1, c->id);
    int rc = sqlite3_step(s);
    bool ok = rc == SQLITE_DONE;
    if (rc == SQLITE_ROW) {
        i64 v[10];
        ok = true;
        for (int i = 0; i < 10; i++) {
            ok = ok && sqlite3_column_type(s, i) == SQLITE_INTEGER;
            v[i] = sqlite3_column_int64(s, i);
        }
        ok = ok && v[9] && v[8] == c->reaped && v[6] >= c->started &&
             ptm_metal_short(c->point, v[0], v[1], c->birth, v[2], c->id, v[3], v[4], v[5], v[6], v[7],
                             v[8], c->raw) &&
             sqlite3_step(s) == SQLITE_DONE;
    }
    sqlite3_finalize(s);
    return ok;
}
static int inspect_import(context *c, char *out, char asset[65]) {
    char project[PATH_MAX], file[PATH_MAX], path[PATH_MAX];
    char head[4];
    REQUIRE(short_evidence(c), "导入短确认身份、时间或原句柄证据不符");
    REQUIRE(join(project, c->dir, "project") && resource_check(project, c->fixture), "导入源发生变化");
    REQUIRE(join(file, project, ".godot/extension_list.cfg") && regular(file) && registration(file) &&
                (c->n == 3 || fresh(c, file)) && scanned(c, project),
            "扩展登记、扫描列表或文件时序异常");
    REQUIRE(strstr(out, "[ DONE ] first_scan_filesystem") &&
                strstr(out, "[ DONE ] loading_editor_layout") &&
                (c->n == 3 || strstr(out, "[ DONE ] update_scripts_classes")),
            "导入进度或布局未完成");
    REQUIRE(join(path, c->dir, PTM_METAL_CACHE) && regular(path) && ptm_hash(path, asset),
            "未取得本次帮助缓存");
    struct stat st;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    REQUIRE(fd >= 0, "缓存不可读");
    bool ok = !fstat(fd, &st) && st.st_size > 16 && read(fd, head, 4) == 4 && !memcmp(head, "RSCC", 4);
    close(fd);
    REQUIRE(ok, "缓存格式无效");
    if (c->n == 2) {
        char origin[65], dir[PATH_MAX];
        int hits = 0;
        REQUIRE(prior(c, 1, dir, origin) && SAME(asset, origin) &&
                    !strstr(out, "Regenerating editor help cache"),
                "热缓存被替换或重建");
        char *cursor = out, *line;
        while ((line = strsep(&cursor, "\n")))
            if (strstr(line, "Completed load for:") && strstr(line, path))
                hits++;
        REQUIRE(hits >= 2, "指定热缓存命中不足两次");
    } else
        REQUIRE(fresh(c, path), "缓存不属于本次执行");
    return 0;
}

// PCK v4 uses a legacy MD5 record for each plaintext member. SHA-256 pins
// the complete current-run file. No signature decisions depend on MD5.
static uint32_t le32(const unsigned char *data) {
    uint32_t v;
    memcpy(&v, data, 4);
    return v;
}
static uint64_t le64(const unsigned char *data) {
    uint64_t v;
    memcpy(&v, data, 8);
    return v;
}
typedef struct {
    char name[256];
    const unsigned char *data;
    size_t len;
} member;
static member *find_member(member *table, int count, const char *name) {
    for (int i = 0; i < count; i++)
        if (SAME(table[i].name, name))
            return &table[i];
    return NULL;
}
static bool matches_resource(member *m, const char *project, const char *file) {
    char path[PATH_MAX], hash[65];
    digest(m->data, m->len, hash);
    return join(path, project, file) && pinned(path, hash);
}
static bool pack_ok(const unsigned char *p, size_t n, const char *project) {
    if (n < 108 || memcmp(p, "GDPC", 4) || le32(p + 4) != 4 || le32(p + 8) != 4 || le32(p + 12) != 8 ||
        le32(p + 16) || le32(p + 20) != 2)
        return false;
    uint64_t base = le64(p + 24), directory_offset = le64(p + 32);
    if (base < 104 || base > directory_offset || directory_offset > n - 4)
        return false;
    unsigned size = le32(p + directory_offset);
    if (size < 7 || size > 256)
        return false;
    member table[256] = {0};
    size_t at = directory_offset + 4;
    for (unsigned i = 0; i < size; i++) {
        if (n - at < 4)
            return false;
        unsigned len = le32(p + at);
        at += 4;
        if (!len || len % 4 || len >= 256 || n - at < len + 36)
            return false;
        memcpy(table[i].name, p + at, len);
        at += len;
        const char *name = table[i].name;
        if (!*name || name[0] == '/' || strstr(name, "..") || strstr(name, "//") ||
            strchr(name, '\\') || len - strlen(name) > 3 || find_member(table, (int)i, name))
            return false;
        for (size_t j = strlen(name); j < len; j++)
            if (name[j])
                return false;
        uint64_t off = le64(p + at), bytes = le64(p + at + 8);
        if (off > directory_offset - base || bytes > directory_offset - base - off || le32(p + at + 32))
            return false;
        table[i].data = p + base + off;
        table[i].len = (size_t)bytes;
        unsigned char check[16];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        CC_MD5(table[i].data, (CC_LONG)bytes, check);
#pragma clang diagnostic pop
        if (memcmp(check, p + at + 16, 16))
            return false;
        for (unsigned j = 0; j < i && bytes; j++)
            if (table[j].len && table[i].data < table[j].data + table[j].len &&
                table[j].data < table[i].data + bytes)
                return false;
        at += 36;
    }
    member *m = find_member(table, size, "project.binary");
    if (!m || m->len < 4 || memcmp(m->data, "ECFG", 4))
        return false;
    m = find_member(table, size, ".godot/extension_list.cfg");
    const char *record = "res://plum_clock.gdextension\n";
    if (!m || m->len != strlen(record) || memcmp(m->data, record, m->len))
        return false;
    m = find_member(table, size, "plum_clock.gdextension");
    if (!m || !matches_resource(m, project, m->name))
        return false;
    m = find_member(table, size, "libplum_clock.dylib");
    if (m && !matches_resource(m, project, m->name))
        return false;
    const char *files[] = {"arena.tscn", "arena.gd", "replay.gd", "service.gd"};
    for (size_t j = 0; j < COUNT(files); ++j) {
        char path[256];
        snprintf(path, sizeof path, "%s.remap", files[j]);
        m = find_member(table, size, path);
        if (!m) {
            m = find_member(table, size, files[j]);
            if (!m || !matches_resource(m, project, files[j]))
                return false;
        } else {
            if (m->len >= 512 || find_member(table, size, files[j]))
                return false;
            char text[512];
            memcpy(text, m->data, m->len);
            text[m->len] = 0;
            int end = 0;
            if (sscanf(text, " [remap] path = \"res://%255[^\"]\" %n", path, &end) != 1 ||
                end != (int)m->len)
                return false;
            m = find_member(table, size, path);
            if (!m || m->len < 17)
                return false;
            if (j ? memcmp(m->data, "GDSC", 4) || le32(m->data + 4) != 101
                  : memcmp(m->data, "RSCC", 4) && memcmp(m->data, "RSRC", 4))
                return false;
        }
    }
    return true;
}

// Use the committed export, never an assumed "next" attempt number. A failed
// export cannot become the source even if its file was written more recently.
bool ptm_metal_export_proof(sqlite3 *sql, const char *root, int fixture, ptm_export_proof *out) {
    const char *query =
        "select a.id,c.run,c.hash,a.proof_sha,a.pid,a.birth from attempts a join steps s "
        "on s.id=a.point,control c,plan p where a.point='C-export' and s.state='done' and "
        "s.ord=5 and a.phase='committed' and a.result='已完成' and a.raw=0 and a.stream_ok=1 "
        "and a.arm_ok=1 and a.eligible=1 and a.cause='' and a.image_sha=s.sha and a.input_hash=c.hash "
        "and a.boot=c.boot and p.body->>'adapter'=? and c.protocol=3 "
        "and (select count(*) from events where attempt=a.id and kind='metal-seal' and "
        "detail=a.proof_sha)=1 and exists(select 1 from events where attempt=a.id and kind='handoff') "
        "and exists(select 1 from events where attempt=a.id and kind='commit' and detail='verified') "
        "and exists(select 1 from events where attempt=a.id and kind='launch' and source=a.parent and "
        "detail->>'confirmed'=1 and detail->>'pid'=a.pid and detail->>'sha'=s.sha and "
        "detail->>'birth_us'=a.birth) and exists(select 1 from events where attempt=a.id and "
        "kind='waitpid' and source=a.parent and detail->>'raw'=0) limit 2";
    sqlite3_stmt *st = NULL;
    memset(out, 0, sizeof *out);
    if (!ptm_metal_spec(sql, "C-export", fixture) ||
        sqlite3_prepare_v2(sql, query, -1, &st, NULL) != SQLITE_OK)
        return false;
    sqlite3_bind_text(st, 1, fixture ? "metal_fixture" : "godot_metal_ac_v1", -1, SQLITE_STATIC);
    bool ok = sqlite3_step(st) == SQLITE_ROW && sqlite3_column_bytes(st, 1) == 36 &&
              sqlite3_column_bytes(st, 2) == 64 && sqlite3_column_bytes(st, 3) == 64;
    int pid = 0;
    i64 birth = 0;
    if (ok) {
        out->attempt = sqlite3_column_int(st, 0);
        strlcpy(out->run, (const char *)sqlite3_column_text(st, 1), sizeof out->run);
        strlcpy(out->plan, (const char *)sqlite3_column_text(st, 2), sizeof out->plan);
        strlcpy(out->seal, (const char *)sqlite3_column_text(st, 3), sizeof out->seal);
        pid = sqlite3_column_int(st, 4);
        birth = sqlite3_column_int64(st, 5);
        ok = sqlite3_step(st) == SQLITE_DONE;
    }
    sqlite3_finalize(st);
    char dir[PATH_MAX], path[PATH_MAX], project[PATH_MAX], hash[65], expected[65];
    if (!ok || out->attempt <= 0 || pid <= 0 || !birth || !directory(root, true) ||
        !join(path, root, "plan.json") || !pinned(path, out->plan) ||
        snprintf(dir, sizeof dir, "%s/attempts/%d", root, out->attempt) >= PATH_MAX ||
        !directory(dir, true) || !join(path, dir, "metal-result.json") ||
        !pinned(path, out->seal))
        return false;
    char *receipt = ptm_read(path, 8192, NULL);
    char *check = sqlite3_mprintf(
        "?1->>'run_id'=%Q and ?1->>'attempt'=%d and ?1->>'point'='C-export' and "
        "?1->>'source'=%Q and ?1->>'pid'=%d and ?1->>'birth_us'=%lld and ?1->>'result'=0",
        out->run, out->attempt, fixture ? "metal_fixture" : "godot_metal_ac_v1", pid, birth);
    ok = receipt && check && valid_json(sql, receipt) && condition(sql, receipt, check) &&
         field(sql, receipt, "$.stdout_sha256", expected, sizeof expected) &&
         join(path, dir, "stdout.log") && pinned(path, expected) &&
         field(sql, receipt, "$.project_sha256", expected, sizeof expected) &&
         project_tree(dir, hash) && SAME(expected, hash) &&
         field(sql, receipt, "$.asset_sha256", out->pack, sizeof out->pack) &&
         join(out->file, dir, PTM_PACK_NAME) && pinned(out->file, out->pack) &&
         join(project, dir, "project") && resource_check(project, fixture);
    sqlite3_free(check);
    free(receipt);
    size_t n = 0;
    char *p = ok ? ptm_read(out->file, 64 << 20, &n) : NULL;
    ok = p && pack_ok((unsigned char *)p, n, project);
    if (ok) {
        digest(p, n, hash);
        ok = SAME(hash, out->pack);
    }
    free(p);
    return ok;
}


static bool png(const char *path, int phase) {
    if (!regular(path))
        return false;
    size_t len = 0;
    char *bytes = ptm_read(path, 8 << 20, &len);
    if (!bytes)
        return false;
    bool ok = len >= 33 && !memcmp(bytes, "\x89PNG\r\n\x1a\n", 8) &&
              !memcmp(bytes + 16, "\0\0\5\0\0\0\3\x20", 8) && bytes[24] == 8 &&
              (bytes[25] == 2 || bytes[25] == 6) && !bytes[28];
    CFDataRef data = ok ? CFDataCreate(NULL, (const UInt8 *)bytes, len) : NULL;
    free(bytes);
    CGImageSourceRef src = data ? CGImageSourceCreateWithData(data, NULL) : NULL;
    CGImageRef image =
        src && CGImageSourceGetCount(src) == 1 ? CGImageSourceCreateImageAtIndex(src, 0, NULL) : NULL;
    CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
    unsigned char *rgba = calloc(1280 * 800, 4);
    CGContextRef ctx =
        space && rgba ? CGBitmapContextCreate(rgba, 1280, 800, 8, 5120, space,
                                              kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big)
                      : NULL;
    ok = ctx && image && CGImageGetWidth(image) == 1280 && CGImageGetHeight(image) == 800;
    if (ok) {
        CGContextDrawImage(ctx, CGRectMake(0, 0, 1280, 800), image);
        uint32_t state = 20261226;
        for (int i = 0; i < 4096 && ok; ++i) {
            int x, y;
            ptm_metal_center(phase, &state, i, &x, &y);
            const unsigned char *v = rgba + (y * 1280 + x) * 4;
            bool left = i < 2048, bar = false;
            for (int j = 3; j <= 5; j++)
                bar |= v[-j * 5120 - 12 + !left] > v[!left];
            ok = bar && (left ? (v[1] > v[2] && v[2] > v[0]) : (v[0] > v[1] && v[1] > v[2]));
        }
    }
    if (ctx)
        CGContextRelease(ctx);
    free(rgba);
    if (space)
        CGColorSpaceRelease(space);
    if (image)
        CGImageRelease(image);
    if (src)
        CFRelease(src);
    if (data)
        CFRelease(data);
    return ok;
}
static int shots(context *c, const char *dir, const char *json) {
    char first[65] = "";
    for (int i = 0; i < 3; i++) {
        int n = i == 0 ? 0 : i == 1 ? 60 : 240;
        char key[128], name[32], path[PATH_MAX], hash[65], meta[1024];
        snprintf(name, sizeof name, "smoke-%03d.png", n);
        snprintf(key, sizeof key, "$.shots.\"%s\"", name);
        REQUIRE(join(path, dir, name) && fresh(c, path) && ptm_hash(path, hash) &&
                    field(c->sql, json, key, meta, sizeof meta),
                "冒烟图像缺失");
        char *check = sqlite3_mprintf(
            "?1->>'sha256'=%Q and ?1->>'phase'=%d and ?1->>'logic'=%lld and "
            "json_type(?1,'$.equals_first')=%Q and ?1->>'bytes_changed_below_hud' between %d and %d",
            hash, n % 240, (i64)ptm_score_logic(n % 240), i == 1 ? "false" : "true", i == 1,
            i == 1 ? 4096000 : 0);
        bool good = check && condition(c->sql, meta, check);
        sqlite3_free(check);
        REQUIRE(good && png(path, n % 240), "像素、血条、相位或截图摘要不符");
        if (!i)
            strlcpy(first, hash, sizeof first);
        else
            REQUIRE(SAME(first, hash) == (i == 2), "画面循环不符");
        if (c->n > 5) {
            char q[180], previous[PATH_MAX];
            snprintf(q, sizeof q,
                     "select id from attempts where point='smoke-pace-A' and phase='committed' and "
                     "result='已完成' order by id desc limit 1");
            char num[32];
            REQUIRE(load(c->sql, q, NULL, num, sizeof num) &&
                        snprintf(previous, sizeof previous, "%s/attempts/%d/raw/%s", c->root, atoi(num),
                                 name) < PATH_MAX &&
                        pinned(previous, hash),
                    "跨窗口相位图像不符");
        }
    }
    return 0;
}
static int service_formats(context *c, const char *json);
static int service(context *c, const char *json) {
    static const int req[] = {3, 3, -1, 0, 7, -1};
    REQUIRE(condition(c->sql, json,
                      "json_array_length(?1,'$.service.commands')=6 and (select count(*) from "
                      "json_each(?1,'$.service.formats'))=4"),
            "服务证明缺项");
    for (int i = 0; i < 6; ++i) {
        int n = req[i] == -1 ? 7 : req[i];
        char key[64], row[512], expr[512];
        snprintf(key, sizeof key, "$.service.commands[%d]", i);
        REQUIRE(field(c->sql, json, key, row, sizeof row), "服务命令缺失");
        snprintf(expr, sizeof expr,
                 "?1->>'requested'=%d and ?1->>'published'=%d and "
                 "?1->'words'='[3,%d,0,0,0,6,%d,0,0,0,9,%d,0,0,0]'",
                 req[i], req[i], n, n, n);
        if (!condition(c->sql, row, expr)) {
            snprintf(c->why, c->cap, "服务命令发布错误");
            return 1;
        }
    }
    return service_formats(c, json);
}
static int service_formats(context *c, const char *json) {
    REQUIRE(condition(c->sql, json, "(select count(*) from json_each(?1,'$.service.formats'))=4"),
            "格式数不符");
    static const char *const formats[] = {"rgba8", "bc1", "etc2", "astc4x4"};
    static const char *const payloads[] = {
        "880077ff880177ff880277ff880377ff990066ff", "888800007700ffff999900006600ffff",
        "888800007700ffff999900006600ffff",
        "fcfdffffffffffff888800007700fffffcfdffffffffffff999900006600ffff"};
    int requests = 0;
    for (int i = 0; i < 4; i++) {
        char path[64], row[1536];
        snprintf(path, sizeof path, "$.service.formats.%s", formats[i]);
        REQUIRE(field(c->sql, json, path, row, sizeof row) &&
                    condition(c->sql, row,
                              "?1->>'layer'=1 and ?1->>'first_mip'=2 and ?1->>'mip_count'=2 and "
                              "json_type(?1,'$.supported') in ('true','false')"),
                "服务格式不完整");
        if (condition(c->sql, row, "?1->>'supported'")) {
            requests++;
            char *expr =
                sqlite3_mprintf("?1->>'callbacks'=1 and ?1->>'submit_error'=0 and "
                                "?1->>'expected_hex'=%Q and ?1->>'sync_hex'=%Q and ?1->>'async_hex'=%Q",
                                payloads[i], payloads[i], payloads[i]);
            bool ok = expr && condition(c->sql, row, expr);
            sqlite3_free(expr);
            if (!ok) {
                snprintf(c->why, c->cap, "同步或异步像素不符");
                return 1;
            }
        } else
            REQUIRE(i && condition(c->sql, row, "?1->>'callbacks'=0"), "RGBA8 不可用或回调计数矛盾");
    }
    char expr[180];
    snprintf(expr, sizeof expr,
             "?1->>'$.service.enqueued'=%d and ?1->>'$.service.callbacks'=%d and "
             "?1->>'$.service.released'=%d",
             requests, requests, requests);
    REQUIRE(condition(c->sql, json, expr), "服务存在未完成回调");
    return 0;
}
static bool config(context *c, const char *data) {
    if (image_index(c->n, c->point) < 1)
        return false;
    bool pace = SAME(mode(c->n), "pace");
    char *q = sqlite3_mprintf(
        "?1->>'pid'=%d and ?1->>'$.version.major'=4 and ?1->>'$.version.minor'=8 and "
        "?1->>'$.version.hash'=%Q and ?1->>'architecture'='arm64' and ?1->>'display'='macOS' and "
        "json_type(?1,'$.release')='true' and json_type(?1,'$.editor')='false' and "
        "?1->>'driver'='metal' and ?1->>'method'='mobile' and json_type(?1,'$.rd')='true' and "
        "?1->>'vendor'='Apple' and instr(?1->>'gpu','Apple M1')>0 and ?1->>'audio'='Dummy' and "
        "?1->>'thread_model'=1 and json_type(?1,'$.on_render_thread')='true' and "
        "json_type(?1,'$.is_main_thread')='true' and "
        "?1->>'main_engine_thread_id'=?1->>'caller_engine_thread_id' and "
        "json_type(?1,'$.focused')='true' and json_type(?1,'$.drawable')='true' and "
        "?1->>'window_mode'=0 and ?1->>'screen'=0 and ?1->>'screen_scale'=2 and "
        // Godot divides pixels by a float scale and serializes integral
        // floats with a trailing .0. Accept only the two exact 640 x 400 forms.
        "?1->>'max_screen_scale'=2 and ?1->>'hz'=60 and "
        "?1->'points_derived' in ('[640,400]','[640.0,400.0]') and "
        "?1->'window_px'='[1280,800]' and ?1->'texture_px'='[1280,800]' and "
        "?1->'viewport_px'='[1280,800]' and ?1->'rd_px'='[1280,800]' and ?1->>'content_scale_mode'=0 "
        "and ?1->>'content_scale_factor'=1 and ?1->>'scaling_3d_scale'=1 and ?1->>'vsync'=%d and "
        "?1->>'max_fps'=%d",
        c->pid, image_index(c->n, c->point) == 1 ? PTM_METAL_A : PTM_METAL_C, pace, pace ? 60 : 0);
    bool ok = q && valid_json(c->sql, data) && condition(c->sql, data, q);
    sqlite3_free(q);
    return ok;
}
static i64 first_draw_arrival(context *c, size_t position) {
    char path[PATH_MAX], line[512];
    if (!join(path, c->dir, "index.csv") || !regular(path))
        return 0;
    FILE *file = fopen(path, "r");
    if (!file)
        return 0;
    i64 result = 0;
    while (fgets(line, sizeof line, file)) {
        i64 seq, wall, mono, off;
        int which, n, stored;
        if (sscanf(line, "%lld,%lld,%lld,%d,%lld,%d,%d", &seq, &wall, &mono, &which, &off, &n,
                   &stored) == 7 &&
            which == 0 && stored == 1 && off >= 0 && n > 0 && (uint64_t)off <= position &&
            position - (size_t)off < (size_t)n) {
            result = mono;
            break;
        }
    }
    fclose(file);
    return result;
}
// A real, complete negative is terminal. Infer it only from a matching
// reason, direct exit, raw event prefix and one exact failing assertion.
static bool service_assertion(context *c, const char *run, int rows) {
    int req[] = {3, 3, -1, 0, 7, -1}, bad = 0;
    char count[16];
    if (!load(c->sql, "select json_array_length(?1,'$.service.commands')", run, count, sizeof count))
        return false;
    int n = atoi(count);
    if (n < 1 || n > 6 || (rows != 3 && rows != 33))
        return false;
    for (int i = 0; i < n; i++) {
        char key[80], row[1024], test[256];
        snprintf(key, sizeof key, "$.service.commands[%d]", i);
        snprintf(test, sizeof test,
                 "?1->>'requested'=%d and ?1->>'published'=%d and json_array_length(?1,'$.words')=15 "
                 "and not exists(select 1 from json_each(?1,'$.words') where type!='integer')",
                 req[i], req[i]);
        if (!field(c->sql, run, key, row, sizeof row) || !condition(c->sql, row, test))
            return false;
        int v = req[i] < 0 ? 7 : req[i];
        snprintf(test, sizeof test, "?1->'words'='[3,%d,0,0,0,6,%d,0,0,0,9,%d,0,0,0]'", v, v, v);
        if (!condition(c->sql, row, test)) {
            if (rows == 3 && i != n - 1)
                return false;
            ++bad;
        }
    }
    if (bad != 1)
        return false;
    if (rows == 3)
        return condition(c->sql, run,
                         "?1->'$.service.formats'='{}' and ?1->>'$.service.enqueued'=0 and "
                         "?1->>'$.service.callbacks'=0 and ?1->>'$.service.released'=0");
    return n == 6 && service_formats(c, run) == 0;
}
static bool frame_prefix_checked(FILE *f, int count, int boundary, const char *mode,
                                 const char *reason, i64 last_allowed_us) {
    if (!f || count < 1 || count > 65536)
        return false;
    char line[512];
    if (!fgets(line, sizeof line, f) || !SAME(line, PTM_EVENT_HEADER "\n"))
        return false;
    i64 start = 0, last = -1, base_process = 0, base_draw = 0, warm = 0;
    int observed = -1;
    for (int i = 0; i < count; i++) {
        if (!fgets(line, sizeof line, f))
            return false;
        char *cursor = line;
        i64 fields[14];
        for (int j = 0; j < 14; j++) {
            char *item = strsep(&cursor, j == 13 ? "\n" : ",");
            if (!item || !*item || strlen(item) > 18 || item[strspn(item, "0123456789")])
                return false;
            fields[j] = strtoll(item, NULL, 10);
        }
        if (!cursor || *cursor || fields[0] != i || fields[1] <= last || fields[2] != i % 240 ||
            fields[3] != 1 || fields[8] != ptm_score_logic(i % 240))
            return false;
        if (!i) {
            start = fields[1];
            base_process = fields[12];
            base_draw = fields[13];
        }
        last = fields[1];
        bool gap = fields[12] != base_process + i || fields[13] != base_draw + i;
        bool mismatch = fields[4] != 4096 || fields[5] != 4096 || fields[6] != 4 || fields[7] != 8192;
        if (gap != (i + 1 == count && SAME(reason, "frame_gap")) ||
            mismatch != (i + 1 == count && SAME(reason, "work_mismatch")))
            return false;
        if (gap || mismatch)
            break;
        bool short_draw = i >= 2 && (fields[9] < 4 || fields[10] < 4 || fields[11] < 20480);
        if (last > last_allowed_us ||
            short_draw != (i + 1 == count && SAME(reason, "draw_mismatch")))
            return false;
        if (observed < 0 && i % 240 == 0 && last - start >= 10000000) {
            observed = i;
            warm = last;
        } else if (observed >= 0 &&
                   (SAME(mode, "free") ? i - observed >= 6000 : last - warm >= 120000000))
            return false;
    }
    return observed == boundary && fgetc(f) == EOF && !ferror(f);
}
static bool frame_prefix(FILE *f, int count, int boundary, const char *mode, const char *reason) {
    /* Original negative-result domain. Never accept draw_mismatch here. */
    return !SAME(reason, "draw_mismatch") &&
           frame_prefix_checked(f, count, boundary, mode, reason, INT64_MAX);
}
/* Called only after validating the launch, direct wait, scene identity,
 * native device, stdout sequence, initial config and first draw receipt.
 * A verified prefix is useful even if the independent window gate fails.
 * It can never create a seal, a performance sample or a terminal negative. */
static void note_smoke(context *c, const char *run, const char *dir, const char *reason, int count,
                       bool same_config, bool window_rejected, const char *window_reason) {
    if (!c->note || c->raw != 256 || c->n < 5 || c->n > 8 || count < 2 || count > 241 ||
        !((SAME(reason, "draw_mismatch") && count >= 3) ||
          (SAME(reason, "window_drift") && !same_config)))
        return;
    if (!same_config &&
        !condition(c->sql, run,
                   "json_type(?1,'$.end_config.focused')='false' and "
                   "json_type(?1,'$.start_config.focused')='true' and "
                   "json_remove(?1->'start_config','$.focused')="
                   "json_remove(?1->'end_config','$.focused')"))
        return;
    if (!condition(c->sql, run,
                   "?1->>'schema'='PlumRTS-1' and ?1->>'seed'=20261226 and ?1->>'period'=240 and "
                   "?1->>'first_frame'=0 and ?1->>'boundary_frame'=-1 and "
                   "json_type(?1,'$.events_saved')='true' and ?1->>'kind'='smoke' and "
                   "json_type(?1,'$.source') is null and json_type(?1,'$.synthetic') is null and "
                   "json_array_length(?1,'$.cycle_logic')=240") ||
        !condition(c->sql, run,
                   "json_type(?1,'$.period')='integer' and json_type(?1,'$.seed')='integer' and "
                   "json_type(?1,'$.first_frame')='integer' and json_type(?1,'$.capacity')='integer' "
                   "and json_type(?1,'$.boundary_frame')='integer' and ?1->'service'='{}'") ||
        !condition(c->sql, run, SAME(mode(c->n), "pace") ? "?1->>'mode'='pace'"
                                                         : "?1->>'mode'='free'"))
        return;
    sqlite3_stmt *q = NULL;
    if (sqlite3_prepare_v2(c->sql,
                          "select value from json_each(?1,'$.cycle_logic') order by key",
                          -1, &q, NULL) != SQLITE_OK)
        return;
    bool ok = sqlite3_bind_text(q, 1, run, -1, SQLITE_STATIC) == SQLITE_OK;
    for (int i = 0; i < 240 && ok; i++)
        ok = sqlite3_step(q) == SQLITE_ROW && sqlite3_column_type(q, 0) == SQLITE_INTEGER &&
             sqlite3_column_int64(q, 0) == ptm_score_logic(i);
    sqlite3_finalize(q);
    char path[PATH_MAX];
    if (!ok || !join(path, dir, "events.csv") || !fresh(c, path))
        return;
    FILE *events = fopen(path, "r");
    if (!events)
        return;
    ok = frame_prefix_checked(events, count, -1, mode(c->n), reason, (c->reaped - c->started) / 1000);
    if (fclose(events) || !ok)
        return;
    *c->note = (ptm_smoke_note){
        .kind = SAME(reason, "draw_mismatch") ? PTM_SMOKE_DRAW_MISMATCH : PTM_SMOKE_FOCUS_DRIFT,
        .last_frame = count - 1, .end_focus_lost = !same_config, .window_rejected = window_rejected};
    strlcpy(c->note->window_reason, window_reason, sizeof c->note->window_reason);
}

static int negative_result(context *c, const char *run, const char *path, const char *reason,
                           int count) {
    bool service_error = SAME(reason, "service_surface_words");
    REQUIRE(service_error ? c->n == 9
                          : c->n >= 10 && (SAME(reason, "frame_gap") || SAME(reason, "work_mismatch")),
            "退出 1 缺少可核验的断言类型");
    REQUIRE(condition(c->sql, run,
                      "?1->>'schema'='PlumRTS-1' and ?1->>'seed'=20261226 and ?1->>'period'=240 and "
                      "?1->>'first_frame'=0 and json_type(?1,'$.events_saved')='true' and "
                      "json_array_length(?1,'$.cycle_logic')=240 and ?1->'shots'='{}'"),
            "负面结果的场景证据不全");
    sqlite3_stmt *s = NULL;
    REQUIRE(sqlite3_prepare_v2(c->sql, "select value from json_each(?1,'$.cycle_logic') order by key",
                               -1, &s, NULL) == SQLITE_OK,
            "相位表不可读");
    sqlite3_bind_text(s, 1, run, -1, SQLITE_STATIC);
    bool valid = true;
    for (int i = 0; i < 240 && valid; i++)
        valid = sqlite3_step(s) == SQLITE_ROW && sqlite3_column_int64(s, 0) == ptm_score_logic(i);
    sqlite3_finalize(s);
    REQUIRE(valid, "负面结果相位表错误");
    char window[48], expected[160];
    snprintf(expected, sizeof expected,
             "?1->>'kind'='%s' and ?1->>'mode'='%s' and json_type(?1,'$.boundary_frame')='integer'",
             kind(c->n), mode(c->n));
    REQUIRE(condition(c->sql, run, expected) &&
                field(c->sql, run, "$.boundary_frame", window, sizeof window) && strlen(window) < 7,
            "模式或预热边界不符");
    FILE *f = fopen(path, "r");
    REQUIRE(f, "帧表不可读");
    valid = frame_prefix(f, count, atoi(window), mode(c->n), reason);
    fclose(f);
    REQUIRE(valid, "原始帧不能证明该断言");
    REQUIRE(service_error ? service_assertion(c, run, count)
                          : condition(c->sql, run, "?1->'service'='{}'"),
            "未证实服务命令失败");
    snprintf(c->why, c->cap, "功能断言失败 %s", reason);
    return 1;
}

// A label is secondary evidence, never a substitute for an approved window.
// Separately require intact byte ranges on both streams, including the draw
// marker's final newline. A stale or partial row cannot borrow a later receipt.
typedef struct {
    i64 first, last;
} smoke_stream_range;

static bool smoke_index(context *c, size_t draw_offset, i64 draw, i64 out_bytes, i64 err_bytes,
                        smoke_stream_range *range) {
    char path[PATH_MAX], line[256];
    if (!join(path, c->dir, "index.csv") || !fresh(c, path))
        return false;
    FILE *file = fopen(path, "r");
    if (!file)
        return false;
    i64 seq = 0, previous = c->started, bytes[2] = {0};
    bool matched = false;
    bool ok = fgets(line, sizeof line, file) &&
              SAME(line, "seq,wall_ns,mono_ns,stream,offset,length,stored\n");
    while (ok && fgets(line, sizeof line, file)) {
        i64 values[7];
        char *row = line;
        for (int j = 0; j < 7; ++j) {
            char *v = strsep(&row, j == 6 ? "\n" : ",");
            if (!v || !*v || !row || strlen(v) > 19 || v[strspn(v, "0123456789")]) {
                ok = false;
                break;
            }
            errno = 0;
            values[j] = strtoll(v, NULL, 10);
            if (errno) {
                ok = false;
                break;
            }
        }
        // fresh() bounded the birth timestamp before this conversion.
        if (!ok || *row || values[0] != ++seq || values[1] < c->birth * 1000 || values[1] > c->end ||
            values[2] < previous || values[3] > 1 || values[4] != bytes[values[3]] ||
            !values[5] || values[5] > 16384 || values[6] != 1) {
            ok = false;
            break;
        }
        int stream = (int)values[3];
        if (seq == 1)
            range->first = values[2];
        range->last = previous = values[2];
        bytes[stream] += values[5];
        if (bytes[stream] > (stream ? err_bytes : out_bytes)) {
            ok = false;
            break;
        }
        if (!stream && (i64)draw_offset >= values[4] && (i64)draw_offset < bytes[0])
            matched = previous == draw;
    }
    ok = ok && matched && !ferror(file) && bytes[0] == out_bytes && bytes[1] == err_bytes;
    return !fclose(file) && ok;
}

// open_instance and launch_ok have already checked the signed runtime, role,
// arguments, direct parent and generation. Check the additional smoke-only
// evidence without changing the meaning of a historical exit or retry budget.
static bool smoke_receipts(context *c, i64 draw, size_t draw_offset, const char *start,
                           size_t out_bytes) {
    struct stat st;
    char path[PATH_MAX];
    smoke_stream_range range = {0};
    if (draw < c->started || draw > c->reaped || c->started <= 0 ||
        !join(path, c->dir, "stderr.log") || !regular(path) || stat(path, &st) || st.st_size < 0 ||
        !smoke_index(c, draw_offset, draw, (i64)out_bytes, st.st_size, &range) ||
        !condition(c->sql, start,
                   "json_type(?1,'$.pid')='integer' and json_type(?1,'$.vsync')='integer' and "
                   "json_type(?1,'$.max_fps')='integer' and json_type(?1,'$.thread_model')='integer' "
                   "and json_type(?1,'$.main_engine_thread_id')='integer' and "
                   "json_type(?1,'$.caller_engine_thread_id')='integer' and "
                   "?1->>'main_engine_thread_id'>0 and json_type(?1,'$.screen')='integer' and "
                   "json_type(?1,'$.window_mode')='integer' and "
                   "json_type(?1,'$.content_scale_mode')='integer' and "
                   "json_type(?1,'$.content_scale_factor') in ('integer','real') and "
                   "json_type(?1,'$.scaling_3d_scale') in ('integer','real') and "
                   "json_type(?1,'$.version.major')='integer' and "
                   "json_type(?1,'$.version.minor')='integer'"))
        return false;
    char *sql = sqlite3_mprintf(
        "with obs as materialized (select seq,attempt,kind,detail,source,boot,mono_ns,"
        "case when json_valid(detail) then detail else '{}' end as payload from events "
        "where attempt=%d) "
        "select count(*)=1 from attempts a join obs l on l.attempt=a.id and l.kind='launch' "
        "join obs d on d.attempt=a.id and d.kind='first-draw-read' "
        "join obs w on w.attempt=a.id and w.kind='waitpid' "
        "join obs b on b.attempt=a.id and b.kind='bytes' "
        "join obs t on t.attempt=a.id and t.kind='tail' "
        "where a.id=%d and a.pid=%d and a.birth=%lld and a.raw=256 and a.exit_code=1 and "
        "a.exit_signal is null and a.cause='' and a.signal_origin is null and a.stream_ok=1 "
        "and l.source=a.parent and d.source=a.parent and w.source=a.parent and "
        "b.source=a.parent and t.source=a.parent and l.boot=a.boot and d.boot=a.boot and "
        "w.boot=a.boot and b.boot=a.boot and t.boot=a.boot and l.seq<d.seq and d.seq<w.seq and "
        "w.seq<b.seq and b.seq<t.seq and l.mono_ns<=%lld and %lld<=d.mono_ns and "
        "%lld-l.mono_ns<=20000000000 and w.mono_ns<=b.mono_ns and b.mono_ns<=t.mono_ns and "
        // EOF may follow waitpid. All chunks must precede the sealed byte counts.
        "l.mono_ns<=%lld and %lld<=b.mono_ns and "
        "d.mono_ns<=a.reaped_ns and a.reaped_ns<=w.mono_ns and "
        "json_type(l.payload,'$.confirmed')='integer' and l.payload->>'confirmed'=1 and "
        "json_type(l.payload,'$.pid')='integer' and json_type(l.payload,'$.birth_us')='integer' "
        "and json_type(l.payload,'$.parent')='integer' and l.payload->>'parent'=a.parent "
        "and l.payload->>'pid'=a.pid and l.payload->>'birth_us'=a.birth "
        "and w.payload->>'source'='' and w.payload->>'raw'=256 and "
        "json_type(w.payload,'$.raw')='integer' and t.detail='complete' and "
        "json_type(b.payload,'$.out')='integer' and b.payload->>'out'=%lld and "
        "json_type(b.payload,'$.err')='integer' and b.payload->>'err'=%lld and "
        "(select count(*) from events where attempt=a.id and kind in "
        "('launch','first-draw-read','waitpid','bytes','tail','signal.9','first-loss','gap'))=5",
        c->id, c->id, c->pid, c->birth, draw, draw, draw, range.first, range.last,
        (i64)out_bytes, (i64)st.st_size);
    char ok[4];
    bool accepted = sql && load(c->sql, sql, NULL, ok, sizeof ok) && SAME(ok, "1");
    sqlite3_free(sql);
    return accepted;
}

static bool smoke_device(context *c, const char *start, const char *line) {
    if (c->fixture)
        return SAME(line, "PTM isolated Metal / Mobile / Apple M1");
    char api[32], gpu[128], expected[256];
    if (!field(c->sql, start, "$.api", api, sizeof api) || !*api ||
        !field(c->sql, start, "$.gpu", gpu, sizeof gpu) ||
        !condition(c->sql, start, "json_type(?1,'$.api')='text' and ?1->>'gpu'=?1->>'adapter' "
                                  "and ?1->>'gpu' in ('Apple M1','Apple M1 (Apple7)')"))
        return false;
    snprintf(expected, sizeof expected, "Metal %s - Forward Mobile - Using Device #0: Apple - %s",
             api, gpu);
    return SAME(line, expected);
}

static int scene(context *c, char *out, const char *run, const char *dir) {
    char reason[64], first[128], last[128], start[8192], path[PATH_MAX], digest_value[65], meta[32];
    REQUIRE(
        valid_json(c->sql, run) && field(c->sql, run, "$.start_config", start, sizeof start) &&
            config(c, start) &&
            condition(
                c->sql, run,
                "?1->>'capacity'=65536 and "
                "json_type(?1,'$.clock_present')='true' and json_type(?1,'$.last_frame')='integer'"),
        "场景配置、同步、焦点或首尾状态异常");
    REQUIRE(condition(c->sql, run,
                      c->fixture
                          ? "?1->>'score_source'='PTM-ISOLATED-1'"
                          : "json_type(?1,'$.score_source') is null and json_type(?1,'$.source') "
                            "is null and json_type(?1,'$.synthetic') is null"),
            "场景证据域不符");
    REQUIRE(field(c->sql, run, "$.reason", reason, sizeof reason) &&
                condition(c->sql, run,
                          c->raw == 256 ? "?1->>'status'='invalid' and ?1->>'reason'!=''"
                                        : "?1->>'status'='complete' and ?1->>'reason'=''"),
            "退出码与状态不符");
    REQUIRE(field(c->sql, run, "$.last_frame", meta, sizeof meta) && strlen(meta) < 7, "缺少末帧编号");
    int count = atoi(meta) + 1;
    snprintf(first, sizeof first, "PLUM_FIRST_DRAW pid=%d", c->pid);
    snprintf(last, sizeof last, "PLUM_RTS_END %s %s saved=true events=%d",
             c->raw == 256 ? "invalid" : "complete", reason, count);
    REQUIRE(strstr(out, "Metal") && strstr(out, "Mobile") && strstr(out, "Apple M1"),
            "缺少原生设备输出");
    char *cursor = out, *line;
    int stage = 0;
    i64 draw = 0;
    size_t draw_offset = 0, out_bytes = strlen(out);
    bool device = false, clean_lines = out_bytes && out[out_bytes - 1] == '\n';
    while ((line = strsep(&cursor, "\n"))) {
        char *cr = strchr(line, '\r');
        if (cr && cr[1])
            clean_lines = false;
        if (cr)
            *cr = 0;
        if (c->note && c->raw == 256 &&
            (!strncmp(line, "Metal ", 6) || !strncmp(line, "PTM isolated ", 13))) {
            // A matching line cannot cure a second, contradictory device or domain.
            if (stage || device || !smoke_device(c, start, line))
                clean_lines = false;
            else
                device = true;
        }
        if (strstr(line, "PLUM_RTS_CONFIG")) {
            REQUIRE(stage == 0 && !strncmp(line, "PLUM_RTS_CONFIG ", 16) &&
                        valid_json(c->sql, line + 16),
                    "启动标记格式或次序异常");
            char normalized[8192];
            REQUIRE(load(c->sql, "select json(?1)", line + 16, normalized, sizeof normalized) &&
                        SAME(start, normalized),
                    "配置与同次输出不符");
            stage = 1;
        } else if (strstr(line, "PLUM_FIRST_DRAW")) {
            REQUIRE(stage == 1 && SAME(line, first) && cursor, "首绘标记或 PID 错配");
            draw_offset = (size_t)(cursor - out - 1);
            draw = first_draw_arrival(c, draw_offset);
            stage = 2;
        } else if (strstr(line, "PLUM_RTS_END")) {
            REQUIRE(stage == 2 && SAME(line, last), "退出标记或持续帧数不符");
            stage = 3;
        } else if (stage && *line)
            clean_lines = false;
    }
    REQUIRE(stage == 3 && draw > 0 && count > 1, "缺少首绘、完整输出或持续绘制");
    char draw_sql[256], draw_ok[4];
    snprintf(draw_sql, sizeof draw_sql,
             "select count(*)=1 and min(detail)='%lld' from events where kind='first-draw-read' "
             "and attempt=%d", draw, c->id);
    REQUIRE(load(c->sql,draw_sql,NULL,draw_ok,sizeof draw_ok) && SAME(draw_ok,"1"),
            "首绘标记和原始字节索引时间不一致");
    bool same_config = condition(c->sql, run, "?1->'start_config'=?1->'end_config'");
    char window_reason[96] = {0};
    bool rejected = ptm_watch_window(c->root, c->id, c->fixture, draw, window_reason,
                                     sizeof window_reason) != 0;
    if (c->note && c->raw == 256 && c->n >= 5 && c->n <= 8 && device && clean_lines &&
        smoke_receipts(c, draw, draw_offset, start, out_bytes))
        note_smoke(c, run, dir, reason, count, same_config, rejected, window_reason);
    if (rejected) {
        snprintf(c->why, c->cap, "%s", window_reason);
        return 2;
    }
    REQUIRE(same_config, "场景首尾状态异常");
    char clock[PATH_MAX];
    REQUIRE(c->runtime && release_paths(c->image, clock) && SAME(c->runtime->clock, clock) &&
                signed_code(clock, MH_DYLIB, c->runtime->clock_sha),
            "派生包时钟签名发生变化");
    if (ptm_watch_clock(c->root, c->id, c->fixture, clock, c->why, c->cap))
        return 2;
    REQUIRE(join(path, dir, "events.csv") && fresh(c, path) && ptm_hash(path, digest_value),
            "本次帧原件缺失");
    if (c->raw == 256)
        return negative_result(c, run, path, reason, count);
    if (ptm_score_verify(dir, c->point, mode(c->n), c->pid, c->fixture, c->why, c->cap))
        return 2;
    if (!c->fixture) {
        FILE *f = fopen(path, "r");
        REQUIRE(f, "事件时间不可读");
        char row[1024];
        i64 us = 0;
        while (fgets(row, sizeof row, f)) {
            i64 value;
            if (sscanf(row, "%*d,%lld,", &value) == 1)
                us = value;
        }
        fclose(f);
        REQUIRE(us > 0 && us <= (c->reaped - c->started) / 1000, "事件时间超出进程寿命");
    }
    if (c->n < 9)
        return shots(c, dir, run);
    if (c->n == 9)
        return service(c, run);
    return 0;
}
static bool launch_ok(context *c) {
    sqlite3_stmt *s = NULL;
    const char *q = "select replace(j.value,'{attempt}',?2) from attempts a join steps s on "
                    "a.point=s.id,json_each(s.spec,'$.args') j where a.id=?1 order by j.key";
    if (sqlite3_prepare_v2(c->sql, q, -1, &s, NULL) != SQLITE_OK)
        return false;
    sqlite3_bind_int(s, 1, c->id);
    sqlite3_bind_text(s, 2, c->dir, -1, SQLITE_STATIC);
    CC_SHA256_CTX state;
    CC_SHA256_Init(&state);
    int rc;
    while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
        const unsigned char *value = sqlite3_column_text(s, 0);
        if (!value) {
            sqlite3_finalize(s);
            return false;
        }
        CC_SHA256_Update(&state, value, (CC_LONG)sqlite3_column_bytes(s, 0) + 1);
    }
    sqlite3_finalize(s);
    if (rc != SQLITE_DONE)
        return false;
    unsigned char bytes[32];
    char argv_sha[65];
    CC_SHA256_Final(bytes, &state);
    for (int i = 0; i < 32; i++)
        snprintf(argv_sha + 2 * i, 3, "%02x", bytes[i]);
    q = "select count(*)=1 from attempts a,events e,control c where a.id=?1 and e.attempt=a.id and "
        "e.kind='launch' and e.boot=a.boot and e.source=a.parent and a.input_hash=c.hash and "
        "e.detail->>'confirmed'=1 and e.detail->>'sha'=a.image_sha and e.detail->>'argv_sha256'=?2 and "
        "e.detail->>'pid'=a.pid and e.detail->>'birth_us'=a.birth and e.detail->>'parent'=a.parent "
        "and (select count(*) from events w where w.attempt=a.id and w.kind='waitpid' and "
        "w.source=a.parent and w.detail->>'raw'=a.raw and w.seq>e.seq)=1 "
        "and (select count(*) from events w where w.attempt=a.id and w.kind='tail' and "
        "w.source=a.parent and w.detail='complete' and w.seq>e.seq)=1";
    if (sqlite3_prepare_v2(c->sql, q, -1, &s, NULL) != SQLITE_OK)
        return false;
    sqlite3_bind_int(s, 1, c->id);
    sqlite3_bind_text(s, 2, argv_sha, -1, SQLITE_STATIC);
    bool ok = sqlite3_step(s) == SQLITE_ROW && sqlite3_column_int(s, 0);
    sqlite3_finalize(s);
    return ok;
}
static void uncolor(char *out) {
    char *p = out;
    while (*out) {
        if (out[0] == '\033' && out[1] == '[') {
            size_t n = strspn(out + 2, "0123456789;");
            if (out[n + 2] == 'm') {
                out += n + 3;
                continue;
            }
        }
        *p++ = *out++;
    }
    *p = 0;
}
static int inspect(context *c, char *out, char asset[65], char project[65]) {
    char path[PATH_MAX], dir[PATH_MAX], previous[65], old[PATH_MAX];
    REQUIRE(c->pid > 0 && c->birth > 0 && c->reaped > c->started && launch_ok(c),
            "启动收据、参数、身份或收尾缺失");
    REQUIRE(join(path, c->dir, "receipt") && access(path, F_OK) && join(path, c->dir, "replay.txt") &&
                access(path, F_OK),
            "不接受通用或旧回放回执");
    if (c->n) {
        size_t n = 0;
        REQUIRE(join(path, c->dir, "stderr.log") && regular(path), "缺少标准错误原件");
        char *err = ptm_read(path, 32 << 20, &n);
        bool failed = !err || strlen(err) != n || strstr(err, "FATAL:") ||
                      strstr(err, "SCRIPT ERROR:") || strstr(err, "Program crashed");
        free(err);
        REQUIRE(!failed, "标准错误含异常或不完整");
    }
    if (!c->n) {
        char binary[PATH_MAX] = "PTM-Fixture";
        REQUIRE(join(path, c->dir, "tests.xml") && fresh(c, path) && ptm_hash(path, asset),
                "XML 缺失或跨次");
        if (!c->fixture)
            REQUIRE(join(binary, c->dir, "tests/PlumEditor") && pinned(binary, binaries[0]),
                    "测试镜像错误");
        int result = xml_results(path, c->fixture, binary);
        if (result)
            snprintf(c->why, c->cap, "%s",
                     result == 1 ? "XML 断言失败" : "XML 名单、汇总或启动镜像不符");
        return result;
    }
    if (c->n < 5)
        uncolor(out);
    REQUIRE(!strstr(out, "FATAL:") && !strstr(out, "SCRIPT ERROR:") && !strstr(out, "Program crashed"),
            "进程报错或异常结束");
    if (c->n < 5) {
        REQUIRE(project_tree(c->dir, project), "工程落点无效");
        if (c->n < 4)
            return inspect_import(c, out, asset);
        REQUIRE(prior(c, 1, old, previous) && prior(c, 2, old, previous) && prior(c, 3, old, previous),
                "导出前导入成果已失效");
        REQUIRE(strstr(out, "[ DONE ] savepack") && join(dir, c->dir, "project") &&
                    resource_check(dir, c->fixture) && join(path, c->dir, "PlumRTS.pck") &&
                    fresh(c, path) && ptm_hash(path, asset),
                "PCK 缺失或导出来源不符");
        size_t n = 0;
        char *pack = ptm_read(path, 64 << 20, &n);
        bool ok = pack && pack_ok((unsigned char *)pack, n, dir);
        free(pack);
        REQUIRE(ok, "PCK 目录、有效载荷或资源身份错误");
        return 0;
    }
    REQUIRE(c->runtime && join(path, c->dir, "metal-input.json") && regular(path),
            "缺少本场装配输入");
    char *input = ptm_read(path, 8192, NULL);
    char *match = sqlite3_mprintf("?1->>'attempt'=%d and ?1->>'point'=%Q and ?1->>'run_id'=%Q and "
                                  "?1->>'input_sha256'=%Q and ?1->>'fixture'=%d",
                                  c->id, c->point, c->run, c->assembly.origin.pack, c->fixture);
    bool matched = input && match && valid_json(c->sql, input) && condition(c->sql, input, match);
    free(input);
    sqlite3_free(match);
    REQUIRE(matched, "PCK 不是本场已验证导出");
    if (c->fixture) {
        char *readback = join(path, c->dir, "raw/fixture-pack.sha256") ? ptm_read(path, 64, NULL) : NULL;
        bool ok = readback && SAME(readback, c->assembly.origin.pack);
        free(readback);
        REQUIRE(ok, "签名夹具未从自身包中读取本场 PCK");
    }
    REQUIRE(join(dir, c->dir, "raw") && join(path, dir, "run.json") && fresh(c, path) &&
                ptm_hash(path, asset),
            "未取得同次场景结果");
    size_t bytes = 0;
    char *run = ptm_read(path, 2 << 20, &bytes);
    int result = run && strlen(run) == bytes ? scene(c, out, run, dir) : 2;
    free(run);
    return result;
}
static int verify(context *c) {
    char p[PATH_MAX], hash[65], asset[65] = "", project[65] = "", body[1536];
    REQUIRE(join(p, c->dir, "stdout.log") && regular(p) && ptm_hash(p, hash), "缺少输出原件");
    size_t len = 0;
    char *out = ptm_read(p, 32 << 20, &len);
    if (!out || len != strlen(out)) {
        free(out);
        snprintf(c->why, c->cap, "输出无效");
        return 2;
    }
    int rc = inspect(c, out, asset, project);
    free(out);
    if (rc == 2 || (rc == 0 && c->raw != 0) || (rc == 1 && c->raw != 0 && c->raw != 256))
        return 2;
    char score[65] = "";
    if (rc == 0 && c->n >= 10)
        REQUIRE(join(p, c->dir, "raw") && !ptm_score_binding(p, score), "帧序列封存失败");
    snprintf(body, sizeof body,
             "{\"source\":\"%s\",\"run_id\":\"%s\",\"attempt\":%d,\"point\":\"%s\",\"pid\":%d,\"birth_"
             "us\":%lld,\"stdout_sha256\":\"%s\",\"asset_sha256\":\"%s\",\"project_sha256\":\"%s\","
             "\"score_sha256\":\"%s\",\"result\":%d}\n",
             c->fixture ? "metal_fixture" : "godot_metal_ac_v1", c->run, c->id, c->point, c->pid,
             c->birth, hash, asset, project, score, rc);
    if (c->runtime && !ptm_receipt_binding(c->sql, c->root, c->id, &c->assembly, body, sizeof body)) {
        snprintf(c->why, c->cap, "装配回执关联失败");
        return 2;
    }
    REQUIRE(store_file(c->dir, "metal-result.json", body), "核验证据写入或重入一致性失败");
    return rc;
}
int ptm_metal_verify_noted(const char *run, int id, int fixture, char *why, size_t cap,
                           ptm_smoke_note *note) {
    if (note)
        *note = (ptm_smoke_note){0};
    context c;
    int result = 2;
    if (open_instance(&c, run, id, fixture, why, cap)) {
        c.note = note;
        ptm_instance owner = {0};
        if (!c.runtime || (!ptm_instance_lookup(c.sql,id,&owner) &&
                           !ptm_window_drained(run,&owner,1,why,cap)))
            result = verify(&c);
    }
    sqlite3_close(c.sql);
    return result;
}
int ptm_metal_verify(const char *run, int id, int fixture, char *why, size_t cap) {
    return ptm_metal_verify_noted(run, id, fixture, why, cap, NULL);
}
