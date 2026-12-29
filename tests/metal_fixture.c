#include "metal.h"
#include "ptm.h"
#include "score.h"
#include <CommonCrypto/CommonDigest.h>
#include <inttypes.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <zlib.h>

// Separate test binary only. It emits protocol artifacts, never an eligibility
// verdict. The environment gate is also checked at dispatch by the host.
#define NEED(x)                                                                                        \
    do {                                                                                               \
        if (!(x)) {                                                                                    \
            fprintf(stderr, "fixture check line %d\n", __LINE__);                                      \
            return 70;                                                                                 \
        }                                                                                              \
    } while (0)
static bool fault(const char *name) {
    const char *v = getenv("PTM_METAL_FAULT");
    return v && SAME(v, name);
}
static bool write_bytes(const char *name, const void *data, size_t n) {
    FILE *f = fopen(name, "wx");
    if (!f)
        return false;
    bool ok = fwrite(data, 1, n, f) == n;
    return !fclose(f) && ok;
}
static bool write_text(const char *file, const char *text) {
    return write_bytes(file, text, strlen(text));
}
static bool environment(void) {
    const char *names[] = {"HOME",           "CFFIXED_USER_HOME", "TMPDIR",
                           "XDG_CACHE_HOME", "XDG_CONFIG_HOME",   "XDG_DATA_HOME",
                           "XDG_STATE_HOME", "XDG_RUNTIME_DIR"};
    const char *dir[] = {"home", "home", "tmp", "cache", "config", "data", "state", "runtime"};
    char cwd[PATH_MAX], path[PATH_MAX];
    if (!getcwd(cwd, sizeof cwd))
        return false;
    for (size_t i = 0; i < 8; i++) {
        if (snprintf(path, sizeof path, "%s/%s", cwd, dir[i]) >= PATH_MAX || !getenv(names[i]) ||
            !SAME(path, getenv(names[i])))
            return false;
    }
    return write_text("home/isolated", "fixture") && write_text("tmp/isolated", "fixture") &&
           write_text("data/isolated", "fixture");
}
static int unit_xml(void) {
    static const struct {
        const char *group;
        int count;
    } layout[] = {
        {"JSON", 8},
        {"JSON", 3},
        {"JSON", 2},
        {"JSON", 9},
        {"JSON", 3},
        {"JSON", 7},
        {"JSON", 11},
        {"JSON", 11},
        {"JSON", 12},
        {"JSON", 6},
        {"JSON", 5},
        {"JSON", 138},
        {"JSON", 27},
        {"JSON", 112},
        {"MetalFence", 33},
        {"MetalFence", 5},
        {"MetalFence", 6},
        {"MetalFence", 8},
        {"MetalTextureReadback", 32},
        {"MetalTextureReadback", 14},
        {"MetalTextureReadback", 9},
        {"MultiMesh", 12},
        {"PG-011", 30},
        {"PG-011", 5},
        {"RenderingDevice", 21},
        {"RenderingDevice", 14},
        {"RenderingDevice", 6},
        {"RenderingDevice", 6},
        {"RenderingDevice", 49},
        {"RenderingDevice", 17},
        {"RenderingDevice", 11},
        {"RenderingDevice", 4},
        {"RenderingDevice", 366},
        {"Viewport", 459},
        {"Viewport", 1},
        {"Viewport", 144},
        {"Viewport", 8},
        {"Viewport", 15},
        {"Viewport", 142},
        {"Viewport", 406},
    };
    int bad = fault("negative");
    FILE *f = fopen("tests.xml", "wx");
    NEED(f);
    fputs("<doctest binary=\"PTM-Fixture\" version=\"PTM-Fixture\"><TestSuite>\n", f);
    for (int i = 0; i < 40; i++)
        fprintf(f,
                "<TestCase name=\"[%s] PTM fixture %d\"><OverallResultsAsserts successes=\"%d\" "
                "failures=\"%d\"/></TestCase>\n",
                layout[i].group, i == 3 && fault("bad-xml") ? 4 : i, layout[i].count - (i == 0 && bad),
                i == 0 && bad);
    fprintf(f, "</TestSuite><OverallResultsAsserts successes=\"%d\" failures=\"%d\"/></doctest>\n",
            2177 - bad, bad);
    NEED(!ferror(f) && !fclose(f));
    puts("PTM isolated doctest reporter");
    return bad;
}
static int import(const char *point) {
    bool warm = SAME(point, "warm"), repeat = SAME(point, "repeat");
    if (!repeat) {
        NEED(!mkdir("project/.godot", 0700) && !mkdir("project/.godot/editor", 0700));
        NEED(write_text("project/.godot/extension_list.cfg", "res://plum_clock.gdextension\n"));
        NEED(write_text("project/.godot/editor/filesystem_cache1",
                        "fixture\narena.gd::script\nservice.gd::script\nreplay.gd::script\nplum_clock."
                        "gdextension::ext\narena.tscn::scene\n"));
    }
    if (!warm) {
        NEED(!mkdir("home/Library", 0700) && !mkdir("home/Library/Caches", 0700) &&
             !mkdir("home/Library/Caches/Godot", 0700));
        NEED(write_text(PTM_METAL_CACHE, "RSCC PTM isolated editor help\n"));
    } else {
        char path[PATH_MAX];
        NEED(realpath(PTM_METAL_CACHE, path));
        for (int i = 0; i < (fault("bad-cache") ? 1 : 2); ++i)
            printf("Completed load for: '%s'\n", path);
    }
    puts("[ DONE ] first_scan_filesystem");
    if (!repeat)
        puts("[ DONE ] update_scripts_classes");
    puts("[ DONE ] loading_editor_layout");
    return 0;
}
static int pack(void) {
    static const char *files[] = {"project.binary",
                                  ".godot/extension_list.cfg",
                                  "plum_clock.gdextension",
                                  "arena.tscn",
                                  "arena.gd",
                                  "replay.gd",
                                  "service.gd"};
    unsigned char output[4096] = {0}, md5[7][16];
    uint64_t offset[7], size[7];
    uint32_t header[] = {4, 4, 8, 0, 2};
    uint64_t base = 104, at = 104;
    memcpy(output, "GDPC", 4);
    memcpy(output + 4, header, sizeof header);
    memcpy(output + 24, &base, 8);
    for (int i = 0; i < 7; ++i) {
        char path[256];
        snprintf(path, sizeof path, "project/%s", files[i]);
        size_t len = 0;
        char *payload = i ? ptm_read(path, 256, &len) : strdup("ECFG PTM isolated configuration");
        NEED(payload);
        if (!i)
            len = strlen(payload);
        NEED(at + len < 2048);
        offset[i] = at - base;
        size[i] = len;
        memcpy(output + at, payload, len);
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        CC_MD5(payload, (CC_LONG)len, md5[i]);
#pragma clang diagnostic pop
        free(payload);
        at += len;
    }
    memcpy(output + 32, &at, 8);
    output[at] = 7;
    at += 4;
    for (int i = 0; i < 7; i++) {
        uint32_t n = (uint32_t)((strlen(files[i]) + 3) & ~(size_t)3);
        memcpy(output + at, &n, 4);
        at += 4;
        memcpy(output + at, files[i], strlen(files[i]));
        at += n;
        memcpy(output + at, &offset[i], 8);
        memcpy(output + at + 8, &size[i], 8);
        memcpy(output + at + 16, md5[i], 16);
        at += 36;
    }
    if (fault("same-pack"))
        memcpy(output + 40, "R10!", 4);
    if (fault("bad-pck"))
        output[105] ^= 1;
    NEED(write_bytes("PlumRTS.pck", output, at));
    puts("[ DONE ] savepack");
    return 0;
}
static void be32(FILE *f, uint32_t n) {
    unsigned char b[4] = {n >> 24, n >> 16, n >> 8, n};
    fwrite(b, 1, 4, f);
}
static void chunk(FILE *f, const char *name, const unsigned char *data, unsigned len) {
    be32(f, len);
    fwrite(name, 1, 4, f);
    if (len)
        fwrite(data, 1, len, f);
    uint32_t crc = (uint32_t)crc32(0, (const unsigned char *)name, 4);
    if (len)
        crc = (uint32_t)crc32(crc, data, len);
    be32(f, crc);
}
static bool diagnostic_png(const char *path, int phase) {
    // Sparse color calibration samples at the 4096 protocol coordinates.
    const int pitch = 3841;
    const size_t size = (size_t)pitch * 800;
    unsigned char *rgb = calloc(1, size);
    uLongf count = compressBound(size);
    unsigned char *compressed = malloc(count);
    if (!rgb || !compressed) {
        free(rgb);
        free(compressed);
        return false;
    }
    uint32_t seed = 20261226;
    for (int i = 0; i < 4096; i++) {
        int x, y;
        ptm_metal_center(phase, &seed, i, &x, &y);
        unsigned char *p = rgb + y * pitch + 1 + x * 3;
        p[0] = i < 2048 ? 16 : 160;
        p[1] = i < 2048 ? 160 : 85;
        p[2] = i < 2048 ? 85 : 16;
        p[-4 * pitch - 9 + (i >= 2048)] = 250;
    }
    bool ok = compress2(compressed, &count, rgb, size, 1) == Z_OK;
    free(rgb);
    FILE *f = ok ? fopen(path, "wx") : NULL;
    if (!f) {
        free(compressed);
        return false;
    }
    fwrite("\x89PNG\r\n\x1a\n", 1, 8, f);
    const unsigned char header[] = {0, 0, 5, 0, 0, 0, 3, 32, 8, 2, 0, 0, 0};
    chunk(f, "IHDR", header, sizeof header);
    chunk(f, "IDAT", compressed, (unsigned)count);
    chunk(f, "IEND", NULL, 0);
    ok = !ferror(f);
    free(compressed);
    return !fclose(f) && ok;
}
static bool shots(FILE *out) {
    for (int i = 0; i < 3; i++) {
        int n = i == 0 ? 0 : i == 1 ? 60 : 240;
        char path[64], hash[65];
        snprintf(path, sizeof path, "raw/smoke-%03d.png", n);
        if (!diagnostic_png(path, fault("bad-pixel") && n == 60 ? 0 : n % 240) || !ptm_hash(path, hash))
            return false;
        fprintf(out,
                "%s\"%s\":{\"sha256\":\"%s\",\"equals_first\":%s,\"phase\":%d,\"logic\":%" PRId64
                ",\"bytes_changed_below_hud\":%d}",
                i ? "," : "", path + 4, hash, i == 1 ? "false" : "true", n % 240,
                ptm_score_logic(n % 240), i == 1 ? 1 : 0);
    }
    return true;
}
static void service(FILE *f) {
    const int req[] = {3, 3, -1, 0, 7, -1};
    fputs("\"commands\":[", f);
    for (int i = 0; i < 6; i++) {
        int n = req[i] < 0 ? 7 : req[i];
        if (fault("bad-service") && i == 0)
            n++;
        fprintf(f, "%s{\"requested\":%d,\"published\":%d,\"words\":[3,%d,0,0,0,6,%d,0,0,0,9,%d,0,0,0]}",
                i ? "," : "", req[i], req[i], n, n, n);
    }
    fputs("],\"enqueued\":4,\"callbacks\":4,\"released\":4,\"formats\":{", f);
    const char *formats[] = {"rgba8", "bc1", "etc2", "astc4x4"};
    for (int i = 0; i < 4; i++) {
        char hex[128] = "";
        for (int j = 0; j < 2; j++) {
            int a = j ? 153 : 136;
            if (!i) {
                for (int k = 0; k < (j ? 1 : 4); k++)
                    snprintf(hex + strlen(hex), sizeof hex - strlen(hex), "%02x%02x%02xff", a, k,
                             255 - a);
            } else {
                if (i == 3)
                    strlcat(hex, "fcfdffffffffffff", sizeof hex);
                snprintf(hex + strlen(hex), sizeof hex - strlen(hex), "%02x%02x0000%02x00ffff", a, a,
                         255 - a);
            }
        }
        fprintf(
            f,
            "%s\"%s\":{\"supported\":true,\"layer\":1,\"first_mip\":2,\"mip_count\":2,\"submit_error\":"
            "0,\"callbacks\":1,\"expected_hex\":\"%s\",\"sync_hex\":\"%s\",\"async_hex\":\"%s\"}",
            i ? "," : "", formats[i], hex, hex, hex);
    }
    fputc('}', f);
}
static int visual(const char *point) {
    int pid = getpid();
    bool pace = !strstr(point, "free"), svc = SAME(point, "C-service"),
         smoke = !strncmp(point, "smoke-", 6);
    const char *mode = pace ? "pace" : "free", *kind = svc ? "service" : smoke ? "smoke" : "measure";
    char cfg[2048];
    snprintf(
        cfg, sizeof cfg,
        "{\"pid\":%d,\"version\":{\"major\":4,\"minor\":8,\"hash\":\"%s\"},\"architecture\":"
        "\"arm64\",\"display\":\"macOS\",\"release\":true,\"editor\":false,\"driver\":\"%s\","
        "\"method\":\"mobile\",\"rd\":true,\"vendor\":\"Apple\",\"gpu\":\"Apple "
        "M1\",\"audio\":\"Dummy\",\"thread_model\":1,\"on_render_thread\":true,\"is_main_thread\":"
        "true,\"main_engine_thread_id\":23,\"caller_engine_thread_id\":23,\"vsync\":%d,\"max_fps\":"
        "%d,\"focused\":%s,\"drawable\":true,\"window_mode\":0,\"screen\":0,\"hz\":60,\"screen_"
        "scale\":2,\"max_screen_scale\":2,\"points_derived\":[640,400],\"window_px\":[1280,800],"
        "\"texture_px\":[1280,800],\"viewport_px\":[1280,800],\"rd_px\":[1280,800],\"content_scale_"
        "mode\":0,\"content_scale_factor\":1,\"scaling_3d_scale\":1}",
        pid, point[strlen(point) - 1] == 'A' ? PTM_METAL_A : PTM_METAL_C,
        fault("backend") ? "other" : "metal", pace, pace || fault("free-lock") ? 60 : 0,
        fault("focus") ? "false" : "true");
    if (fault("real-points")) {
        char *points = strstr(cfg,"[640,400]");
        NEED(points && strlen(cfg)+4 < sizeof cfg);
        memmove(points+13,points+9,strlen(points+9)+1);
        memcpy(points,"[640.0,400.0]",13);
    }
    puts("PTM isolated Metal / Mobile / Apple M1");
    printf("PLUM_RTS_CONFIG %s\n", cfg);
    if (!fault("no-draw"))
        printf("PLUM_FIRST_DRAW pid=%d\n", pid);
    fflush(stdout);
    usleep(450000);
    char *fields = NULL;
    int events = 0;
    NEED(!ptm_score_fixture("raw", point, mode, pid, &fields, &events));
    if (fault("short-frames")) {
        size_t n = 0;
        char *data = ptm_read("raw/events.csv", 8 << 20, &n);
        NEED(data && n > 2);
        data[n - 1] = 0;
        char *end = strrchr(data, '\n');
        NEED(end && !truncate("raw/events.csv", end - data + 1));
        free(data);
    }
    FILE *f = fopen("raw/run.json", "wx");
    NEED(f);
    fprintf(f,
            "{\"schema\":\"PlumRTS-1\",\"kind\":\"%s\",\"mode\":\"%s\",\"status\":\"complete\","
            "\"reason\":\"\",\"seed\":20261226,\"period\":240,\"capacity\":65536,\"events_saved\":true,"
            "\"start_config\":%s,\"end_config\":%s,%s,\"shots\":{",
            kind, mode, cfg, cfg, fields);
    free(fields);
    if (smoke)
        NEED(shots(f));
    fputs("},\"service\":{", f);
    if (svc && !fault("partial-service"))
        service(f);
    fputs("}}\n", f);
    NEED(!ferror(f) && !fclose(f));
    printf("PLUM_RTS_END complete  saved=true events=%d\n", events);
    return 0;
}
// Independent parser. No plan or PTM user-supplied expected arguments are read.
static bool equal_args(int argc, char **argv, const char *const expected[]) {
    int i = 1;
    for (; expected[i-1]; ++i)
        if (i >= argc || !SAME(argv[i], expected[i-1]))
            return false;
    return i == argc;
}
static bool arguments(const char *point, int argc, char **argv) {
    char root[PATH_MAX], dir[PATH_MAX], output[PATH_MAX], project[PATH_MAX], pack_file[PATH_MAX];
    if (!getenv("PTM_ROOT") || !getenv("PTM_ID") || !getcwd(root,sizeof root) ||
        snprintf(dir,sizeof dir,"%s/attempts/%s",getenv("PTM_ROOT"),getenv("PTM_ID"))>=PATH_MAX ||
        !SAME(root, dir) || snprintf(project,sizeof project,"%s/project",dir)>=PATH_MAX ||
        snprintf(pack_file,sizeof pack_file,"%s/PlumRTS.pck",dir)>=PATH_MAX ||
        snprintf(output,sizeof output,"--out=%s/%s",dir,SAME(point,"C-tests")?"tests.xml":"raw")>=PATH_MAX)
        return false;
    const char *test[] = {"--headless","--test",PTM_METAL_FILTER,"--reporters=xml",output,
                          "--no-colors",NULL};
    const char *cold[] = {"--headless","--path",project,"--import",NULL};
    const char *verbose[] = {"--headless","--verbose","--path",project,"--import",NULL};
    const char *export_args[] = {"--headless","--path",project,"--export-pack","macOS",pack_file,NULL};
    if (SAME(point,"C-tests"))
        return equal_args(argc,argv,test);
    if (SAME(point,"cold"))
        return equal_args(argc,argv,cold);
    if (SAME(point,"warm") || SAME(point,"repeat"))
        return equal_args(argc,argv,verbose);
    if (SAME(point,"C-export"))
        return equal_args(argc,argv,export_args);
    bool free_run = strstr(point,"free") != NULL;
    const char *expected[24] = {"--rendering-method","mobile","--rendering-driver","metal",
                               "--audio-driver","Dummy","--screen","0","--windowed","--resolution",
                               "1280x800"};
    int i=11;
    if (free_run)
        expected[i++]="--disable-vsync";
    expected[i++]="--max-fps";
    expected[i++]=free_run?"0":"60";
    expected[i++]="--";
    expected[i++]=output;
    expected[i++]=free_run?"--mode=free":"--mode=pace";
    expected[i++]=SAME(point,"C-service")?"--kind=service":
                  !strncmp(point,"smoke-",6)?"--kind=smoke":"--kind=measure";
    return equal_args(argc,argv,expected);
}

static int bundle_visual(const char *point) {
    char raw[PATH_MAX], path[PATH_MAX], file[PATH_MAX], digest[65];
    uint32_t cap=sizeof raw;
    NEED(!_NSGetExecutablePath(raw,&cap) && realpath(raw,path));
    const char *suffix="/Contents/MacOS/PlumRTS";
    size_t n=strlen(path), size=strlen(suffix);
    NEED(n>size && SAME(path+n-size,suffix));
    path[n-size]=0;
    NEED(snprintf(file,sizeof file,"%s/Contents/Resources/PlumRTS.pck",path)<PATH_MAX &&
         ptm_hash(file,digest) && write_text("raw/fixture-pack.sha256",digest));
    NEED(snprintf(file,sizeof file,"%s/Contents/Frameworks/libplum_clock.dylib",path)<PATH_MAX);
    void *library=dlopen(file,RTLD_NOW|RTLD_LOCAL);
    NEED(library);
    int (*clock_value)(void)=(int (*)(void))dlsym(library,"ptm_synthetic_clock");
    int result = clock_value && clock_value()==314 ? visual(point) : 70;
    if (dlclose(library))
        return 70;
    return result;
}

#ifdef PTM_METAL_UNIT
// Pure parser tests generate XML, PCK and frames in-process without launching
// anything. The shipped fixture always verifies its complete command line.
int ptm_emit_unit(const char *point) {
    NEED(environment());
    if (SAME(point, "C-tests"))
        return unit_xml();
    if (SAME(point,"C-export"))
        return pack();
    return visual(point);
}
#endif
int ptm_metal_fixture(int argc, char **argv) {
    const char *point = getenv("PTM_POINT");
    NEED(point && *point && getenv("PTM_METAL_FIXTURE") && SAME(getenv("PTM_METAL_FIXTURE"), "1") &&
         arguments(point,argc,argv) && environment());
    if (SAME(point, "C-tests"))
        return unit_xml();
    if (SAME(point, "cold") || SAME(point, "warm") || SAME(point, "repeat"))
        return import(point);
    if (SAME(point, "C-export"))
        return pack();
    return bundle_visual(point);
}
