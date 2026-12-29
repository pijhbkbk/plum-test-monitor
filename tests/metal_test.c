// White-box tests of the exact shipping parsers. Build this translation unit
// instead of linking a second copy of metal.c. No subprocesses or engines.
#include "../src/metal.c"

static int checks;
#define EXPECT(label, expr)                                                                            \
    do {                                                                                               \
        if (!(expr)) {                                                                                 \
            fprintf(stderr, "FAIL line %d %s\n", __LINE__, label);                                     \
            exit(1);                                                                                   \
        }                                                                                              \
        ++checks;                                                                                      \
        printf("metal %s\n", label);                                                                   \
    } while (0)
static void strict_identity(void) {
    for (int n = 1; n < 4; n++) {
        const char *stage = initial[n];
        i64 t = 1000000000LL, d = t + 50000000;
#define SHORT(visible, owned, gen, reply, request, answer, result, err, deadline, at, raw)             \
    ptm_metal_short(stage, visible, owned, gen, reply, request, answer, result, err, t, deadline, at,  \
                    raw)
        EXPECT("import T-1 ns accepted", SHORT(0, 1, 5, 5, n, n, 0, ESRCH, d + 1, d - 1, 0));
        EXPECT("import T refused", !SHORT(0, 1, 5, 5, n, n, 0, ESRCH, d + 1, d, 0));
        EXPECT("import T+1 refused", !SHORT(0, 1, 5, 5, n, n, 0, ESRCH, d + 10, d + 1, 0));
        EXPECT("earlier deadline", !SHORT(0, 1, 5, 5, n, n, 0, ESRCH, d - 1, d - 1, 0));
        EXPECT("wrong generation", !SHORT(0, 1, 5, 4, n, n, 0, ESRCH, d, d - 1, 0));
        EXPECT("late previous request", !SHORT(0, 1, 5, 5, n, n - 1, 0, ESRCH, d, d - 1, 0));
        EXPECT("not adopted", !SHORT(0, 0, 5, 5, n, n, 0, ESRCH, d, d - 1, 0));
        EXPECT("visible target", !SHORT(1, 1, 5, 5, n, n, 0, ESRCH, d, d - 1, 0));
        EXPECT("path returned", !SHORT(0, 1, 5, 5, n, n, 1, ESRCH, d, d - 1, 0));
        EXPECT("other path error", !SHORT(0, 1, 5, 5, n, n, 0, EIO, d, d - 1, 0));
        EXPECT("wait status nonzero", !SHORT(0, 1, 5, 5, n, n, 0, ESRCH, d, d - 1, 256));
        stage = "C-export";
        EXPECT("non-import stage", !SHORT(0, 1, 5, 5, n, n, 0, ESRCH, d, d - 1, 0));
#undef SHORT
    }
}
static void test_plan(const char *plans) {
    char file[PATH_MAX], why[4096];
    EXPECT("fixture plan path", join(file, plans, "metal-fixture.json"));
    char *plan = ptm_read(file, 65536, NULL);
    EXPECT("fixture binding", plan && !ptm_metal_plan(plan, 1, why, sizeof why));
    EXPECT("fixture not live", ptm_metal_plan(plan, 0, why, sizeof why));
    char *seed = strstr(plan, "20261226");
    EXPECT("seed", seed);
    *seed = '3';
    EXPECT("workload drift", ptm_metal_plan(plan, 1, why, sizeof why));
    *seed = '2';
    char *slot = strstr(plan, "7200");
    EXPECT("budget", slot);
    *slot = '1';
    EXPECT("short window rejected", ptm_metal_plan(plan, 1, why, sizeof why));
    *slot = '7';
    char *arg = strstr(plan, "--disable-vsync");
    EXPECT("free flag", arg);
    *arg = 'x';
    EXPECT("altered free mode", ptm_metal_plan(plan, 1, why, sizeof why));
    free(plan);
    EXPECT("template path", join(file, plans, "metal.json"));
    plan = ptm_read(file, 65536, NULL);
    EXPECT("unbound template rejected",
           plan && ptm_metal_plan(plan, 0, why, sizeof why) && strstr(why, "Editor") &&
               strstr(why, "A Release") && strstr(why, "C Release") && strstr(why, "时钟") &&
               strstr(why, "输出") && strstr(why, "窗口") && strstr(why, "独占"));
    EXPECT("live template not fixture", ptm_metal_plan(plan, 1, why, sizeof why));
    free(plan);
}
static int exercise(const char *root, const char *dir, const char *point, const char *fault_name) {
    char cwd[PATH_MAX], path[PATH_MAX];
    EXPECT("new sandbox", join(cwd, root, dir) && !mkdir(cwd, 0700) && !chdir(cwd));
    const char *names[] = {"HOME",           "XDG_CACHE_HOME",  "XDG_DATA_HOME",  "TMPDIR",
                           "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME"};
    for (size_t i = 0; i < COUNT(dirs); ++i) {
        if (mkdir(dirs[i], 0700) || !join(path, cwd, dirs[i]) || setenv(names[i], path, 1))
            exit(2);
    }
    if (setenv("CFFIXED_USER_HOME", getenv("HOME"), 1) || setenv("PTM_POINT", point, 1) ||
        setenv("PTM_METAL_FIXTURE", "1", 1) || setenv("PTM_METAL_FAULT", fault_name, 1))
        exit(2);
    if (mkdir("raw", 0700) || mkdir("project", 0700) || mkdir("project/.godot", 0700))
        exit(2);
    for (size_t i = 0; i < COUNT(resources); i++) {
        char text[180];
        snprintf(text, sizeof text, "PTM isolated resource %s\n", resources[i][0]);
        if (!store_file("project", resources[i][0], text))
            exit(2);
    }
    if (!store_file("project/.godot", "extension_list.cfg", "res://plum_clock.gdextension\n"))
        exit(2);
    extern int ptm_emit_unit(const char *);
    return ptm_emit_unit(point);
}
static void files(const char *root) {
    EXPECT("positive XML", exercise(root, "xml", "C-tests", "") == 0 &&
                               xml_results("tests.xml", 1, "PTM-Fixture") == 0);
    EXPECT("fixture XML refused by live", xml_results("tests.xml", 0, "PTM-Fixture") == 2);
    EXPECT("mismatched image", xml_results("tests.xml", 1, "different") == 2);
    EXPECT("name miss despite same aggregate", exercise(root, "miss", "C-tests", "bad-xml") == 0 &&
                                                   xml_results("tests.xml", 1, "PTM-Fixture") == 2);
    EXPECT("complete negative not missing", exercise(root, "fail", "C-tests", "negative") == 1 &&
                                                xml_results("tests.xml", 1, "PTM-Fixture") == 1);
    EXPECT("truncated XML",
           !truncate("tests.xml", 37) && xml_results("tests.xml", 1, "PTM-Fixture") == 2);
    EXPECT("pack fixture", !exercise(root, "pack", "C-export", ""));
    size_t len = 0;
    char *data = ptm_read("PlumRTS.pck", 4096, &len);
    char project[PATH_MAX];
    EXPECT("project", getcwd(project, sizeof project) &&
                          strlcat(project, "/project", sizeof project) < sizeof project);
    EXPECT("v4 pack integrity", data && pack_ok((unsigned char *)data, len, project));
    EXPECT("fixture project not registered scene", !resource_check(project, 0));
    EXPECT("short PCK", !pack_ok((unsigned char *)data, 48, project));
    data[109] ^= 1;
    EXPECT("payload changed", !pack_ok((unsigned char *)data, len, project));
    data[109] ^= 1;
    memset(data + 32, 255, 8);
    EXPECT("PCK invalid offset", !pack_ok((unsigned char *)data, len, project));
    free(data);
    EXPECT("smoke fixture", !exercise(root, "smoke", "smoke-pace-A", ""));
    char dir[PATH_MAX], why[256] = {0};
    EXPECT("raw directory", realpath("raw", dir));
    context c = {.n = 5,
                 .fixture = 1,
                 .birth = 1,
                 .end = INT64_MAX,
                 .why = why,
                 .cap = sizeof why,
                 .pid = getpid()};
    EXPECT("memory database", !sqlite3_open(":memory:", &c.sql));
    char *run = ptm_read("raw/run.json", 65536, NULL), config_text[2048];
    EXPECT("empty point cannot select image", image_index(5, "") == -1);
    EXPECT("unknown stage cannot select image", image_index(34, "free-6-C") == -1);
    EXPECT("empty context rejected before reading properties", !config(&c, "{}"));
    strlcpy(c.point, "smoke-pace-C", sizeof c.point);
    EXPECT("wrong side cannot select image", image_index(c.n, c.point) == -1);
    EXPECT("no role on null point", !ptm_metal_spec(c.sql, NULL, 0));
    EXPECT("invalid role never indexes source table", !ptm_metal_spec(c.sql, "invalid", 0));
    EXPECT("no unspecified domain", !ptm_metal_spec(c.sql, "smoke-pace-A", -1));
    strlcpy(c.point, "smoke-pace-A", sizeof c.point);
    EXPECT("scene properties",
           run && field(c.sql, run, "$.start_config", config_text, sizeof config_text) &&
               config(&c, config_text));
    const char *suffix = strstr(config_text, "[640,400]");
    EXPECT("integer fixture points", suffix);
    char serialized[4096];
    const char *points[] = {"[640.0,400.0]", "[640.1,400.0]", "[640,399]", "[640,400,0]",
                            "[640.00000000000001,400.0]", "[\"640\",400]"};
    for (size_t i = 0; i < COUNT(points); ++i) {
        snprintf(serialized, sizeof serialized, "%.*s%s%s", (int)(suffix-config_text),
                 config_text, points[i], suffix+9);
        EXPECT("Godot float syntax only at exact dimensions", config(&c,serialized) == (i == 0));
    }
    EXPECT("smoke images", !shots(&c, dir, run));
    char *focused = strstr(config_text, "\"focused\":true");
    EXPECT("focus property", focused);
    memcpy(focused + 10, "null", 4);
    EXPECT("no fake focus", !config(&c, config_text));
    EXPECT("corrupt screenshot", !truncate("raw/smoke-060.png", 8) && shots(&c, dir, run) == 2);
    free(run);
    sqlite3_close(c.sql);
}
static void negative_frames(const char *root) {
    char path[PATH_MAX], why[160];
    EXPECT("negative frame path", join(path, root, "prefix.csv"));
    context c = {.n = 10, .fixture = 1, .raw = 256, .why = why, .cap = sizeof why};
    EXPECT("prefix memory database", sqlite3_open(":memory:", &c.sql) == SQLITE_OK);
    const char *causes[] = {"work_mismatch", "frame_gap", "service_surface_words"};
    for (int i = 0; i < 3; ++i) {
        FILE *f = fopen(path, "w");
        EXPECT("prefix temporary material", f);
        fprintf(f, "%s\n", PTM_EVENT_HEADER);
        for (int j = 0; j < 3; j++)
            fprintf(f, "%d,%d,%d,1,%d,4096,4,8192,%" PRId64 ",12,8,20500,%d,%d\n", j,
                    200000 + j * 16300, j, 4096 - (j == 2 && i == 0), ptm_score_logic(j), j + 7,
                    j + 8 + (j == 2 && i == 1));
        EXPECT("prefix saved", !fclose(f));
        c.n = i == 2 ? 9 : 10;
        char *body = NULL;
        size_t len = 0;
        FILE *json = open_memstream(&body, &len);
        EXPECT("prefix run", json);
        fprintf(json,
                "{\"schema\":\"PlumRTS-1\",\"kind\":\"%s\",\"mode\":\"pace\",\"boundary_frame\":-1,"
                "\"events_"
                "saved\":true,\"seed\":20261226,\"period\":240,\"first_frame\":0,\"cycle_logic\":[",
                kind(c.n));
        for (int j = 0; j < 240; j++)
            fprintf(json, "%s%" PRId64, j ? "," : "", ptm_score_logic(j));
        fputs("],\"shots\":{},\"service\":{", json);
        if (i == 2)
            fputs("\"commands\":[{\"requested\":3,\"published\":3,\"words\":[3,9,0,0,0,6,3,0,0,0,9,3,0,"
                  "0,0]}],\"formats\":{},\"enqueued\":0,\"callbacks\":0,\"released\":0",
                  json);
        fputs("}}", json);
        EXPECT("prefix metadata", !fclose(json));
        EXPECT(causes[i], negative_result(&c, body, path, causes[i], 3) == 1);
        EXPECT("reason contradicts prefix",
               negative_result(&c, body, path, causes[(i + 1) % 3], 3) == 2);
        EXPECT("prefix row count", negative_result(&c, body, path, causes[i], 4) == 2);
        free(body);
    }
    sqlite3_close(c.sql);
}

#include "smoke_prefix_test.h"
int main(int argc, char **argv) {
    if (argc != 3)
        return 2;
    umask(077);
    setvbuf(stdout, NULL, _IOLBF, 0);
    char root[PATH_MAX];
    EXPECT("fresh private test root", !mkdir(argv[2], 0700) && realpath(argv[2], root));
    test_plan(argv[1]);
    strict_identity();
    negative_frames(root);
    smoke_diagnostics(root);
    files(root);
    printf("metal unit checks=%d active_engine_processes_started=0 live_results=NOT_RUN\n", checks);
    return 0;
}
