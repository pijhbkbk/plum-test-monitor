// Static checks only. Never executes, signs or modifies either input.
#include "assembly.h"

// This separate test executable is intentionally incapable of looking up
// a live input. All its successful checks must use the build's fixture pins.
const char *ptm_metal_pin(int role) {
    (void)role;
    return "";
}
const char *ptm_clock_pin(void) { return ""; }

int main(int argc, char **argv) {
    if (argc != 5 || strlcpy(bin, argv[1], sizeof bin) >= sizeof bin)
        return 2;
    ptm_export_proof origin = {0};
    if (strlcpy(origin.file, argv[2], sizeof origin.file) >= sizeof origin.file ||
        !ptm_hash(origin.file, origin.pack))
        return 2;
    for (int role = 1; role <= 2; ++role) {
        ptm_runtime r = {.role = role == 1 ? 'A' : 'C'};
        if (!ptm_fixture_source(role, r.source, r.source_sha) || !ptm_app_paths(&r, argv[3]))
            return 2;
        if (!ptm_check_runtime(1, &r, &origin)) {
            printf("refused %c\n", r.role);
            return 1;
        }
        if (SAME(argv[4], "changed") == SAME(r.source_sha, r.launch_sha))
            return 2;
        printf("%c %s %s\n", r.role, r.launch_sha, r.code_sha);
    }
    return 0;
}
