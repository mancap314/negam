#include "negam/hash.h"
#include "negam/hash_inline.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                    #cond);                                                    \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

int main(void) {
    /* Deterministic FNV-1a */
    const char *s = "/usr/bin/nginx";
    uint64_t h1 = negam_hash64(s, strlen(s));
    uint64_t h2 = negam_hash64(s, strlen(s));
    CHECK(h1 == h2);
    CHECK(h1 != 0);

    /* Path normalization: slashes & Windows case insensitivity */
    const char *win_a = "C:\\Windows\\\\System32\\CMD.EXE";
    const char *win_b = "c:/windows/system32/cmd.exe";
    uint64_t ha = negam_hash_path(win_a, strlen(win_a), 1);
    uint64_t hb = negam_hash_path(win_b, strlen(win_b), 1);
    CHECK(ha == hb);

    /* Case-sensitive Linux path should differ */
    uint64_t hc = negam_hash_path(win_a, strlen(win_a), 0);
    uint64_t hd = negam_hash_path(win_b, strlen(win_b), 0);
    CHECK(hc != hd);

    /* 32-bit hash sanity */
    CHECK(negam_hash32("S-1-5-18", 8) != negam_hash32("S-1-5-21", 8));

    /* Parity check: shared BPF inline hash must match userspace negam_hash_path(..., 1) */
    static const char *const parity_paths[] = {
        "/usr/bin/nginx",
        "/USR/BIN//NGINX",
        "C:\\Windows\\System32\\robocopy.exe",
        "c:/windows///system32/ROBOCOPY.EXE",
        "/tmp/.cache/deep/sub/dir/implant",
        "\\\\server\\\\share\\\\file.dll",
        "/opt/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z/bin/agent_binary_name"
    };
    for (size_t i = 0; i < sizeof(parity_paths) / sizeof(parity_paths[0]); ++i) {
        size_t len = strlen(parity_paths[i]);
        CHECK(negam_hash_path(parity_paths[i], len, 1) ==
              negam_hash_path_256(parity_paths[i], (uint32_t)len));
    }

    /* Exact 255-byte boundary parity */
    char p255[256];
    memset(p255, 'A', 255);
    p255[0] = '/';
    p255[100] = '\\';
    p255[101] = '\\';
    p255[255] = '\0';
    CHECK(negam_hash_path(p255, 255, 1) == negam_hash_path_256(p255, 255));

    printf("[test_hash] PASS (including BPF/userspace hash parity)\n");
    return 0;
}
