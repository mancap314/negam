#include "negam/detect.h"
#include "negam/sketch.h"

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
    /* 1. Count-Min Sketch accuracy & decay */
    negam_cms_t cms;
    negam_cms_init(&cms, 10ULL * 1000000000ULL);
    negam_cms_maybe_decay(&cms, 1000000000ULL);

    for (uint32_t i = 0; i < 50; ++i) {
        negam_cms_add(&cms, 0xCAFEBABEULL, 1u);
    }
    uint32_t est = negam_cms_query(&cms, 0xCAFEBABEULL);
    CHECK(est >= 50u && est <= 55u);

    /* Decay after 10s halves counters */
    negam_cms_maybe_decay(&cms, 12ULL * 1000000000ULL);
    uint32_t decayed = negam_cms_query(&cms, 0xCAFEBABEULL);
    CHECK(decayed == (est >> 1));

    /* 2. End-to-end R008_C2_BEACON (periodic low-jitter) vs irregular traffic */
    negam_detect_t det;
    CHECK(negam_detect_init(&det, NULL) == 0);

    negam_alert_t alert;
    uint64_t t = 1000000000000ULL;

    /* Irregular human browsing -> must NOT alert */
    static const uint64_t irregular_gaps_s[] = {1, 14, 2, 45, 3, 22, 6, 30, 4, 19, 2};
    uint64_t ts_irr = t;
    for (size_t i = 0; i < sizeof(irregular_gaps_s) / sizeof(irregular_gaps_s[0]); ++i) {
        ts_irr += irregular_gaps_s[i] * 1000000000ULL;
        negam_event_t e;
        memset(&e, 0, sizeof(e));
        e.ts_ns = ts_irr;
        e.type = NEGAM_EVT_NET_CONNECT;
        e.pid = 800;
        e.dst_ip[0] = 93; e.dst_ip[1] = 184; e.dst_ip[2] = 216; e.dst_ip[3] = 34;
        e.dst_port = 443;
        CHECK(negam_detect_eval(&det, &e, &alert) == false);
    }

    /* Periodic C2 beacon (~5.0s +/- 40ms jitter) -> must trigger R008_C2_BEACON */
    static const int64_t jitter_ms[] = {0, 35, -25, 40, -15, 20, -30, 10, -20, 15};
    uint64_t ts_c2 = t;
    bool got_beacon = false;
    for (size_t i = 0; i < sizeof(jitter_ms) / sizeof(jitter_ms[0]); ++i) {
        ts_c2 += (uint64_t)(5000LL + jitter_ms[i]) * 1000000ULL;
        negam_event_t e;
        memset(&e, 0, sizeof(e));
        e.ts_ns = ts_c2;
        e.type = NEGAM_EVT_NET_CONNECT;
        e.pid = 801;
        e.dst_ip[0] = 185; e.dst_ip[1] = 220; e.dst_ip[2] = 101; e.dst_ip[3] = 77;
        e.dst_port = 443;
        if (negam_detect_eval(&det, &e, &alert) && alert.rule_id == NEGAM_RULE_C2_BEACON) {
            got_beacon = true;
            CHECK(alert.severity == NEGAM_SEV_HIGH);
            break;
        }
    }
    CHECK(got_beacon == true);

    /* 3. R009_HOST_BURST: 20 distinct PIDs each doing 7 renames (< per-PID 15) = 140 total */
    bool got_host_burst = false;
    uint64_t ts_burst = t + 200ULL * 1000000000ULL;
    for (uint32_t p = 0; p < 20 && !got_host_burst; ++p) {
        for (uint32_t k = 0; k < 7; ++k) {
            negam_event_t e;
            memset(&e, 0, sizeof(e));
            e.ts_ns = ts_burst + (uint64_t)(p * 7 + k) * 1000000ULL;
            e.type = NEGAM_EVT_FILE_RENAME;
            e.pid = 900 + p;
            negam_event_set_detail(&e, "/srv/share/file.pdf.enc", 23);
            if (negam_detect_eval(&det, &e, &alert) && alert.rule_id == NEGAM_RULE_HOST_BURST) {
                got_host_burst = true;
                CHECK(alert.severity == NEGAM_SEV_CRITICAL);
                break;
            }
        }
    }
    CHECK(got_host_burst == true);

    negam_detect_destroy(&det);
    printf("[test_sketch] PASS (CMS decay + C2 beacon + irregular 0-FP + host burst verified)\n");
    return 0;
}
