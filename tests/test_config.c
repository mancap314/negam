#include "negam/config.h"
#include "negam/detect.h"
#include "negam/hash.h"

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
    const char *tmp_cfg = "test_negam_tmp.conf";
    FILE *fp = fopen(tmp_cfg, "wb");
    CHECK(fp != NULL);
    fputs("# Test config\n"
          "window_sec = 20\n"
          "alert_cooldown_sec = 2\n"
          "alert_cooldown_sec = five\n"
          "ransomware_ops_thresh = 10\n"
          "ransomware_del_thresh = 5\n"
          "exfil_mb_thresh = 2\n"
          "beacon_min_samples = 6\n"
          "beacon_max_cv = 0.20\n"
          "enable_containment = false\n"
          "allow_exe = /usr/bin/rsync\n"
          "allow_exe = C:\\Windows\\System32\\robocopy.exe\n"
          "allow_exe = bare_name_rejected\n",
          fp);
    fclose(fp);

    negam_detect_cfg_t cfg;
    negam_detect_default_cfg(&cfg);
    CHECK(negam_config_load_file(tmp_cfg, &cfg) == 0);
    remove(tmp_cfg);

    CHECK(cfg.window_ns == 20ULL * 1000000000ULL);
    CHECK(cfg.alert_cooldown_ns == 2ULL * 1000000000ULL);
    CHECK(cfg.ransomware_ops_thresh == 10u);
    CHECK(cfg.ransomware_del_thresh == 5u);
    CHECK(cfg.exfil_bytes_thresh == 2ULL * 1024ULL * 1024ULL);
    CHECK(cfg.beacon_min_samples == 6u);
    CHECK(cfg.allow_exe_count == 2u);

    /* Verify allowlisted binary ("rsync") is suppressed even on high exfil */
    negam_detect_t det;
    CHECK(negam_detect_init(&det, &cfg) == 0);

    negam_event_t e;
    negam_alert_t alert;
    uint64_t t = 1000000000000ULL;

    memset(&e, 0, sizeof(e));
    e.ts_ns = t;
    e.type = NEGAM_EVT_PROC_EXEC;
    e.pid = 4242;
    e.ppid = 1;
    negam_event_set_detail(&e, "/usr/bin/rsync", 14);
    CHECK(negam_detect_eval(&det, &e, &alert) == false);

    /* Send 5 MiB (> 2 MiB threshold) from allowlisted rsync -> must be suppressed */
    memset(&e, 0, sizeof(e));
    e.ts_ns = t + 1000;
    e.type = NEGAM_EVT_NET_SEND;
    e.pid = 4242;
    e.bytes = 5u * 1024u * 1024u;
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    CHECK(det.alerts_suppressed >= 1);

    /* Verify spoofed basename (/usr/local/bin/rsync) is NOT allowlisted */
    memset(&e, 0, sizeof(e));
    e.ts_ns = t + 2000;
    e.type = NEGAM_EVT_PROC_EXEC;
    e.pid = 4243;
    e.ppid = 1;
    negam_event_set_detail(&e, "/usr/local/bin/rsync", 20);
    CHECK(negam_detect_eval(&det, &e, &alert) == false);

    memset(&e, 0, sizeof(e));
    e.ts_ns = t + 3000;
    e.type = NEGAM_EVT_NET_SEND;
    e.pid = 4243;
    e.bytes = 5u * 1024u * 1024u;
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_EXFIL_SPIKE);

    /* Verify R001_WEBSHELL_SPAWN cannot be bypassed even if full path /bin/sh is allowlisted */
    negam_config_allow_exe(&det.cfg, "/bin/sh");
    memset(&e, 0, sizeof(e));
    e.ts_ns = t + 4000;
    e.type = NEGAM_EVT_PROC_EXEC;
    e.pid = 5000;
    e.ppid = 1;
    negam_event_set_detail(&e, "/usr/sbin/nginx", 15);
    CHECK(negam_detect_eval(&det, &e, &alert) == false);

    memset(&e, 0, sizeof(e));
    e.ts_ns = t + 5000;
    e.type = NEGAM_EVT_PROC_EXEC;
    e.pid = 5001;
    e.ppid = 5000;
    negam_event_set_detail(&e, "/bin/sh", 7);
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_WEBSHELL_SPAWN);

    /* Verify long path (>63 chars) & pre-computed collector path_hash match allowlist */
    const char *long_bin =
        "/opt/enterprise/backup/suite/v4/agents/linux/x86_64/bin/custom_backup_sync_agent";
    CHECK(negam_config_allow_exe(&det.cfg, long_bin) == 0);
    memset(&e, 0, sizeof(e));
    e.ts_ns = t + 6000;
    e.type = NEGAM_EVT_PROC_EXEC;
    e.pid = 5002;
    e.ppid = 1;
    e.flags = NEGAM_FLAG_NEW_PROC;
    e.path_hash = negam_hash_path(long_bin, strlen(long_bin), 1);
    /* Simulate 63-byte truncated detail field */
    negam_event_set_detail(&e, long_bin + (strlen(long_bin) - 63), 63);
    CHECK(negam_detect_eval(&det, &e, &alert) == false);

    memset(&e, 0, sizeof(e));
    e.ts_ns = t + 7000;
    e.type = NEGAM_EVT_NET_SEND;
    e.pid = 5002;
    e.bytes = 5u * 1024u * 1024u;
    CHECK(negam_detect_eval(&det, &e, &alert) == false); /* Suppressed via full path_hash */

    negam_detect_destroy(&det);
    printf("[test_config] PASS (config parsing + allowlist suppression verified)\n");
    return 0;
}
