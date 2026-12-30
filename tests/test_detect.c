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

static negam_event_t make_evt(uint64_t ts_ns, uint16_t type, uint32_t pid, uint32_t ppid,
                              const char *detail) {
    negam_event_t e;
    memset(&e, 0, sizeof(e));
    e.ts_ns = ts_ns;
    e.type = type;
    e.pid = pid;
    e.ppid = ppid;
    if (detail) {
        size_t len = strlen(detail);
        e.path_hash = negam_hash_path(detail, len, 0);
        negam_event_set_detail(&e, detail, len);
    }
    return e;
}

int main(void) {
    negam_detect_t det;
    CHECK(negam_detect_init(&det, NULL) == 0);

    negam_alert_t alert;
    uint64_t t = 1000000000000ULL;

    /* 0. Benign traffic -> zero false positives */
    negam_event_t e = make_evt(t, NEGAM_EVT_PROC_EXEC, 100, 1, "/usr/bin/systemd");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    e = make_evt(t + 1000, NEGAM_EVT_FILE_WRITE, 100, 1, "/var/log/syslog");
    e.bytes = 512;
    CHECK(negam_detect_eval(&det, &e, &alert) == false);

    /* 1. R001_WEBSHELL_SPAWN: nginx -> /bin/sh (AI-agent RCE / webshell) */
    e = make_evt(t + 2000, NEGAM_EVT_PROC_EXEC, 200, 1, "/usr/sbin/nginx");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);

    e = make_evt(t + 3000, NEGAM_EVT_PROC_EXEC, 201, 200, "/bin/sh");
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_WEBSHELL_SPAWN);
    CHECK(alert.severity == NEGAM_SEV_CRITICAL);
    CHECK(strcmp(alert.exe_name, "sh") == 0);
    CHECK(strcmp(alert.parent_name, "nginx") == 0);
    CHECK(alert.contain_recommended == true);

    /* 2. R002_TMP_EXEC_NET: binary in /tmp opening outbound socket */
    e = make_evt(t + 4000, NEGAM_EVT_PROC_EXEC, 300, 1, "/tmp/.stage/implant");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    e = make_evt(t + 5000, NEGAM_EVT_NET_CONNECT, 300, 1, "outbound");
    e.dst_ip[0] = 185; e.dst_ip[1] = 220; e.dst_ip[2] = 101; e.dst_ip[3] = 9;
    e.dst_port = 4444;
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_TMP_EXEC_NET);
    CHECK(alert.severity == NEGAM_SEV_HIGH);

    /* Cooldown deduplication: immediate repeat from same PID+rule is suppressed */
    e = make_evt(t + 6000, NEGAM_EVT_NET_CONNECT, 300, 1, "outbound");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    CHECK(det.alerts_suppressed >= 1);

    /* 3. R003_PERSISTENCE_WRITE: writing cron or Windows Run key */
    e = make_evt(t + 7000, NEGAM_EVT_FILE_WRITE, 400, 1, "/etc/cron.d/evil");
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_PERSISTENCE_WRITE);

    /* 4. R004_CRED_OR_BACKUP_WIPE: vssadmin.exe or /etc/shadow */
    e = make_evt(t + 8000, NEGAM_EVT_PROC_EXEC, 410, 1, "C:\\Windows\\System32\\vssadmin.exe");
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_CRED_OR_BACKUP_WIPE);
    CHECK(alert.severity == NEGAM_SEV_CRITICAL);

    /* 5. R005_RANSOMWARE_BURST: rapid renames across distinct files */
    bool got_ransom = false;
    for (uint32_t i = 0; i < 20; ++i) {
        char fname[64];
        snprintf(fname, sizeof(fname), "/data/doc_%u.akira", i);
        e = make_evt(t + 10000 + i * 1000ULL, NEGAM_EVT_FILE_RENAME, 500, 1, fname);
        if (negam_detect_eval(&det, &e, &alert) && alert.rule_id == NEGAM_RULE_RANSOMWARE_BURST) {
            got_ransom = true;
            CHECK(alert.severity == NEGAM_SEV_CRITICAL);
            break;
        }
    }
    CHECK(got_ransom == true);

    /* 5b. Regression: copying a single large file (200 writes, 1 path) must NOT trip R005 */
    for (uint32_t i = 0; i < 200; ++i) {
        e = make_evt(t + 30000 + i * 100ULL, NEGAM_EVT_FILE_WRITE, 505, 1, "/home/user/movie.mp4");
        e.bytes = 65536;
        CHECK(negam_detect_eval(&det, &e, &alert) == false);
    }

    /* 6. R006_EXFIL_SPIKE: >10 MiB outbound in 10s */
    e = make_evt(t + 50000, NEGAM_EVT_PROC_EXEC, 600, 1, "/usr/bin/rclone");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    bool got_exfil = false;
    for (uint32_t i = 0; i < 12; ++i) {
        e = make_evt(t + 60000 + i * 1000ULL, NEGAM_EVT_NET_SEND, 600, 1, "exfil");
        e.bytes = 1024u * 1024u; /* 1 MiB per event */
        if (negam_detect_eval(&det, &e, &alert) && alert.rule_id == NEGAM_RULE_EXFIL_SPIKE) {
            got_exfil = true;
            CHECK(alert.severity == NEGAM_SEV_HIGH);
            break;
        }
    }
    CHECK(got_exfil == true);

    /* 7. R007_NET_SCAN_FANOUT: single-IP multi-port scan (verifies port bits aren't masked out) */
    bool got_scan = false;
    for (uint32_t i = 0; i < 40; ++i) {
        e = make_evt(t + 90000 + i * 1000ULL, NEGAM_EVT_NET_CONNECT, 700, 1, "scan");
        e.dst_ip[0] = 10; e.dst_ip[1] = 0; e.dst_ip[2] = 0; e.dst_ip[3] = 5;
        e.dst_port = (uint16_t)(1000 + i);
        if (negam_detect_eval(&det, &e, &alert) && alert.rule_id == NEGAM_RULE_NET_SCAN_FANOUT) {
            got_scan = true;
            CHECK(alert.severity == NEGAM_SEV_MEDIUM);
            break;
        }
    }
    CHECK(got_scan == true);

    /* 8. Regression: PID reuse must NOT inherit old nginx taint */
    e = make_evt(t + 150000, NEGAM_EVT_PROC_EXIT, 200, 1, "/usr/sbin/nginx");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    e = make_evt(t + 160000, NEGAM_EVT_PROC_EXEC, 200, 1, "C:\\Windows\\System32\\cmd.exe");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);

    /* 9. Regression: startup-seeded server process triggers R001 on child shell */
    negam_detect_seed_proc(&det, 9001, 1, "/usr/sbin/nginx", t + 170000);
    e = make_evt(t + 180000, NEGAM_EVT_PROC_EXEC, 9002, 9001, "/bin/sh");
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_WEBSHELL_SPAWN);

    /* 10. Regression: Linux in-place execve() in a LIVE PID must NOT shed /tmp taint */
    e = make_evt(t + 200000, NEGAM_EVT_PROC_EXEC, 301, 1, "/tmp/implant");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    e = make_evt(t + 201000, NEGAM_EVT_PROC_EXEC, 301, 1, "/usr/bin/curl");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    e = make_evt(t + 202000, NEGAM_EVT_NET_CONNECT, 301, 1, "outbound");
    e.dst_ip[0] = 185; e.dst_ip[1] = 220; e.dst_ip[2] = 101; e.dst_ip[3] = 9;
    e.dst_port = 443;
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_TMP_EXEC_NET);

    /* 11. Regression: Windows PID reuse with LOST exit event (NEGAM_FLAG_NEW_PROC set) */
    e = make_evt(t + 300000, NEGAM_EVT_PROC_EXEC, 500, 4, "C:\\Windows\\System32\\inetsrv\\w3wp.exe");
    e.flags = NEGAM_FLAG_NEW_PROC;
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    /* Exit event intentionally omitted! */
    e = make_evt(t + 310000, NEGAM_EVT_PROC_EXEC, 500, 900, "C:\\Windows\\System32\\cmd.exe");
    e.flags = NEGAM_FLAG_NEW_PROC;
    CHECK(negam_detect_eval(&det, &e, &alert) == false);

    /* 12. Regression: genuine dedup hash collision ((1003, R003) and (1039, R007) both hash to slot 30) */
    int hits_1003 = 0, hits_1039 = 0;
    for (uint32_t i = 0; i < 20; ++i) {
        e = make_evt(t + 400000 + i * 100ULL, NEGAM_EVT_NET_CONNECT, 1039, 1, "scan");
        e.dst_ip[0] = 10; e.dst_ip[1] = 1; e.dst_ip[2] = 0; e.dst_ip[3] = (uint8_t)(i + 1);
        e.dst_port = (uint16_t)(80 + i);
        if (negam_detect_eval(&det, &e, &alert) && alert.rule_id == NEGAM_RULE_NET_SCAN_FANOUT) {
            hits_1039++;
        }
    }
    for (uint32_t i = 0; i < 10; ++i) {
        e = make_evt(t + 500000 + i * 1000ULL, NEGAM_EVT_FILE_WRITE, 1003, 1, "/etc/cron.d/job");
        if (negam_detect_eval(&det, &e, &alert) && alert.rule_id == NEGAM_RULE_PERSISTENCE_WRITE) {
            hits_1003++;
        }
        e = make_evt(t + 500500 + i * 1000ULL, NEGAM_EVT_NET_CONNECT, 1039, 1, "scan");
        e.dst_ip[0] = 10; e.dst_ip[1] = 1; e.dst_ip[2] = 1; e.dst_ip[3] = (uint8_t)(i + 1);
        e.dst_port = (uint16_t)(400 + i);
        if (negam_detect_eval(&det, &e, &alert) && alert.rule_id == NEGAM_RULE_NET_SCAN_FANOUT) {
            hits_1039++;
        }
    }
    CHECK(hits_1003 == 1);
    CHECK(hits_1039 == 1);

    /* 13. Regression: Linux daemonizing/reparenting (ppid 50 -> 1) must NOT shed /tmp taint */
    e = make_evt(t + 600000, NEGAM_EVT_PROC_EXEC, 302, 50, "/tmp/implant");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    /* Parent exits, pid 302 reparented to init (ppid 1), then execs /usr/bin/curl */
    e = make_evt(t + 601000, NEGAM_EVT_PROC_EXEC, 302, 1, "/usr/bin/curl");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    e = make_evt(t + 602000, NEGAM_EVT_NET_CONNECT, 302, 1, "outbound");
    e.dst_ip[0] = 185; e.dst_ip[1] = 220; e.dst_ip[2] = 101; e.dst_ip[3] = 12;
    e.dst_port = 443;
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_TMP_EXEC_NET);

    /* 14. Regression: Linux fork-then-exec after parent exits preserves parent name even when PID 1 is systemd */
    negam_detect_seed_proc(&det, 1, 0, "/sbin/systemd", t + 699000);
    e = make_evt(t + 700000, NEGAM_EVT_PROC_EXEC, 600, 1, "/usr/sbin/nginx");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    e = make_evt(t + 701000, NEGAM_EVT_PROC_FORK, 601, 600, NULL);
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    /* Parent nginx exits before child calls execve("/bin/sh") under reparented ppid=1 (systemd) */
    e = make_evt(t + 702000, NEGAM_EVT_PROC_EXIT, 600, 1, "/usr/sbin/nginx");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    e = make_evt(t + 703000, NEGAM_EVT_PROC_EXEC, 601, 1, "/bin/sh");
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_WEBSHELL_SPAWN);
    CHECK(strcmp(alert.parent_name, "nginx") == 0);

    /* 15. Regression: deep /tmp path (>100 chars, tail-truncated detail) still triggers R002 */
    const char *deep_tmp =
        "/tmp/.cache/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/implant";
    size_t dlen15 = strlen(deep_tmp);
    e = make_evt(t + 800000, NEGAM_EVT_PROC_EXEC, 701, 1, deep_tmp + (dlen15 - 63));
    e.flags = NEGAM_FLAG_NEW_PROC | negam_classify_path_flags(deep_tmp, dlen15);
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    e = make_evt(t + 801000, NEGAM_EVT_NET_CONNECT, 701, 1, "outbound");
    e.dst_ip[0] = 185; e.dst_ip[1] = 220; e.dst_ip[2] = 101; e.dst_ip[3] = 55;
    e.dst_port = 443;
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_TMP_EXEC_NET);

    /* 16. Regression: deep C:\Users\Public path (>100 chars) still triggers R002 */
    const char *deep_win =
        "C:\\Users\\Public\\Libraries\\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\svc.exe";
    size_t dlen16 = strlen(deep_win);
    e = make_evt(t + 810000, NEGAM_EVT_PROC_EXEC, 702, 1, deep_win + (dlen16 - 63));
    e.flags = NEGAM_FLAG_NEW_PROC | negam_classify_path_flags(deep_win, dlen16);
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    e = make_evt(t + 811000, NEGAM_EVT_NET_CONNECT, 702, 1, "outbound");
    e.dst_ip[0] = 185; e.dst_ip[1] = 220; e.dst_ip[2] = 101; e.dst_ip[3] = 56;
    e.dst_port = 443;
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_TMP_EXEC_NET);

    /* 17. Regression: deep Startup persistence path (>100 chars) still triggers R003 */
    const char *deep_start =
        "C:\\Users\\Admin\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\evil.lnk";
    size_t dlen17 = strlen(deep_start);
    e = make_evt(t + 820000, NEGAM_EVT_FILE_WRITE, 703, 1, deep_start + (dlen17 - 63));
    e.flags = negam_classify_path_flags(deep_start, dlen17);
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_PERSISTENCE_WRITE);

    /* 18. Regression: versioned Linux binaries (python3.12, php-fpm8.2) still match R001 */
    e = make_evt(t + 830000, NEGAM_EVT_PROC_EXEC, 710, 1, "/usr/sbin/nginx");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    e = make_evt(t + 831000, NEGAM_EVT_PROC_EXEC, 711, 710, "/usr/bin/python3.12");
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_WEBSHELL_SPAWN);

    e = make_evt(t + 832000, NEGAM_EVT_PROC_EXEC, 712, 1, "/usr/sbin/php-fpm8.2");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    e = make_evt(t + 833000, NEGAM_EVT_PROC_EXEC, 713, 712, "/usr/bin/dash");
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_WEBSHELL_SPAWN);

    /* 19. Regression: loopback traffic (127.0.0.1 and ::1) must NOT trip R006 or R007 */
    for (uint32_t i = 0; i < 20; ++i) {
        e = make_evt(t + 840000 + i * 100ULL, NEGAM_EVT_NET_SEND, 720, 1, "local");
        e.dst_ip[0] = 127; e.dst_ip[1] = 0; e.dst_ip[2] = 0; e.dst_ip[3] = 1;
        e.dst_port = (uint16_t)(8000 + i);
        e.bytes = 2u * 1024u * 1024u; /* 40 MiB total to localhost */
        CHECK(negam_detect_eval(&det, &e, &alert) == false);
    }
    for (uint32_t i = 0; i < 25; ++i) {
        e = make_evt(t + 850000 + i * 100ULL, NEGAM_EVT_NET_CONNECT, 721, 1, "local6");
        e.flags = NEGAM_FLAG_IPV6;
        e.dst_ip[15] = 1; /* ::1 */
        e.dst_port = (uint16_t)(9000 + i);
        CHECK(negam_detect_eval(&det, &e, &alert) == false);
    }

    /* 20. Regression: Windows Tomcat/Node/Python with .exe extension match R001 */
    e = make_evt(t + 860000, NEGAM_EVT_PROC_EXEC, 730, 1, "C:\\Program Files\\Java\\bin\\java.exe");
    e.flags = NEGAM_FLAG_NEW_PROC;
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    e = make_evt(t + 861000, NEGAM_EVT_PROC_EXEC, 731, 730, "C:\\Python312\\python.exe");
    e.flags = NEGAM_FLAG_NEW_PROC;
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_WEBSHELL_SPAWN);

    /* 21. Regression: a logger appending to 8 files in rotation (hundreds of write IOs) is
     *     not a ransomware burst; one write each to 45 distinct files is. */
    {
        char lp[64];
        bool fired = false;
        for (int i = 0; i < 400; ++i) {
            snprintf(lp, sizeof(lp), "C:\\ProgramData\\App\\logs\\svc%d.log", i % 8);
            e = make_evt(t + 900000 + (uint64_t)i * 1000, NEGAM_EVT_FILE_WRITE, 740, 1, lp);
            e.path_hash = negam_hash_path(lp, strlen(lp), 1);
            fired |= negam_detect_eval(&det, &e, &alert);
        }
        CHECK(fired == false);
        fired = false;
        for (int i = 0; i < 45 && !fired; ++i) {
            snprintf(lp, sizeof(lp), "C:\\Users\\bob\\Documents\\doc%d.docx", i);
            e = make_evt(t + 1400000 + (uint64_t)i * 1000, NEGAM_EVT_FILE_WRITE, 741, 1, lp);
            e.path_hash = negam_hash_path(lp, strlen(lp), 1);
            fired = negam_detect_eval(&det, &e, &alert);
        }
        CHECK(fired == true);
        CHECK(alert.rule_id == NEGAM_RULE_RANSOMWARE_BURST);
    }

    /* 22. Regression: a browser clearing its cache (hundreds of deletes) is not ransomware */
    {
        char cp[160];
        bool fired = false;
        for (int i = 0; i < 300; ++i) {
            snprintf(cp, sizeof(cp),
                     "C:\\Users\\bob\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\"
                     "Cache\\Cache_Data\\f_%06d", i);
            e = make_evt(t + 2000000 + (uint64_t)i * 1000, NEGAM_EVT_FILE_DELETE, 750, 1,
                         cp + strlen(cp) - 63);
            e.flags = negam_classify_path_flags(cp, strlen(cp));
            e.path_hash = negam_hash_path(cp, strlen(cp), 1);
            fired |= negam_detect_eval(&det, &e, &alert);
        }
        CHECK(fired == false);
    }

    /* 23. Regression: System (PID 4) writing an .exe is R011 only after inbound SMB from
     *     another host; a local copy without SMB is not. */
    {
        const char *drop = "C:\\Windows\\Temp\\psexesvc.exe";
        uint64_t t23 = t + 3000000;
        e = make_evt(t23, NEGAM_EVT_FILE_WRITE, 4, 0, drop);
        CHECK(negam_detect_eval(&det, &e, &alert) == false); /* no SMB yet */

        /* Loopback SMB does not arm it */
        e = make_evt(t23 + 1000, NEGAM_EVT_NET_ACCEPT, 4, 0, "etw:smb_accept");
        e.dst_ip[0] = 127; e.dst_ip[3] = 1; e.dst_port = 445;
        CHECK(negam_detect_eval(&det, &e, &alert) == false);
        e = make_evt(t23 + 2000, NEGAM_EVT_FILE_WRITE, 4, 0, "C:\\Windows\\Temp\\b.exe");
        CHECK(negam_detect_eval(&det, &e, &alert) == false);

        /* Inbound SMB from 10.0.0.5, then System writes an executable: R011 */
        e = make_evt(t23 + 3000, NEGAM_EVT_NET_ACCEPT, 4, 0, "etw:smb_accept");
        e.dst_ip[0] = 10; e.dst_ip[3] = 5; e.dst_port = 445;
        CHECK(negam_detect_eval(&det, &e, &alert) == false);
        e = make_evt(t23 + 4000, NEGAM_EVT_FILE_WRITE, 4, 0, "C:\\Windows\\Temp\\c.exe");
        CHECK(negam_detect_eval(&det, &e, &alert) == true);
        CHECK(alert.rule_id == NEGAM_RULE_LATERAL_SMB);

        /* More than 5 minutes after the last SMB connection: not R011 */
        e = make_evt(t23 + 3000 + NEGAM_SMB_INBOUND_WINDOW_NS + 1000000, NEGAM_EVT_FILE_WRITE, 4, 0,
                     "C:\\Windows\\Temp\\d.exe");
        CHECK(negam_detect_eval(&det, &e, &alert) == false);
    }

    /* 24. Regression: Linux Firefox cache2 and /run/udev churn must NOT trip R005/R009 */
    {
        char fp[160];
        bool fired = false;
        uint64_t t24 = t + 40000000000ULL;
        for (int i = 0; i < 150; ++i) {
            snprintf(fp, sizeof(fp),
                     "/home/user/.cache/mozilla/firefox/abc.default-esr/cache2/entries/%08X", i);
            e = make_evt(t24 + (uint64_t)i * 1000, NEGAM_EVT_FILE_DELETE, 760, 1,
                         fp + strlen(fp) - 63);
            e.flags = negam_classify_path_flags(fp, strlen(fp));
            e.path_hash = negam_hash_path(fp, strlen(fp), 1);
            fired |= negam_detect_eval(&det, &e, &alert);
        }
        for (int i = 0; i < 150; ++i) {
            snprintf(fp, sizeof(fp), "/run/udev/links/device_%d/.lock", i);
            e = make_evt(t24 + 200000 + (uint64_t)i * 1000, NEGAM_EVT_FILE_DELETE, 761, 1, fp);
            e.flags = negam_classify_path_flags(fp, strlen(fp));
            e.path_hash = negam_hash_path(fp, strlen(fp), 1);
            fired |= negam_detect_eval(&det, &e, &alert);
        }
        CHECK(fired == false);
    }

    /* 25. Regression: reparenting to a subreaper (systemd --user, not PID 1) between fork
     *     and exec keeps the original parent name */
    negam_detect_seed_proc(&det, 986, 1, "/usr/lib/systemd/systemd", t + 3999000);
    e = make_evt(t + 4000000, NEGAM_EVT_PROC_EXEC, 760, 986, "/usr/local/sbin/nginx");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    e = make_evt(t + 4001000, NEGAM_EVT_PROC_FORK, 761, 760, NULL);
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    e = make_evt(t + 4002000, NEGAM_EVT_PROC_EXIT, 760, 986, "/usr/local/sbin/nginx");
    CHECK(negam_detect_eval(&det, &e, &alert) == false);
    e = make_evt(t + 4003000, NEGAM_EVT_PROC_EXEC, 761, 986, "/usr/bin/sh");
    CHECK(negam_detect_eval(&det, &e, &alert) == true);
    CHECK(alert.rule_id == NEGAM_RULE_WEBSHELL_SPAWN);
    CHECK(strcmp(alert.parent_name, "nginx") == 0);

    negam_detect_destroy(&det);
    printf("[test_detect] PASS (all 25 tests verified)\n");
    return 0;
}
