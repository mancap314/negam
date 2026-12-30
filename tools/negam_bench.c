#include "negam/config.h"
#include "negam/detect.h"
#include "negam/hash.h"
#include "negam/platform.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *name;
    const char *mitre;
    bool expect_alert;
    negam_rule_id_t expect_rule;
    bool detected;
    negam_rule_id_t actual_rule;
    uint64_t ttd_ns;
    uint32_t events_to_detect;
} bench_result_t;

static negam_event_t mk_evt(uint64_t ts_ns, uint16_t type, uint32_t pid, uint32_t ppid,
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

static bool eval_step(negam_detect_t *det, const negam_event_t *e, uint64_t attack_start_ns,
                      uint32_t step_idx, bench_result_t *res) {
    negam_alert_t alert;
    if (negam_detect_eval(det, e, &alert)) {
        if (!res->detected) {
            res->detected = true;
            res->actual_rule = (negam_rule_id_t)alert.rule_id;
            res->ttd_ns = (e->ts_ns >= attack_start_ns) ? (e->ts_ns - attack_start_ns) : 0;
            res->events_to_detect = step_idx;
        }
        return true;
    }
    return false;
}

static void run_scenario(int id, const negam_detect_cfg_t *cfg, bench_result_t *res) {
    memset(res, 0, sizeof(*res));
    negam_detect_t det;
    if (negam_detect_init(&det, cfg) != 0) {
        return;
    }

    uint64_t t = 1000000000000ULL;
    negam_event_t e;

    switch (id) {
    case 0: /* Linux webshell RCE */
        res->name = "Linux Webshell (nginx -> sh)";
        res->mitre = "T1505.003";
        res->expect_alert = true;
        res->expect_rule = NEGAM_RULE_WEBSHELL_SPAWN;
        e = mk_evt(t, NEGAM_EVT_PROC_EXEC, 100, 1, "/usr/sbin/nginx");
        eval_step(&det, &e, t, 1, res);
        e = mk_evt(t + 5000000ULL, NEGAM_EVT_PROC_EXEC, 101, 100, "/bin/sh");
        eval_step(&det, &e, t + 5000000ULL, 1, res);
        break;

    case 1: /* Windows IIS webshell */
        res->name = "Windows IIS (w3wp -> powershell)";
        res->mitre = "T1505.003";
        res->expect_alert = true;
        res->expect_rule = NEGAM_RULE_WEBSHELL_SPAWN;
        e = mk_evt(t, NEGAM_EVT_PROC_EXEC, 200, 1, "C:\\Windows\\System32\\inetsrv\\w3wp.exe");
        eval_step(&det, &e, t, 1, res);
        e = mk_evt(t + 2000000ULL, NEGAM_EVT_PROC_EXEC, 201, 200,
                   "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
        eval_step(&det, &e, t + 2000000ULL, 1, res);
        break;

    case 2: /* /tmp staged implant C2 */
        res->name = "Temp-Dir Implant Outbound C2";
        res->mitre = "T1059";
        res->expect_alert = true;
        res->expect_rule = NEGAM_RULE_TMP_EXEC_NET;
        e = mk_evt(t, NEGAM_EVT_PROC_EXEC, 300, 1, "/tmp/.cache/stage2");
        eval_step(&det, &e, t, 1, res);
        e = mk_evt(t + 10000000ULL, NEGAM_EVT_NET_CONNECT, 300, 1, "c2");
        e.dst_ip[0] = 185; e.dst_ip[1] = 220; e.dst_ip[2] = 101; e.dst_ip[3] = 5;
        e.dst_port = 4444;
        eval_step(&det, &e, t + 10000000ULL, 1, res);
        break;

    case 3: /* Cron persistence */
        res->name = "Cron Persistence Write";
        res->mitre = "T1053.003";
        res->expect_alert = true;
        res->expect_rule = NEGAM_RULE_PERSISTENCE_WRITE;
        e = mk_evt(t, NEGAM_EVT_FILE_WRITE, 400, 1, "/etc/cron.d/sysupdate");
        eval_step(&det, &e, t, 1, res);
        break;

    case 4: /* Shadow copy wipe */
        res->name = "Backup Wipe (vssadmin.exe)";
        res->mitre = "T1490";
        res->expect_alert = true;
        res->expect_rule = NEGAM_RULE_CRED_OR_BACKUP_WIPE;
        e = mk_evt(t, NEGAM_EVT_PROC_EXEC, 410, 1, "C:\\Windows\\System32\\vssadmin.exe");
        eval_step(&det, &e, t, 1, res);
        break;

    case 5: /* Single-PID ransomware burst */
        res->name = "Ransomware Burst (single PID)";
        res->mitre = "T1486";
        res->expect_alert = true;
        res->expect_rule = NEGAM_RULE_RANSOMWARE_BURST;
        for (uint32_t i = 0; i < 50; ++i) {
            char fname[64];
            snprintf(fname, sizeof(fname), "/srv/docs/file_%u.docx.akira", i);
            e = mk_evt(t + (uint64_t)i * 5000000ULL, NEGAM_EVT_FILE_RENAME, 500, 1, fname);
            eval_step(&det, &e, t, i + 1, res);
        }
        break;

    case 6: /* Double-extortion exfil spike */
        res->name = "Exfiltration Spike (15 MiB)";
        res->mitre = "T1048";
        res->expect_alert = true;
        res->expect_rule = NEGAM_RULE_EXFIL_SPIKE;
        e = mk_evt(t, NEGAM_EVT_PROC_EXEC, 600, 1, "/usr/bin/rclone");
        eval_step(&det, &e, t, 0, res);
        for (uint32_t i = 0; i < 15; ++i) {
            e = mk_evt(t + (uint64_t)(i + 1) * 200000000ULL, NEGAM_EVT_NET_SEND, 600, 1, "upload");
            e.bytes = 1024u * 1024u;
            eval_step(&det, &e, t + 200000000ULL, i + 1, res);
        }
        break;

    case 7: /* Internal scan fan-out */
        res->name = "Internal Network Scan Fan-Out";
        res->mitre = "T1046";
        res->expect_alert = true;
        res->expect_rule = NEGAM_RULE_NET_SCAN_FANOUT;
        for (uint32_t i = 0; i < 35; ++i) {
            e = mk_evt(t + (uint64_t)i * 50000000ULL, NEGAM_EVT_NET_CONNECT, 700, 1, "scan");
            e.dst_ip[0] = 10; e.dst_ip[1] = 10; e.dst_ip[2] = (uint8_t)(i / 10);
            e.dst_ip[3] = (uint8_t)(i + 1);
            e.dst_port = (uint16_t)(445 + i);
            eval_step(&det, &e, t, i + 1, res);
        }
        break;

    case 8: /* Low-jitter C2 beacon */
        res->name = "Periodic C2 Beacon (10s +/-3%)";
        res->mitre = "T1071";
        res->expect_alert = true;
        res->expect_rule = NEGAM_RULE_C2_BEACON;
        {
            static const int64_t jit[] = {0, 120, -90, 150, -110, 80, -140, 60, -70, 95};
            uint64_t ts = t;
            for (size_t i = 0; i < sizeof(jit) / sizeof(jit[0]); ++i) {
                ts += (uint64_t)(10000LL + jit[i]) * 1000000ULL;
                e = mk_evt(ts, NEGAM_EVT_NET_CONNECT, 800, 1, "beacon");
                e.dst_ip[0] = 45; e.dst_ip[1] = 155; e.dst_ip[2] = 205; e.dst_ip[3] = 11;
                e.dst_port = 443;
                eval_step(&det, &e, t + 10000000000ULL, (uint32_t)(i + 1), res);
            }
        }
        break;

    case 9: /* Multi-PID coordinated ransomware */
        res->name = "Multi-PID Host Burst (20x7)";
        res->mitre = "T1486";
        res->expect_alert = true;
        res->expect_rule = NEGAM_RULE_HOST_BURST;
        for (uint32_t p = 0; p < 20; ++p) {
            for (uint32_t k = 0; k < 7; ++k) {
                uint32_t step = p * 7 + k + 1;
                e = mk_evt(t + (uint64_t)step * 2000000ULL, NEGAM_EVT_FILE_RENAME, 900 + p, 1,
                           "/srv/share/doc.xlsx.enc");
                eval_step(&det, &e, t, step, res);
            }
        }
        break;

    case 10: /* Benign: steady syslog writes */
        res->name = "Benign: Daemon Syslog Writes";
        res->mitre = "BENIGN";
        res->expect_alert = false;
        e = mk_evt(t, NEGAM_EVT_PROC_EXEC, 1000, 1, "/usr/sbin/rsyslogd");
        eval_step(&det, &e, t, 0, res);
        for (uint32_t i = 0; i < 60; ++i) {
            e = mk_evt(t + (uint64_t)i * 1000000000ULL, NEGAM_EVT_FILE_WRITE, 1000, 1,
                       "/var/log/syslog");
            e.bytes = 256;
            eval_step(&det, &e, t, i + 1, res);
        }
        break;

    case 11: /* Benign: irregular human HTTPS browsing */
        res->name = "Benign: Irregular Web Browsing";
        res->mitre = "BENIGN";
        res->expect_alert = false;
        {
            static const uint64_t gaps[] = {2, 18, 1, 41, 5, 29, 3, 55, 7, 15, 2};
            uint64_t ts = t;
            for (size_t i = 0; i < sizeof(gaps) / sizeof(gaps[0]); ++i) {
                ts += gaps[i] * 1000000000ULL;
                e = mk_evt(ts, NEGAM_EVT_NET_CONNECT, 1100, 1, "chrome");
                e.dst_ip[0] = 142; e.dst_ip[1] = 250; e.dst_ip[2] = 74; e.dst_ip[3] = 14;
                e.dst_port = 443;
                eval_step(&det, &e, t, (uint32_t)(i + 1), res);
            }
        }
        break;

    case 12: /* Benign: small C compile */
        res->name = "Benign: C Build (20 obj writes)";
        res->mitre = "BENIGN";
        res->expect_alert = false;
        e = mk_evt(t, NEGAM_EVT_PROC_EXEC, 1200, 1, "/usr/bin/gcc");
        eval_step(&det, &e, t, 0, res);
        for (uint32_t i = 0; i < 20; ++i) {
            e = mk_evt(t + (uint64_t)i * 100000000ULL, NEGAM_EVT_FILE_WRITE, 1200, 1,
                       "/home/dev/proj/mod.o");
            e.bytes = 16384;
            eval_step(&det, &e, t, i + 1, res);
        }
        break;

    case 13: /* Benign: moderate app upload */
        res->name = "Benign: App Upload (4 MiB)";
        res->mitre = "BENIGN";
        res->expect_alert = false;
        for (uint32_t i = 0; i < 4; ++i) {
            e = mk_evt(t + (uint64_t)i * 500000000ULL, NEGAM_EVT_NET_SEND, 1300, 1, "api");
            e.bytes = 1024u * 1024u;
            eval_step(&det, &e, t, i + 1, res);
        }
        break;

    case 14: /* Benign: SSH interactive admin shell */
        res->name = "Benign: SSH Admin Shell";
        res->mitre = "BENIGN";
        res->expect_alert = false;
        e = mk_evt(t, NEGAM_EVT_PROC_EXEC, 1400, 1, "/usr/sbin/sshd");
        eval_step(&det, &e, t, 1, res);
        e = mk_evt(t + 50000000ULL, NEGAM_EVT_PROC_EXEC, 1401, 1400, "/bin/bash");
        eval_step(&det, &e, t, 2, res);
        break;

    default:
        break;
    }

    negam_detect_destroy(&det);
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

/* ---- Minimal zero-dependency JSONL field extractors for OTRF/Sysmon ---- */
static bool json_get_int(const char *line, const char *key, int64_t *out) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(line, pat);
    if (!p) {
        return false;
    }
    p += strlen(pat);
    while (*p && (*p == ' ' || *p == ':' || *p == '"')) {
        p++;
    }
    if (!(*p == '-' || isdigit((unsigned char)*p))) {
        return false;
    }
    *out = strtoll(p, NULL, 10);
    return true;
}

static bool json_get_str(const char *line, const char *key, char *dst, size_t dst_cap) {
    if (dst_cap == 0) {
        return false;
    }
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(line, pat);
    if (!p) {
        return false;
    }
    p += strlen(pat);
    while (*p && (*p == ' ' || *p == ':')) {
        p++;
    }
    if (*p != '"') {
        return false;
    }
    p++;
    size_t w = 0;
    while (*p && *p != '"' && w + 1 < dst_cap) {
        if (*p == '\\' && p[1] != '\0') {
            p++;
        }
        dst[w++] = *p++;
    }
    dst[w] = '\0';
    return w > 0;
}

static bool parse_ipv4(const char *s, uint8_t out[16]) {
    unsigned a = 0, b = 0, c = 0, d = 0;
    if (sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) == 4 &&
        a <= 255 && b <= 255 && c <= 255 && d <= 255) {
        memset(out, 0, 16);
        out[0] = (uint8_t)a;
        out[1] = (uint8_t)b;
        out[2] = (uint8_t)c;
        out[3] = (uint8_t)d;
        return true;
    }
    return false;
}

static uint64_t parse_iso_ts_ns(const char *s, uint64_t fallback_ns) {
    unsigned Y = 0, M = 0, D = 0, h = 0, m = 0, sec = 0, ms = 0;
    if (sscanf(s, "%u-%u-%uT%u:%u:%u.%u", &Y, &M, &D, &h, &m, &sec, &ms) >= 6 ||
        sscanf(s, "%u-%u-%u %u:%u:%u.%u", &Y, &M, &D, &h, &m, &sec, &ms) >= 6) {
        uint64_t days = (uint64_t)(Y - 1970) * 365ULL + (uint64_t)M * 30ULL + (uint64_t)D;
        uint64_t total_s = days * 86400ULL + (uint64_t)h * 3600ULL + (uint64_t)m * 60ULL + sec;
        return total_s * 1000000000ULL + (uint64_t)ms * 1000000ULL;
    }
    return fallback_ns;
}

static void apply_tail_detail(negam_event_t *evt, const char *s) {
    size_t len = strlen(s);
    evt->path_hash = negam_hash_path(s, len, 1);
    if (len >= NEGAM_DETAIL_CAP) {
        negam_event_set_detail(evt, s + (len - (NEGAM_DETAIL_CAP - 1)), NEGAM_DETAIL_CAP - 1);
    } else {
        negam_event_set_detail(evt, s, len);
    }
}

static int run_sysmon_file(const char *path, const negam_detect_cfg_t *cfg) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "[negam_bench] cannot open Sysmon JSONL: %s\n", path);
        return 1;
    }

    negam_detect_t det;
    if (negam_detect_init(&det, cfg) != 0) {
        fclose(fp);
        return 1;
    }

    static char line[65536];
    uint64_t lines_total = 0;
    uint64_t events_mapped = 0;
    uint64_t rule_hits[16];
    memset(rule_hits, 0, sizeof(rule_hits));

    uint64_t t0 = negam_clock_monotonic_ns();
    uint64_t seq_ts = 1700000000000000000ULL;

    while (fgets(line, sizeof(line), fp)) {
        lines_total++;
        int64_t eid = -1;
        if (!json_get_int(line, "EventID", &eid)) {
            continue;
        }

        int64_t pid = 0, ppid = 0, dport = 0;
        if (!json_get_int(line, "ProcessId", &pid)) {
            json_get_int(line, "SourceProcessId", &pid);
        }
        json_get_int(line, "ParentProcessId", &ppid);

        char ts_str[64] = {0};
        uint64_t ts_ns = seq_ts;
        if (json_get_str(line, "UtcTime", ts_str, sizeof(ts_str)) ||
            json_get_str(line, "@timestamp", ts_str, sizeof(ts_str)) ||
            json_get_str(line, "EventTime", ts_str, sizeof(ts_str))) {
            ts_ns = parse_iso_ts_ns(ts_str, seq_ts);
        }
        seq_ts += 1000000ULL;

        negam_event_t evt;
        memset(&evt, 0, sizeof(evt));
        evt.ts_ns = ts_ns;
        evt.pid = (uint32_t)(pid > 0 ? pid : 0);
        evt.ppid = (uint32_t)(ppid > 0 ? ppid : 0);

        char buf[512] = {0};
        char pbuf[512] = {0};
        negam_alert_t alert;

        if (eid == 1) { /* Sysmon ProcessCreate */
            /* Seed parent provenance if ParentImage is present and parent not yet tracked */
            if (evt.ppid > 0 && json_get_str(line, "ParentImage", pbuf, sizeof(pbuf)) &&
                !negam_proc_table_find(&det.procs, evt.ppid)) {
                negam_event_t pe = evt;
                pe.type = NEGAM_EVT_PROC_EXEC;
                pe.pid = evt.ppid;
                pe.ppid = 0;
                apply_tail_detail(&pe, pbuf);
                negam_detect_eval(&det, &pe, &alert);
            }
            evt.type = NEGAM_EVT_PROC_EXEC;
            if (json_get_str(line, "Image", buf, sizeof(buf))) {
                apply_tail_detail(&evt, buf);
            }
            if (json_get_str(line, "CommandLine", pbuf, sizeof(pbuf))) {
                evt.flags |= negam_scan_cmdline_flags(pbuf, strlen(pbuf));
            }
        } else if (eid == 5) { /* ProcessTerminate */
            evt.type = NEGAM_EVT_PROC_EXIT;
        } else if (eid == 3) { /* NetworkConnect */
            evt.type = NEGAM_EVT_NET_CONNECT;
            evt.flags = NEGAM_FLAG_OUTBOUND;
            if (json_get_str(line, "DestinationIp", buf, sizeof(buf))) {
                parse_ipv4(buf, evt.dst_ip);
            }
            if (json_get_int(line, "DestinationPort", &dport) && dport > 0 && dport <= 65535) {
                evt.dst_port = (uint16_t)dport;
            }
            if (json_get_str(line, "Image", buf, sizeof(buf))) {
                apply_tail_detail(&evt, buf);
            }
        } else if (eid == 11) { /* FileCreate */
            evt.type = NEGAM_EVT_FILE_WRITE;
            if (json_get_str(line, "TargetFilename", buf, sizeof(buf))) {
                apply_tail_detail(&evt, buf);
            }
        } else if (eid == 23 || eid == 26) { /* FileDelete */
            evt.type = NEGAM_EVT_FILE_DELETE;
            if (json_get_str(line, "TargetFilename", buf, sizeof(buf))) {
                apply_tail_detail(&evt, buf);
            }
        } else if (eid == 12 || eid == 13 || eid == 14) { /* RegistryEvent */
            evt.type = NEGAM_EVT_REG_WRITE;
            if (json_get_str(line, "TargetObject", buf, sizeof(buf))) {
                apply_tail_detail(&evt, buf);
            }
        } else if (eid == 10) { /* ProcessAccess (filter to LSASS with PROCESS_VM_READ 0x0010) */
            char acc_buf[32] = {0};
            if (json_get_str(line, "TargetImage", buf, sizeof(buf)) &&
                (strstr(buf, "lsass") != NULL || strstr(buf, "LSASS") != NULL)) {
                unsigned long mask = 0;
                if (json_get_str(line, "GrantedAccess", acc_buf, sizeof(acc_buf))) {
                    mask = strtoul(acc_buf, NULL, 0);
                }
                if (mask & 0x0010UL) { /* PROCESS_VM_READ */
                    evt.type = NEGAM_EVT_FILE_WRITE;
                    apply_tail_detail(&evt, buf);
                } else {
                    continue;
                }
            } else {
                continue;
            }
        } else if (eid == 5145) { /* Windows Security: Network Share Object Checked */
            if (json_get_str(line, "ShareName", buf, sizeof(buf))) {
                if (evt.pid == 0) {
                    evt.pid = 4; /* Kernel SMB server (System) */
                }
                evt.type = NEGAM_EVT_FILE_WRITE;
                apply_tail_detail(&evt, buf);
            } else {
                continue;
            }
        } else {
            continue;
        }

        events_mapped++;
        if (negam_detect_eval(&det, &evt, &alert)) {
            if (alert.rule_id < 16) {
                rule_hits[alert.rule_id]++;
            }
        }
    }

    uint64_t t1 = negam_clock_monotonic_ns();
    double ms = (double)(t1 - t0) / 1e6;

    printf("FILE=%s | lines=%" PRIu64 " mapped=%" PRIu64 " alerts=%" PRIu64 " suppressed=%" PRIu64
           " time=%.2fms | rules:",
           path, lines_total, events_mapped, det.alerts_emitted, det.alerts_suppressed, ms);
    bool any = false;
    for (int r = 1; r < 16; ++r) {
        if (rule_hits[r] > 0) {
            printf(" R%03d=%" PRIu64, r, rule_hits[r]);
            any = true;
        }
    }
    if (!any) {
        printf(" NONE");
    }
    printf("\n");

    negam_detect_destroy(&det);
    fclose(fp);
    return 0;
}

int main(int argc, char **argv) {
    const char *cfg_path = NULL;
    const char *sysmon_path = NULL;
    uint64_t bench_iters = 500000ULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--cfg") == 0 && i + 1 < argc) {
            cfg_path = argv[++i];
        } else if (strcmp(argv[i], "--sysmon") == 0 && i + 1 < argc) {
            sysmon_path = argv[++i];
        } else if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            bench_iters = (uint64_t)strtoull(argv[++i], NULL, 10);
        }
    }

    negam_detect_cfg_t cfg;
    negam_detect_default_cfg(&cfg);
    if (cfg_path && negam_config_load_file(cfg_path, &cfg) != 0) {
        fprintf(stderr, "[negam_bench] failed to load config: %s\n", cfg_path);
        return 1;
    }

    if (sysmon_path) {
        return run_sysmon_file(sysmon_path, &cfg);
    }

    printf("=== Negam Detection Quality Benchmark ===\n");
    printf("%-34s %-10s %-8s %-10s %-10s %s\n",
           "Scenario", "MITRE", "Expected", "Detected", "TTD(ms)", "Status");
    printf("------------------------------------------------------------------------------------\n");

    const int num_scenarios = 15;
    int tp = 0, fp = 0, tn = 0, fn = 0;

    for (int i = 0; i < num_scenarios; ++i) {
        bench_result_t r;
        run_scenario(i, &cfg, &r);

        bool pass = false;
        if (r.expect_alert) {
            if (r.detected && r.actual_rule == r.expect_rule) {
                tp++;
                pass = true;
            } else {
                fn++;
            }
        } else {
            if (!r.detected) {
                tn++;
                pass = true;
            } else {
                fp++;
            }
        }

        double ttd_ms = (double)r.ttd_ns / 1e6;
        printf("%-34s %-10s %-8s %-10s %-10.1f %s\n",
               r.name,
               r.mitre,
               r.expect_alert ? "ALERT" : "CLEAN",
               r.detected ? "ALERT" : "CLEAN",
               r.detected ? ttd_ms : 0.0,
               pass ? "PASS" : "FAIL");
    }

    double precision = (tp + fp) > 0 ? (double)tp / (double)(tp + fp) : 1.0;
    double recall = (tp + fn) > 0 ? (double)tp / (double)(tp + fn) : 1.0;
    double f1 = (precision + recall) > 0.0 ? 2.0 * precision * recall / (precision + recall) : 0.0;
    double fpr = (fp + tn) > 0 ? (double)fp / (double)(fp + tn) : 0.0;

    printf("------------------------------------------------------------------------------------\n");
    printf("Confusion Matrix: TP=%d  FP=%d  TN=%d  FN=%d\n", tp, fp, tn, fn);
    printf("Metrics:          Precision=%.1f%%  Recall=%.1f%%  F1=%.1f%%  FPR=%.1f%%\n\n",
           precision * 100.0, recall * 100.0, f1 * 100.0, fpr * 100.0);

    /* ---- Part 2: Runtime Throughput & Latency Benchmark ---- */
    printf("=== Negam Runtime Throughput & Latency Benchmark (%" PRIu64 " events) ===\n",
           bench_iters);

    negam_detect_t det;
    if (negam_detect_init(&det, &cfg) != 0) {
        return 1;
    }

    const size_t sample_cap = 4096;
    uint64_t *samples = (uint64_t *)calloc(sample_cap, sizeof(uint64_t));
    size_t sample_count = 0;
    uint64_t sample_stride = bench_iters > sample_cap ? (bench_iters / sample_cap) : 1;

    negam_alert_t alert;
    uint64_t t_start = negam_clock_monotonic_ns();
    for (uint64_t i = 0; i < bench_iters; ++i) {
        negam_event_t e;
        memset(&e, 0, sizeof(e));
        e.ts_ns = 2000000000000ULL + i * 10000ULL;
        e.pid = (uint32_t)(2000 + (i % 128));
        e.ppid = 1;
        e.type = (uint16_t)(1 + (i % 7));
        e.bytes = 512;
        negam_event_set_detail(&e, "/var/app/worker.dat", 19);

        if ((i % sample_stride) == 0 && sample_count < sample_cap) {
            uint64_t s0 = negam_clock_monotonic_ns();
            negam_detect_eval(&det, &e, &alert);
            uint64_t s1 = negam_clock_monotonic_ns();
            samples[sample_count++] = s1 - s0;
        } else {
            negam_detect_eval(&det, &e, &alert);
        }
    }
    uint64_t t_end = negam_clock_monotonic_ns();

    double elapsed_s = (double)(t_end - t_start) / 1e9;
    double eps = elapsed_s > 0.0 ? (double)bench_iters / elapsed_s : 0.0;

    qsort(samples, sample_count, sizeof(uint64_t), cmp_u64);
    uint64_t p50 = sample_count ? samples[sample_count / 2] : 0;
    uint64_t p95 = sample_count ? samples[(sample_count * 95) / 100] : 0;
    uint64_t p99 = sample_count ? samples[(sample_count * 99) / 100] : 0;

    printf("Throughput:       %.0f events/sec (%.3fs total)\n", eps, elapsed_s);
    printf("Eval Latency:     p50=%" PRIu64 " ns  p95=%" PRIu64 " ns  p99=%" PRIu64 " ns\n",
           p50, p95, p99);

    free(samples);
    negam_detect_destroy(&det);

    return (fn == 0 && fp == 0) ? 0 : 1;
}
