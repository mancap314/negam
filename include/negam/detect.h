#ifndef NEGAM_DETECT_H
#define NEGAM_DETECT_H

#include <stdbool.h>
#include <stdint.h>
#include "negam/event.h"
#include "negam/proc_table.h"
#include "negam/sketch.h"

typedef enum {
    NEGAM_SEV_LOW = 1,
    NEGAM_SEV_MEDIUM = 2,
    NEGAM_SEV_HIGH = 3,
    NEGAM_SEV_CRITICAL = 4
} negam_severity_t;

typedef enum {
    NEGAM_RULE_NONE = 0,
    NEGAM_RULE_WEBSHELL_SPAWN = 1,
    NEGAM_RULE_TMP_EXEC_NET = 2,
    NEGAM_RULE_PERSISTENCE_WRITE = 3,
    NEGAM_RULE_CRED_OR_BACKUP_WIPE = 4,
    NEGAM_RULE_RANSOMWARE_BURST = 5,
    NEGAM_RULE_EXFIL_SPIKE = 6,
    NEGAM_RULE_NET_SCAN_FANOUT = 7,
    NEGAM_RULE_C2_BEACON = 8,
    NEGAM_RULE_HOST_BURST = 9,
    NEGAM_RULE_LOLBIN_ABUSE = 10,
    NEGAM_RULE_LATERAL_SMB = 11,
    NEGAM_RULE_SUSPICIOUS_CMD = 12
} negam_rule_id_t;

typedef struct {
    uint64_t ts_ns;
    uint32_t pid;
    uint32_t ppid;
    uint32_t risk_score;
    uint16_t rule_id;
    uint16_t severity;
    bool     contain_recommended;
    bool     contained;
    bool     elevated;
    char     rule_code[24];
    char     title[64];
    char     exe_name[NEGAM_PROC_NAME_CAP];
    char     parent_name[NEGAM_PROC_NAME_CAP];
    char     detail[NEGAM_DETAIL_CAP];
} negam_alert_t;

#define NEGAM_DEDUP_SLOTS 1024u
#define NEGAM_ALLOWLIST_MAX 64u

typedef struct {
    uint32_t pid;
    uint16_t rule_id;
    uint16_t last_sev; /* a higher severity for the same process and rule is not suppressed */
    uint64_t last_ts_ns;
} negam_dedup_entry_t;

typedef struct {
    uint64_t window_ns;             /* Default: 10s */
    uint64_t alert_cooldown_ns;     /* Default: 600s per process and rule */
    uint32_t ransomware_ops_thresh; /* Default: 40 document writes+deletes in window (MEDIUM) */
    uint32_t ransomware_del_thresh; /* Default: 15 (HIGH: >= this many document writes AND
                                       renames+deletes; MEDIUM: >= this many document deletes) */
    uint64_t exfil_bytes_thresh;    /* Default: 10 MiB in window */
    uint32_t scan_fanout_thresh;    /* Default: 16 unique dst bits in bloom */
    uint32_t beacon_min_samples;    /* Default: 8 intervals */
    double   beacon_max_cv;         /* Default: 0.15 (15% jitter) */
    uint32_t host_burst_thresh;     /* Default: 120 coordinated destructive ops / window */
    bool     enable_containment;    /* Default: false (alert-only) */
    uint32_t allow_exe_count;
    uint64_t allow_exe_hashes[NEGAM_ALLOWLIST_MAX];
} negam_detect_cfg_t;

typedef struct {
    negam_proc_table_t procs;
    negam_cms_t cms;
    negam_beacon_table_t beacons;
    negam_detect_cfg_t cfg;
    negam_dedup_entry_t dedup[NEGAM_DEDUP_SLOTS];
    uint64_t events_evaluated;
    uint64_t alerts_emitted;
    uint64_t alerts_suppressed;
    uint64_t processes_contained;
    uint64_t last_smb_inbound_ns; /* last inbound SMB connection from another host (0 = never) */
} negam_detect_t;

/* R005 CRITICAL: this many distinct documents given an appended extension (doc.pdf.locked) */
#define NEGAM_R005_APPEND_MIN 8u

/* R011's "System writes an executable" part only fires this soon after inbound SMB */
#define NEGAM_SMB_INBOUND_WINDOW_NS (300ULL * 1000000000ULL)

void negam_detect_default_cfg(negam_detect_cfg_t *cfg);
int negam_detect_init(negam_detect_t *det, const negam_detect_cfg_t *cfg);
void negam_detect_destroy(negam_detect_t *det);

/* Seed an already-running process at startup (sets name & taint without alerting). */
void negam_detect_seed_proc(negam_detect_t *det, uint32_t pid, uint32_t ppid,
                            const char *exe_path, uint64_t now_ns);

/*
 * Evaluate a single event in O(1) time with zero heap allocations.
 * Returns true if an alert was produced and written to *out_alert.
 */
bool negam_detect_eval(negam_detect_t *det, const negam_event_t *evt, negam_alert_t *out_alert);

const char *negam_severity_name(uint16_t sev);

#endif /* NEGAM_DETECT_H */
