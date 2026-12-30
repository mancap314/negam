#ifndef NEGAM_PROC_TABLE_H
#define NEGAM_PROC_TABLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NEGAM_PROC_TABLE_DEFAULT_CAP 16384u /* Power of 2 (~2 MiB total) */
#define NEGAM_PROC_NAME_CAP 40u

enum {
    NEGAM_TAINT_NONE           = 0,
    NEGAM_TAINT_WEB_OR_SVC     = 1u << 0, /* nginx, httpd, w3wp, java, php-fpm */
    NEGAM_TAINT_SHELL          = 1u << 1, /* sh, bash, cmd, powershell, python */
    NEGAM_TAINT_TMP_EXEC       = 1u << 2, /* executed from /tmp, /dev/shm, %TEMP% */
    NEGAM_TAINT_ARCHIVE_TOOL   = 1u << 3, /* 7z, tar, rar, zip */
    NEGAM_TAINT_HAS_NET        = 1u << 4, /* initiated outbound socket */
    NEGAM_TAINT_PERSISTED      = 1u << 5, /* wrote persistence location */
    NEGAM_TAINT_CRED_OR_BACKUP = 1u << 6, /* touched creds or shadow copies */
    NEGAM_TAINT_ELEVATED       = 1u << 7  /* running with elevated/admin token */
};

typedef struct {
    uint32_t pid;
    uint32_t ppid;
    uint32_t uid_hash;
    uint32_t taint_flags;
    uint32_t risk_score;
    uint8_t  alive;
    uint8_t  in_use;
    uint16_t reserved;

    uint64_t exe_hash;
    uint64_t parent_exe_hash;
    uint64_t first_seen_ns;
    uint64_t last_seen_ns;

    /* 10-second sliding-window behavioral counters */
    uint64_t window_start_ns;
    uint32_t file_writes;
    uint32_t file_renames;
    uint32_t file_deletes;
    uint32_t net_connects;
    uint64_t net_bytes_out;
    uint64_t dst_bloom64;  /* 64-bit bloom for unique destination IP/port fan-out */
    uint64_t file_bloom64; /* 64-bit bloom for distinct modified file paths */
    /* Last 8 written-file hashes (low 32 bits): repeated writes to the same few files
     * (logs, databases) count once, so only spreading across many files drives R005. */
    uint32_t recent_writes[8];
    uint32_t recent_write_pos;
    uint32_t ext_appends; /* documents renamed/written with an extra extension (doc.pdf.locked) */

    char exe_name[NEGAM_PROC_NAME_CAP];
    char parent_name[NEGAM_PROC_NAME_CAP];
} negam_proc_t;

typedef struct {
    negam_proc_t *slots;
    uint32_t capacity;
    uint32_t mask;
    uint32_t active_count;
    uint64_t evictions;
} negam_proc_table_t;

int negam_proc_table_init(negam_proc_table_t *tbl, uint32_t capacity);
void negam_proc_table_destroy(negam_proc_table_t *tbl);

/* Lookup existing PID (returns NULL if not found). */
negam_proc_t *negam_proc_table_find(negam_proc_table_t *tbl, uint32_t pid);

/* Lookup or insert PID with bounded probing & LRU/dead eviction. */
negam_proc_t *negam_proc_table_get_or_create(negam_proc_table_t *tbl, uint32_t pid,
                                             uint64_t now_ns);

/* Mark a PID as exited (keeps record briefly for late events / eviction priority). */
void negam_proc_table_mark_exit(negam_proc_table_t *tbl, uint32_t pid, uint64_t now_ns);

/* Rotate 10s window counters if expired. */
void negam_proc_window_tick(negam_proc_t *p, uint64_t now_ns, uint64_t window_ns);

#endif /* NEGAM_PROC_TABLE_H */
