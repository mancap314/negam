#ifndef NEGAM_EVENT_H
#define NEGAM_EVENT_H

#include <stddef.h>
#include <stdint.h>
#include "negam/platform.h"

typedef enum {
    NEGAM_EVT_NONE = 0,
    NEGAM_EVT_PROC_EXEC = 1,
    NEGAM_EVT_PROC_EXIT = 2,
    NEGAM_EVT_FILE_WRITE = 3,
    NEGAM_EVT_FILE_RENAME = 4,
    NEGAM_EVT_FILE_DELETE = 5,
    NEGAM_EVT_NET_CONNECT = 6,
    NEGAM_EVT_NET_SEND = 7,
    NEGAM_EVT_PERSIST_WRITE = 8,
    NEGAM_EVT_REG_WRITE = 9,
    NEGAM_EVT_PROC_FORK = 10,
    /* Inbound connection accepted on an SMB port (Windows). dst_ip = remote peer,
     * dst_port = LOCAL service port (445/139). */
    NEGAM_EVT_NET_ACCEPT = 11
} negam_evt_type_t;

enum {
    NEGAM_FLAG_IPV6     = 1u << 0,
    NEGAM_FLAG_INBOUND  = 1u << 1,
    NEGAM_FLAG_OUTBOUND = 1u << 2,
    NEGAM_FLAG_ELEVATED       = 1u << 3,
    NEGAM_FLAG_TMP_PATH       = 1u << 4,
    NEGAM_FLAG_CMD_OBFUSCATED = 1u << 5,
    NEGAM_FLAG_CMD_CRED_WIPE  = 1u << 6,
    NEGAM_FLAG_NEW_PROC       = 1u << 7, /* Guaranteed new process (e.g., Windows ETW Start) */
    NEGAM_FLAG_PERSIST_PATH   = 1u << 8, /* Full path matched persistence location before truncation */
    NEGAM_FLAG_CRED_PATH      = 1u << 9, /* Full path matched credential/dmp location before truncation */
    NEGAM_FLAG_REL_PATH       = 1u << 10, /* Kernel reported a relative path (e.g., "./implant") */
    NEGAM_FLAG_CACHE_PATH     = 1u << 11, /* Full path is in an application/browser cache folder */
    NEGAM_FLAG_APP_PATH       = 1u << 12, /* Full path is OS, program or app-state (AppData, dot-dir) */
    NEGAM_FLAG_REMOTE_PATH    = 1u << 13  /* Full path is on another host (\\Device\\Mup\\..., UNC) */
};

#define NEGAM_DETAIL_CAP 64u

/*
 * Fixed-size, zero-heap-pointer telemetry event (128 bytes exact).
 * Both Linux eBPF and Windows ETW collectors normalize directly into this struct.
 */
typedef struct {
    uint64_t ts_ns;                     /* Monotonic or epoch timestamp (ns) */
    uint64_t path_hash;                 /* Normalized exe / file / registry path hash */
    uint64_t aux_hash;                  /* Target path (rename) or cmdline hash */
    uint32_t pid;
    uint32_t ppid;
    uint32_t uid_hash;                  /* UID (Linux) or SID hash (Windows) */
    uint32_t bytes;                     /* Bytes written/sent (ransomware & exfil) */
    uint8_t  dst_ip[16];                /* IPv4 in first 4 bytes, or IPv6 */
    uint16_t dst_port;
    uint16_t type;                      /* negam_evt_type_t */
    uint16_t flags;                     /* NEGAM_FLAG_* bitmask */
    uint16_t detail_len;                /* Length of valid bytes in detail[] */
    char     detail[NEGAM_DETAIL_CAP];  /* Truncated basename / cmd preview */
} negam_event_t;

NEGAM_STATIC_ASSERT(sizeof(negam_event_t) == 128, "negam_event_t must be exactly 128 bytes");

const char *negam_evt_type_name(uint16_t type);
void negam_event_set_detail(negam_event_t *evt, const char *src, size_t len);
uint16_t negam_scan_cmdline_flags(const char *cmd, size_t len);
uint16_t negam_classify_path_flags(const char *path, size_t len);

#endif /* NEGAM_EVENT_H */
