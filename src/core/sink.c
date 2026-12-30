#include "negam/sink.h"

#include <inttypes.h>
#include <string.h>

const char *negam_evt_type_name(uint16_t type) {
    switch (type) {
    case NEGAM_EVT_PROC_EXEC:     return "proc_exec";
    case NEGAM_EVT_PROC_EXIT:     return "proc_exit";
    case NEGAM_EVT_FILE_WRITE:    return "file_write";
    case NEGAM_EVT_FILE_RENAME:   return "file_rename";
    case NEGAM_EVT_FILE_DELETE:   return "file_delete";
    case NEGAM_EVT_NET_CONNECT:   return "net_connect";
    case NEGAM_EVT_NET_SEND:      return "net_send";
    case NEGAM_EVT_PERSIST_WRITE: return "persist_write";
    case NEGAM_EVT_REG_WRITE:     return "reg_write";
    case NEGAM_EVT_PROC_FORK:     return "proc_fork";
    case NEGAM_EVT_NET_ACCEPT:    return "net_accept";
    default:                      return "none";
    }
}

void negam_event_set_detail(negam_event_t *evt, const char *src, size_t len) {
    if (!evt) {
        return;
    }
    if (!src || len == 0) {
        evt->detail_len = 0;
        evt->detail[0] = '\0';
        return;
    }
    if (len >= NEGAM_DETAIL_CAP) {
        len = NEGAM_DETAIL_CAP - 1;
    }
    memcpy(evt->detail, src, len);
    evt->detail[len] = '\0';
    evt->detail_len = (uint16_t)len;
}

int negam_sink_init(negam_sink_t *sink, const char *path) {
    if (!sink) {
        return -1;
    }
    memset(sink, 0, sizeof(*sink));
    if (!path || strcmp(path, "-") == 0) {
        sink->fp = stdout;
        sink->owns_fp = false;
        return 0;
    }
    sink->fp = fopen(path, "ab");
    if (!sink->fp) {
        return -1;
    }
    sink->owns_fp = true;
    return 0;
}

void negam_sink_close(negam_sink_t *sink) {
    if (!sink) {
        return;
    }
    if (sink->fp) {
        fflush(sink->fp);
        if (sink->owns_fp) {
            fclose(sink->fp);
        }
    }
    sink->fp = NULL;
    sink->owns_fp = false;
}

static size_t json_escape(char *dst, size_t dst_cap, const char *src, size_t src_len) {
    size_t w = 0;
    for (size_t i = 0; i < src_len && w + 2 < dst_cap; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\0') {
            break;
        }
        if (c == '"' || c == '\\') {
            dst[w++] = '\\';
            dst[w++] = (char)c;
        } else if (c == '\n') {
            dst[w++] = '\\';
            dst[w++] = 'n';
        } else if (c == '\r') {
            dst[w++] = '\\';
            dst[w++] = 'r';
        } else if (c == '\t') {
            dst[w++] = '\\';
            dst[w++] = 't';
        } else if (c >= 0x20 && c < 0x7f) {
            dst[w++] = (char)c;
        } else {
            dst[w++] = '?';
        }
    }
    if (dst_cap > 0) {
        dst[w] = '\0';
    }
    return w;
}

static void format_ip(char *buf, size_t cap, const negam_event_t *evt) {
    if (evt->flags & NEGAM_FLAG_IPV6) {
        const uint8_t *b = evt->dst_ip;
        snprintf(buf, cap,
                 "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                 b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                 b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    } else {
        snprintf(buf, cap, "%u.%u.%u.%u",
                 evt->dst_ip[0], evt->dst_ip[1], evt->dst_ip[2], evt->dst_ip[3]);
    }
}

int negam_sink_write_event(negam_sink_t *sink, const negam_event_t *evt) {
    if (!sink || !sink->fp || !evt) {
        return -1;
    }

    char escaped[NEGAM_DETAIL_CAP * 2 + 1];
    size_t dlen = evt->detail_len < NEGAM_DETAIL_CAP ? evt->detail_len : (NEGAM_DETAIL_CAP - 1);
    json_escape(escaped, sizeof(escaped), evt->detail, dlen);

    char ip_buf[64];
    format_ip(ip_buf, sizeof(ip_buf), evt);

    char line[512];
    int n = snprintf(
        line, sizeof(line),
        "{\"ts_ns\":%" PRIu64 ",\"type\":\"%s\",\"pid\":%" PRIu32 ",\"ppid\":%" PRIu32
        ",\"uid_hash\":%" PRIu32 ",\"path_hash\":\"%016" PRIx64 "\",\"aux_hash\":\"%016" PRIx64
        "\",\"bytes\":%" PRIu32 ",\"dst_ip\":\"%s\",\"dst_port\":%u,\"flags\":%u,\"detail\":\"%s\"}\n",
        evt->ts_ns,
        negam_evt_type_name(evt->type),
        evt->pid,
        evt->ppid,
        evt->uid_hash,
        evt->path_hash,
        evt->aux_hash,
        evt->bytes,
        ip_buf,
        (unsigned)evt->dst_port,
        (unsigned)evt->flags,
        escaped);

    if (n <= 0 || (size_t)n >= sizeof(line)) {
        sink->errors++;
        return -1;
    }

    if (fwrite(line, 1, (size_t)n, sink->fp) != (size_t)n) {
        sink->errors++;
        return -1;
    }
    sink->written++;
    return 0;
}

int negam_sink_write_alert(negam_sink_t *sink, const negam_alert_t *alert) {
    if (!sink || !sink->fp || !alert) {
        return -1;
    }

    char esc_exe[NEGAM_PROC_NAME_CAP * 2 + 1];
    char esc_parent[NEGAM_PROC_NAME_CAP * 2 + 1];
    char esc_detail[NEGAM_DETAIL_CAP * 2 + 1];

    json_escape(esc_exe, sizeof(esc_exe), alert->exe_name, strlen(alert->exe_name));
    json_escape(esc_parent, sizeof(esc_parent), alert->parent_name, strlen(alert->parent_name));
    json_escape(esc_detail, sizeof(esc_detail), alert->detail, strlen(alert->detail));

    char line[768];
    int n = snprintf(
        line, sizeof(line),
        "{\"kind\":\"alert\",\"ts_ns\":%" PRIu64 ",\"rule\":\"%s\",\"severity\":\"%s\","
        "\"title\":\"%s\",\"pid\":%" PRIu32 ",\"ppid\":%" PRIu32 ",\"exe\":\"%s\","
        "\"parent\":\"%s\",\"risk\":%" PRIu32 ",\"elevated\":%s,\"contained\":%s,\"detail\":\"%s\"}\n",
        alert->ts_ns,
        alert->rule_code,
        negam_severity_name(alert->severity),
        alert->title,
        alert->pid,
        alert->ppid,
        esc_exe,
        esc_parent,
        alert->risk_score,
        alert->elevated ? "true" : "false",
        alert->contained ? "true" : "false",
        esc_detail);

    if (n <= 0 || (size_t)n >= sizeof(line)) {
        sink->errors++;
        return -1;
    }
    if (fwrite(line, 1, (size_t)n, sink->fp) != (size_t)n) {
        sink->errors++;
        return -1;
    }
    fflush(sink->fp);
    sink->written++;
    return 0;
}

void negam_sink_flush(negam_sink_t *sink) {
    if (sink && sink->fp) {
        fflush(sink->fp);
    }
}
