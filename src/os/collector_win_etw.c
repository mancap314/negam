#if defined(_WIN32)

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>

#include "negam/collector.h"
#include "negam/hash.h"
#include "negam/platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716} */
static const GUID GUID_KERNEL_PROCESS = {
    0x22fb2cd6, 0x0e7b, 0x422b, {0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16}
};

/* Microsoft-Windows-Kernel-File {EDD08927-9CC4-4E65-B970-C2560FB5C289} */
static const GUID GUID_KERNEL_FILE = {
    0xedd08927, 0x9cc4, 0x4e65, {0xb9, 0x70, 0xc2, 0x56, 0x0f, 0xb5, 0xc2, 0x89}
};

/* Microsoft-Windows-Kernel-Network {7DD42A49-5329-4832-8DFD-43D979153A88} */
static const GUID GUID_KERNEL_NETWORK = {
    0x7dd42a49, 0x5329, 0x4832, {0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88}
};

/* Microsoft-Windows-Kernel-Registry {70EB4F03-C1DE-4F73-A051-33D13D5413BD} */
static const GUID GUID_KERNEL_REGISTRY = {
    0x70eb4f03, 0xc1de, 0x4f73, {0xa0, 0x51, 0x33, 0xd1, 0x3d, 0x54, 0x13, 0xbd}
};

#define NEGAM_ETW_SESSION_NAME "NegamRealtimeETW"
#define ETW_FILE_CACHE_CAP 4096u
#define ETW_CONN_CACHE_CAP 4096u
#define ETW_REG_CACHE_CAP 4096u
#define ETW_REG_NAME_CAP 256u
/* 4-way set-associative, least-recently-used eviction: long-lived parent keys (HKCU) that
 * are used as the base of relative opens stay cached while short-lived keys churn. */
#define ETW_REG_WAYS 4u
#define ETW_REG_SETS (ETW_REG_CACHE_CAP / ETW_REG_WAYS)
/* Real-time ETW delivers per-CPU buffers, so a SetValueKey can arrive before the OpenKey
 * that names its key. Unresolved opens/writes wait this long for it before giving up. */
#define ETW_REG_PENDING_CAP 64u
#define ETW_REG_PENDING_NS (2ULL * 1000000000ULL)
/* Kernel-File Write IOFlags: deferred cache-manager / mapped-page flushes (run as PID 4) */
#define ETW_IRP_PAGING_IO 0x00000002u
/* Marks a conn-cache key that came from a SYN retry (event 16/32), not a completed connect */
#define ETW_CONN_RETRY_BIT (1ULL << 63)
/* SYN retries of one attempt span ~21 s (1+2+4+8+...); older retry entries are a new attempt */
#define ETW_RETRY_SPAN_NS (25ULL * 1000000000ULL)

typedef struct {
    uint64_t handle;
    uint64_t path_hash;
    uint16_t path_len;
    uint16_t path_flags;
    char     path[NEGAM_DETAIL_CAP];
} etw_obj_entry_t;

/* Registry KeyObject -> full key name (tail kept if longer than the cap) */
typedef struct {
    uint64_t key_obj;
    uint64_t last_use;
    uint16_t len;
    char     name[ETW_REG_NAME_CAP];
} etw_reg_entry_t;

enum { ETW_PEND_NONE = 0, ETW_PEND_OPEN = 1, ETW_PEND_SET = 2 };

/* An open whose parent key is unknown (waits for base_obj), or a value write whose key is
 * unknown (waits for key_obj). 'suffix' is the relative name, or the value name. */
typedef struct {
    uint8_t  kind;
    uint64_t wait_obj;
    uint64_t child_obj; /* ETW_PEND_OPEN: the key being opened */
    uint64_t ts_ns;
    uint16_t len;
    char     suffix[ETW_REG_NAME_CAP];
    negam_event_t evt; /* ETW_PEND_SET: the event to send once resolved */
} etw_reg_pending_t;

typedef struct {
    EVENT_TRACE_PROPERTIES props;
    char session_name[64];
} etw_session_props_t;

typedef struct {
    char   letter;
    size_t dev_len;
    char   dev_prefix[64];
} etw_drive_entry_t;

typedef struct {
    negam_ringbuf_t *rb;
    TRACEHANDLE session_handle;
    TRACEHANDLE trace_handle;
    negam_thread_t *thread;
    negam_atomic_u64_t running;
    etw_session_props_t props;
    /* Fixed-size handle->path & outbound-conn caches (single-threaded ETW callback, zero locks/heap) */
    etw_obj_entry_t file_cache[ETW_FILE_CACHE_CAP];
    uint64_t outbound_conns[ETW_CONN_CACHE_CAP];
    uint64_t outbound_ts[ETW_CONN_CACHE_CAP]; /* time of the event that stored the entry */
    etw_reg_entry_t reg_cache[ETW_REG_CACHE_CAP];
    uint64_t reg_tick;
    etw_reg_pending_t reg_pending[ETW_REG_PENDING_CAP];
    uint32_t reg_pending_count;
    uint32_t reg_pending_pos;
    etw_drive_entry_t drives[26];
    uint32_t drive_count;
    uint32_t conn_evict_cursor;
    uint64_t file_cache_misses;
    uint64_t unmatched_sends;
    uint64_t paging_writes_skipped;
    uint64_t reg_cache_misses;
    uint64_t reg_late_resolved;
    uint64_t conn_retries;
    uint64_t connid_fallbacks;
    uint64_t smb_accepts;
    int stats_printed;
} etw_ctx_t;

static void init_drive_map(etw_ctx_t *ctx) {
    ctx->drive_count = 0;
    for (char c = 'A'; c <= 'Z'; ++c) {
        char dos[3] = {c, ':', '\0'};
        char dev[64];
        DWORD n = QueryDosDeviceA(dos, dev, (DWORD)sizeof(dev));
        if (n > 0 && dev[0] == '\\') {
            size_t len = strlen(dev);
            if (len > 0 && len < sizeof(ctx->drives[0].dev_prefix)) {
                etw_drive_entry_t *e = &ctx->drives[ctx->drive_count++];
                e->letter = c;
                e->dev_len = len;
                memcpy(e->dev_prefix, dev, len + 1);
            }
        }
    }
}

/* Convert \Device\HarddiskVolumeN\... -> C:\... in stack buffer (zero heap) */
static size_t normalize_device_path(const etw_ctx_t *ctx, const char *src, size_t src_len,
                                    char *dst, size_t dst_cap) {
    if (!src || src_len == 0 || dst_cap < 4) {
        return 0;
    }
    if (ctx && src[0] == '\\') {
        for (uint32_t i = 0; i < ctx->drive_count; ++i) {
            const etw_drive_entry_t *d = &ctx->drives[i];
            if (src_len >= d->dev_len &&
                _strnicmp(src, d->dev_prefix, d->dev_len) == 0 &&
                (src_len == d->dev_len || src[d->dev_len] == '\\')) {
                size_t tail_len = src_len - d->dev_len;
                if (2 + tail_len >= dst_cap) {
                    tail_len = dst_cap - 3;
                }
                dst[0] = d->letter;
                dst[1] = ':';
                memcpy(dst + 2, src + d->dev_len, tail_len);
                dst[2 + tail_len] = '\0';
                return 2 + tail_len;
            }
        }
    }
    size_t copy = src_len < dst_cap ? src_len : (dst_cap - 1);
    memcpy(dst, src, copy);
    dst[copy] = '\0';
    return copy;
}

static uint32_t obj_slot(uint64_t handle, uint32_t cap) {
    uint64_t h = (handle ^ (handle >> 17)) * 0xbf58476d1ce4e5b9ULL;
    return (uint32_t)((h ^ (h >> 31)) & (cap - 1u));
}

static void obj_cache_put(etw_obj_entry_t *cache, uint32_t cap, uint64_t handle,
                          const char *path, size_t len) {
    if (handle == 0 || !path || len == 0) {
        return;
    }
    etw_obj_entry_t *e = &cache[obj_slot(handle, cap)];
    e->handle = handle;
    e->path_hash = negam_hash_path(path, len, 1);
    e->path_flags = negam_classify_path_flags(path, len);
    if (len >= NEGAM_DETAIL_CAP) {
        size_t off = len - (NEGAM_DETAIL_CAP - 1);
        memcpy(e->path, path + off, NEGAM_DETAIL_CAP - 1);
        e->path[NEGAM_DETAIL_CAP - 1] = '\0';
        e->path_len = NEGAM_DETAIL_CAP - 1;
    } else {
        memcpy(e->path, path, len);
        e->path[len] = '\0';
        e->path_len = (uint16_t)len;
    }
}

static const etw_obj_entry_t *obj_cache_get(const etw_obj_entry_t *cache, uint32_t cap,
                                            uint64_t handle) {
    if (handle == 0) {
        return NULL;
    }
    const etw_obj_entry_t *e = &cache[obj_slot(handle, cap)];
    return (e->handle == handle && e->path_len > 0) ? e : NULL;
}

static void obj_cache_del(etw_obj_entry_t *cache, uint32_t cap, uint64_t handle) {
    if (handle == 0) {
        return;
    }
    etw_obj_entry_t *e = &cache[obj_slot(handle, cap)];
    if (e->handle == handle) {
        e->handle = 0;
        e->path_len = 0;
    }
}

static int guid_eq(const GUID *a, const GUID *b) {
    return memcmp(a, b, sizeof(GUID)) == 0;
}

static uint64_t filetime_to_unix_ns(LONGLONG raw_ts) {
    const uint64_t epoch_diff = 116444736000000000ULL;
    uint64_t u = (uint64_t)raw_ts;
    if (u < epoch_diff) {
        return 0;
    }
    return (u - epoch_diff) * 100ULL;
}

static bool tdh_read_prop(PEVENT_RECORD rec, const wchar_t *name, void *buf, ULONG buf_size,
                          ULONG *out_size) {
    PROPERTY_DATA_DESCRIPTOR desc;
    memset(&desc, 0, sizeof(desc));
    desc.PropertyName = (ULONGLONG)(uintptr_t)name;
    desc.ArrayIndex = ULONG_MAX;

    ULONG needed = 0;
    if (TdhGetPropertySize(rec, 0, NULL, 1, &desc, &needed) != ERROR_SUCCESS ||
        needed == 0 || needed > buf_size) {
        return false;
    }
    if (TdhGetProperty(rec, 0, NULL, 1, &desc, needed, (PBYTE)buf) != ERROR_SUCCESS) {
        return false;
    }
    if (out_size) {
        *out_size = needed;
    }
    return true;
}

static size_t utf16_to_ascii(const wchar_t *wsrc, ULONG byte_len, char *dst, size_t dst_cap) {
    if (!wsrc || byte_len < 2 || dst_cap == 0) {
        if (dst_cap > 0) {
            dst[0] = '\0';
        }
        return 0;
    }
    size_t wchars = byte_len / sizeof(wchar_t);
    size_t out = 0;
    for (size_t i = 0; i < wchars && out + 1 < dst_cap; ++i) {
        wchar_t wc = wsrc[i];
        if (wc == 0) {
            break;
        }
        dst[out++] = (wc < 128) ? (char)wc : '?';
    }
    dst[out] = '\0';
    return out;
}

/* ---- Registry key-name cache ------------------------------------------------------- */

static etw_reg_entry_t *reg_set(etw_ctx_t *ctx, uint64_t key_obj) {
    return &ctx->reg_cache[obj_slot(key_obj, ETW_REG_SETS) * ETW_REG_WAYS];
}

static void reg_cache_put(etw_ctx_t *ctx, uint64_t key_obj, const char *name, size_t len) {
    if (key_obj == 0 || !name || len == 0) {
        return;
    }
    etw_reg_entry_t *set = reg_set(ctx, key_obj);
    etw_reg_entry_t *e = NULL;
    for (uint32_t w = 0; w < ETW_REG_WAYS && !e; ++w) {
        if (set[w].key_obj == key_obj) {
            e = &set[w];
        }
    }
    if (!e) { /* an empty way, else the least recently used one */
        e = &set[0];
        for (uint32_t w = 0; w < ETW_REG_WAYS; ++w) {
            if (set[w].key_obj == 0) {
                e = &set[w];
                break;
            }
            if (set[w].last_use < e->last_use) {
                e = &set[w];
            }
        }
    }
    if (len >= ETW_REG_NAME_CAP) { /* keep the tail: the value-bearing end matters for rules */
        name += len - (ETW_REG_NAME_CAP - 1);
        len = ETW_REG_NAME_CAP - 1;
    }
    memmove(e->name, name, len); /* name may point into another cache entry */
    e->name[len] = '\0';
    e->len = (uint16_t)len;
    e->key_obj = key_obj;
    e->last_use = ++ctx->reg_tick;
}

static const etw_reg_entry_t *reg_cache_get(etw_ctx_t *ctx, uint64_t key_obj) {
    if (key_obj == 0) {
        return NULL;
    }
    etw_reg_entry_t *set = reg_set(ctx, key_obj);
    for (uint32_t w = 0; w < ETW_REG_WAYS; ++w) {
        if (set[w].key_obj == key_obj && set[w].len > 0) {
            set[w].last_use = ++ctx->reg_tick;
            return &set[w];
        }
    }
    return NULL;
}

/* Minimal bounded reader for the fixed-layout Kernel-Registry v0 payloads (OpenKey/CreateKey
 * are high-volume, so avoid TDH there). */
typedef struct {
    const uint8_t *p;
    size_t left;
    size_t ptr_size;
} etw_payload_t;

static bool payload_ptr(etw_payload_t *pl, uint64_t *out) {
    if (pl->left < pl->ptr_size) {
        return false;
    }
    uint64_t v = 0;
    if (pl->ptr_size == 4) {
        uint32_t v32;
        memcpy(&v32, pl->p, 4);
        v = v32;
    } else {
        memcpy(&v, pl->p, 8);
    }
    pl->p += pl->ptr_size;
    pl->left -= pl->ptr_size;
    *out = v;
    return true;
}

static bool payload_u32(etw_payload_t *pl, uint32_t *out) {
    if (pl->left < 4) {
        return false;
    }
    memcpy(out, pl->p, 4);
    pl->p += 4;
    pl->left -= 4;
    return true;
}

/* Read a NUL-terminated UTF-16 string, ASCII-folded into dst. */
static bool payload_wstr(etw_payload_t *pl, char *dst, size_t dst_cap, size_t *out_len) {
    size_t out = 0;
    while (pl->left >= 2) {
        uint16_t wc;
        memcpy(&wc, pl->p, 2);
        pl->p += 2;
        pl->left -= 2;
        if (wc == 0) {
            dst[out] = '\0';
            *out_len = out;
            return true;
        }
        if (out + 1 < dst_cap) {
            dst[out++] = (wc < 128) ? (char)wc : '?';
        }
    }
    return false;
}

static bool is_abs_reg_name(const char *s, size_t len) {
    return len >= 10 && _strnicmp(s, "\\REGISTRY\\", 10) == 0;
}

/* Join base + '\\' + rel into dst (rel may be empty). Returns length. */
static size_t reg_join(const char *base, size_t blen, const char *rel, size_t rlen,
                       char *dst, size_t dst_cap) {
    size_t n = 0;
    if (blen >= dst_cap) {
        blen = dst_cap - 1;
    }
    memmove(dst, base, blen); /* base may alias dst */
    n = blen;
    if (rlen > 0 && n + 1 < dst_cap) {
        if (n > 0 && dst[n - 1] != '\\') {
            dst[n++] = '\\';
        }
        size_t take = rlen < dst_cap - 1 - n ? rlen : dst_cap - 1 - n;
        memcpy(dst + n, rel, take);
        n += take;
    }
    dst[n] = '\0';
    return n;
}

static void reg_cache_forget(etw_ctx_t *ctx, uint64_t key_obj) {
    etw_reg_entry_t *set = reg_set(ctx, key_obj);
    for (uint32_t w = 0; w < ETW_REG_WAYS; ++w) {
        if (set[w].key_obj == key_obj) {
            set[w].key_obj = 0;
            set[w].len = 0;
        }
    }
}

/* Queue an unresolved open or value write. A full queue gives up on its oldest entry. */
static void reg_pending_add(etw_ctx_t *ctx, uint8_t kind, uint64_t wait_obj, uint64_t child_obj,
                            uint64_t ts_ns, const char *suffix, size_t len,
                            const negam_event_t *evt) {
    etw_reg_pending_t *p = &ctx->reg_pending[ctx->reg_pending_pos++ % ETW_REG_PENDING_CAP];
    if (p->kind == ETW_PEND_SET) { /* evicted unresolved: send it with the value name only */
        ctx->reg_cache_misses++;
        negam_ringbuf_push(ctx->rb, &p->evt);
    }
    if (p->kind == ETW_PEND_NONE) {
        ctx->reg_pending_count++;
    }
    if (len >= ETW_REG_NAME_CAP) {
        suffix += len - (ETW_REG_NAME_CAP - 1);
        len = ETW_REG_NAME_CAP - 1;
    }
    p->kind = kind;
    p->wait_obj = wait_obj;
    p->child_obj = child_obj;
    p->ts_ns = ts_ns;
    memcpy(p->suffix, suffix, len);
    p->suffix[len] = '\0';
    p->len = (uint16_t)len;
    if (evt) {
        p->evt = *evt;
    }
}

static void reg_pending_clear(etw_ctx_t *ctx, etw_reg_pending_t *p) {
    p->kind = ETW_PEND_NONE;
    ctx->reg_pending_count--;
}

static void apply_path_to_event(const etw_ctx_t *ctx, negam_event_t *evt,
                                const char *path, size_t len);

/* A key name became known: complete the opens and value writes that were waiting for it.
 * Completed opens name further keys, so keep going until nothing more resolves. */
static void reg_pending_resolve(etw_ctx_t *ctx, uint64_t key_obj) {
    uint64_t work[ETW_REG_PENDING_CAP + 1];
    uint32_t nwork = 0;
    work[nwork++] = key_obj;
    while (nwork > 0 && ctx->reg_pending_count > 0) {
        uint64_t obj = work[--nwork];
        for (uint32_t i = 0; i < ETW_REG_PENDING_CAP; ++i) {
            etw_reg_pending_t *p = &ctx->reg_pending[i];
            if (p->kind == ETW_PEND_NONE || p->wait_obj != obj) {
                continue;
            }
            const etw_reg_entry_t *known = reg_cache_get(ctx, obj);
            if (!known) {
                return;
            }
            char full[1024];
            size_t flen = reg_join(known->name, known->len, p->suffix, p->len, full, sizeof(full));
            if (p->kind == ETW_PEND_OPEN) {
                reg_cache_put(ctx, p->child_obj, full, flen);
                if (nwork < ETW_REG_PENDING_CAP + 1) {
                    work[nwork++] = p->child_obj;
                }
            } else {
                apply_path_to_event(NULL, &p->evt, full, flen);
                ctx->reg_late_resolved++;
                negam_ringbuf_push(ctx->rb, &p->evt);
            }
            reg_pending_clear(ctx, p);
        }
    }
}

/* Give up on entries older than ETW_REG_PENDING_NS: value writes go out with the value name
 * only (as before), opens are dropped. */
static void reg_pending_expire(etw_ctx_t *ctx, uint64_t now_ns, bool all) {
    if (ctx->reg_pending_count == 0) {
        return;
    }
    for (uint32_t i = 0; i < ETW_REG_PENDING_CAP; ++i) {
        etw_reg_pending_t *p = &ctx->reg_pending[i];
        if (p->kind == ETW_PEND_NONE ||
            (!all && (now_ns < p->ts_ns || now_ns - p->ts_ns < ETW_REG_PENDING_NS))) {
            continue;
        }
        if (p->kind == ETW_PEND_SET) {
            ctx->reg_cache_misses++;
            negam_ringbuf_push(ctx->rb, &p->evt);
        }
        reg_pending_clear(ctx, p);
    }
}

/* CreateKey (1) / OpenKey (2): BaseObject, KeyObject, Status, Disposition, BaseName, RelativeName */
static void reg_on_open(etw_ctx_t *ctx, PEVENT_RECORD record, uint64_t ts_ns) {
    etw_payload_t pl = {(const uint8_t *)record->UserData, record->UserDataLength,
                        (record->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4u : 8u};
    uint64_t base_obj = 0, key_obj = 0;
    uint32_t status = 0, disposition = 0;
    char base[512], rel[512], full[512];
    size_t blen = 0, rlen = 0;
    if (!payload_ptr(&pl, &base_obj) || !payload_ptr(&pl, &key_obj) ||
        !payload_u32(&pl, &status) || !payload_u32(&pl, &disposition) ||
        !payload_wstr(&pl, base, sizeof(base), &blen) ||
        !payload_wstr(&pl, rel, sizeof(rel), &rlen)) {
        return;
    }
    (void)disposition;
    if (status != 0 || key_obj == 0) {
        return;
    }
    size_t flen;
    if (is_abs_reg_name(rel, rlen)) {
        flen = reg_join(rel, rlen, NULL, 0, full, sizeof(full));
    } else if (blen > 0) {
        flen = reg_join(base, blen, rel, rlen, full, sizeof(full));
    } else {
        const etw_reg_entry_t *parent = reg_cache_get(ctx, base_obj);
        if (!parent) {
            /* Parent not known (yet): its open may still be in another CPU's buffer.
             * KeyObject addresses are reused, so drop any stale name for this one. */
            reg_cache_forget(ctx, key_obj);
            reg_pending_add(ctx, ETW_PEND_OPEN, base_obj, key_obj, ts_ns, rel, rlen, NULL);
            return;
        }
        flen = reg_join(parent->name, parent->len, rel, rlen, full, sizeof(full));
    }
    reg_cache_put(ctx, key_obj, full, flen);
    reg_pending_resolve(ctx, key_obj);
}

static void apply_path_to_event(const etw_ctx_t *ctx, negam_event_t *evt,
                                const char *path, size_t len) {
    if (!path || len == 0) {
        return;
    }
    char norm[1024];
    size_t nlen = normalize_device_path(ctx, path, len, norm, sizeof(norm));
    evt->path_hash = negam_hash_path(norm, nlen, 1);
    evt->flags |= negam_classify_path_flags(norm, nlen);
    if (nlen >= NEGAM_DETAIL_CAP) {
        size_t offset = nlen - (NEGAM_DETAIL_CAP - 1);
        negam_event_set_detail(evt, norm + offset, NEGAM_DETAIL_CAP - 1);
    } else {
        negam_event_set_detail(evt, norm, nlen);
    }
}

static void WINAPI etw_event_callback(PEVENT_RECORD record) {
    etw_ctx_t *ctx = (etw_ctx_t *)record->UserContext;
    if (!ctx || !negam_atomic_load_relaxed(&ctx->running)) {
        return;
    }

    negam_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.ts_ns = filetime_to_unix_ns(record->EventHeader.TimeStamp.QuadPart);
    evt.pid = (uint32_t)record->EventHeader.ProcessId;

    const GUID *prov = &record->EventHeader.ProviderId;
    USHORT eid = record->EventHeader.EventDescriptor.Id;

    wchar_t wbuf[1024];
    char abuf[1024];
    ULONG prop_len = 0;

    if (guid_eq(prov, &GUID_KERNEL_PROCESS)) {
        if (eid == 1) {
            evt.type = NEGAM_EVT_PROC_EXEC;
            evt.flags |= NEGAM_FLAG_NEW_PROC;
            uint32_t val = 0;
            if (tdh_read_prop(record, L"ProcessID", &val, sizeof(val), NULL)) {
                evt.pid = val;
            }
            if (tdh_read_prop(record, L"ParentProcessID", &val, sizeof(val), NULL)) {
                evt.ppid = val;
            }
            uint32_t elevated = 0;
            if (tdh_read_prop(record, L"ProcessTokenIsElevated", &elevated, sizeof(elevated), NULL) &&
                elevated != 0) {
                evt.flags |= NEGAM_FLAG_ELEVATED;
            }
            if (tdh_read_prop(record, L"ImageName", wbuf, sizeof(wbuf), &prop_len)) {
                size_t len = utf16_to_ascii(wbuf, prop_len, abuf, sizeof(abuf));
                apply_path_to_event(ctx, &evt, abuf, len);
            } else {
                negam_event_set_detail(&evt, "etw:proc_start", 14);
            }
        } else if (eid == 2) {
            evt.type = NEGAM_EVT_PROC_EXIT;
            uint32_t val = 0;
            if (tdh_read_prop(record, L"ProcessID", &val, sizeof(val), NULL) && val > 0) {
                evt.pid = val;
            }
            negam_event_set_detail(&evt, "etw:proc_stop", 13);
        } else {
            return;
        }
    } else if (guid_eq(prov, &GUID_KERNEL_FILE)) {
        uint64_t fobj = 0;
        tdh_read_prop(record, L"FileObject", &fobj, sizeof(fobj), NULL);

        /* NameCreate (10) / Create (12): cache FileObject -> normalized FileName */
        if (eid == 10 || eid == 12) {
            if (fobj && tdh_read_prop(record, L"FileName", wbuf, sizeof(wbuf), &prop_len)) {
                size_t len = utf16_to_ascii(wbuf, prop_len, abuf, sizeof(abuf));
                char norm[1024];
                size_t nlen = normalize_device_path(ctx, abuf, len, norm, sizeof(norm));
                obj_cache_put(ctx->file_cache, ETW_FILE_CACHE_CAP, fobj, norm, nlen);
            }
            return;
        }
        if (eid == 13 || eid == 14) { /* Cleanup / Close */
            obj_cache_del(ctx->file_cache, ETW_FILE_CACHE_CAP, fobj);
            return;
        }

        if (eid == 16) {
            /* Paging writes are the cache manager / mapped-page writer flushing data that a
             * process already wrote (that write was reported then). They run as PID 4 with
             * stale or no paths: skip them. SMB-server (srv2) writes are not paging I/O. */
            uint32_t io_flags = 0;
            if (tdh_read_prop(record, L"IOFlags", &io_flags, sizeof(io_flags), NULL) &&
                (io_flags & ETW_IRP_PAGING_IO)) {
                ctx->paging_writes_skipped++;
                return;
            }
            evt.type = NEGAM_EVT_FILE_WRITE;
            uint32_t io_sz = 0;
            if (tdh_read_prop(record, L"IOSize", &io_sz, sizeof(io_sz), NULL)) {
                evt.bytes = io_sz;
            }
        /* Use RenamePath (27) and DeletePath (26) only to avoid 19/27 and 18/26 double-counting */
        } else if (eid == 27) {
            evt.type = NEGAM_EVT_FILE_RENAME;
        } else if (eid == 26) {
            evt.type = NEGAM_EVT_FILE_DELETE;
        } else {
            return;
        }

        const wchar_t *path_prop = (eid == 26 || eid == 27) ? L"FilePath" : L"FileName";
        if (tdh_read_prop(record, path_prop, wbuf, sizeof(wbuf), &prop_len) ||
            (eid != 16 && tdh_read_prop(record, L"FileName", wbuf, sizeof(wbuf), &prop_len))) {
            size_t len = utf16_to_ascii(wbuf, prop_len, abuf, sizeof(abuf));
            apply_path_to_event(ctx, &evt, abuf, len);
        } else {
            const etw_obj_entry_t *cached = obj_cache_get(ctx->file_cache, ETW_FILE_CACHE_CAP, fobj);
            if (cached) {
                evt.path_hash = cached->path_hash;
                evt.flags |= cached->path_flags;
                negam_event_set_detail(&evt, cached->path, cached->path_len);
            } else {
                ctx->file_cache_misses++;
                evt.path_hash = fobj;
                negam_event_set_detail(&evt, "etw:file_op", 11);
            }
        }
    } else if (guid_eq(prov, &GUID_KERNEL_NETWORK) && (eid == 15 || eid == 31)) {
        /* Accepted inbound TCP (15 = IPv4, 31 = IPv6): local = saddr:sport, remote = daddr.
         * Only SMB (445/139) is forwarded: it arms R011's System-drop check. */
        uint16_t raw_sport = 0;
        if (!tdh_read_prop(record, L"sport", &raw_sport, sizeof(raw_sport), NULL)) {
            return;
        }
        uint16_t lport = ntohs(raw_sport);
        if (lport != 445u && lport != 139u) {
            return;
        }
        bool v6 = (eid == 31);
        tdh_read_prop(record, L"daddr", evt.dst_ip, v6 ? 16 : 4, NULL);
        evt.type = NEGAM_EVT_NET_ACCEPT;
        evt.dst_port = lport;
        evt.flags = NEGAM_FLAG_INBOUND | (v6 ? NEGAM_FLAG_IPV6 : 0);
        ctx->smb_accepts++;
        negam_event_set_detail(&evt, "etw:smb_accept", 14);
    } else if (guid_eq(prov, &GUID_KERNEL_NETWORK)) {
        bool is_v6 = (eid == 26 || eid == 28 || eid == 29 || eid == 32);
        bool is_disconnect = (eid == 13 || eid == 29);
        /* 16/32 = SYN retransmit ("reconnect attempt"): the only connect-side event with an
         * address for attempts that never complete (filtered ports, dead C2 servers). */
        bool is_retry = (eid == 16 || eid == 32);
        if (eid == 12 || eid == 28 || is_retry) {
            evt.type = NEGAM_EVT_NET_CONNECT;
        } else if (eid == 10 || eid == 26) {
            evt.type = NEGAM_EVT_NET_SEND;
        } else if (!is_disconnect) {
            return;
        }
        evt.flags = NEGAM_FLAG_OUTBOUND | (is_v6 ? NEGAM_FLAG_IPV6 : 0);

        /* Kernel-Network events often log from DPC/System context; prefer payload PID */
        uint32_t net_pid = 0;
        if (tdh_read_prop(record, L"PID", &net_pid, sizeof(net_pid), NULL) && net_pid > 0) {
            evt.pid = net_pid;
        }

        uint32_t sz = 0;
        if (!is_disconnect && tdh_read_prop(record, L"size", &sz, sizeof(sz), NULL)) {
            evt.bytes = sz;
        }
        uint16_t raw_port = 0;
        if (tdh_read_prop(record, L"dport", &raw_port, sizeof(raw_port), NULL)) {
            evt.dst_port = ntohs(raw_port);
        }
        /* Source port: makes the fallback connection key unique per connection (connid is
         * 0 on current Windows builds) */
        uint16_t raw_sport = 0;
        tdh_read_prop(record, L"sport", &raw_sport, sizeof(raw_sport), NULL);
        if (is_v6) {
            tdh_read_prop(record, L"daddr", evt.dst_ip, 16, NULL);
        } else {
            tdh_read_prop(record, L"daddr", evt.dst_ip, 4, NULL);
        }
        /* Skip loopback (127.0.0.0/8 or ::1) */
        if (!is_v6 && evt.dst_ip[0] == 127) {
            return;
        }
        if (is_v6) {
            int nonz = 0;
            for (int i = 0; i < 15; ++i) {
                nonz |= evt.dst_ip[i];
            }
            if (nonz == 0 && evt.dst_ip[15] == 1) {
                return;
            }
        }
        /* Track outbound connections (prefer kernel connid; fallback to IP/port/PID hash) */
        uint64_t connid = 0;
        uint64_t ckey = 0;
        if (tdh_read_prop(record, L"connid", &connid, sizeof(connid), NULL) && connid != 0) {
            ckey = connid;
            evt.aux_hash = connid; /* raw-mode diagnostics */
        } else {
            ctx->connid_fallbacks++;
            ckey = negam_hash64(evt.dst_ip, 16) ^
                   ((uint64_t)evt.pid << 32) ^ ((uint64_t)evt.dst_port << 16) ^ raw_sport;
        }
        ckey &= ~ETW_CONN_RETRY_BIT;
        if (ckey == 0) {
            ckey = 1ULL;
        }
        uint32_t cbase = obj_slot(ckey, ETW_CONN_CACHE_CAP);
        if (is_disconnect) {
            for (uint32_t p = 0; p < 4u; ++p) {
                uint32_t idx = (cbase + p) & (ETW_CONN_CACHE_CAP - 1u);
                if ((ctx->outbound_conns[idx] & ~ETW_CONN_RETRY_BIT) == ckey) {
                    ctx->outbound_conns[idx] = 0;
                    break;
                }
            }
            return;
        }
        if (evt.type == NEGAM_EVT_NET_CONNECT) {
            /* A connection that needed SYN retries is reported once, at its first retry; its
             * completion (12/28) then only clears the retry mark so sends match. Completed
             * connects are always reported: keys can repeat (fallback key = IP/port/PID). */
            for (uint32_t p = 0; p < 4u; ++p) {
                uint32_t idx = (cbase + p) & (ETW_CONN_CACHE_CAP - 1u);
                uint64_t cur = ctx->outbound_conns[idx];
                bool fresh = evt.ts_ns >= ctx->outbound_ts[idx] &&
                             evt.ts_ns - ctx->outbound_ts[idx] < ETW_RETRY_SPAN_NS;
                if (cur == (ckey | ETW_CONN_RETRY_BIT) && fresh) {
                    if (!is_retry) {
                        ctx->outbound_conns[idx] = ckey; /* same attempt completed */
                    }
                    return; /* already reported at its first retry */
                }
                if (is_retry && cur == ckey && fresh) {
                    return; /* retransmit on a connection just reported as completed */
                }
            }
            uint64_t store = is_retry ? (ckey | ETW_CONN_RETRY_BIT) : ckey;
            bool placed = false;
            for (uint32_t p = 0; p < 4u; ++p) {
                uint32_t idx = (cbase + p) & (ETW_CONN_CACHE_CAP - 1u);
                uint64_t cur = ctx->outbound_conns[idx];
                if (cur == 0 || (cur & ~ETW_CONN_RETRY_BIT) == ckey) {
                    ctx->outbound_conns[idx] = store;
                    ctx->outbound_ts[idx] = evt.ts_ns;
                    placed = true;
                    break;
                }
            }
            if (!placed) {
                uint32_t idx = (cbase + (ctx->conn_evict_cursor++ & 3u)) & (ETW_CONN_CACHE_CAP - 1u);
                ctx->outbound_conns[idx] = store;
                ctx->outbound_ts[idx] = evt.ts_ns;
            }
            if (is_retry) {
                ctx->conn_retries++;
            }
        } else {
            bool found = false;
            for (uint32_t p = 0; p < 4u; ++p) {
                if (ctx->outbound_conns[(cbase + p) & (ETW_CONN_CACHE_CAP - 1u)] == ckey) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                ctx->unmatched_sends++;
                return;
            }
        }
        negam_event_set_detail(&evt, evt.type == NEGAM_EVT_NET_CONNECT ? "etw:net_connect" : "etw:net_send",
                               evt.type == NEGAM_EVT_NET_CONNECT ? 15 : 12);
    } else if (guid_eq(prov, &GUID_KERNEL_REGISTRY)) {
        UCHAR ver = record->EventHeader.EventDescriptor.Version;
        if ((eid == 1 || eid == 2) && ver == 0) { /* CreateKey / OpenKey */
            reg_on_open(ctx, record, evt.ts_ns);
            reg_pending_expire(ctx, evt.ts_ns, false);
            return;
        }
        if (eid != 5) { /* SetValueKey */
            return;
        }
        reg_pending_expire(ctx, evt.ts_ns, false);

        /* SetValueKey's KeyName is usually empty: resolve via the KeyObject cache */
        char full_reg[1024];
        char key_name[512];
        size_t klen = 0;
        size_t flen = 0;
        uint64_t key_obj = 0;
        tdh_read_prop(record, L"KeyObject", &key_obj, sizeof(key_obj), NULL);
        if (tdh_read_prop(record, L"KeyName", wbuf, sizeof(wbuf), &prop_len)) {
            klen = utf16_to_ascii(wbuf, prop_len, key_name, sizeof(key_name));
        }
        const etw_reg_entry_t *cached = reg_cache_get(ctx, key_obj);
        if (klen > 0 && is_abs_reg_name(key_name, klen)) {
            flen = reg_join(key_name, klen, NULL, 0, full_reg, sizeof(full_reg));
        } else if (cached) {
            flen = reg_join(cached->name, cached->len, key_name, klen, full_reg, sizeof(full_reg));
        } else {
            flen = reg_join(key_name, klen, NULL, 0, full_reg, sizeof(full_reg));
        }
        if (tdh_read_prop(record, L"ValueName", wbuf, sizeof(wbuf), &prop_len)) {
            size_t vlen = utf16_to_ascii(wbuf, prop_len, abuf, sizeof(abuf));
            if (vlen > 0) {
                flen = reg_join(full_reg, flen, abuf, vlen, full_reg, sizeof(full_reg));
            }
        }
        if (flen == 0) {
            return;
        }
        evt.type = NEGAM_EVT_REG_WRITE;
        apply_path_to_event(NULL, &evt, full_reg, flen);
        if (!cached && key_obj != 0 && !(klen > 0 && is_abs_reg_name(key_name, klen))) {
            /* Key not known yet: hold the write until its OpenKey shows up (or times out) */
            reg_pending_add(ctx, ETW_PEND_SET, key_obj, 0, evt.ts_ns, full_reg, flen, &evt);
            return;
        }
    } else {
        return;
    }

    negam_ringbuf_push(ctx->rb, &evt);
}

static void etw_worker(void *arg) {
    etw_ctx_t *ctx = (etw_ctx_t *)arg;
    ProcessTrace(&ctx->trace_handle, 1, NULL, NULL);
    negam_atomic_store_relaxed(&ctx->running, 0);
}

static void init_etw_props(etw_session_props_t *p) {
    memset(p, 0, sizeof(*p));
    p->props.Wnode.BufferSize = sizeof(*p);
    p->props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p->props.Wnode.ClientContext = 1;
    p->props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    p->props.BufferSize = 64;
    p->props.MinimumBuffers = 16;
    p->props.MaximumBuffers = 64;
    p->props.LoggerNameOffset = (ULONG)offsetof(etw_session_props_t, session_name);
    strncpy(p->session_name, NEGAM_ETW_SESSION_NAME, sizeof(p->session_name) - 1);
}

static int etw_init(negam_collector_t *self, negam_ringbuf_t *rb, const char *config) {
    (void)config;
    etw_ctx_t *ctx = (etw_ctx_t *)calloc(1, sizeof(*ctx));
    if (!ctx) {
        return -1;
    }
    ctx->rb = rb;
    ctx->trace_handle = INVALID_PROCESSTRACE_HANDLE;
    init_drive_map(ctx);
    self->rb = rb;
    self->ctx = ctx;
    return 0;
}

static int etw_start(negam_collector_t *self) {
    etw_ctx_t *ctx = (etw_ctx_t *)self->ctx;

    init_etw_props(&ctx->props);
    ControlTraceA(0, NEGAM_ETW_SESSION_NAME, &ctx->props.props, EVENT_TRACE_CONTROL_STOP);

    init_etw_props(&ctx->props);
    ULONG status = StartTraceA(&ctx->session_handle, NEGAM_ETW_SESSION_NAME, &ctx->props.props);
    if (status != ERROR_SUCCESS) {
        fprintf(stderr, "[negam:etw] StartTrace failed (err=%lu; run as Administrator)\n",
                (unsigned long)status);
        return -1;
    }

    /* Enable Process (0x10), File (0x0EB0), Network (IPv4|IPv6: 0x30),
     * Registry (SetValueKey 0x100 | CreateKey 0x1000 | OpenKey 0x2000). CloseKey is not
     * used: with out-of-order delivery a close can overtake the write it follows. */
    EnableTraceEx2(ctx->session_handle, &GUID_KERNEL_PROCESS, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                   TRACE_LEVEL_INFORMATION, 0x10, 0, 0, NULL);
    EnableTraceEx2(ctx->session_handle, &GUID_KERNEL_FILE, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                   TRACE_LEVEL_INFORMATION, 0x0EB0, 0, 0, NULL);
    EnableTraceEx2(ctx->session_handle, &GUID_KERNEL_NETWORK, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                   TRACE_LEVEL_INFORMATION, 0x30, 0, 0, NULL);
    EnableTraceEx2(ctx->session_handle, &GUID_KERNEL_REGISTRY, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                   TRACE_LEVEL_INFORMATION, 0x3100, 0, 0, NULL);

    EVENT_TRACE_LOGFILEA logfile;
    memset(&logfile, 0, sizeof(logfile));
    logfile.LoggerName = (LPSTR)NEGAM_ETW_SESSION_NAME;
    logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.EventRecordCallback = etw_event_callback;
    logfile.Context = ctx;

    ctx->trace_handle = OpenTraceA(&logfile);
    if (ctx->trace_handle == INVALID_PROCESSTRACE_HANDLE) {
        fprintf(stderr, "[negam:etw] OpenTrace failed (err=%lu)\n", (unsigned long)GetLastError());
        ControlTraceA(ctx->session_handle, NEGAM_ETW_SESSION_NAME, &ctx->props.props,
                      EVENT_TRACE_CONTROL_STOP);
        return -1;
    }

    negam_atomic_store_relaxed(&ctx->running, 1);
    ctx->thread = negam_thread_create(etw_worker, ctx);
    if (!ctx->thread) {
        negam_atomic_store_relaxed(&ctx->running, 0);
        CloseTrace(ctx->trace_handle);
        ctx->trace_handle = INVALID_PROCESSTRACE_HANDLE;
        ControlTraceA(ctx->session_handle, NEGAM_ETW_SESSION_NAME, &ctx->props.props,
                      EVENT_TRACE_CONTROL_STOP);
        return -1;
    }
    return 0;
}

static void etw_stop(negam_collector_t *self) {
    etw_ctx_t *ctx = (etw_ctx_t *)self->ctx;
    if (!ctx) {
        return;
    }
    negam_atomic_store_relaxed(&ctx->running, 0);
    if (ctx->trace_handle != INVALID_PROCESSTRACE_HANDLE) {
        CloseTrace(ctx->trace_handle);
        ctx->trace_handle = INVALID_PROCESSTRACE_HANDLE;
    }
    if (ctx->session_handle) {
        init_etw_props(&ctx->props);
        if (ControlTraceA(ctx->session_handle, NEGAM_ETW_SESSION_NAME, &ctx->props.props,
                          EVENT_TRACE_CONTROL_QUERY) == ERROR_SUCCESS) {
            if (ctx->props.props.EventsLost > 0) {
                fprintf(stderr, "[negam:etw] WARNING: ETW session lost %lu events\n",
                        (unsigned long)ctx->props.props.EventsLost);
            }
        }
        init_etw_props(&ctx->props);
        ControlTraceA(ctx->session_handle, NEGAM_ETW_SESSION_NAME, &ctx->props.props,
                      EVENT_TRACE_CONTROL_STOP);
        ctx->session_handle = 0;
    }
    if (ctx->thread) {
        negam_thread_join(ctx->thread);
        ctx->thread = NULL;
    }
    reg_pending_expire(ctx, 0, true); /* callback thread is gone: send what is still waiting */
    if (!ctx->stats_printed) {
        ctx->stats_printed = 1;
        fprintf(stderr,
                "[negam:etw] unresolved FileObject misses=%llu, paging writes skipped=%llu, "
                "unresolved registry keys=%llu (late-resolved %llu), SYN-retry connects=%llu, "
                "connid fallbacks=%llu, inbound SMB accepts=%llu, "
                "ignored inbound/unmatched sends=%llu\n",
                (unsigned long long)ctx->file_cache_misses,
                (unsigned long long)ctx->paging_writes_skipped,
                (unsigned long long)ctx->reg_cache_misses,
                (unsigned long long)ctx->reg_late_resolved,
                (unsigned long long)ctx->conn_retries,
                (unsigned long long)ctx->connid_fallbacks,
                (unsigned long long)ctx->smb_accepts,
                (unsigned long long)ctx->unmatched_sends);
    }
}

static void etw_destroy(negam_collector_t *self) {
    if (!self) {
        return;
    }
    etw_stop(self);
    free(self->ctx);
    free(self);
}

static const negam_collector_ops_t g_win_etw_ops = {
    .name = "win_etw",
    .init = etw_init,
    .start = etw_start,
    .stop = etw_stop,
    .destroy = etw_destroy
};

negam_collector_t *negam_collector_win_etw_create(void) {
    negam_collector_t *c = (negam_collector_t *)calloc(1, sizeof(*c));
    if (!c) {
        return NULL;
    }
    c->ops = &g_win_etw_ops;
    return c;
}

#endif /* _WIN32 */
