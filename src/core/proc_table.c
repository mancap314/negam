#include "negam/proc_table.h"

#include <stdlib.h>
#include <string.h>

#define NEGAM_PROBE_LIMIT 16u

static bool is_pow2_u32(uint32_t x) {
    return x >= 16u && (x & (x - 1u)) == 0;
}

/* Fast integer mixer for PID hashing */
static uint32_t mix_pid(uint32_t pid) {
    pid ^= pid >> 16;
    pid *= 0x7feb352du;
    pid ^= pid >> 15;
    pid *= 0x846ca68bu;
    pid ^= pid >> 16;
    return pid;
}

int negam_proc_table_init(negam_proc_table_t *tbl, uint32_t capacity) {
    if (!tbl || !is_pow2_u32(capacity)) {
        return -1;
    }
    memset(tbl, 0, sizeof(*tbl));
    tbl->slots = (negam_proc_t *)calloc(capacity, sizeof(negam_proc_t));
    if (!tbl->slots) {
        return -1;
    }
    tbl->capacity = capacity;
    tbl->mask = capacity - 1u;
    return 0;
}

void negam_proc_table_destroy(negam_proc_table_t *tbl) {
    if (!tbl) {
        return;
    }
    free(tbl->slots);
    memset(tbl, 0, sizeof(*tbl));
}

negam_proc_t *negam_proc_table_find(negam_proc_table_t *tbl, uint32_t pid) {
    if (!tbl || !tbl->slots || pid == 0) {
        return NULL;
    }
    uint32_t idx = mix_pid(pid) & tbl->mask;
    for (uint32_t probe = 0; probe < NEGAM_PROBE_LIMIT; ++probe) {
        negam_proc_t *s = &tbl->slots[(idx + probe) & tbl->mask];
        if (!s->in_use) {
            return NULL;
        }
        if (s->pid == pid) {
            return s;
        }
    }
    return NULL;
}

negam_proc_t *negam_proc_table_get_or_create(negam_proc_table_t *tbl, uint32_t pid,
                                             uint64_t now_ns) {
    if (!tbl || !tbl->slots || pid == 0) {
        return NULL;
    }
    uint32_t idx = mix_pid(pid) & tbl->mask;
    negam_proc_t *free_slot = NULL;
    negam_proc_t *evict_slot = NULL;

    for (uint32_t probe = 0; probe < NEGAM_PROBE_LIMIT; ++probe) {
        negam_proc_t *s = &tbl->slots[(idx + probe) & tbl->mask];
        if (!s->in_use) {
            if (!free_slot) {
                free_slot = s;
            }
            break;
        }
        if (s->pid == pid) {
            s->last_seen_ns = now_ns;
            return s;
        }
        /* Prefer evicting exited processes, otherwise oldest last_seen_ns */
        if (!evict_slot) {
            evict_slot = s;
        } else if (!s->alive && evict_slot->alive) {
            evict_slot = s;
        } else if (s->alive == evict_slot->alive && s->last_seen_ns < evict_slot->last_seen_ns) {
            evict_slot = s;
        }
    }

    negam_proc_t *target = free_slot ? free_slot : evict_slot;
    if (!target) {
        return NULL;
    }
    if (target->in_use) {
        tbl->evictions++;
    } else {
        tbl->active_count++;
    }

    memset(target, 0, sizeof(*target));
    target->pid = pid;
    target->alive = 1;
    target->in_use = 1;
    target->first_seen_ns = now_ns;
    target->last_seen_ns = now_ns;
    target->window_start_ns = now_ns;
    return target;
}

void negam_proc_table_mark_exit(negam_proc_table_t *tbl, uint32_t pid, uint64_t now_ns) {
    negam_proc_t *p = negam_proc_table_find(tbl, pid);
    if (p) {
        p->alive = 0;
        p->last_seen_ns = now_ns;
    }
}

void negam_proc_window_tick(negam_proc_t *p, uint64_t now_ns, uint64_t window_ns) {
    if (!p || window_ns == 0) {
        return;
    }
    if (now_ns < p->window_start_ns || (now_ns - p->window_start_ns) >= window_ns) {
        p->window_start_ns = now_ns;
        p->file_writes = 0;
        p->file_renames = 0;
        p->file_deletes = 0;
        p->net_connects = 0;
        p->net_bytes_out = 0;
        p->dst_bloom64 = 0;
        p->file_bloom64 = 0;
        memset(p->recent_writes, 0, sizeof(p->recent_writes));
        p->recent_write_pos = 0;
        p->ext_appends = 0;
    }
}
