#include "negam/sketch.h"

#include <math.h>
#include <string.h>

static uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

void negam_cms_init(negam_cms_t *cms, uint64_t decay_interval_ns) {
    if (!cms) {
        return;
    }
    memset(cms, 0, sizeof(*cms));
    cms->decay_interval_ns = decay_interval_ns;
}

void negam_cms_maybe_decay(negam_cms_t *cms, uint64_t now_ns) {
    if (!cms || cms->decay_interval_ns == 0) {
        return;
    }
    if (cms->last_decay_ns == 0) {
        cms->last_decay_ns = now_ns;
        return;
    }
    if (now_ns >= cms->last_decay_ns &&
        (now_ns - cms->last_decay_ns) >= cms->decay_interval_ns) {
        for (uint32_t r = 0; r < NEGAM_CMS_DEPTH; ++r) {
            for (uint32_t c = 0; c < NEGAM_CMS_WIDTH; ++c) {
                cms->table[r][c] >>= 1;
            }
        }
        cms->last_decay_ns = now_ns;
    }
}

uint32_t negam_cms_add(negam_cms_t *cms, uint64_t key, uint32_t delta) {
    if (!cms) {
        return 0;
    }
    uint32_t est = UINT32_MAX;
    uint64_t h = key;
    for (uint32_t r = 0; r < NEGAM_CMS_DEPTH; ++r) {
        h = splitmix64(h ^ ((uint64_t)(r + 1u) * 0x517cc1b727220a95ULL));
        uint32_t col = (uint32_t)(h & NEGAM_CMS_MASK);
        uint32_t cur = cms->table[r][col];
        uint32_t next = (UINT32_MAX - cur < delta) ? UINT32_MAX : (cur + delta);
        cms->table[r][col] = next;
        if (next < est) {
            est = next;
        }
    }
    return est;
}

uint32_t negam_cms_query(const negam_cms_t *cms, uint64_t key) {
    if (!cms) {
        return 0;
    }
    uint32_t est = UINT32_MAX;
    uint64_t h = key;
    for (uint32_t r = 0; r < NEGAM_CMS_DEPTH; ++r) {
        h = splitmix64(h ^ ((uint64_t)(r + 1u) * 0x517cc1b727220a95ULL));
        uint32_t col = (uint32_t)(h & NEGAM_CMS_MASK);
        if (cms->table[r][col] < est) {
            est = cms->table[r][col];
        }
    }
    return est;
}

void negam_beacon_init(negam_beacon_table_t *tbl) {
    if (!tbl) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
}

void negam_beacon_observe(negam_beacon_table_t *tbl, uint32_t pid, uint64_t dst_hash,
                          uint64_t ts_ns, uint32_t min_samples, double max_cv,
                          negam_beacon_result_t *out) {
    if (out) {
        memset(out, 0, sizeof(*out));
    }
    if (!tbl || !out || ts_ns == 0) {
        return;
    }

    uint64_t key = splitmix64(((uint64_t)pid << 32) ^ dst_hash);
    uint32_t idx = (uint32_t)(key & NEGAM_BEACON_MASK);

    /* Linear probe up to 8 slots, evicting oldest if full */
    negam_beacon_slot_t *slot = NULL;
    negam_beacon_slot_t *oldest = &tbl->slots[idx];
    for (uint32_t p = 0; p < 8u; ++p) {
        negam_beacon_slot_t *cand = &tbl->slots[(idx + p) & NEGAM_BEACON_MASK];
        if (!cand->in_use) {
            slot = cand;
            break;
        }
        if (cand->key == key) {
            slot = cand;
            break;
        }
        if (cand->last_ts_ns < oldest->last_ts_ns) {
            oldest = cand;
        }
    }

    if (!slot) {
        slot = oldest;
        memset(slot, 0, sizeof(*slot));
    }

    if (!slot->in_use) {
        slot->in_use = 1;
        slot->key = key;
        slot->last_ts_ns = ts_ns;
        slot->count = 0;
        slot->mean_s = 0.0;
        slot->m2_s = 0.0;
        return;
    }

    if (ts_ns <= slot->last_ts_ns) {
        return;
    }

    double dt_s = (double)(ts_ns - slot->last_ts_ns) / 1e9;
    slot->last_ts_ns = ts_ns;

    /* Ignore sub-100ms bursts (e.g. parallel HTTP) and >10min gaps */
    if (dt_s < 0.1 || dt_s > 600.0) {
        return;
    }

    /* Welford online mean & M2 update */
    slot->count++;
    double delta = dt_s - slot->mean_s;
    slot->mean_s += delta / (double)slot->count;
    double delta2 = dt_s - slot->mean_s;
    slot->m2_s += delta * delta2;

    out->sample_count = slot->count;
    out->mean_interval_s = slot->mean_s;

    if (slot->count >= min_samples && slot->mean_s >= 1.0 && slot->mean_s <= 300.0) {
        double variance = slot->m2_s / (double)(slot->count - 1u);
        double stddev = sqrt(variance > 0.0 ? variance : 0.0);
        double cv = stddev / slot->mean_s;
        out->cv = cv;
        if (cv <= max_cv) {
            out->is_beacon = true;
        }
    }
}
