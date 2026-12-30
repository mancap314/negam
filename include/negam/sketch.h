#ifndef NEGAM_SKETCH_H
#define NEGAM_SKETCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Fixed-memory Count-Min Sketch (4 rows x 1024 cols = 16 KiB).
 * Provides O(1) frequency estimation with periodic halving decay.
 */
#define NEGAM_CMS_DEPTH 4u
#define NEGAM_CMS_WIDTH 1024u /* Power of 2 */
#define NEGAM_CMS_MASK  (NEGAM_CMS_WIDTH - 1u)

typedef struct {
    uint32_t table[NEGAM_CMS_DEPTH][NEGAM_CMS_WIDTH];
    uint64_t last_decay_ns;
    uint64_t decay_interval_ns;
} negam_cms_t;

void negam_cms_init(negam_cms_t *cms, uint64_t decay_interval_ns);
void negam_cms_maybe_decay(negam_cms_t *cms, uint64_t now_ns);
uint32_t negam_cms_add(negam_cms_t *cms, uint64_t key, uint32_t delta);
uint32_t negam_cms_query(const negam_cms_t *cms, uint64_t key);

/*
 * Fixed-memory Welford online C2 beaconing tracker (1024 slots).
 * Tracks inter-arrival mean and variance per (pid, dst_key) in O(1).
 */
#define NEGAM_BEACON_SLOTS 1024u /* Power of 2 */
#define NEGAM_BEACON_MASK  (NEGAM_BEACON_SLOTS - 1u)

typedef struct {
    uint64_t key;
    uint64_t last_ts_ns;
    uint32_t count;
    uint32_t in_use;
    double   mean_s;
    double   m2_s;
} negam_beacon_slot_t;

typedef struct {
    negam_beacon_slot_t slots[NEGAM_BEACON_SLOTS];
} negam_beacon_table_t;

typedef struct {
    bool     is_beacon;
    uint32_t sample_count;
    double   mean_interval_s;
    double   cv; /* Coefficient of variation (stddev / mean) */
} negam_beacon_result_t;

void negam_beacon_init(negam_beacon_table_t *tbl);

/*
 * Record an outbound connection timestamp for (pid, dst_hash) and evaluate
 * whether the inter-arrival times exhibit low-jitter periodic C2 beaconing.
 */
void negam_beacon_observe(negam_beacon_table_t *tbl, uint32_t pid, uint64_t dst_hash,
                          uint64_t ts_ns, uint32_t min_samples, double max_cv,
                          negam_beacon_result_t *out);

#endif /* NEGAM_SKETCH_H */
