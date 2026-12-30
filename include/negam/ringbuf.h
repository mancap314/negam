#ifndef NEGAM_RINGBUF_H
#define NEGAM_RINGBUF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "negam/event.h"
#include "negam/platform.h"

#define NEGAM_RINGBUF_DEFAULT_CAP 65536u /* 65536 * 128B = 8 MiB */

typedef struct {
    NEGAM_ALIGNAS(64) negam_atomic_u64_t seq;
    negam_event_t event;
} negam_rb_slot_t;

typedef struct {
    negam_rb_slot_t *slots;
    uint64_t mask;
    uint64_t capacity;
    bool owns_memory;

    NEGAM_ALIGNAS(64) negam_atomic_u64_t head;
    NEGAM_ALIGNAS(64) negam_atomic_u64_t tail;
    NEGAM_ALIGNAS(64) negam_atomic_u64_t pushed;
    NEGAM_ALIGNAS(64) negam_atomic_u64_t popped;
    NEGAM_ALIGNAS(64) negam_atomic_u64_t dropped;
} negam_ringbuf_t;

typedef struct {
    uint64_t pushed;
    uint64_t popped;
    uint64_t dropped;
    uint64_t capacity;
} negam_rb_stats_t;

/*
 * Initialize a bounded lock-free MPSC ring buffer.
 * capacity must be a power of two >= 2.
 * Returns 0 on success, -1 on error.
 */
int negam_ringbuf_init(negam_ringbuf_t *rb, uint64_t capacity);
void negam_ringbuf_destroy(negam_ringbuf_t *rb);

/*
 * Non-blocking push (safe for multiple concurrent producers).
 * Returns true if enqueued, false if full (increments dropped counter).
 */
bool negam_ringbuf_push(negam_ringbuf_t *rb, const negam_event_t *evt);

/*
 * Non-blocking pop (single consumer).
 * Returns true if an event was popped, false if empty.
 */
bool negam_ringbuf_pop(negam_ringbuf_t *rb, negam_event_t *out);

void negam_ringbuf_stats(const negam_ringbuf_t *rb, negam_rb_stats_t *out);

#endif /* NEGAM_RINGBUF_H */
