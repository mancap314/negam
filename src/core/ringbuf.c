#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "negam/ringbuf.h"

#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <malloc.h>
#endif

static bool is_power_of_two(uint64_t x) {
    return x >= 2 && (x & (x - 1)) == 0;
}

static void *alloc_aligned64(size_t size) {
#if defined(_WIN32)
    return _aligned_malloc(size, 64);
#else
    void *ptr = NULL;
    if (posix_memalign(&ptr, 64, size) != 0) {
        return NULL;
    }
    return ptr;
#endif
}

static void free_aligned64(void *ptr) {
#if defined(_WIN32)
    _aligned_free(ptr);
#else
    free(ptr);
#endif
}

int negam_ringbuf_init(negam_ringbuf_t *rb, uint64_t capacity) {
    if (!rb || !is_power_of_two(capacity)) {
        return -1;
    }
    memset(rb, 0, sizeof(*rb));

    size_t bytes = (size_t)capacity * sizeof(negam_rb_slot_t);
    negam_rb_slot_t *slots = (negam_rb_slot_t *)alloc_aligned64(bytes);
    if (!slots) {
        return -1;
    }
    memset(slots, 0, bytes);

    for (uint64_t i = 0; i < capacity; ++i) {
        negam_atomic_store_relaxed(&slots[i].seq, i);
    }

    rb->slots = slots;
    rb->capacity = capacity;
    rb->mask = capacity - 1;
    rb->owns_memory = true;
    negam_atomic_store_relaxed(&rb->head, 0);
    negam_atomic_store_relaxed(&rb->tail, 0);
    negam_atomic_store_relaxed(&rb->pushed, 0);
    negam_atomic_store_relaxed(&rb->popped, 0);
    negam_atomic_store_relaxed(&rb->dropped, 0);
    return 0;
}

void negam_ringbuf_destroy(negam_ringbuf_t *rb) {
    if (!rb) {
        return;
    }
    if (rb->owns_memory && rb->slots) {
        free_aligned64(rb->slots);
    }
    rb->slots = NULL;
    rb->capacity = 0;
    rb->mask = 0;
    rb->owns_memory = false;
}

/*
 * Bounded Vyukov-style lock-free MPSC/MPMC ring buffer.
 * Zero heap allocations; sheds excess load atomically via dropped counter.
 */
bool negam_ringbuf_push(negam_ringbuf_t *rb, const negam_event_t *evt) {
    if (!rb || !rb->slots || !evt) {
        return false;
    }

    uint64_t pos = negam_atomic_load_relaxed(&rb->head);
    for (;;) {
        negam_rb_slot_t *slot = &rb->slots[pos & rb->mask];
        uint64_t seq = negam_atomic_load_acquire(&slot->seq);
        int64_t diff = (int64_t)(seq - pos);

        if (diff == 0) {
            if (negam_atomic_cas_u64(&rb->head, &pos, pos + 1)) {
                slot->event = *evt;
                negam_atomic_store_release(&slot->seq, pos + 1);
                negam_atomic_fetch_add_relaxed(&rb->pushed, 1);
                return true;
            }
        } else if (diff < 0) {
            /* Buffer full: drop cleanly rather than blocking the host */
            negam_atomic_fetch_add_relaxed(&rb->dropped, 1);
            return false;
        } else {
            pos = negam_atomic_load_relaxed(&rb->head);
        }
    }
}

bool negam_ringbuf_pop(negam_ringbuf_t *rb, negam_event_t *out) {
    if (!rb || !rb->slots || !out) {
        return false;
    }

    uint64_t pos = negam_atomic_load_relaxed(&rb->tail);
    negam_rb_slot_t *slot = &rb->slots[pos & rb->mask];
    uint64_t seq = negam_atomic_load_acquire(&slot->seq);
    int64_t diff = (int64_t)(seq - (pos + 1));

    if (diff == 0) {
        *out = slot->event;
        negam_atomic_store_release(&slot->seq, pos + rb->mask + 1);
        negam_atomic_store_relaxed(&rb->tail, pos + 1);
        negam_atomic_fetch_add_relaxed(&rb->popped, 1);
        return true;
    }
    return false;
}

void negam_ringbuf_stats(const negam_ringbuf_t *rb, negam_rb_stats_t *out) {
    if (!rb || !out) {
        return;
    }
    out->pushed = negam_atomic_load_relaxed(&rb->pushed);
    out->popped = negam_atomic_load_relaxed(&rb->popped);
    out->dropped = negam_atomic_load_relaxed(&rb->dropped);
    out->capacity = rb->capacity;
}
