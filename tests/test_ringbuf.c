#include "negam/platform.h"
#include "negam/ringbuf.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                    #cond);                                                    \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

#define PRODUCER_THREADS 4
#define EVENTS_PER_PRODUCER 25000

typedef struct {
    negam_ringbuf_t *rb;
    uint32_t id;
} producer_arg_t;

static void producer_fn(void *arg) {
    producer_arg_t *p = (producer_arg_t *)arg;
    for (uint32_t i = 0; i < EVENTS_PER_PRODUCER; ++i) {
        negam_event_t evt;
        memset(&evt, 0, sizeof(evt));
        evt.type = NEGAM_EVT_PROC_EXEC;
        evt.pid = p->id * 100000u + i;
        while (!negam_ringbuf_push(p->rb, &evt)) {
            negam_cpu_relax();
        }
    }
}

int main(void) {
    /* 1. Reject non-power-of-two capacity */
    negam_ringbuf_t bad_rb;
    CHECK(negam_ringbuf_init(&bad_rb, 100) != 0);

    /* 2. Single-threaded fill & graceful drop test */
    negam_ringbuf_t rb;
    CHECK(negam_ringbuf_init(&rb, 16) == 0);

    negam_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = NEGAM_EVT_FILE_WRITE;

    for (uint32_t i = 0; i < 16; ++i) {
        evt.pid = i;
        CHECK(negam_ringbuf_push(&rb, &evt) == true);
    }
    /* 17th push must drop cleanly */
    evt.pid = 999;
    CHECK(negam_ringbuf_push(&rb, &evt) == false);

    negam_rb_stats_t st;
    negam_ringbuf_stats(&rb, &st);
    CHECK(st.pushed == 16);
    CHECK(st.dropped == 1);

    for (uint32_t i = 0; i < 16; ++i) {
        negam_event_t out;
        CHECK(negam_ringbuf_pop(&rb, &out) == true);
        CHECK(out.pid == i);
    }
    CHECK(negam_ringbuf_pop(&rb, &evt) == false);
    negam_ringbuf_destroy(&rb);

    /* 3. Multi-producer single-consumer concurrency stress test */
    CHECK(negam_ringbuf_init(&rb, 4096) == 0);
    negam_thread_t *threads[PRODUCER_THREADS];
    producer_arg_t args[PRODUCER_THREADS];

    for (uint32_t i = 0; i < PRODUCER_THREADS; ++i) {
        args[i].rb = &rb;
        args[i].id = i + 1;
        threads[i] = negam_thread_create(producer_fn, &args[i]);
        CHECK(threads[i] != NULL);
    }

    uint64_t expected = (uint64_t)PRODUCER_THREADS * EVENTS_PER_PRODUCER;
    uint64_t consumed = 0;
    while (consumed < expected) {
        negam_event_t out;
        if (negam_ringbuf_pop(&rb, &out)) {
            CHECK(out.type == NEGAM_EVT_PROC_EXEC);
            consumed++;
        } else {
            negam_cpu_relax();
        }
    }

    for (uint32_t i = 0; i < PRODUCER_THREADS; ++i) {
        negam_thread_join(threads[i]);
    }

    negam_ringbuf_stats(&rb, &st);
    CHECK(st.pushed == expected);
    CHECK(st.popped == expected);
    negam_ringbuf_destroy(&rb);

    printf("[test_ringbuf] PASS (%" PRIu64 " MPSC events verified)\n", expected);
    return 0;
}
