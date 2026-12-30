#ifndef NEGAM_COLLECTOR_H
#define NEGAM_COLLECTOR_H

#include <stdint.h>
#include "negam/ringbuf.h"

typedef struct negam_collector negam_collector_t;

typedef struct {
    const char *name;
    int (*init)(negam_collector_t *self, negam_ringbuf_t *rb, const char *config);
    int (*start)(negam_collector_t *self);
    void (*stop)(negam_collector_t *self);
    void (*destroy)(negam_collector_t *self);
} negam_collector_ops_t;

struct negam_collector {
    const negam_collector_ops_t *ops;
    negam_ringbuf_t *rb;
    void *ctx;
};

/* Available collector factories */
negam_collector_t *negam_collector_replay_create(void);
#if defined(_WIN32)
negam_collector_t *negam_collector_win_etw_create(void);
#else
negam_collector_t *negam_collector_linux_ebpf_create(void);
#endif

#endif /* NEGAM_COLLECTOR_H */
