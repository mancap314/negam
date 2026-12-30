#ifndef NEGAM_SINK_H
#define NEGAM_SINK_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include "negam/detect.h"
#include "negam/event.h"

typedef struct {
    FILE *fp;
    bool owns_fp;
    uint64_t written;
    uint64_t errors;
} negam_sink_t;

/*
 * Open a JSONL sink. If path is NULL or "-", writes to stdout.
 * Returns 0 on success, -1 on failure.
 */
int negam_sink_init(negam_sink_t *sink, const char *path);
void negam_sink_close(negam_sink_t *sink);

/* Format and write a single event or alert as one JSONL line (zero heap allocations). */
int negam_sink_write_event(negam_sink_t *sink, const negam_event_t *evt);
int negam_sink_write_alert(negam_sink_t *sink, const negam_alert_t *alert);
void negam_sink_flush(negam_sink_t *sink);

#endif /* NEGAM_SINK_H */
