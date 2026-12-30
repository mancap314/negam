#include "negam/collector.h"
#include "negam/hash.h"
#include "negam/platform.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    negam_ringbuf_t *rb;
    negam_thread_t *thread;
    negam_atomic_u64_t running;
    uint64_t count;
} replay_ctx_t;

static void replay_worker(void *arg) {
    replay_ctx_t *ctx = (replay_ctx_t *)arg;
    static const char *const sample_paths[] = {
        "/usr/bin/nginx",
        "/bin/sh",
        "/tmp/.stage/payload",
        "/var/data/finance.xlsx.enc",
        "/etc/cron.d/updater",
        "C:\\Windows\\System32\\cmd.exe",
        "C:\\Users\\Public\\backup.7z"
    };
    const size_t n_paths = sizeof(sample_paths) / sizeof(sample_paths[0]);

    for (uint64_t i = 0; i < ctx->count && negam_atomic_load_relaxed(&ctx->running); ++i) {
        negam_event_t evt;
        memset(&evt, 0, sizeof(evt));

        const char *path = sample_paths[i % n_paths];
        size_t plen = strlen(path);

        evt.ts_ns = negam_clock_realtime_ns();
        evt.path_hash = negam_hash_path(path, plen, 0);
        evt.aux_hash = negam_hash64(&i, sizeof(i));
        evt.pid = (uint32_t)(1000 + (i % 64));
        evt.ppid = (uint32_t)(500 + (i % 8));
        evt.uid_hash = (uint32_t)(i % 4 == 0 ? 0 : 1000);
        evt.type = (uint16_t)(1 + (i % 8));

        if (evt.type == NEGAM_EVT_NET_CONNECT || evt.type == NEGAM_EVT_NET_SEND) {
            evt.dst_ip[0] = 185;
            evt.dst_ip[1] = 220;
            evt.dst_ip[2] = 101;
            evt.dst_ip[3] = (uint8_t)(1 + (i % 200));
            evt.dst_port = (uint16_t)((i % 2 == 0) ? 443 : 4444);
            evt.bytes = (uint32_t)(256 + (i % 16384));
            evt.flags = NEGAM_FLAG_OUTBOUND;
        } else if (evt.type == NEGAM_EVT_FILE_WRITE || evt.type == NEGAM_EVT_FILE_RENAME) {
            evt.bytes = (uint32_t)(4096 + (i % 65536));
        }

        negam_event_set_detail(&evt, path, plen);
        negam_ringbuf_push(ctx->rb, &evt);
    }

    negam_atomic_store_relaxed(&ctx->running, 0);
}

static int replay_init(negam_collector_t *self, negam_ringbuf_t *rb, const char *config) {
    replay_ctx_t *ctx = (replay_ctx_t *)calloc(1, sizeof(*ctx));
    if (!ctx) {
        return -1;
    }
    ctx->rb = rb;
    ctx->count = 1000;
    if (config && config[0] != '\0') {
        uint64_t parsed = (uint64_t)strtoull(config, NULL, 10);
        if (parsed > 0) {
            ctx->count = parsed;
        }
    }
    self->rb = rb;
    self->ctx = ctx;
    return 0;
}

static int replay_start(negam_collector_t *self) {
    replay_ctx_t *ctx = (replay_ctx_t *)self->ctx;
    negam_atomic_store_relaxed(&ctx->running, 1);
    ctx->thread = negam_thread_create(replay_worker, ctx);
    if (!ctx->thread) {
        negam_atomic_store_relaxed(&ctx->running, 0);
        return -1;
    }
    return 0;
}

static void replay_stop(negam_collector_t *self) {
    replay_ctx_t *ctx = (replay_ctx_t *)self->ctx;
    if (!ctx) {
        return;
    }
    negam_atomic_store_relaxed(&ctx->running, 0);
    if (ctx->thread) {
        negam_thread_join(ctx->thread);
        ctx->thread = NULL;
    }
}

static void replay_destroy(negam_collector_t *self) {
    if (!self) {
        return;
    }
    replay_stop(self);
    free(self->ctx);
    free(self);
}

static const negam_collector_ops_t g_replay_ops = {
    .name = "replay",
    .init = replay_init,
    .start = replay_start,
    .stop = replay_stop,
    .destroy = replay_destroy
};

negam_collector_t *negam_collector_replay_create(void) {
    negam_collector_t *c = (negam_collector_t *)calloc(1, sizeof(*c));
    if (!c) {
        return NULL;
    }
    c->ops = &g_replay_ops;
    return c;
}
