#if !defined(_WIN32)

#if !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "negam/collector.h"
#include "negam/hash.h"
#include "negam/platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if defined(NEGAM_HAVE_LIBBPF)
#include <bpf/libbpf.h>
#endif

typedef struct {
    negam_ringbuf_t *rb;
    negam_thread_t *thread;
    negam_atomic_u64_t running;
    char bpf_obj_path[256];
#if defined(NEGAM_HAVE_LIBBPF)
    struct bpf_object *obj;
    struct ring_buffer *bpf_rb;
    int64_t ts_offset_ns;
#endif
} ebpf_ctx_t;

#if defined(NEGAM_HAVE_LIBBPF)
static const char *path_basename(const char *p) {
    const char *slash = strrchr(p, '/');
    return slash ? (slash + 1) : p;
}

static int handle_bpf_event(void *ctx_ptr, void *data, size_t size) {
    ebpf_ctx_t *ctx = (ebpf_ctx_t *)ctx_ptr;
    if (size != sizeof(negam_event_t)) {
        return 0;
    }
    const negam_event_t *raw = (const negam_event_t *)data;
    negam_event_t evt = *raw;
    /* Normalize bpf_ktime_get_ns() (CLOCK_MONOTONIC) to Unix epoch nanoseconds */
    if (evt.ts_ns > 0) {
        int64_t adjusted = (int64_t)evt.ts_ns + ctx->ts_offset_ns;
        if (adjusted > 0) {
            evt.ts_ns = (uint64_t)adjusted;
        }
    }
    /* Clamp NUL-padded comm strings (bpf_get_current_comm sets detail_len=16) */
    if (evt.detail_len >= NEGAM_DETAIL_CAP) {
        evt.detail_len = NEGAM_DETAIL_CAP - 1;
    }
    evt.detail_len = (uint16_t)strnlen(evt.detail, evt.detail_len);
    evt.detail[evt.detail_len] = '\0';
    /*
     * Only resolve /proc/<pid>/exe when the kernel explicitly flagged a relative path
     * (NEGAM_FLAG_REL_PATH), and verify the basename still matches so a fast exec race
     * never overwrites the original binary's taint.
     */
    if (evt.type == NEGAM_EVT_PROC_EXEC && evt.pid > 0 && evt.detail_len > 0 &&
        (evt.flags & NEGAM_FLAG_REL_PATH) != 0) {
        char link_path[64];
        char real_exe[512];
        snprintf(link_path, sizeof(link_path), "/proc/%u/exe", evt.pid);
        ssize_t rlen = readlink(link_path, real_exe, sizeof(real_exe) - 1);
        if (rlen > 0) {
            real_exe[rlen] = '\0';
            if (strcmp(path_basename(real_exe), path_basename(evt.detail)) == 0) {
                evt.path_hash = negam_hash_path(real_exe, (size_t)rlen, 1);
                evt.flags |= negam_classify_path_flags(real_exe, (size_t)rlen);
                if ((size_t)rlen >= NEGAM_DETAIL_CAP) {
                    negam_event_set_detail(&evt, real_exe + ((size_t)rlen - (NEGAM_DETAIL_CAP - 1)),
                                           NEGAM_DETAIL_CAP - 1);
                } else {
                    negam_event_set_detail(&evt, real_exe, (size_t)rlen);
                }
            }
        }
    }
    if (evt.path_hash == 0 && evt.detail_len > 0) {
        evt.path_hash = negam_hash_path(evt.detail, evt.detail_len, 1);
    }
    negam_ringbuf_push(ctx->rb, &evt);
    return 0;
}

static void ebpf_worker(void *arg) {
    ebpf_ctx_t *ctx = (ebpf_ctx_t *)arg;
    while (negam_atomic_load_relaxed(&ctx->running)) {
        int err = ring_buffer__poll(ctx->bpf_rb, 50);
        if (err < 0 && err != -4) {
            break;
        }
    }
}
#endif

static int ebpf_init(negam_collector_t *self, negam_ringbuf_t *rb, const char *config) {
    ebpf_ctx_t *ctx = (ebpf_ctx_t *)calloc(1, sizeof(*ctx));
    if (!ctx) {
        return -1;
    }
    ctx->rb = rb;
    strncpy(ctx->bpf_obj_path, config && config[0] ? config : "negam.bpf.o",
            sizeof(ctx->bpf_obj_path) - 1);
    self->rb = rb;
    self->ctx = ctx;
    return 0;
}

static int ebpf_start(negam_collector_t *self) {
#if !defined(NEGAM_HAVE_LIBBPF)
    (void)self;
    fprintf(stderr, "[negam:ebpf] rebuilt with -DNEGAM_ENABLE_EBPF=ON and libbpf to enable\n");
    return -1;
#else
    ebpf_ctx_t *ctx = (ebpf_ctx_t *)self->ctx;
    ctx->obj = bpf_object__open_file(ctx->bpf_obj_path, NULL);
    if (!ctx->obj || bpf_object__load(ctx->obj) != 0) {
        fprintf(stderr, "[negam:ebpf] failed to load BPF object: %s\n", ctx->bpf_obj_path);
        return -1;
    }

    struct bpf_program *prog;
    int attached = 0;
    bpf_object__for_each_program(prog, ctx->obj) {
        if (!bpf_program__attach(prog)) {
            /* Legacy syscalls (unlink/rename/renameat) don't exist on arm64; warn & continue */
            fprintf(stderr, "[negam:ebpf] warning: skipped optional/unavailable hook: %s\n",
                    bpf_program__name(prog));
        } else {
            attached++;
        }
    }
    if (attached == 0) {
        return -1;
    }

    int map_fd = bpf_object__find_map_fd_by_name(ctx->obj, "events");
    if (map_fd < 0) {
        fprintf(stderr, "[negam:ebpf] failed to locate 'events' ringbuf map\n");
        return -1;
    }

    ctx->bpf_rb = ring_buffer__new(map_fd, handle_bpf_event, ctx, NULL);
    if (!ctx->bpf_rb) {
        return -1;
    }

    uint64_t mono_ns = negam_clock_monotonic_ns();
    uint64_t real_ns = negam_clock_realtime_ns();
    ctx->ts_offset_ns = (int64_t)(real_ns - mono_ns);

    negam_atomic_store_relaxed(&ctx->running, 1);
    ctx->thread = negam_thread_create(ebpf_worker, ctx);
    return ctx->thread ? 0 : -1;
#endif
}

static void ebpf_stop(negam_collector_t *self) {
    ebpf_ctx_t *ctx = (ebpf_ctx_t *)self->ctx;
    if (!ctx) {
        return;
    }
    negam_atomic_store_relaxed(&ctx->running, 0);
    if (ctx->thread) {
        negam_thread_join(ctx->thread);
        ctx->thread = NULL;
    }
#if defined(NEGAM_HAVE_LIBBPF)
    if (ctx->bpf_rb) {
        ring_buffer__free(ctx->bpf_rb);
        ctx->bpf_rb = NULL;
    }
    if (ctx->obj) {
        bpf_object__close(ctx->obj);
        ctx->obj = NULL;
    }
#endif
}

static void ebpf_destroy(negam_collector_t *self) {
    if (!self) {
        return;
    }
    ebpf_stop(self);
    free(self->ctx);
    free(self);
}

static const negam_collector_ops_t g_linux_ebpf_ops = {
    .name = "linux_ebpf",
    .init = ebpf_init,
    .start = ebpf_start,
    .stop = ebpf_stop,
    .destroy = ebpf_destroy
};

negam_collector_t *negam_collector_linux_ebpf_create(void) {
    negam_collector_t *c = (negam_collector_t *)calloc(1, sizeof(*c));
    if (!c) {
        return NULL;
    }
    c->ops = &g_linux_ebpf_ops;
    return c;
}

#endif /* !_WIN32 */
