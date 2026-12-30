#include "negam/collector.h"
#include "negam/platform.h"
#include "negam/ringbuf.h"
#include "negam/sink.h"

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

int main(void) {
    negam_ringbuf_t rb;
    CHECK(negam_ringbuf_init(&rb, 8192) == 0);

    negam_collector_t *c = negam_collector_replay_create();
    CHECK(c != NULL);
    CHECK(c->ops->init(c, &rb, "20000") == 0);

    negam_sink_t sink;
    const char *tmp_out = "test_pipeline_out.jsonl";
    CHECK(negam_sink_init(&sink, tmp_out) == 0);

    uint64_t t0 = negam_clock_monotonic_ns();
    CHECK(c->ops->start(c) == 0);

    uint64_t consumed = 0;
    uint64_t idle = 0;
    negam_event_t evt;
    while (idle < 50) {
        int batch = 0;
        while (batch < 256 && negam_ringbuf_pop(&rb, &evt)) {
            CHECK(negam_sink_write_event(&sink, &evt) == 0);
            consumed++;
            batch++;
        }
        if (batch == 0) {
            idle++;
            negam_sleep_ms(1);
        } else {
            idle = 0;
        }
    }

    c->ops->stop(c);
    while (negam_ringbuf_pop(&rb, &evt)) {
        CHECK(negam_sink_write_event(&sink, &evt) == 0);
        consumed++;
    }

    uint64_t t1 = negam_clock_monotonic_ns();
    double sec = (double)(t1 - t0) / 1e9;

    negam_rb_stats_t st;
    negam_ringbuf_stats(&rb, &st);
    CHECK(st.pushed + st.dropped == 20000);
    CHECK(st.popped == consumed);
    CHECK(sink.written == consumed);
    CHECK(sink.errors == 0);

    c->ops->destroy(c);
    negam_sink_close(&sink);
    remove(tmp_out);
    negam_ringbuf_destroy(&rb);

    /* Regression: NUL-padded detail buffers (e.g. bpf_get_current_comm) must not emit '?' */
    {
        const char *nul_out = "test_pipeline_nul.jsonl";
        negam_sink_t ns;
        CHECK(negam_sink_init(&ns, nul_out) == 0);
        negam_event_t ne;
        memset(&ne, 0, sizeof(ne));
        ne.type = NEGAM_EVT_NET_CONNECT;
        ne.pid = 42;
        memcpy(ne.detail, "nc", 3);
        ne.detail_len = 16;
        CHECK(negam_sink_write_event(&ns, &ne) == 0);
        negam_sink_close(&ns);

        FILE *fp = fopen(nul_out, "rb");
        CHECK(fp != NULL);
        char line[512];
        CHECK(fgets(line, sizeof(line), fp) != NULL);
        fclose(fp);
        remove(nul_out);
        CHECK(strstr(line, "\"detail\":\"nc\"") != NULL);
        CHECK(strstr(line, "?") == NULL);
    }

    printf("[test_pipeline] PASS (consumed=%" PRIu64 " dropped=%" PRIu64 " in %.3fs)\n",
           consumed, st.dropped, sec);
    return 0;
}
