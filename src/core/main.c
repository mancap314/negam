#include "negam/collector.h"
#include "negam/config.h"
#include "negam/detect.h"
#include "negam/platform.h"
#include "negam/ringbuf.h"
#include "negam/sink.h"

#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile sig_atomic_t g_stop = 0;

static void handle_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void seed_proc_cb(uint32_t pid, uint32_t ppid, const char *exe_name, void *ctx) {
    negam_detect_t *det = (negam_detect_t *)ctx;
    negam_detect_seed_proc(det, pid, ppid, exe_name, negam_clock_realtime_ns());
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  --mode <replay|etw|ebpf>  Telemetry collector (default: replay)\n"
            "  --source <str>            Collector source (e.g., replay count or bpf path)\n"
            "  --cfg <path>              Detection & allowlist config file (negam.conf)\n"
            "  --out <path|->            JSONL output path (default: - for stdout)\n"
            "  --duration <sec>          Stop automatically after N seconds (0 = until Ctrl+C)\n"
            "  --raw                     Emit raw telemetry events in addition to alerts\n"
            "  --contain                 Enable active process suspension on CRITICAL alerts\n"
            "  --quiet                   Do not write JSONL output (benchmark / stats only)\n",
            prog);
}

int main(int argc, char **argv) {
    const char *mode = "replay";
    const char *config = NULL;
    const char *cfg_path = NULL;
    const char *out_path = "-";
    uint64_t duration_sec = 0;
    bool emit_raw = false;
    bool enable_contain = false;
    bool quiet = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            mode = argv[++i];
        } else if ((strcmp(argv[i], "--source") == 0 || strcmp(argv[i], "--config") == 0) &&
                   i + 1 < argc) {
            config = argv[++i];
        } else if (strcmp(argv[i], "--cfg") == 0 && i + 1 < argc) {
            cfg_path = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            duration_sec = (uint64_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--raw") == 0) {
            emit_raw = true;
        } else if (strcmp(argv[i], "--contain") == 0) {
            enable_contain = true;
        } else if (strcmp(argv[i], "--quiet") == 0) {
            quiet = true;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    negam_ringbuf_t rb;
    if (negam_ringbuf_init(&rb, NEGAM_RINGBUF_DEFAULT_CAP) != 0) {
        fprintf(stderr, "[negam] failed to initialize ring buffer\n");
        return 1;
    }

    negam_detect_cfg_t det_cfg;
    negam_detect_default_cfg(&det_cfg);
    if (cfg_path && negam_config_load_file(cfg_path, &det_cfg) != 0) {
        fprintf(stderr, "[negam] failed to load config file: %s\n", cfg_path);
        negam_ringbuf_destroy(&rb);
        return 1;
    }
    if (enable_contain) {
        det_cfg.enable_containment = true;
    }

    negam_detect_t det;
    if (negam_detect_init(&det, &det_cfg) != 0) {
        fprintf(stderr, "[negam] failed to initialize detection engine\n");
        negam_ringbuf_destroy(&rb);
        return 1;
    }

    if (strcmp(mode, "replay") != 0) {
        int seeded = negam_snapshot_processes(seed_proc_cb, &det);
        if (seeded > 0) {
            fprintf(stderr, "[negam] seeded %d running processes at startup\n", seeded);
        }
    }

    negam_sink_t sink;
    if (!quiet) {
        if (negam_sink_init(&sink, out_path) != 0) {
            fprintf(stderr, "[negam] failed to open output sink: %s\n", out_path);
            negam_detect_destroy(&det);
            negam_ringbuf_destroy(&rb);
            return 1;
        }
    }

    negam_collector_t *collector = NULL;
    if (strcmp(mode, "replay") == 0) {
        collector = negam_collector_replay_create();
#if defined(_WIN32)
    } else if (strcmp(mode, "etw") == 0) {
        collector = negam_collector_win_etw_create();
#else
    } else if (strcmp(mode, "ebpf") == 0) {
        collector = negam_collector_linux_ebpf_create();
#endif
    } else {
        fprintf(stderr, "[negam] unsupported collector mode on this OS: %s\n", mode);
        if (!quiet) {
            negam_sink_close(&sink);
        }
        negam_detect_destroy(&det);
        negam_ringbuf_destroy(&rb);
        return 1;
    }

    if (!collector || collector->ops->init(collector, &rb, config) != 0 ||
        collector->ops->start(collector) != 0) {
        fprintf(stderr, "[negam] failed to start collector '%s'\n", mode);
        if (collector) {
            collector->ops->destroy(collector);
        }
        if (!quiet) {
            negam_sink_close(&sink);
        }
        negam_detect_destroy(&det);
        negam_ringbuf_destroy(&rb);
        return 1;
    }

    uint64_t start_ns = negam_clock_monotonic_ns();
    uint64_t deadline_ns = duration_sec > 0 ? start_ns + duration_sec * 1000000000ULL : 0;
    uint64_t idle_ticks = 0;

    negam_event_t evt;
    negam_alert_t alert;
    while (!g_stop) {
        int drained = 0;
        while (drained < 256 && negam_ringbuf_pop(&rb, &evt)) {
            if (!quiet && emit_raw) {
                negam_sink_write_event(&sink, &evt);
            }
            if (negam_detect_eval(&det, &evt, &alert) && !quiet) {
                negam_sink_write_alert(&sink, &alert);
            }
            drained++;
        }

        if (drained == 0) {
            idle_ticks++;
            negam_sleep_ms(1);
            if (strcmp(mode, "replay") == 0 && idle_ticks > 25) {
                break;
            }
        } else {
            idle_ticks = 0;
        }

        if (deadline_ns > 0 && negam_clock_monotonic_ns() >= deadline_ns) {
            break;
        }
    }

    collector->ops->stop(collector);

    while (negam_ringbuf_pop(&rb, &evt)) {
        if (!quiet && emit_raw) {
            negam_sink_write_event(&sink, &evt);
        }
        if (negam_detect_eval(&det, &evt, &alert) && !quiet) {
            negam_sink_write_alert(&sink, &alert);
        }
    }

    negam_rb_stats_t stats;
    negam_ringbuf_stats(&rb, &stats);
    double elapsed_s = (double)(negam_clock_monotonic_ns() - start_ns) / 1e9;
    fprintf(stderr,
            "[negam] mode=%s elapsed=%.3fs pushed=%" PRIu64 " popped=%" PRIu64 " dropped=%" PRIu64
            " alerts=%" PRIu64 " suppressed=%" PRIu64 " contained=%" PRIu64 "\n",
            mode, elapsed_s, stats.pushed, stats.popped, stats.dropped,
            det.alerts_emitted, det.alerts_suppressed, det.processes_contained);

    collector->ops->destroy(collector);
    if (!quiet) {
        negam_sink_flush(&sink);
        negam_sink_close(&sink);
    }
    negam_detect_destroy(&det);
    negam_ringbuf_destroy(&rb);
    return 0;
}
