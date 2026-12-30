/*
 * Linux eBPF CO-RE telemetry program for Negam.
 * Build on Linux (kernel 5.8+ with BTF):
 *   bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I. -Iinclude -c src/os/bpf/negam.bpf.c -o negam.bpf.o
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "negam/hash_inline.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define NEGAM_EVT_PROC_EXEC   1
#define NEGAM_EVT_PROC_EXIT   2
#define NEGAM_EVT_FILE_WRITE  3
#define NEGAM_EVT_FILE_RENAME 4
#define NEGAM_EVT_FILE_DELETE 5
#define NEGAM_EVT_NET_CONNECT 6
#define NEGAM_EVT_NET_SEND    7
#define NEGAM_EVT_PROC_FORK   10

#define NEGAM_FLAG_IPV6         (1u << 0)
#define NEGAM_FLAG_OUTBOUND     (1u << 2)
#define NEGAM_FLAG_TMP_PATH     (1u << 4)
#define NEGAM_FLAG_PERSIST_PATH (1u << 8)
#define NEGAM_FLAG_REL_PATH     (1u << 10)

#define O_WRONLY 00000001
#define O_RDWR   00000002
#define O_CREAT  00000100
#define O_TRUNC  00001000
#define WRITE_FLAGS (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)

struct negam_bpf_event {
    __u64 ts_ns;
    __u64 path_hash;
    __u64 aux_hash;
    __u32 pid;
    __u32 ppid;
    __u32 uid_hash;
    __u32 bytes;
    __u8  dst_ip[16];
    __u16 dst_port;
    __u16 type;
    __u16 flags;
    __u16 detail_len;
    char  detail[64];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22); /* 4 MiB kernel ring buffer */
} events SEC(".maps");

struct path_scratch_buf {
    char buf[256];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct path_scratch_buf);
} path_scratch SEC(".maps");

/* Per-PID send accumulator (LRU so long-running servers never exhaust slots) */
struct send_agg_val {
    __u64 bytes;
    __u64 last_flush_ns;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct send_agg_val);
} send_agg SEC(".maps");

/* Outbound non-loopback sockets opened by connect(): ensures R006 ignores server HTTP responses */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, __u8);
} outbound_socks SEC(".maps");

static __always_inline __u16 bpf_classify_path_prefix(const char *p) {
    __u16 flags = 0;
    if (p[0] == '/' && p[1] == 't' && p[2] == 'm' && p[3] == 'p' && p[4] == '/') {
        flags |= NEGAM_FLAG_TMP_PATH;
    }
    if (p[0] == '/' && p[1] == 'v' && p[2] == 'a' && p[3] == 'r' && p[4] == '/' &&
        p[5] == 't' && p[6] == 'm' && p[7] == 'p' && p[8] == '/') {
        flags |= NEGAM_FLAG_TMP_PATH;
    }
    if (p[0] == '/' && p[1] == 'd' && p[2] == 'e' && p[3] == 'v' && p[4] == '/' &&
        p[5] == 's' && p[6] == 'h' && p[7] == 'm' && p[8] == '/') {
        flags |= NEGAM_FLAG_TMP_PATH;
    }
    if (p[0] == 'm' && p[1] == 'e' && p[2] == 'm' && p[3] == 'f' && p[4] == 'd' && p[5] == ':') {
        flags |= NEGAM_FLAG_TMP_PATH;
    }
    if (p[0] == '/' && p[1] == 'e' && p[2] == 't' && p[3] == 'c' && p[4] == '/') {
        if ((p[5] == 'c' && p[6] == 'r' && p[7] == 'o' && p[8] == 'n') ||
            (p[5] == 's' && p[6] == 'y' && p[7] == 's' && p[8] == 't') ||
            (p[5] == 's' && p[6] == 'u' && p[7] == 'd' && p[8] == 'o') ||
            (p[5] == 'p' && p[6] == 'a' && p[7] == 'm' && p[8] == '.')) {
            flags |= NEGAM_FLAG_PERSIST_PATH;
        }
    }
    return flags;
}

static __always_inline void bpf_fill_path_detail(struct negam_bpf_event *e, const char *p,
                                                 __u32 len) {
    e->path_hash = negam_hash_path_256(p, len);
    e->flags |= bpf_classify_path_prefix(p);
    if (len > 0 && p[0] != '/' && !(e->flags & NEGAM_FLAG_TMP_PATH)) {
        e->flags |= NEGAM_FLAG_REL_PATH;
    }
    __u64 ulen = (__u64)len;
    if (ulen > 255) {
        ulen = 255;
    }
    __u64 copy_len = ulen > 63 ? 63 : ulen;
    __u64 off = ulen > 63 ? (ulen - 63) : 0;
    for (__u64 i = 0; i < 63; ++i) {
        if (i >= copy_len) {
            break;
        }
        __u64 idx = off + i;
        /* Prevent clang from hoisting/eliding the 0xFF mask across a register split */
        asm volatile("" : "+r"(idx));
        idx &= 0xFFu;
        e->detail[i] = p[idx];
    }
    e->detail_len = (__u16)copy_len;
}

static __always_inline void fill_common(struct negam_bpf_event *e, __u16 type) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->ts_ns = bpf_ktime_get_ns();
    e->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    e->uid_hash = (__u32)(bpf_get_current_uid_gid() & 0xffffffff);
    e->type = type;
}

static __always_inline int is_noisy_pseudo_fs(const char *p) {
    if (p[0] == '/' && p[1] == 'p' && p[2] == 'r' && p[3] == 'o' && p[4] == 'c') {
        return 1;
    }
    if (p[0] == '/' && p[1] == 's' && p[2] == 'y' && p[3] == 's') {
        return 1;
    }
    if (p[0] == '/' && p[1] == 'r' && p[2] == 'u' && p[3] == 'n' && p[4] == '/' &&
        p[5] == 'u' && p[6] == 'd' && p[7] == 'e' && p[8] == 'v' && p[9] == '/') {
        return 1;
    }
    return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(handle_fork, struct task_struct *parent, struct task_struct *child) {
    if (child->pid != child->tgid) {
        return 0;
    }
    struct negam_bpf_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));
    e->ts_ns = bpf_ktime_get_ns();
    e->pid = (__u32)child->tgid;
    e->ppid = (__u32)parent->tgid;
    e->uid_hash = (__u32)(bpf_get_current_uid_gid() & 0xffffffff);
    e->type = NEGAM_EVT_PROC_FORK;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx) {
    __u32 zero = 0;
    struct path_scratch_buf *sc = bpf_map_lookup_elem(&path_scratch, &zero);
    struct negam_bpf_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, NEGAM_EVT_PROC_EXEC);
    unsigned fname_off = ctx->__data_loc_filename & 0xFFFF;
    if (sc) {
        long n = bpf_probe_read_str(sc->buf, sizeof(sc->buf), (const char *)ctx + fname_off);
        if (n > 1) {
            bpf_fill_path_detail(e, sc->buf, (__u32)(n - 1));
            bpf_ringbuf_submit(e, 0);
            return 0;
        }
    }
    bpf_get_current_comm(&e->detail, sizeof(e->detail));
    e->detail_len = 16;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/sched/sched_process_exit")
int handle_exit(struct trace_event_raw_sched_process_template *ctx) {
    (void)ctx;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    if (tgid != (__u32)pid_tgid) {
        return 0;
    }
    bpf_map_delete_elem(&send_agg, &tgid);
    struct negam_bpf_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, NEGAM_EVT_PROC_EXIT);
    bpf_get_current_comm(&e->detail, sizeof(e->detail));
    e->detail_len = 16;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx) {
    __u64 flags = (__u64)ctx->args[2];
    if (!(flags & WRITE_FLAGS)) {
        return 0;
    }
    __u32 zero = 0;
    struct path_scratch_buf *sc = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!sc) {
        return 0;
    }
    const char *filename = (const char *)ctx->args[1];
    long n = bpf_probe_read_user_str(sc->buf, sizeof(sc->buf), filename);
    if (n <= 1 || is_noisy_pseudo_fs(sc->buf)) {
        return 0;
    }

    struct negam_bpf_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, NEGAM_EVT_FILE_WRITE);
    bpf_fill_path_detail(e, sc->buf, (__u32)(n - 1));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_unlink")
int handle_unlink(struct trace_event_raw_sys_enter *ctx) {
    __u32 zero = 0;
    struct path_scratch_buf *sc = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!sc) {
        return 0;
    }
    const char *pathname = (const char *)ctx->args[0];
    long n = bpf_probe_read_user_str(sc->buf, sizeof(sc->buf), pathname);
    if (n <= 1 || is_noisy_pseudo_fs(sc->buf)) {
        return 0;
    }

    struct negam_bpf_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, NEGAM_EVT_FILE_DELETE);
    bpf_fill_path_detail(e, sc->buf, (__u32)(n - 1));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_unlinkat")
int handle_unlinkat(struct trace_event_raw_sys_enter *ctx) {
    __u32 zero = 0;
    struct path_scratch_buf *sc = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!sc) {
        return 0;
    }
    const char *pathname = (const char *)ctx->args[1];
    long n = bpf_probe_read_user_str(sc->buf, sizeof(sc->buf), pathname);
    if (n <= 1 || is_noisy_pseudo_fs(sc->buf)) {
        return 0;
    }

    struct negam_bpf_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, NEGAM_EVT_FILE_DELETE);
    bpf_fill_path_detail(e, sc->buf, (__u32)(n - 1));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_rename")
int handle_rename(struct trace_event_raw_sys_enter *ctx) {
    __u32 zero = 0;
    struct path_scratch_buf *sc = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!sc) {
        return 0;
    }
    const char *newpath = (const char *)ctx->args[1];
    long n = bpf_probe_read_user_str(sc->buf, sizeof(sc->buf), newpath);
    if (n <= 1 || is_noisy_pseudo_fs(sc->buf)) {
        return 0;
    }

    struct negam_bpf_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, NEGAM_EVT_FILE_RENAME);
    bpf_fill_path_detail(e, sc->buf, (__u32)(n - 1));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_renameat")
int handle_renameat(struct trace_event_raw_sys_enter *ctx) {
    __u32 zero = 0;
    struct path_scratch_buf *sc = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!sc) {
        return 0;
    }
    const char *newpath = (const char *)ctx->args[3];
    long n = bpf_probe_read_user_str(sc->buf, sizeof(sc->buf), newpath);
    if (n <= 1 || is_noisy_pseudo_fs(sc->buf)) {
        return 0;
    }

    struct negam_bpf_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, NEGAM_EVT_FILE_RENAME);
    bpf_fill_path_detail(e, sc->buf, (__u32)(n - 1));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_renameat2")
int handle_renameat2(struct trace_event_raw_sys_enter *ctx) {
    __u32 zero = 0;
    struct path_scratch_buf *sc = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!sc) {
        return 0;
    }
    const char *newpath = (const char *)ctx->args[3];
    long n = bpf_probe_read_user_str(sc->buf, sizeof(sc->buf), newpath);
    if (n <= 1 || is_noisy_pseudo_fs(sc->buf)) {
        return 0;
    }

    struct negam_bpf_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, NEGAM_EVT_FILE_RENAME);
    bpf_fill_path_detail(e, sc->buf, (__u32)(n - 1));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(handle_tcp_v4_connect, struct sock *sk, struct sockaddr *uaddr) {
    struct sockaddr_in sin = {};
    if (bpf_probe_read_kernel(&sin, sizeof(sin), uaddr) != 0) {
        return 0;
    }
    /* Skip IPv4 loopback (127.0.0.0/8) */
    __u8 first_octet = (__u8)(sin.sin_addr.s_addr & 0xFF);
    if (first_octet == 127) {
        return 0;
    }

    __u64 sk_key = (__u64)sk;
    __u8 one = 1;
    bpf_map_update_elem(&outbound_socks, &sk_key, &one, BPF_ANY);

    struct negam_bpf_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, NEGAM_EVT_NET_CONNECT);
    e->flags = NEGAM_FLAG_OUTBOUND;
    __builtin_memcpy(e->dst_ip, &sin.sin_addr.s_addr, 4);
    e->dst_port = bpf_ntohs(sin.sin_port);
    bpf_get_current_comm(&e->detail, sizeof(e->detail));
    e->detail_len = 16;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/tcp_v6_connect")
int BPF_KPROBE(handle_tcp_v6_connect, struct sock *sk, struct sockaddr *uaddr) {
    struct sockaddr_in6 sin6 = {};
    if (bpf_probe_read_kernel(&sin6, sizeof(sin6), uaddr) != 0) {
        return 0;
    }
    const __u8 *b = (const __u8 *)&sin6.sin6_addr;
    /* Skip IPv4-mapped IPv6 (::ffff:a.b.c.d) — tcp_v4_connect will report it once */
    int first10_zero = (b[0] | b[1] | b[2] | b[3] | b[4] | b[5] | b[6] | b[7] | b[8] | b[9]) == 0;
    if (first10_zero && b[10] == 0xFF && b[11] == 0xFF) {
        return 0;
    }
    /* Skip IPv6 loopback (::1) */
    if (first10_zero && b[10] == 0 && b[11] == 0 && b[12] == 0 && b[13] == 0 && b[14] == 0 &&
        b[15] == 1) {
        return 0;
    }

    __u64 sk_key = (__u64)sk;
    __u8 one = 1;
    bpf_map_update_elem(&outbound_socks, &sk_key, &one, BPF_ANY);

    struct negam_bpf_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, NEGAM_EVT_NET_CONNECT);
    e->flags = NEGAM_FLAG_OUTBOUND | NEGAM_FLAG_IPV6;
    __builtin_memcpy(e->dst_ip, &sin6.sin6_addr, 16);
    e->dst_port = bpf_ntohs(sin6.sin6_port);
    bpf_get_current_comm(&e->detail, sizeof(e->detail));
    e->detail_len = 16;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("kprobe/tcp_close")
int BPF_KPROBE(handle_tcp_close, struct sock *sk) {
    __u64 sk_key = (__u64)sk;
    bpf_map_delete_elem(&outbound_socks, &sk_key);
    return 0;
}

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(handle_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size) {
    (void)msg;
    if (size == 0) {
        return 0;
    }

    /* Count bytes ONLY on outbound non-loopback sockets (ignores server HTTP responses) */
    __u64 sk_key = (__u64)sk;
    if (!bpf_map_lookup_elem(&outbound_socks, &sk_key)) {
        return 0;
    }

    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u64 now = bpf_ktime_get_ns();
    struct send_agg_val *agg = bpf_map_lookup_elem(&send_agg, &pid);
    if (!agg) {
        struct send_agg_val init = { .bytes = (__u64)size, .last_flush_ns = now };
        bpf_map_update_elem(&send_agg, &pid, &init, BPF_ANY);
        return 0;
    }

    /*
     * Use plain non-returning __sync_fetch_and_add (BPF_XADD) for Linux 5.8+ compatibility
     * without requiring -mcpu=v3 / kernel 5.12+ atomic-fetch instructions.
     * Note: the non-atomic reset (agg->bytes = 0) can drop a few KB added concurrently by
     * another thread between read and reset, and up to 1 MiB of trailing sends may remain
     * unflushed when a process stops sending — both negligible against the 10 MiB threshold.
     */
    __sync_fetch_and_add(&agg->bytes, (__u64)size);
    __u64 cur = agg->bytes;
    if ((now - agg->last_flush_ns) < 1000000000ULL && cur < (1024ULL * 1024ULL)) {
        return 0;
    }

    agg->bytes = 0;
    agg->last_flush_ns = now;
    if (cur == 0) {
        return 0;
    }

    struct negam_bpf_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));
    fill_common(e, NEGAM_EVT_NET_SEND);
    e->flags = NEGAM_FLAG_OUTBOUND;
    e->bytes = cur > 0xFFFFFFFFULL ? 0xFFFFFFFFu : (__u32)cur;
    bpf_get_current_comm(&e->detail, sizeof(e->detail));
    e->detail_len = 16;
    bpf_ringbuf_submit(e, 0);
    return 0;
}
