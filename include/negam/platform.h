#ifndef NEGAM_PLATFORM_H
#define NEGAM_PLATFORM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(_MSC_VER)
#define NEGAM_ALIGNAS(n) __declspec(align(n))
#define NEGAM_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#include <stdalign.h>
#define NEGAM_ALIGNAS(n) _Alignas(n)
#define NEGAM_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

#if defined(_MSC_VER)
#include <intrin.h>
typedef struct {
    volatile long long v;
} negam_atomic_u64_t;

static inline uint64_t negam_atomic_load_relaxed(const negam_atomic_u64_t *a) {
    return (uint64_t)InterlockedOr64((volatile long long *)&a->v, 0);
}

static inline uint64_t negam_atomic_load_acquire(const negam_atomic_u64_t *a) {
    long long val = InterlockedOr64((volatile long long *)&a->v, 0);
    _ReadWriteBarrier();
    return (uint64_t)val;
}

static inline void negam_atomic_store_relaxed(negam_atomic_u64_t *a, uint64_t val) {
    InterlockedExchange64(&a->v, (long long)val);
}

static inline void negam_atomic_store_release(negam_atomic_u64_t *a, uint64_t val) {
    _ReadWriteBarrier();
    InterlockedExchange64(&a->v, (long long)val);
}

static inline uint64_t negam_atomic_fetch_add_relaxed(negam_atomic_u64_t *a, uint64_t delta) {
    return (uint64_t)InterlockedExchangeAdd64(&a->v, (long long)delta);
}

static inline bool negam_atomic_cas_u64(negam_atomic_u64_t *a, uint64_t *expected, uint64_t desired) {
    long long exp = (long long)(*expected);
    long long prev = InterlockedCompareExchange64(&a->v, (long long)desired, exp);
    if (prev == exp) {
        return true;
    }
    *expected = (uint64_t)prev;
    return false;
}
#else
#include <stdatomic.h>
typedef struct {
    _Atomic uint64_t v;
} negam_atomic_u64_t;

static inline uint64_t negam_atomic_load_relaxed(const negam_atomic_u64_t *a) {
    return atomic_load_explicit(&a->v, memory_order_relaxed);
}

static inline uint64_t negam_atomic_load_acquire(const negam_atomic_u64_t *a) {
    return atomic_load_explicit(&a->v, memory_order_acquire);
}

static inline void negam_atomic_store_relaxed(negam_atomic_u64_t *a, uint64_t val) {
    atomic_store_explicit(&a->v, val, memory_order_relaxed);
}

static inline void negam_atomic_store_release(negam_atomic_u64_t *a, uint64_t val) {
    atomic_store_explicit(&a->v, val, memory_order_release);
}

static inline uint64_t negam_atomic_fetch_add_relaxed(negam_atomic_u64_t *a, uint64_t delta) {
    return atomic_fetch_add_explicit(&a->v, delta, memory_order_relaxed);
}

static inline bool negam_atomic_cas_u64(negam_atomic_u64_t *a, uint64_t *expected, uint64_t desired) {
    return atomic_compare_exchange_weak_explicit(
        &a->v, expected, desired, memory_order_acq_rel, memory_order_acquire);
}
#endif

typedef struct negam_thread negam_thread_t;
typedef void (*negam_thread_fn)(void *arg);

uint64_t negam_clock_monotonic_ns(void);
uint64_t negam_clock_realtime_ns(void);
void negam_sleep_ms(uint32_t ms);
void negam_cpu_relax(void);

negam_thread_t *negam_thread_create(negam_thread_fn fn, void *arg);
void negam_thread_join(negam_thread_t *t);

/* Optional active containment hook (Phase 4). Returns 0 on success, -1 on error. */
int negam_process_suspend(uint32_t pid);

/* Enumerate already-running processes at startup to seed provenance. */
typedef void (*negam_proc_snapshot_cb)(uint32_t pid, uint32_t ppid, const char *exe_name,
                                       void *ctx);
int negam_snapshot_processes(negam_proc_snapshot_cb cb, void *ctx);

#endif /* NEGAM_PLATFORM_H */
