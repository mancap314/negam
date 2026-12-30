#ifndef NEGAM_HASH_INLINE_H
#define NEGAM_HASH_INLINE_H

/*
 * Shared, dependency-free, verifier-safe FNV-1a 64-bit path hash.
 * Identical normalization in userspace (negam_hash_path(..., 1)) and Linux eBPF:
 *   - '\\' -> '/'
 *   - collapses repeated '/'
 *   - lowercases ASCII 'A'-'Z'
 */
#if defined(__BPF__) || defined(__bpf__)
typedef __u64 negam_u64_t;
typedef __u32 negam_u32_t;
#define NEGAM_INLINE static __always_inline
#else
#include <stdint.h>
typedef uint64_t negam_u64_t;
typedef uint32_t negam_u32_t;
#define NEGAM_INLINE static inline
#endif

NEGAM_INLINE negam_u64_t negam_hash_path_256(const char *p, negam_u32_t len) {
    negam_u64_t h = 14695981039346656037ULL;
    int prev_slash = 0;
    for (negam_u32_t i = 0; i < 255u; ++i) {
        if (i >= len) {
            break;
        }
        unsigned char c = (unsigned char)p[i];
        if (c == 0) {
            break;
        }
        if (c == '\\') {
            c = '/';
        }
        if (c == '/') {
            if (prev_slash) {
                continue;
            }
            prev_slash = 1;
        } else {
            prev_slash = 0;
            if (c >= 'A' && c <= 'Z') {
                c = (unsigned char)(c + ('a' - 'A'));
            }
        }
        h ^= (negam_u64_t)c;
        h *= 1099511628211ULL;
    }
    return h;
}

#endif /* NEGAM_HASH_INLINE_H */
