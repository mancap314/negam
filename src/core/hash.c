#include "negam/hash.h"

#define FNV1A_64_OFFSET 14695981039346656037ULL
#define FNV1A_64_PRIME  1099511628211ULL

#define FNV1A_32_OFFSET 2166136261U
#define FNV1A_32_PRIME  16777619U

uint64_t negam_hash64(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = FNV1A_64_OFFSET;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)p[i];
        h *= FNV1A_64_PRIME;
    }
    return h;
}

uint32_t negam_hash32(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t h = FNV1A_32_OFFSET;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint32_t)p[i];
        h *= FNV1A_32_PRIME;
    }
    return h;
}

uint64_t negam_hash_path(const char *path, size_t len, int case_insensitive) {
    uint64_t h = FNV1A_64_OFFSET;
    int prev_slash = 0;

    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)path[i];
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
            if (case_insensitive && c >= 'A' && c <= 'Z') {
                c = (unsigned char)(c + ('a' - 'A'));
            }
        }
        h ^= (uint64_t)c;
        h *= FNV1A_64_PRIME;
    }
    return h;
}
