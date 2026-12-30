#ifndef NEGAM_HASH_H
#define NEGAM_HASH_H

#include <stddef.h>
#include <stdint.h>

/* Fast 64-bit FNV-1a hash for raw bytes. */
uint64_t negam_hash64(const void *data, size_t len);

/*
 * Path-normalized 64-bit hash:
 * - Converts '\\' to '/'
 * - Collapses duplicate slashes
 * - Lowercases ASCII when case_insensitive != 0 (Windows paths)
 */
uint64_t negam_hash_path(const char *path, size_t len, int case_insensitive);

/* 32-bit FNV-1a hash (used for SID / UID normalization). */
uint32_t negam_hash32(const void *data, size_t len);

#endif /* NEGAM_HASH_H */
