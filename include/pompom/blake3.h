#ifndef POMPOM_BLAKE3_H
#define POMPOM_BLAKE3_H

#include <stdint.h>
#include <stddef.h>

/* ================================================================
 * BLAKE3, written in-tree from the specification.
 *
 * The compression function is asm on arm64 and x86_64
 * (asm/<arch>/b3_core.*), with a C reference that is always built.
 * The tree layer above it is C. Checked against the official test
 * vectors in test/blake3_test.c.
 *
 * One-shot interfaces only: the whole input is in memory.
 * ================================================================ */

#define POMPOM_B3_KEY   32
#define POMPOM_B3_OUT   32
#define POMPOM_B3_BLOCK 64

/* out[0..7] is the next chaining value; all 16 words are root output. */
void pompom_b3_compress(const uint32_t cv[8], const uint8_t block[64],
                        uint64_t counter, uint32_t block_len, uint32_t flags,
                        uint32_t out[16]);
void pompom_b3_compress_ref(const uint32_t cv[8], const uint8_t block[64],
                            uint64_t counter, uint32_t block_len, uint32_t flags,
                            uint32_t out[16]);

void pompom_b3_hash(const void *in, size_t len, uint8_t *out, size_t outlen);

/* Keyed mode, reading the output stream from byte `seek`. */
void pompom_b3_keyed(const uint8_t key[POMPOM_B3_KEY], const void *in, size_t len,
                     uint64_t seek, uint8_t *out, size_t outlen);

/* Key-derivation mode: `context` is a fixed, globally unique string. */
void pompom_b3_derive(const char *context, const void *material, size_t len,
                      uint8_t *out, size_t outlen);

/* Zeroing the compiler may not remove. */
void pompom_wipe(void *p, size_t len);

#endif
