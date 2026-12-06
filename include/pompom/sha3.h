#ifndef POMPOM_SHA3_H
#define POMPOM_SHA3_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * SHA3-256 / SHAKE-256, Keccak-f[1600] reference.
 *
 * Pompom's own copy (not a sibling dependency on cutecontainer, which
 * carries the same primitive for cascade_kem) — kept standalone so the
 * keystream backend below has no cross-repo coupling. Its only job
 * here is to give pompom a second keystream backend that is
 * structurally unrelated to BLAKE3: a sponge over a Keccak
 * permutation, not an ARX/compression-function design, so a future
 * break of one family does not imply anything about the other.
 */

#define POMPOM_SHA3_256_HASH_LEN 32
#define POMPOM_KECCAK_STATE_LEN  200

typedef struct {
    uint64_t state[25];
    size_t   absorbed;
    size_t   rate;
    uint8_t  squeezed;
} pompom_sha3_ctx;

void pompom_sha3_256(const uint8_t *data, size_t len, uint8_t out[POMPOM_SHA3_256_HASH_LEN]);

void pompom_sha3_256_init(pompom_sha3_ctx *ctx);
void pompom_sha3_256_update(pompom_sha3_ctx *ctx, const uint8_t *data, size_t len);
void pompom_sha3_256_final(pompom_sha3_ctx *ctx, uint8_t out[POMPOM_SHA3_256_HASH_LEN]);

void pompom_shake256_init(pompom_sha3_ctx *ctx);
void pompom_shake256_absorb(pompom_sha3_ctx *ctx, const uint8_t *data, size_t len);
void pompom_shake256_squeeze(pompom_sha3_ctx *ctx, uint8_t *out, size_t len);

/* The Keccak-f[1600] permutation itself, exposed for testing the asm
 * backend (asm/<arch>/keccak.S) against the always-built C reference.
 * Not part of the one-shot/streaming API above — ordinary callers
 * want the sha3_256/shake256 functions above, not this directly. */
void pompom_keccak_f1600(uint64_t st[25]);
void pompom_keccak_f1600_ref(uint64_t st[25]);

#ifdef __cplusplus
}
#endif

#endif
