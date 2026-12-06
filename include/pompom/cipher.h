#ifndef POMPOM_CIPHER_H
#define POMPOM_CIPHER_H

#include <stdint.h>
#include <stddef.h>

/* ================================================================
 * pompom v2 rolling stream
 *
 * Keystream = BLAKE3 keyed-mode output of the 16-byte nonce, read in
 * 64-byte blocks. The key is only ever an input to the compression
 * function: no part of it appears in the output.
 *
 * "Rolling": pompom_ratchet replaces the key with a one-way function
 * of the old key and a receipt (for a packet, its tag). The old key is
 * gone, so a state captured later does not open earlier traffic.
 * ================================================================ */

#define POMPOM_KEY_SIZE    32
#define POMPOM_NONCE_SIZE  16
#define POMPOM_BLOCK_SIZE  64

/* Keystream backend. Not an "algorithm agility" menu for callers to
 * pick per-session — pompom still ships one default (BLAKE3). This
 * exists so pompom isn't structurally welded to one primitive family:
 * SHA3 is a sponge over Keccak-f[1600], unrelated to BLAKE3's
 * ARX/compression-function design, so a future cryptanalytic result
 * against one says nothing about the other. */
#define POMPOM_BACKEND_BLAKE3 0
#define POMPOM_BACKEND_SHA3   1

typedef struct {
    uint8_t  key[POMPOM_KEY_SIZE];
    uint8_t  nonce[POMPOM_NONCE_SIZE];
    uint64_t block;        /* next keystream block under this key */
    uint64_t generation;   /* ratchets so far */
    uint8_t  backend;      /* POMPOM_BACKEND_* */
} pompom_state_t;

/* A (key, nonce) pair must never be used for two different messages.
 * Uses the default backend (BLAKE3), matching pompom v2's wire format. */
void pompom_stream_init(pompom_state_t *st,
                        const uint8_t key[POMPOM_KEY_SIZE],
                        const uint8_t nonce[POMPOM_NONCE_SIZE]);

/* Same, with an explicit backend. A (key, nonce, backend) triple must
 * never be used for two different messages; the backend is part of
 * the wire identity, same as the key and nonce. */
void pompom_stream_init_backend(pompom_state_t *st,
                        const uint8_t key[POMPOM_KEY_SIZE],
                        const uint8_t nonce[POMPOM_NONCE_SIZE],
                        uint8_t backend);

/*
 * Encrypt or decrypt `len` bytes (XOR; unauthenticated on its own).
 * A trailing partial block consumes a whole block.
 */
void pompom_crypt(pompom_state_t *st,
                  const uint8_t *in, uint8_t *out, size_t len);

/* One keystream block, or several. */
void pompom_block(pompom_state_t *st, uint8_t ks[POMPOM_BLOCK_SIZE]);
void pompom_blockN(pompom_state_t *st, uint8_t *ks, uint32_t nblocks);

/* key = H_key(generation, block, nonce, receipt); block restarts at 0. */
void pompom_ratchet(pompom_state_t *st, const void *receipt, size_t len);

#endif
