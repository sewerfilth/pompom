#include "pompom/cipher.h"
#include "pompom/blake3.h"

#include <string.h>

/* BLAKE3 flags for a one-block keyed input that is also the root:
 * CHUNK_START | CHUNK_END | ROOT | KEYED_HASH. The stream is therefore
 * exactly pompom_b3_keyed(key, nonce, 16, 64 * block, ...). */
#define STREAM_FLAGS (1u | 2u | 8u | 16u)

static uint32_t load32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

void pompom_stream_init(pompom_state_t *st,
                        const uint8_t key[POMPOM_KEY_SIZE],
                        const uint8_t nonce[POMPOM_NONCE_SIZE]) {
    memcpy(st->key, key, POMPOM_KEY_SIZE);
    memcpy(st->nonce, nonce, POMPOM_NONCE_SIZE);
    st->block = 0;
    st->generation = 0;
}

void pompom_blockN(pompom_state_t *st, uint8_t *ks, uint32_t nblocks) {
    uint32_t cv[8], out[16];
    uint8_t in[64] = {0};
    for (int i = 0; i < 8; i++) cv[i] = load32(st->key + 4 * i);
    memcpy(in, st->nonce, POMPOM_NONCE_SIZE);
    for (uint32_t n = 0; n < nblocks; n++) {
        pompom_b3_compress(cv, in, st->block++, POMPOM_NONCE_SIZE, STREAM_FLAGS, out);
        for (int i = 0; i < 16; i++)
            for (int b = 0; b < 4; b++)
                ks[n * 64u + 4 * i + b] = (uint8_t)(out[i] >> (8 * b));
    }
    pompom_wipe(cv, sizeof(cv));
    pompom_wipe(out, sizeof(out));
}

void pompom_block(pompom_state_t *st, uint8_t ks[POMPOM_BLOCK_SIZE]) {
    pompom_blockN(st, ks, 1);
}

void pompom_crypt(pompom_state_t *st,
                  const uint8_t *in, uint8_t *out, size_t len) {
    enum { BATCH = 16 };
    uint8_t ks[BATCH * POMPOM_BLOCK_SIZE];
    while (len) {
        size_t n = len < sizeof(ks) ? len : sizeof(ks);
        pompom_blockN(st, ks, (uint32_t)((n + POMPOM_BLOCK_SIZE - 1) / POMPOM_BLOCK_SIZE));
        for (size_t i = 0; i < n; i++) out[i] = in[i] ^ ks[i];
        in += n; out += n; len -= n;
    }
    pompom_wipe(ks, sizeof(ks));
}

void pompom_ratchet(pompom_state_t *st, const void *receipt, size_t len) {
    uint8_t seed[32], next[32];
    uint8_t msg[8 + 8 + 8 + POMPOM_NONCE_SIZE + 32] = "ratchet";
    /* receipts longer than a hash are hashed first */
    pompom_b3_hash(receipt, len, seed, sizeof(seed));
    for (int i = 0; i < 8; i++) {
        msg[8 + i]  = (uint8_t)(st->generation >> (8 * i));
        msg[16 + i] = (uint8_t)(st->block >> (8 * i));
    }
    memcpy(msg + 24, st->nonce, POMPOM_NONCE_SIZE);
    memcpy(msg + 24 + POMPOM_NONCE_SIZE, seed, 32);
    pompom_b3_keyed(st->key, msg, sizeof(msg), 0, next, sizeof(next));
    memcpy(st->key, next, 32);
    st->block = 0;
    st->generation++;
    pompom_wipe(next, sizeof(next));
    pompom_wipe(msg, sizeof(msg));
    pompom_wipe(seed, sizeof(seed));
}
