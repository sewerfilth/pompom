#include "pompom/blake3_masked.h"

#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#elif defined(__APPLE__)
#include <stdlib.h>
#else
#include <errno.h>
#include <stdlib.h>
#include <sys/random.h>
#endif

static void randombytes(uint8_t *out, size_t len) {
#if defined(__APPLE__)
    arc4random_buf(out, len);
#elif defined(_WIN32)
    BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
#else
    while (len) {
        ssize_t n = getrandom(out, len, 0);
        if (n < 0) { if (errno == EINTR) continue; abort(); }
        out += n; len -= (size_t)n;
    }
#endif
}

enum {
    MASK_CHUNK_START = 1, MASK_CHUNK_END = 2, MASK_ROOT = 8, MASK_KEYED_HASH = 16
};

static const uint32_t MASK_IV[8] = {
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
};

static const uint8_t MASK_SCHEDULE[7][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
    { 2, 6, 3,10, 7, 0, 4,13, 1,11,12, 5, 9,14,15, 8},
    { 3, 4,10,12,13, 2, 7,14, 6, 5, 9, 0,11,15, 8, 1},
    {10, 7,12, 9,14, 3,13,15, 4, 0,11, 2, 5, 8, 1, 6},
    {12,13, 9,11,15,10,14, 8, 7, 2, 5, 3, 0, 1, 6, 4},
    { 9,14,11, 5, 8,12,15, 1,13, 3, 0,10, 2, 6, 4, 7},
    {11,15, 5, 0, 1, 9, 8, 6,14,10, 2,12, 3, 4, 7,13},
};

static uint32_t mask_load32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void mask_store32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static uint32_t mask_rotr(uint32_t v, int n) { return v >> n | v << (32 - n); }

/* First-order boolean-masked 32-bit addition: a = a0^a1, b = b0^b1,
 * result z = z0^z1 = a + b (mod 2^32). Bit-serial ripple-carry full
 * adder; each of the two AND terms per bit is a 2-share ISW gadget
 * with its own fresh random bit, drawn once per call (8 bytes = 64
 * bits, enough for the 31 carry-producing bit positions). */
static void masked_add32(uint32_t a0, uint32_t a1, uint32_t b0, uint32_t b1,
                         uint32_t *z0, uint32_t *z1) {
    uint8_t rnd[8];
    randombytes(rnd, sizeof(rnd));
    uint64_t rbits = 0;
    for (int i = 0; i < 8; i++) rbits |= (uint64_t)rnd[i] << (8 * i);

    uint32_t r0 = 0, r1 = 0;
    uint32_t c0 = 0, c1 = 0;

    for (int i = 0; i < 32; i++) {
        uint32_t ai0 = (a0 >> i) & 1u, ai1 = (a1 >> i) & 1u;
        uint32_t bi0 = (b0 >> i) & 1u, bi1 = (b1 >> i) & 1u;

        uint32_t si0 = ai0 ^ bi0 ^ c0;
        uint32_t si1 = ai1 ^ bi1 ^ c1;
        r0 |= si0 << i;
        r1 |= si1 << i;

        if (i == 31) break; /* carry out of the top bit is discarded (mod 2^32) */

        uint32_t rp = (uint32_t)(rbits >> (2 * i)) & 1u;
        uint32_t rq = (uint32_t)(rbits >> (2 * i + 1)) & 1u;

        /* p = ai & bi, ISW-masked (2 shares, first order) */
        uint32_t p0 = (ai0 & bi0) ^ rp;
        uint32_t p1 = (ai1 & bi1) ^ (ai0 & bi1) ^ (ai1 & bi0) ^ rp;

        uint32_t t0 = ai0 ^ bi0, t1 = ai1 ^ bi1;

        /* q = ci & ti, ISW-masked (2 shares, first order) */
        uint32_t q0 = (c0 & t0) ^ rq;
        uint32_t q1 = (c1 & t1) ^ (c0 & t1) ^ (c1 & t0) ^ rq;

        c0 = p0 ^ q0;
        c1 = p1 ^ q1;
    }

    *z0 = r0;
    *z1 = r1;
    r0 = r1 = c0 = c1 = 0; /* best-effort scrub of locals */
}

/* Masked g(): same structure as pompom_b3_compress_ref's own static
 * g(), with masked_add32 standing in for "+=" and XOR/rotr applying
 * share-wise (linear — free). */
static void masked_g(uint32_t v0[16], uint32_t v1[16], int a, int b, int c, int d,
                     uint32_t x0, uint32_t x1, uint32_t y0, uint32_t y1) {
    uint32_t t0, t1;

    masked_add32(v0[b], v1[b], x0, x1, &t0, &t1);
    masked_add32(v0[a], v1[a], t0, t1, &v0[a], &v1[a]);
    v0[d] ^= v0[a]; v1[d] ^= v1[a];
    v0[d] = mask_rotr(v0[d], 16); v1[d] = mask_rotr(v1[d], 16);

    masked_add32(v0[c], v1[c], v0[d], v1[d], &v0[c], &v1[c]);
    v0[b] ^= v0[c]; v1[b] ^= v1[c];
    v0[b] = mask_rotr(v0[b], 12); v1[b] = mask_rotr(v1[b], 12);

    masked_add32(v0[b], v1[b], y0, y1, &t0, &t1);
    masked_add32(v0[a], v1[a], t0, t1, &v0[a], &v1[a]);
    v0[d] ^= v0[a]; v1[d] ^= v1[a];
    v0[d] = mask_rotr(v0[d], 8); v1[d] = mask_rotr(v1[d], 8);

    masked_add32(v0[c], v1[c], v0[d], v1[d], &v0[c], &v1[c]);
    v0[b] ^= v0[c]; v1[b] ^= v1[c];
    v0[b] = mask_rotr(v0[b], 7); v1[b] = mask_rotr(v1[b], 7);
}

void pompom_b3_compress_masked(const uint32_t cv0[8], const uint32_t cv1[8],
                               const uint8_t block[64], uint64_t counter,
                               uint32_t block_len, uint32_t flags,
                               uint32_t out0[16], uint32_t out1[16]) {
    uint32_t m[16];
    for (int i = 0; i < 16; i++) m[i] = mask_load32(block + 4 * i);

    uint32_t v0[16], v1[16];
    for (int i = 0; i < 8; i++) { v0[i] = cv0[i]; v1[i] = cv1[i]; }
    for (int i = 0; i < 4; i++) { v0[8 + i] = MASK_IV[i]; v1[8 + i] = 0; }
    v0[12] = (uint32_t)counter;         v1[12] = 0;
    v0[13] = (uint32_t)(counter >> 32); v1[13] = 0;
    v0[14] = block_len;                 v1[14] = 0;
    v0[15] = flags;                     v1[15] = 0;

    for (int r = 0; r < 7; r++) {
        const uint8_t *s = MASK_SCHEDULE[r];
        masked_g(v0, v1, 0, 4,  8, 12, m[s[0]], 0,  m[s[1]], 0);
        masked_g(v0, v1, 1, 5,  9, 13, m[s[2]], 0,  m[s[3]], 0);
        masked_g(v0, v1, 2, 6, 10, 14, m[s[4]], 0,  m[s[5]], 0);
        masked_g(v0, v1, 3, 7, 11, 15, m[s[6]], 0,  m[s[7]], 0);
        masked_g(v0, v1, 0, 5, 10, 15, m[s[8]], 0,  m[s[9]], 0);
        masked_g(v0, v1, 1, 6, 11, 12, m[s[10]], 0, m[s[11]], 0);
        masked_g(v0, v1, 2, 7,  8, 13, m[s[12]], 0, m[s[13]], 0);
        masked_g(v0, v1, 3, 4,  9, 14, m[s[14]], 0, m[s[15]], 0);
    }

    for (int i = 0; i < 8; i++) {
        uint32_t c0 = cv0[i], c1 = cv1[i];
        out0[i + 8] = v0[i + 8] ^ c0; out1[i + 8] = v1[i + 8] ^ c1;
        out0[i]     = v0[i] ^ v0[i + 8]; out1[i] = v1[i] ^ v1[i + 8];
    }

    memset(m, 0, sizeof(m));
    memset(v0, 0, sizeof(v0));
    memset(v1, 0, sizeof(v1));
}

int pompom_b3_masked_keyed_block(const uint8_t key0[POMPOM_B3_KEY], const uint8_t key1[POMPOM_B3_KEY],
                                 const uint8_t *nonce, size_t nonce_len,
                                 uint64_t seek, uint8_t *out, size_t outlen) {
    if (!key0 || !key1 || !out || outlen == 0) return -1;
    if (nonce_len > 16) return -1; /* would require tree logic this header doesn't mask */

    uint32_t cv0[8], cv1[8];
    for (int i = 0; i < 8; i++) {
        cv0[i] = mask_load32(key0 + 4 * i);
        cv1[i] = mask_load32(key1 + 4 * i);
    }

    uint8_t block[64];
    memset(block, 0, sizeof(block));
    if (nonce_len) memcpy(block, nonce, nonce_len);

    uint32_t flags = MASK_KEYED_HASH | MASK_CHUNK_START | MASK_CHUNK_END | MASK_ROOT;

    uint64_t block_idx = seek / 64;
    size_t skip = (size_t)(seek % 64);

    while (outlen) {
        uint32_t words0[16], words1[16];
        pompom_b3_compress_masked(cv0, cv1, block, block_idx++, (uint32_t)nonce_len, flags, words0, words1);

        uint8_t bytes[64];
        for (int i = 0; i < 16; i++) mask_store32(bytes + 4 * i, words0[i] ^ words1[i]);

        size_t take = 64 - skip < outlen ? 64 - skip : outlen;
        memcpy(out, bytes + skip, take);
        out += take; outlen -= take; skip = 0;

        memset(words0, 0, sizeof(words0));
        memset(words1, 0, sizeof(words1));
        memset(bytes, 0, sizeof(bytes));
    }

    memset(cv0, 0, sizeof(cv0));
    memset(cv1, 0, sizeof(cv1));
    return 0;
}
