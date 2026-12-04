#include "pompom/blake3.h"

#include <string.h>

enum {
    CHUNK_START = 1, CHUNK_END = 2, PARENT = 4, ROOT = 8,
    KEYED_HASH = 16, DERIVE_CONTEXT = 32, DERIVE_MATERIAL = 64
};

#define CHUNK 1024

static const uint32_t IV[8] = {
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
};

static const uint8_t SCHEDULE[7][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
    { 2, 6, 3,10, 7, 0, 4,13, 1,11,12, 5, 9,14,15, 8},
    { 3, 4,10,12,13, 2, 7,14, 6, 5, 9, 0,11,15, 8, 1},
    {10, 7,12, 9,14, 3,13,15, 4, 0,11, 2, 5, 8, 1, 6},
    {12,13, 9,11,15,10,14, 8, 7, 2, 5, 3, 0, 1, 6, 4},
    { 9,14,11, 5, 8,12,15, 1,13, 3, 0,10, 2, 6, 4, 7},
    {11,15, 5, 0, 1, 9, 8, 6,14,10, 2,12, 3, 4, 7,13},
};

static uint32_t load32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void store32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

void pompom_wipe(void *p, size_t len) {
    volatile uint8_t *v = p;
    while (len--) *v++ = 0;
}

/* ---- compression: C reference ---- */

static uint32_t rotr(uint32_t v, int n) { return v >> n | v << (32 - n); }

static void g(uint32_t *v, int a, int b, int c, int d, uint32_t x, uint32_t y) {
    v[a] += v[b] + x; v[d] = rotr(v[d] ^ v[a], 16);
    v[c] += v[d];     v[b] = rotr(v[b] ^ v[c], 12);
    v[a] += v[b] + y; v[d] = rotr(v[d] ^ v[a], 8);
    v[c] += v[d];     v[b] = rotr(v[b] ^ v[c], 7);
}

void pompom_b3_compress_ref(const uint32_t cv[8], const uint8_t block[64],
                            uint64_t counter, uint32_t block_len, uint32_t flags,
                            uint32_t out[16]) {
    uint32_t m[16], v[16];
    for (int i = 0; i < 16; i++) m[i] = load32(block + 4 * i);
    for (int i = 0; i < 8; i++) v[i] = cv[i];
    for (int i = 0; i < 4; i++) v[8 + i] = IV[i];
    v[12] = (uint32_t)counter; v[13] = (uint32_t)(counter >> 32);
    v[14] = block_len;         v[15] = flags;
    for (int r = 0; r < 7; r++) {
        const uint8_t *s = SCHEDULE[r];
        g(v, 0, 4,  8, 12, m[s[0]],  m[s[1]]);
        g(v, 1, 5,  9, 13, m[s[2]],  m[s[3]]);
        g(v, 2, 6, 10, 14, m[s[4]],  m[s[5]]);
        g(v, 3, 7, 11, 15, m[s[6]],  m[s[7]]);
        g(v, 0, 5, 10, 15, m[s[8]],  m[s[9]]);
        g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(v, 2, 7,  8, 13, m[s[12]], m[s[13]]);
        g(v, 3, 4,  9, 14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; i++) {          /* out may alias cv */
        uint32_t c = cv[i];
        out[i + 8] = v[i + 8] ^ c;
        out[i]     = v[i] ^ v[i + 8];
    }
    pompom_wipe(m, sizeof(m));
    pompom_wipe(v, sizeof(v));
}

#if !(defined(__aarch64__) || defined(__x86_64__) || defined(_M_X64))
void pompom_b3_compress(const uint32_t cv[8], const uint8_t block[64],
                        uint64_t counter, uint32_t block_len, uint32_t flags,
                        uint32_t out[16]) {
    pompom_b3_compress_ref(cv, block, counter, block_len, flags, out);
}
#endif

/* ---- tree ---- */

/* A node not yet compressed: it may still turn out to be the root. */
typedef struct {
    uint32_t cv[8];
    uint8_t  block[64];
    uint64_t counter;
    uint32_t len, flags;
} node_t;

static void node_cv(const node_t *n, uint32_t cv[8]) {
    uint32_t out[16];
    pompom_b3_compress(n->cv, n->block, n->counter, n->len, n->flags, out);
    memcpy(cv, out, 32);
    pompom_wipe(out, sizeof(out));
}

static void chunk_node(node_t *n, const uint32_t key[8], const uint8_t *in, size_t len,
                       uint64_t chunk, uint32_t flags) {
    uint32_t start = CHUNK_START;
    memcpy(n->cv, key, 32);
    while (len > 64) {
        uint32_t out[16];
        pompom_b3_compress(n->cv, in, chunk, 64, flags | start, out);
        memcpy(n->cv, out, 32);
        pompom_wipe(out, sizeof(out));
        in += 64; len -= 64; start = 0;
    }
    memset(n->block, 0, 64);
    if (len) memcpy(n->block, in, len);
    n->counter = chunk;
    n->len = (uint32_t)len;
    n->flags = flags | start | CHUNK_END;
}

static void tree_node(node_t *n, const uint32_t key[8], const uint8_t *in, size_t len,
                      uint64_t chunk, uint32_t flags) {
    if (len <= CHUNK) {
        chunk_node(n, key, in, len, chunk, flags);
        return;
    }
    /* left subtree: the largest power-of-two number of chunks that leaves input over */
    size_t left = CHUNK;
    while (left * 2 < len) left *= 2;
    node_t child;
    uint32_t cv[8];
    tree_node(&child, key, in, left, chunk, flags);
    node_cv(&child, cv);
    for (int i = 0; i < 8; i++) store32(n->block + 4 * i, cv[i]);
    tree_node(&child, key, in + left, len - left, chunk + left / CHUNK, flags);
    node_cv(&child, cv);
    for (int i = 0; i < 8; i++) store32(n->block + 32 + 4 * i, cv[i]);
    memcpy(n->cv, key, 32);
    n->counter = 0;
    n->len = 64;
    n->flags = flags | PARENT;
    pompom_wipe(&child, sizeof(child));
    pompom_wipe(cv, sizeof(cv));
}

static void b3_run(const uint32_t key[8], uint32_t flags, const void *in, size_t len,
                   uint64_t seek, uint8_t *out, size_t outlen) {
    node_t n;
    uint32_t words[16];
    uint8_t bytes[64];
    tree_node(&n, key, in ? (const uint8_t *)in : (const uint8_t *)"", len, 0, flags);
    uint64_t block = seek / 64;
    size_t skip = (size_t)(seek % 64);
    while (outlen) {
        pompom_b3_compress(n.cv, n.block, block++, n.len, n.flags | ROOT, words);
        for (int i = 0; i < 16; i++) store32(bytes + 4 * i, words[i]);
        size_t take = 64 - skip < outlen ? 64 - skip : outlen;
        memcpy(out, bytes + skip, take);
        out += take; outlen -= take; skip = 0;
    }
    pompom_wipe(&n, sizeof(n));
    pompom_wipe(words, sizeof(words));
    pompom_wipe(bytes, sizeof(bytes));
}

void pompom_b3_hash(const void *in, size_t len, uint8_t *out, size_t outlen) {
    b3_run(IV, 0, in, len, 0, out, outlen);
}

static void key_words(uint32_t w[8], const uint8_t key[32]) {
    for (int i = 0; i < 8; i++) w[i] = load32(key + 4 * i);
}

void pompom_b3_keyed(const uint8_t key[POMPOM_B3_KEY], const void *in, size_t len,
                     uint64_t seek, uint8_t *out, size_t outlen) {
    uint32_t w[8];
    key_words(w, key);
    b3_run(w, KEYED_HASH, in, len, seek, out, outlen);
    pompom_wipe(w, sizeof(w));
}

void pompom_b3_derive(const char *context, const void *material, size_t len,
                      uint8_t *out, size_t outlen) {
    uint8_t ck[32];
    uint32_t w[8];
    b3_run(IV, DERIVE_CONTEXT, context, strlen(context), 0, ck, 32);
    key_words(w, ck);
    b3_run(w, DERIVE_MATERIAL, material, len, 0, out, outlen);
    pompom_wipe(ck, sizeof(ck));
    pompom_wipe(w, sizeof(w));
}
