/* BLAKE3: official vectors, and asm compression against the C reference. */
#include "pompom/blake3.h"
#include "blake3_vectors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int same_hex(const uint8_t *b, const char *hex, size_t n) {
    char s[3];
    for (size_t i = 0; i < n; i++) {
        snprintf(s, 3, "%02x", b[i]);
        if (memcmp(s, hex + 2 * i, 2)) return 0;
    }
    return 1;
}

static uint64_t rnd(uint64_t *s) { *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17; return *s; }

int main(void) {
    int fails = 0;
    size_t cases = sizeof(B3V) / sizeof(B3V[0]);
    for (size_t c = 0; c < cases; c++) {
        size_t len = B3V[c].len, n = strlen(B3V[c].hash) / 2;
        uint8_t *in = malloc(len ? len : 1), out[131], part[40];
        for (size_t i = 0; i < len; i++) in[i] = (uint8_t)(i % 251);
        pompom_b3_hash(in, len, out, n);
        fails += !same_hex(out, B3V[c].hash, n);
        pompom_b3_keyed((const uint8_t *)B3V_KEY, in, len, 0, out, n);
        fails += !same_hex(out, B3V[c].keyed, n);
        pompom_b3_keyed((const uint8_t *)B3V_KEY, in, len, 57, part, sizeof(part));
        fails += memcmp(part, out + 57, sizeof(part)) != 0;
        pompom_b3_derive(B3V_CONTEXT, in, len, out, n);
        fails += !same_hex(out, B3V[c].derive, n);
        free(in);
    }
    uint64_t seed = 0x9E3779B97F4A7C15ull;
    int mism = 0;
    for (int t = 0; t < 100000; t++) {
        uint32_t cv[8], a[16], b[16];
        uint8_t block[64];
        for (int i = 0; i < 8; i++) cv[i] = (uint32_t)rnd(&seed);
        for (int i = 0; i < 64; i++) block[i] = (uint8_t)rnd(&seed);
        uint64_t ctr = rnd(&seed);
        uint32_t len = (uint32_t)(rnd(&seed) % 65), flags = (uint32_t)(rnd(&seed) & 127);
        pompom_b3_compress(cv, block, ctr, len, flags, a);
        pompom_b3_compress_ref(cv, block, ctr, len, flags, b);
        mism += memcmp(a, b, 64) != 0;
        memcpy(a, cv, 32);                          /* out aliasing cv */
        pompom_b3_compress(a, block, ctr, len, flags, a);
        mism += memcmp(a, b, 64) != 0;
    }
    printf("blake3: %zu official cases, %d vector failures, %d asm/ref mismatches\n",
           cases, fails, mism);
    return fails || mism;
}
