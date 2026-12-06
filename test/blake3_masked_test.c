#include "pompom/blake3_masked.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, total = 0;
#define CHECK(name, cond) do { \
    total++; \
    if (!(cond)) { printf("  [FAIL] %s\n", name); fails++; } \
    else printf("  [PASS] %s\n", name); \
} while (0)

static void fill(uint8_t *buf, size_t len, uint8_t seed) {
    for (size_t i = 0; i < len; i++) buf[i] = (uint8_t)(seed * 13 + i);
}

int main(void) {
    /* --- Core compress: masked output, unmasked, must equal the
     * reference compression over the same (recombined) inputs for
     * every share-split of a given key. --- */
    uint8_t keybytes[32];
    fill(keybytes, sizeof(keybytes), 1);
    uint32_t cv_ref[8];
    for (int i = 0; i < 8; i++)
        cv_ref[i] = (uint32_t)keybytes[4*i] | (uint32_t)keybytes[4*i+1] << 8 |
                    (uint32_t)keybytes[4*i+2] << 16 | (uint32_t)keybytes[4*i+3] << 24;

    uint8_t block[64];
    fill(block, sizeof(block), 7);

    uint32_t ref_out[16];
    pompom_b3_compress_ref(cv_ref, block, 0, 64, 11, ref_out);

    /* Split cv_ref into two shares three different ways; the masked
     * compress must agree with the unmasked reference every time,
     * regardless of which split was used. */
    for (int trial = 0; trial < 3; trial++) {
        uint32_t cv0[8], cv1[8];
        for (int i = 0; i < 8; i++) {
            uint32_t mask = (trial == 0) ? 0u : (trial == 1) ? 0xFFFFFFFFu : (uint32_t)(0x9E3779B9u * (i + 1));
            cv0[i] = cv_ref[i] ^ mask;
            cv1[i] = mask;
        }
        uint32_t out0[16], out1[16];
        pompom_b3_compress_masked(cv0, cv1, block, 0, 64, 11, out0, out1);

        int ok = 1;
        for (int i = 0; i < 16; i++) if ((out0[i] ^ out1[i]) != ref_out[i]) ok = 0;
        char name[64];
        snprintf(name, sizeof(name), "masked compress matches reference, split #%d", trial);
        CHECK(name, ok);
    }

    /* --- Masking actually re-randomizes: two independent calls with
     * the same logical secret but different random mask-refresh
     * draws should (overwhelmingly likely) produce different
     * intermediate share values, even though the recombined output
     * is identical. We can't observe the gadget's internals from
     * here, but we *can* check that an all-zero split's output
     * shares aren't literally equal to the plain reference split
     * (i.e. the implementation isn't silently just running share0 =
     * plain, share1 = 0 through unmasked code). --- */
    {
        uint32_t cv0[8], cv1[8];
        for (int i = 0; i < 8; i++) { cv0[i] = cv_ref[i]; cv1[i] = 0; }
        uint32_t out0[16], out1[16];
        pompom_b3_compress_masked(cv0, cv1, block, 0, 64, 11, out0, out1);
        int identical_to_plain_ref = memcmp(out0, ref_out, sizeof(out0)) == 0;
        CHECK("output isn't trivially share0=reference,share1=0",
              !identical_to_plain_ref);
        int recombined_ok = 1;
        for (int i = 0; i < 16; i++) if ((out0[i] ^ out1[i]) != ref_out[i]) recombined_ok = 0;
        CHECK("still recombines to the correct reference output", recombined_ok);
    }

    /* --- The real call-site shape: single-chunk keyed hash, nonce
     * <= 16 bytes, seek in 64-byte strides, matching src/cipher.c's
     * own documented use. Masked output must equal pompom_b3_keyed's
     * unmasked result for the same (key, nonce). --- */
    uint8_t nonce[16];
    fill(nonce, sizeof(nonce), 3);

    uint8_t key0[32], key1[32];
    fill(key0, sizeof(key0), 5);
    uint8_t key_plain[32];
    for (int i = 0; i < 32; i++) { key1[i] = (uint8_t)(0xA5 ^ i); key_plain[i] = key0[i] ^ key1[i]; }

    uint8_t want[64], got[64];
    pompom_b3_keyed(key_plain, nonce, sizeof(nonce), 0, want, sizeof(want));
    int rc = pompom_b3_masked_keyed_block(key0, key1, nonce, sizeof(nonce), 0, got, sizeof(got));
    CHECK("masked keyed block call succeeds", rc == 0);
    CHECK("masked keyed block matches pompom_b3_keyed for the same key/nonce",
          memcmp(want, got, sizeof(want)) == 0);

    /* Second 64-byte block (seek = 64) must also match, same as
     * cipher.c incrementing its own block counter. */
    uint8_t want2[64], got2[64];
    pompom_b3_keyed(key_plain, nonce, sizeof(nonce), 64, want2, sizeof(want2));
    pompom_b3_masked_keyed_block(key0, key1, nonce, sizeof(nonce), 64, got2, sizeof(got2));
    CHECK("a second 64-byte block at seek=64 also matches", memcmp(want2, got2, sizeof(want2)) == 0);

    /* A partial (non-64-aligned, non-block-boundary) read must match too. */
    uint8_t want3[20], got3[20];
    pompom_b3_keyed(key_plain, nonce, sizeof(nonce), 10, want3, sizeof(want3));
    pompom_b3_masked_keyed_block(key0, key1, nonce, sizeof(nonce), 10, got3, sizeof(got3));
    CHECK("a partial, non-aligned read matches too", memcmp(want3, got3, sizeof(want3)) == 0);

    CHECK("nonce longer than 16 bytes is refused (would need tree logic)",
          pompom_b3_masked_keyed_block(key0, key1, nonce, 17, 0, got, 1) != 0);
    CHECK("zero-length output request is refused",
          pompom_b3_masked_keyed_block(key0, key1, nonce, sizeof(nonce), 0, got, 0) != 0);

    printf("\n  %d/%d passed%s\n", total - fails, total, fails ? " (FAILED)" : "");
    return fails ? 1 : 0;
}
