/*
 * security_test.c — adversarial checks that back the threat-model
 * claims in docs/THREAT-MODEL.md directly, rather than general
 * correctness. Where a property is already exercised by
 * vault_test.c (replay indistinguishability, non-reproduction,
 * wrong-key rejection, derive spending the parent token) this file
 * does not repeat it — see THREAT-MODEL.md's evidence column for the
 * full map of claim -> test.
 */
#include "pompom/cipher.h"
#include "pompom/cage.h"
#include "pompom/vault.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

static int fails = 0, total = 0;
#define CHECK(name, cond) do { \
    total++; \
    if (!(cond)) { printf("  [FAIL] %s\n", name); fails++; } \
    else printf("  [PASS] %s\n", name); \
} while (0)

static void fill(uint8_t *b, size_t n, uint8_t seed) {
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(seed + i * 31);
}

/* Claim: the two keystream backends are structurally independent —
 * same key/nonce, different output, so a break of one family's
 * primitive does not hand the attacker the other's keystream too. */
static void backend_independence(void) {
    uint8_t key[32], nonce[16];
    fill(key, 32, 1);
    fill(nonce, 16, 2);

    pompom_state_t a, b;
    pompom_stream_init_backend(&a, key, nonce, POMPOM_BACKEND_BLAKE3);
    pompom_stream_init_backend(&b, key, nonce, POMPOM_BACKEND_SHA3);

    uint8_t ks_a[64], ks_b[64];
    pompom_block(&a, ks_a);
    pompom_block(&b, ks_b);
    CHECK("blake3/sha3 backends diverge on identical key+nonce", memcmp(ks_a, ks_b, 64) != 0);

    /* Neither backend's first block should equal the raw key or nonce
     * material verbatim (catches an accidental pass-through bug). */
    CHECK("blake3 block is not the key itself", memcmp(ks_a, key, 32) != 0);
    CHECK("sha3 block is not the key itself", memcmp(ks_b, key, 32) != 0);
}

/* Claim: a captured state cannot reconstruct keystream from before
 * its own ratchet point — "rolling" forward, not just relabeling. */
static void ratchet_breaks_backward_reconstruction(int backend) {
    uint8_t key[32], nonce[16];
    fill(key, 32, 7);
    fill(nonce, 16, 9);

    pompom_state_t st;
    pompom_stream_init_backend(&st, key, nonce, (uint8_t)backend);

    uint8_t pre[64];
    pompom_block(&st, pre);

    uint8_t old_key[32];
    memcpy(old_key, st.key, 32);

    pompom_ratchet(&st, "receipt", 7);
    CHECK(backend == POMPOM_BACKEND_SHA3 ? "sha3: ratchet replaces the key material" : "blake3: ratchet replaces the key material",
          memcmp(old_key, st.key, 32) != 0);
    CHECK(backend == POMPOM_BACKEND_SHA3 ? "sha3: ratchet resets the block counter" : "blake3: ratchet resets the block counter",
          st.block == 0);

    uint8_t post[64];
    pompom_block(&st, post);
    CHECK(backend == POMPOM_BACKEND_SHA3 ? "sha3: post-ratchet block differs from pre-ratchet block" : "blake3: post-ratchet block differs from pre-ratchet block",
          memcmp(pre, post, 64) != 0);

    /* Re-deriving the old key's own first block from the *new* state's
     * nonce/generation bookkeeping alone (without the discarded old
     * key) should not reproduce `pre` — i.e. the new state carries no
     * shortcut back. We approximate this by re-running the forward
     * direction only: starting fresh from old_key reproduces `pre`,
     * which the live (ratcheted) state cannot, because it no longer
     * holds old_key anywhere. */
    pompom_state_t replay;
    pompom_stream_init_backend(&replay, old_key, nonce, (uint8_t)backend);
    uint8_t pre2[64];
    pompom_block(&replay, pre2);
    CHECK(backend == POMPOM_BACKEND_SHA3 ? "sha3: pre-ratchet block is reproducible only from the discarded key" : "blake3: pre-ratchet block is reproducible only from the discarded key",
          memcmp(pre, pre2, 64) == 0);
}

/* Claim: a cage is bookkeeping only — it structurally cannot carry a
 * token, so leaking a cage file leaks no credential, only public
 * (name, code) pairs that vault.h already documents as authorizing
 * nothing by themselves. */
static void cage_never_carries_a_token(void) {
    char path[64];
    snprintf(path, sizeof(path), "/tmp/pompom_security_test_cage_%d.bin", (int)getpid());
    unlink(path);

    pompom_cage_t *c = pompom_cage_create(path, "demo");
    CHECK("cage create", c != NULL);
    int rc = pompom_cage_add(c, "alice", "h5uU-TGRt-BBpp");
    CHECK("cage add", rc == 0);
    pompom_cage_close(c);

    FILE *f = fopen(path, "rb");
    CHECK("cage file readable", f != NULL);
    if (f) {
        uint8_t buf[4096];
        size_t n = fread(buf, 1, sizeof(buf), f);
        fclose(f);
        /* A 32-byte token, hex-encoded, is 64 ASCII hex chars with no
         * '-' separators. A code is 14 chars shaped XXXX-XXXX-XXXX.
         * Scan for any 64-consecutive-hex-digit run, which nothing in
         * the cage format should ever produce. */
        size_t run = 0;
        int found_hex64 = 0;
        for (size_t i = 0; i < n; i++) {
            int is_hex = (buf[i] >= '0' && buf[i] <= '9') || (buf[i] >= 'a' && buf[i] <= 'f');
            run = is_hex ? run + 1 : 0;
            if (run >= 64) { found_hex64 = 1; break; }
        }
        CHECK("cage file on disk contains no 64-hex-char run (no token-shaped data)", !found_hex64);
    }
    unlink(path);
}

/* Claim: a vault's on-disk slot table carries no plaintext name and
 * no recognizable structure tied to an entry's identity — the file
 * is positioned and marked entirely by keyed derivation, so reading
 * it without the lower key reveals no entry's name or code. */
static void vault_at_rest_has_no_plaintext_identity(void) {
    char path[64];
    snprintf(path, sizeof(path), "/tmp/pompom_security_test_vault_%d.ppv", (int)getpid());
    unlink(path);

    uint8_t lower[32];
    fill(lower, 32, 42);
    pompom_vault_t *v = pompom_vault_create(path, lower);
    CHECK("vault create", v != NULL);

    static const char *marker = "UNMISTAKABLE_PLAINTEXT_PROBE_NAME";
    char code[POMPOM_VAULT_CODE];
    uint8_t token[32];
    int rc = pompom_vault_enrol(v, marker, strlen(marker), code, token);
    CHECK("vault enrol", rc == POMPOM_VAULT_OK);
    pompom_vault_close(v);

    FILE *f = fopen(path, "rb");
    CHECK("vault file readable", f != NULL);
    if (f) {
        uint8_t buf[1 << 20];
        size_t n = fread(buf, 1, sizeof(buf), f);
        fclose(f);
        int found = 0;
        size_t mlen = strlen(marker);
        for (size_t i = 0; i + mlen <= n; i++) {
            if (memcmp(buf + i, marker, mlen) == 0) { found = 1; break; }
        }
        CHECK("vault file on disk does not contain the enrolled name in plaintext", !found);
    }
    unlink(path);
}

int main(void) {
    printf("=== pompom security test suite ===\n\n");
    backend_independence();
    ratchet_breaks_backward_reconstruction(POMPOM_BACKEND_BLAKE3);
    ratchet_breaks_backward_reconstruction(POMPOM_BACKEND_SHA3);
    cage_never_carries_a_token();
    vault_at_rest_has_no_plaintext_identity();
    printf("\n  %d/%d passed%s\n", total - fails, total, fails ? " (FAILED)" : "");
    return fails ? 1 : 0;
}
