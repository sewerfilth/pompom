/*
 * access_token_test.c — the access token layer (§5 / §7.3): externalizable,
 * discardable, bound to (root, manifest, direction), MAC'd by the
 * direction's own value, with expiry left for the caller to check.
 */
#include "pompom/access_token.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, total = 0;
#define CHECK(name, cond) do { \
    total++; \
    if (!(cond)) { printf("  [FAIL] %s\n", name); fails++; } \
    else printf("  [PASS] %s\n", name); \
} while (0)

static void fill(uint8_t *buf, size_t n, uint8_t seed) {
    for (size_t i = 0; i < n; i++) buf[i] = (uint8_t)(seed * 7 + i);
}

int main(void) {
    uint8_t root[32], manifest[32];
    fill(root, 32, 1);
    fill(manifest, 32, 2);

    pompom_keycard_direction_t alice, bob;
    fill(alice.id, POMPOM_KEYCARD_ID_LEN, 10);
    fill(alice.value, POMPOM_KEYCARD_VALUE_LEN, 11);
    fill(bob.id, POMPOM_KEYCARD_ID_LEN, 20);
    fill(bob.value, POMPOM_KEYCARD_VALUE_LEN, 21);

    pompom_access_token_t t;
    int r = pompom_access_token_issue(root, manifest, &alice, 1000, 2000, &t);
    CHECK("issue succeeds", r == 0);
    CHECK("verify succeeds for the rightful direction", pompom_access_token_verify(&t, root, manifest, &alice) == 0);
    CHECK("verify fails for a different direction", pompom_access_token_verify(&t, root, manifest, &bob) != 0);

    uint8_t other_root[32];
    fill(other_root, 32, 99);
    CHECK("verify fails for a different root", pompom_access_token_verify(&t, other_root, manifest, &alice) != 0);

    uint8_t other_manifest[32];
    fill(other_manifest, 32, 98);
    CHECK("verify fails for a different manifest", pompom_access_token_verify(&t, root, other_manifest, &alice) != 0);

    pompom_access_token_t tampered = t;
    tampered.expires_at += 1;
    CHECK("tampered expires_at breaks verify", pompom_access_token_verify(&tampered, root, manifest, &alice) != 0);

    tampered = t;
    tampered.issued_at += 1;
    CHECK("tampered issued_at breaks verify", pompom_access_token_verify(&tampered, root, manifest, &alice) != 0);

    tampered = t;
    tampered.tag[0] ^= 0xFF;
    CHECK("tampered tag breaks verify", pompom_access_token_verify(&tampered, root, manifest, &alice) != 0);

    /* expires_at <= issued_at rejected at mint time. */
    pompom_access_token_t bad;
    int rbad = pompom_access_token_issue(root, manifest, &alice, 2000, 1000, &bad);
    CHECK("issue rejects expires_at <= issued_at", rbad != 0);
    int rbad2 = pompom_access_token_issue(root, manifest, &alice, 1000, 1000, &bad);
    CHECK("issue rejects expires_at == issued_at", rbad2 != 0);

    /* Expiry is not self-enforcing: a token outside its own window
     * still verifies — the caller must check expires_at itself. */
    pompom_access_token_t expired;
    pompom_access_token_issue(root, manifest, &alice, 1000, 1001, &expired);
    CHECK("an 'expired'-looking token still verifies (caller's job to check the clock)",
          pompom_access_token_verify(&expired, root, manifest, &alice) == 0);

    /* Reissue: a wrapper, not a re-derive — same binding, fresh window. */
    pompom_access_token_t reissued;
    int rr = pompom_access_token_reissue(&t, &alice, 5000, 6000, &reissued);
    CHECK("reissue succeeds", rr == 0);
    CHECK("reissue keeps the same root/manifest/direction binding",
          memcmp(reissued.root, t.root, 32) == 0 &&
          memcmp(reissued.manifest, t.manifest, 32) == 0 &&
          memcmp(reissued.direction_id, t.direction_id, POMPOM_KEYCARD_ID_LEN) == 0);
    CHECK("reissue has a new window", reissued.issued_at == 5000 && reissued.expires_at == 6000);
    CHECK("reissued token verifies", pompom_access_token_verify(&reissued, root, manifest, &alice) == 0);
    CHECK("reissued tag differs from the original (new window, new tag)", memcmp(reissued.tag, t.tag, 32) != 0);

    printf("\n  %d/%d passed%s\n", total - fails, total, fails ? " (FAILED)" : "");
    return fails ? 1 : 0;
}
