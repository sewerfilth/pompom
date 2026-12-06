/*
 * access_handshake_test.c — the access-token handshake: a liveness
 * check on top of access_token.h, proving the presenter currently
 * holds the direction's value, not just a copy of the token bytes.
 */
#include "pompom/access_handshake.h"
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

    pompom_access_token_t token;
    pompom_access_token_issue(root, manifest, &alice, 1000, 2000, &token);

    pompom_access_challenge_t c1, c2;
    pompom_access_challenge_make(&c1);
    pompom_access_challenge_make(&c2);
    CHECK("two challenges are not the same nonce", memcmp(c1.nonce, c2.nonce, 32) != 0);

    uint8_t response[32];
    int rr = pompom_access_handshake_respond(&token, &alice, &c1, response);
    CHECK("the rightful holder can respond", rr == 0);
    CHECK("verify succeeds for a genuine, fresh response",
          pompom_access_handshake_verify(&token, root, manifest, &alice, &c1, response) == 0);

    /* The core liveness property: a captured (token, response) pair
     * from an earlier challenge does not answer a different one. */
    CHECK("a captured response does not answer a different challenge",
          pompom_access_handshake_verify(&token, root, manifest, &alice, &c2, response) != 0);

    /* Responding for the wrong direction is refused outright. */
    uint8_t bob_response[32];
    int rr_bob = pompom_access_handshake_respond(&token, &bob, &c1, bob_response);
    CHECK("responding with the wrong direction is refused", rr_bob != 0);

    /* A forged response (right shape, wrong bytes) fails verify. */
    uint8_t forged[32];
    memcpy(forged, response, 32);
    forged[0] ^= 0xFF;
    CHECK("a tampered response fails verify",
          pompom_access_handshake_verify(&token, root, manifest, &alice, &c1, forged) != 0);

    /* A genuine response against the wrong root/manifest binding fails
     * — the handshake doesn't bypass pompom_access_token_verify's own
     * binding check, it adds to it. */
    uint8_t other_root[32];
    fill(other_root, 32, 99);
    CHECK("genuine response against the wrong root fails",
          pompom_access_handshake_verify(&token, other_root, manifest, &alice, &c1, response) != 0);

    /* An "expired"-looking token still passes the handshake — this
     * header doesn't check expires_at, same as access_token.h's own
     * verify; the two are meant to be used together, not as
     * substitutes for each other. */
    pompom_access_token_t expired;
    pompom_access_token_issue(root, manifest, &alice, 1000, 1001, &expired);
    uint8_t expired_response[32];
    pompom_access_handshake_respond(&expired, &alice, &c1, expired_response);
    CHECK("handshake alone doesn't check expiry (caller's own job, same as access_token.h)",
          pompom_access_handshake_verify(&expired, root, manifest, &alice, &c1, expired_response) == 0);

    printf("\n  %d/%d passed%s\n", total - fails, total, fails ? " (FAILED)" : "");
    return fails ? 1 : 0;
}
