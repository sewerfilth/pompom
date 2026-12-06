#include "pompom/access_handshake.h"
#include "pompom/sha3.h"
#include "pompom/blake3.h"
#include "pompom/setwire.h"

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

void pompom_access_challenge_make(pompom_access_challenge_t *out) {
    randombytes(out->nonce, sizeof(out->nonce));
}

static void handshake_mac(const pompom_access_token_t *token,
                          const pompom_keycard_direction_t *direction,
                          const pompom_access_challenge_t *challenge,
                          uint8_t out[32]) {
    pompom_sha3_ctx ctx;
    pompom_shake256_init(&ctx);
    static const char label[] = "pompom access handshake";
    pompom_shake256_absorb(&ctx, (const uint8_t *)label, sizeof(label) - 1);
    pompom_shake256_absorb(&ctx, direction->value, POMPOM_KEYCARD_VALUE_LEN);
    pompom_shake256_absorb(&ctx, challenge->nonce, sizeof(challenge->nonce));
    pompom_shake256_absorb(&ctx, token->direction_id, POMPOM_KEYCARD_ID_LEN);
    pompom_shake256_absorb(&ctx, token->root, POMPOM_KEYCARD_ROOT_LEN);
    pompom_shake256_absorb(&ctx, token->manifest, POMPOM_KEYCARD_MANIFEST_LEN);
    pompom_shake256_absorb(&ctx, token->tag, sizeof(token->tag));
    pompom_shake256_squeeze(&ctx, out, 32);
    pompom_wipe(&ctx, sizeof(ctx));
}

int pompom_access_handshake_respond(const pompom_access_token_t *token,
                                    const pompom_keycard_direction_t *direction,
                                    const pompom_access_challenge_t *challenge,
                                    uint8_t response[32]) {
    if (!token || !direction || !challenge || !response) return -1;
    if (!pompom_ct_eq(token->direction_id, direction->id, POMPOM_KEYCARD_ID_LEN)) return -1;

    handshake_mac(token, direction, challenge, response);
    return 0;
}

int pompom_access_handshake_verify(const pompom_access_token_t *token,
                                   const uint8_t root[POMPOM_KEYCARD_ROOT_LEN],
                                   const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                                   const pompom_keycard_direction_t *direction,
                                   const pompom_access_challenge_t *challenge,
                                   const uint8_t response[32]) {
    if (!token || !root || !manifest || !direction || !challenge || !response) return -1;
    if (pompom_access_token_verify(token, root, manifest, direction) != 0) return -1;

    uint8_t want[32];
    handshake_mac(token, direction, challenge, want);
    int ok = pompom_ct_eq(want, response, 32);
    pompom_wipe(want, sizeof(want));
    return ok ? 0 : -1;
}
