#include "pompom/access_token.h"
#include "pompom/sha3.h"
#include "pompom/blake3.h"
#include "pompom/setwire.h"

#include <string.h>

static void tag_token(const pompom_keycard_direction_t *direction,
                      const uint8_t root[POMPOM_KEYCARD_ROOT_LEN],
                      const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                      const uint8_t direction_id[POMPOM_KEYCARD_ID_LEN],
                      uint64_t issued_at, uint64_t expires_at,
                      uint8_t tag[32]) {
    pompom_sha3_ctx ctx;
    pompom_shake256_init(&ctx);
    static const char label[] = "pompom access token";
    pompom_shake256_absorb(&ctx, (const uint8_t *)label, sizeof(label) - 1);
    pompom_shake256_absorb(&ctx, direction->value, POMPOM_KEYCARD_VALUE_LEN);
    pompom_shake256_absorb(&ctx, direction_id, POMPOM_KEYCARD_ID_LEN);
    pompom_shake256_absorb(&ctx, root, POMPOM_KEYCARD_ROOT_LEN);
    pompom_shake256_absorb(&ctx, manifest, POMPOM_KEYCARD_MANIFEST_LEN);
    uint8_t ts[16];
    for (int i = 0; i < 8; i++) ts[i] = (uint8_t)(issued_at >> (8 * i));
    for (int i = 0; i < 8; i++) ts[8 + i] = (uint8_t)(expires_at >> (8 * i));
    pompom_shake256_absorb(&ctx, ts, sizeof(ts));
    pompom_shake256_squeeze(&ctx, tag, 32);
    pompom_wipe(&ctx, sizeof(ctx));
}

int pompom_access_token_issue(const uint8_t root[POMPOM_KEYCARD_ROOT_LEN],
                              const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                              const pompom_keycard_direction_t *direction,
                              uint64_t issued_at, uint64_t expires_at,
                              pompom_access_token_t *out) {
    if (!root || !manifest || !direction || !out) return -1;
    if (expires_at <= issued_at) return -1;

    memcpy(out->direction_id, direction->id, POMPOM_KEYCARD_ID_LEN);
    memcpy(out->root, root, POMPOM_KEYCARD_ROOT_LEN);
    memcpy(out->manifest, manifest, POMPOM_KEYCARD_MANIFEST_LEN);
    out->issued_at = issued_at;
    out->expires_at = expires_at;
    tag_token(direction, root, manifest, direction->id, issued_at, expires_at, out->tag);
    return 0;
}

int pompom_access_token_verify(const pompom_access_token_t *t,
                               const uint8_t root[POMPOM_KEYCARD_ROOT_LEN],
                               const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                               const pompom_keycard_direction_t *direction) {
    if (!t || !root || !manifest || !direction) return -1;
    if (!pompom_ct_eq(t->root, root, POMPOM_KEYCARD_ROOT_LEN)) return -1;
    if (!pompom_ct_eq(t->manifest, manifest, POMPOM_KEYCARD_MANIFEST_LEN)) return -1;
    if (!pompom_ct_eq(t->direction_id, direction->id, POMPOM_KEYCARD_ID_LEN)) return -1;

    uint8_t want[32];
    tag_token(direction, root, manifest, t->direction_id, t->issued_at, t->expires_at, want);
    int ok = pompom_ct_eq(want, t->tag, 32);
    pompom_wipe(want, sizeof(want));
    return ok ? 0 : -1;
}

int pompom_access_token_reissue(const pompom_access_token_t *prior,
                                const pompom_keycard_direction_t *direction,
                                uint64_t new_issued_at, uint64_t new_expires_at,
                                pompom_access_token_t *out) {
    if (!prior || !direction || !out) return -1;
    return pompom_access_token_issue(prior->root, prior->manifest, direction,
                                     new_issued_at, new_expires_at, out);
}
