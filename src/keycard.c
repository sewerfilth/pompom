#include "pompom/keycard.h"
#include "pompom/sha3.h"
#include "pompom/blake3.h"
#include "pompom/setwire.h"

#include <string.h>
#include <stdlib.h>

static int cmp_direction_id(const void *a, const void *b) {
    return memcmp(((const pompom_keycard_direction_t *)a)->id,
                  ((const pompom_keycard_direction_t *)b)->id,
                  POMPOM_KEYCARD_ID_LEN);
}

int pompom_keycard_derive(const uint8_t root[POMPOM_KEYCARD_ROOT_LEN],
                          const pompom_keycard_direction_t *directions, size_t n,
                          uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN]) {
    if (n == 0 || n > POMPOM_KEYCARD_MAX_DIRECTIONS) return -1;

    pompom_keycard_direction_t sorted[POMPOM_KEYCARD_MAX_DIRECTIONS];
    memcpy(sorted, directions, n * sizeof(*directions));
    qsort(sorted, n, sizeof(*sorted), cmp_direction_id);

    for (size_t i = 1; i < n; i++) {
        if (memcmp(sorted[i - 1].id, sorted[i].id, POMPOM_KEYCARD_ID_LEN) == 0) {
            pompom_wipe(sorted, sizeof(sorted));
            return -1; /* duplicate id: not a well-formed set */
        }
    }

    pompom_sha3_ctx ctx;
    pompom_shake256_init(&ctx);
    static const char label[] = "pompom keycard derive";
    pompom_shake256_absorb(&ctx, (const uint8_t *)label, sizeof(label) - 1);
    pompom_shake256_absorb(&ctx, root, POMPOM_KEYCARD_ROOT_LEN);
    uint8_t count = (uint8_t)n;
    pompom_shake256_absorb(&ctx, &count, 1);
    for (size_t i = 0; i < n; i++) {
        pompom_shake256_absorb(&ctx, sorted[i].id, POMPOM_KEYCARD_ID_LEN);
        pompom_shake256_absorb(&ctx, sorted[i].value, POMPOM_KEYCARD_VALUE_LEN);
    }
    pompom_shake256_squeeze(&ctx, manifest, POMPOM_KEYCARD_MANIFEST_LEN);

    pompom_wipe(&ctx, sizeof(ctx));
    pompom_wipe(sorted, sizeof(sorted));
    return 0;
}

void pompom_keycard_additive(const uint8_t root[POMPOM_KEYCARD_ROOT_LEN],
                             const void *input, size_t len,
                             uint8_t next_root[POMPOM_KEYCARD_ROOT_LEN]) {
    pompom_sha3_ctx ctx;
    pompom_shake256_init(&ctx);
    static const char label[] = "pompom keycard additive";
    pompom_shake256_absorb(&ctx, (const uint8_t *)label, sizeof(label) - 1);
    pompom_shake256_absorb(&ctx, root, POMPOM_KEYCARD_ROOT_LEN);
    pompom_shake256_absorb(&ctx, (const uint8_t *)input, len);
    pompom_shake256_squeeze(&ctx, next_root, POMPOM_KEYCARD_ROOT_LEN);
    pompom_wipe(&ctx, sizeof(ctx));
}

void pompom_keycard_direction_from_vault(const char *code, const uint8_t value[32],
                                         pompom_keycard_direction_t *out) {
    uint8_t id_full[32];
    pompom_b3_derive("pompom keycard direction id", (const uint8_t *)code, strlen(code), id_full, sizeof(id_full));
    memcpy(out->id, id_full, POMPOM_KEYCARD_ID_LEN);
    memcpy(out->value, value, POMPOM_KEYCARD_VALUE_LEN);
    pompom_wipe(id_full, sizeof(id_full));
}

int pompom_keycard_authorize(const uint8_t governance_root[POMPOM_KEYCARD_ROOT_LEN],
                             const pompom_keycard_direction_t *directions, size_t n,
                             const uint8_t expected_manifest[POMPOM_KEYCARD_MANIFEST_LEN]) {
    uint8_t got[POMPOM_KEYCARD_MANIFEST_LEN];
    if (pompom_keycard_derive(governance_root, directions, n, got) != 0) return -1;
    int ok = pompom_ct_eq(got, expected_manifest, POMPOM_KEYCARD_MANIFEST_LEN);
    pompom_wipe(got, sizeof(got));
    return ok ? 0 : -1;
}
