#include "pompom/ratchet_marker.h"
#include "pompom/sha3.h"
#include "pompom/blake3.h"
#include "pompom/setwire.h"

#include <string.h>
#include <stdlib.h>

static int cmp_id(const void *a, const void *b) {
    return memcmp(a, b, POMPOM_RATCHET_ID_LEN);
}

static void tag_marker(const uint8_t prior_root[32], const pompom_ratchet_marker_t *m,
                       uint8_t tag[32]) {
    pompom_sha3_ctx ctx;
    pompom_shake256_init(&ctx);
    static const char label[] = "pompom ratchet marker";
    pompom_shake256_absorb(&ctx, (const uint8_t *)label, sizeof(label) - 1);
    pompom_shake256_absorb(&ctx, prior_root, 32);
    pompom_shake256_absorb(&ctx, m->manifest, 32);
    pompom_shake256_absorb(&ctx, m->prior_root, 32);
    uint8_t gen_ts[16];
    for (int i = 0; i < 8; i++) gen_ts[i] = (uint8_t)(m->generation >> (8 * i));
    for (int i = 0; i < 8; i++) gen_ts[8 + i] = (uint8_t)(m->timestamp >> (8 * i));
    pompom_shake256_absorb(&ctx, gen_ts, sizeof(gen_ts));
    pompom_shake256_absorb(&ctx, &m->id_count, 1);
    pompom_shake256_absorb(&ctx, m->ids[0], (size_t)m->id_count * POMPOM_RATCHET_ID_LEN);
    pompom_shake256_squeeze(&ctx, tag, 32);
    pompom_wipe(&ctx, sizeof(ctx));
}

int pompom_ratchet_marker_make(const uint8_t prior_root[32], const uint8_t manifest[32],
                               const uint8_t ids[][POMPOM_RATCHET_ID_LEN], size_t n,
                               uint64_t generation, uint64_t timestamp,
                               pompom_ratchet_marker_t *out) {
    if (n == 0 || n > POMPOM_RATCHET_MAX_IDS) return -1;

    memset(out, 0, sizeof(*out));
    memcpy(out->ids, ids, n * POMPOM_RATCHET_ID_LEN);
    qsort(out->ids, n, POMPOM_RATCHET_ID_LEN, cmp_id);
    for (size_t i = 1; i < n; i++) {
        if (memcmp(out->ids[i - 1], out->ids[i], POMPOM_RATCHET_ID_LEN) == 0) {
            memset(out, 0, sizeof(*out));
            return -1; /* duplicate id: not a well-formed set */
        }
    }

    memcpy(out->manifest, manifest, 32);
    memcpy(out->prior_root, prior_root, 32);
    out->generation = generation;
    out->timestamp = timestamp;
    out->id_count = (uint8_t)n;
    tag_marker(prior_root, out, out->tag);
    return 0;
}

int pompom_ratchet_marker_verify(const pompom_ratchet_marker_t *m, const uint8_t prior_root[32]) {
    if (m->id_count == 0 || m->id_count > POMPOM_RATCHET_MAX_IDS) return -1;
    if (!pompom_ct_eq(m->prior_root, prior_root, 32)) return -1;
    uint8_t want[32];
    tag_marker(prior_root, m, want);
    int ok = pompom_ct_eq(want, m->tag, 32);
    pompom_wipe(want, sizeof(want));
    return ok ? 0 : -1;
}

int pompom_ratchet_propose(const uint8_t governance_root[POMPOM_KEYCARD_ROOT_LEN],
                           const pompom_keycard_direction_t *gov_directions, size_t n_gov,
                           const uint8_t expected_gov_manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                           const uint8_t prior_root[32], const uint8_t manifest[32],
                           const uint8_t ids[][POMPOM_RATCHET_ID_LEN], size_t n_ids,
                           uint64_t generation, uint64_t timestamp,
                           pompom_ratchet_marker_t *out) {
    if (pompom_keycard_authorize(governance_root, gov_directions, n_gov, expected_gov_manifest) != 0)
        return -1;
    return pompom_ratchet_marker_make(prior_root, manifest, ids, n_ids, generation, timestamp, out);
}
