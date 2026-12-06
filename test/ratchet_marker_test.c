/*
 * ratchet_marker_test.c — cipher-ratchet commit markers (§7.1) and the
 * governance-gated propose path (§7.4), checked against
 * docs/KEYCARD-DATA-RATCHET.md's requirements: a marker is keyed by its
 * prior_root, tamper-evident, and only pompom_ratchet_propose's
 * governance-gated path can mint one through that function.
 */
#include "pompom/ratchet_marker.h"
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
    uint8_t prior_root[32], manifest[32];
    fill(prior_root, 32, 1);
    fill(manifest, 32, 2);

    uint8_t ids[3][POMPOM_RATCHET_ID_LEN];
    fill(ids[0], POMPOM_RATCHET_ID_LEN, 10);
    fill(ids[1], POMPOM_RATCHET_ID_LEN, 20);
    fill(ids[2], POMPOM_RATCHET_ID_LEN, 30);

    pompom_ratchet_marker_t m;
    int r = pompom_ratchet_marker_make(prior_root, manifest, ids, 3, 1, 1000, &m);
    CHECK("marker_make succeeds for a well-formed id set", r == 0);
    CHECK("verify succeeds right after make", pompom_ratchet_marker_verify(&m, prior_root) == 0);

    /* Tamper with each field, confirm verify breaks. */
    pompom_ratchet_marker_t tampered = m;
    tampered.manifest[0] ^= 0xFF;
    CHECK("tampered manifest breaks verify", pompom_ratchet_marker_verify(&tampered, prior_root) != 0);

    tampered = m;
    tampered.generation += 1;
    CHECK("tampered generation breaks verify", pompom_ratchet_marker_verify(&tampered, prior_root) != 0);

    tampered = m;
    tampered.timestamp += 1;
    CHECK("tampered timestamp breaks verify", pompom_ratchet_marker_verify(&tampered, prior_root) != 0);

    tampered = m;
    tampered.ids[0][0] ^= 0xFF;
    CHECK("tampered id breaks verify", pompom_ratchet_marker_verify(&tampered, prior_root) != 0);

    tampered = m;
    tampered.tag[0] ^= 0xFF;
    CHECK("tampered tag breaks verify", pompom_ratchet_marker_verify(&tampered, prior_root) != 0);

    /* Wrong prior_root fails verify. */
    uint8_t other_root[32];
    fill(other_root, 32, 99);
    CHECK("wrong prior_root fails verify", pompom_ratchet_marker_verify(&m, other_root) != 0);

    /* Duplicate id in the marker's own id list is rejected. */
    uint8_t dup_ids[2][POMPOM_RATCHET_ID_LEN];
    fill(dup_ids[0], POMPOM_RATCHET_ID_LEN, 5);
    memcpy(dup_ids[1], dup_ids[0], POMPOM_RATCHET_ID_LEN);
    pompom_ratchet_marker_t dup_m;
    int rdup = pompom_ratchet_marker_make(prior_root, manifest, dup_ids, 2, 1, 1000, &dup_m);
    CHECK("duplicate id rejected", rdup != 0);

    /* n == 0 rejected. */
    pompom_ratchet_marker_t empty_m;
    int rempty = pompom_ratchet_marker_make(prior_root, manifest, ids, 0, 1, 1000, &empty_m);
    CHECK("n == 0 rejected", rempty != 0);

    /* Order of ids given to make() doesn't matter (sorted internally). */
    uint8_t ids_rev[3][POMPOM_RATCHET_ID_LEN];
    memcpy(ids_rev[0], ids[2], POMPOM_RATCHET_ID_LEN);
    memcpy(ids_rev[1], ids[1], POMPOM_RATCHET_ID_LEN);
    memcpy(ids_rev[2], ids[0], POMPOM_RATCHET_ID_LEN);
    pompom_ratchet_marker_t m_rev;
    pompom_ratchet_marker_make(prior_root, manifest, ids_rev, 3, 1, 1000, &m_rev);
    CHECK("id order doesn't affect the resulting marker", memcmp(m.tag, m_rev.tag, 32) == 0);

    /* Governance-gated propose path (§7.4). */
    uint8_t gov_root[32];
    fill(gov_root, 32, 50);
    pompom_keycard_direction_t gov_a, gov_b;
    fill(gov_a.id, POMPOM_KEYCARD_ID_LEN, 60);
    fill(gov_a.value, POMPOM_KEYCARD_VALUE_LEN, 61);
    fill(gov_b.id, POMPOM_KEYCARD_ID_LEN, 70);
    fill(gov_b.value, POMPOM_KEYCARD_VALUE_LEN, 71);
    pompom_keycard_direction_t gov_set[] = { gov_a, gov_b };
    uint8_t expected_gov_manifest[32];
    pompom_keycard_derive(gov_root, gov_set, 2, expected_gov_manifest);

    pompom_ratchet_marker_t proposed;
    int rp_ok = pompom_ratchet_propose(gov_root, gov_set, 2, expected_gov_manifest,
                                       prior_root, manifest, ids, 3, 1, 1000, &proposed);
    CHECK("propose succeeds with the exact governance set", rp_ok == 0);
    CHECK("propose's marker verifies", pompom_ratchet_marker_verify(&proposed, prior_root) == 0);

    pompom_keycard_direction_t incomplete_gov[] = { gov_a };
    pompom_ratchet_marker_t rejected;
    int rp_bad = pompom_ratchet_propose(gov_root, incomplete_gov, 1, expected_gov_manifest,
                                        prior_root, manifest, ids, 3, 1, 1000, &rejected);
    CHECK("propose fails with an incomplete governance set", rp_bad != 0);

    pompom_keycard_direction_t imposter;
    fill(imposter.id, POMPOM_KEYCARD_ID_LEN, 90);
    fill(imposter.value, POMPOM_KEYCARD_VALUE_LEN, 91);
    pompom_keycard_direction_t imposter_set[] = { imposter };
    int rp_imposter = pompom_ratchet_propose(gov_root, imposter_set, 1, expected_gov_manifest,
                                             prior_root, manifest, ids, 3, 1, 1000, &rejected);
    CHECK("propose fails for an unrelated direction set", rp_imposter != 0);

    printf("\n  %d/%d passed%s\n", total - fails, total, fails ? " (FAILED)" : "");
    return fails ? 1 : 0;
}
