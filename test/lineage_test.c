/*
 * lineage_test.c — manifest lineages (§4 / §7.2): a cage.h-shaped
 * registry of which manifests have been derived from one transform
 * root, each with a public direction-id set and a declared shape,
 * strict (not recursive) — see lineage.h's own comment for why.
 */
#include "pompom/lineage.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int fails = 0, total = 0;
#define CHECK(name, cond) do { \
    total++; \
    if (!(cond)) { printf("  [FAIL] %s\n", name); fails++; } \
    else printf("  [PASS] %s\n", name); \
} while (0)

static void fill_id(uint8_t *buf, uint8_t seed) {
    for (int i = 0; i < POMPOM_KEYCARD_ID_LEN; i++) buf[i] = (uint8_t)(seed * 7 + i);
}

int main(void) {
    char path[64];
    snprintf(path, sizeof(path), "/tmp/pompom_lineage_test_%d.plin", (int)getpid());
    unlink(path);

    pompom_lineage_t *l = pompom_lineage_create(path, "root-A");
    CHECK("lineage create", l != NULL);
    CHECK("create fails if the file already exists", pompom_lineage_create(path, "root-A") == NULL);
    CHECK("root id stored", strcmp(pompom_lineage_root_id(l), "root-A") == 0);

    uint8_t alice[POMPOM_KEYCARD_ID_LEN], bob[POMPOM_KEYCARD_ID_LEN], carol[POMPOM_KEYCARD_ID_LEN];
    fill_id(alice, 1);
    fill_id(bob, 2);
    fill_id(carol, 3);

    uint8_t manifest_root[32], manifest_a[32], manifest_ab[32], manifest_abc[32];
    memset(manifest_root, 0xAA, 32);
    memset(manifest_a, 0xBB, 32);
    memset(manifest_ab, 0xCC, 32);
    memset(manifest_abc, 0xDD, 32);

    /* Tri-state, UNANCHORED case: a descendant recorded before any
     * is_root_shape=1 entry exists cannot be judged MATCHED or
     * DIVERGED — there is nothing yet to compare it against. */
    uint8_t manifest_bob[32];
    memset(manifest_bob, 0xEE, 32);
    uint8_t set_bob[][POMPOM_KEYCARD_ID_LEN] = { { 0 } };
    memcpy(set_bob[0], bob, POMPOM_KEYCARD_ID_LEN);
    int rbob = pompom_lineage_record(l, manifest_bob, set_bob, 1, "unrelated", 0);
    CHECK("record a non-root entry before any reference exists", rbob == 0);
    pompom_lineage_entry_t e_bob;
    CHECK("that entry is UNANCHORED, not MATCHED", pompom_lineage_find(l, set_bob, 1, &e_bob) == 0 &&
          e_bob.shape_state == POMPOM_LINEAGE_UNANCHORED);

    /* The root entry: empty direction set is invalid for keycard derive,
     * so a root's own "no directions" shape is recorded with a single
     * placeholder id — callers decide their own convention; here we
     * just use {alice} as the first-recorded entry and mark it the
     * reference shape explicitly. */
    uint8_t set_a[][POMPOM_KEYCARD_ID_LEN] = { { 0 } };
    memcpy(set_a[0], alice, POMPOM_KEYCARD_ID_LEN);
    int r1 = pompom_lineage_record(l, manifest_a, set_a, 1, "primary", 1);
    CHECK("record root/reference entry", r1 == 0);

    /* The earlier UNANCHORED entry is not retroactively reclassified
     * once a reference exists — pompom_lineage_record only judges the
     * entry it's handed, at the time it's handed it. */
    CHECK("the earlier UNANCHORED entry stays UNANCHORED, not reclassified",
          pompom_lineage_find(l, set_bob, 1, &e_bob) == 0 && e_bob.shape_state == POMPOM_LINEAGE_UNANCHORED);

    /* A second is_root_shape=1 entry is rejected: at most one
     * reference entry per lineage. */
    uint8_t manifest_carol[32];
    memset(manifest_carol, 0xFF, 32);
    uint8_t set_carol[][POMPOM_KEYCARD_ID_LEN] = { { 0 } };
    memcpy(set_carol[0], carol, POMPOM_KEYCARD_ID_LEN);
    int rcarol = pompom_lineage_record(l, manifest_carol, set_carol, 1, "primary", 1);
    CHECK("a second reference entry is rejected", rcarol != 0);

    uint8_t set_ab[2][POMPOM_KEYCARD_ID_LEN];
    memcpy(set_ab[0], alice, POMPOM_KEYCARD_ID_LEN);
    memcpy(set_ab[1], bob, POMPOM_KEYCARD_ID_LEN);
    int r2 = pompom_lineage_record(l, manifest_ab, set_ab, 2, "primary", 0);
    CHECK("record a same-shape descendant", r2 == 0);

    uint8_t set_abc[3][POMPOM_KEYCARD_ID_LEN];
    memcpy(set_abc[0], alice, POMPOM_KEYCARD_ID_LEN);
    memcpy(set_abc[1], bob, POMPOM_KEYCARD_ID_LEN);
    memcpy(set_abc[2], carol, POMPOM_KEYCARD_ID_LEN);
    int r3 = pompom_lineage_record(l, manifest_abc, set_abc, 3, "shared-with-carol", 0);
    CHECK("record a divergent-shape descendant", r3 == 0);

    CHECK("count is 4", pompom_lineage_count(l) == 4);

    pompom_lineage_entry_t e;
    CHECK("find {alice}", pompom_lineage_find(l, set_a, 1, &e) == 0 && e.shape_state == POMPOM_LINEAGE_MATCHED);
    CHECK("find {alice,bob} is not diverged (same shape)", pompom_lineage_find(l, set_ab, 2, &e) == 0 && e.shape_state == POMPOM_LINEAGE_MATCHED);
    CHECK("find {alice,bob,carol} is diverged (different shape)", pompom_lineage_find(l, set_abc, 3, &e) == 0 && e.shape_state == POMPOM_LINEAGE_DIVERGED);
    CHECK("found entry carries the right manifest", memcmp(e.manifest, manifest_abc, 32) == 0);

    /* Order-independence of find, same as keycard.h's derive. */
    uint8_t set_ba[2][POMPOM_KEYCARD_ID_LEN];
    memcpy(set_ba[0], bob, POMPOM_KEYCARD_ID_LEN);
    memcpy(set_ba[1], alice, POMPOM_KEYCARD_ID_LEN);
    CHECK("find is order-independent", pompom_lineage_find(l, set_ba, 2, &e) == 0);

    /* Re-recording the same id set is rejected. */
    int rdup = pompom_lineage_record(l, manifest_ab, set_ba, 2, "primary", 0);
    CHECK("re-recording the same id set is rejected", rdup != 0);

    /* Scoring (§7.2's "project file, not a trust anchor" answer): an
     * entry recorded via _record (above) was never scored, so its
     * tag is all-zero and fails verify with any key. An entry
     * recorded via _record_scored can be verified with the same key,
     * fails with a different key, and fails if hand-edited after the
     * fact — exactly the tamper-evidence lineage.h's own file format
     * doesn't provide on its own. */
    uint8_t scoring_key[32], wrong_key[32];
    for (int i = 0; i < 32; i++) scoring_key[i] = (uint8_t)(i * 9 + 3);
    for (int i = 0; i < 32; i++) wrong_key[i] = (uint8_t)(i * 9 + 4);

    CHECK("an unscored entry fails verify with any key",
          pompom_lineage_entry_verify_score(&e, scoring_key) != 0);

    uint8_t manifest_scored[32];
    memset(manifest_scored, 0x44, 32);
    uint8_t set_scored[][POMPOM_KEYCARD_ID_LEN] = { { 0 } };
    memcpy(set_scored[0], carol, POMPOM_KEYCARD_ID_LEN);
    int rscored = pompom_lineage_record_scored(l, scoring_key, manifest_scored, set_scored, 1, "scored-entry", 0);
    CHECK("record_scored succeeds", rscored == 0);

    pompom_lineage_entry_t e_scored;
    pompom_lineage_find(l, set_scored, 1, &e_scored);
    CHECK("a scored entry verifies with the same key",
          pompom_lineage_entry_verify_score(&e_scored, scoring_key) == 0);
    CHECK("a scored entry fails verify with the wrong key",
          pompom_lineage_entry_verify_score(&e_scored, wrong_key) != 0);

    pompom_lineage_entry_t tampered_scored = e_scored;
    tampered_scored.manifest[0] ^= 0xFF;
    CHECK("a hand-edited scored entry fails verify even with the right key",
          pompom_lineage_entry_verify_score(&tampered_scored, scoring_key) != 0);

    /* Strict lineage: no API exists to feed a recorded manifest back
     * in as a direction's value, nor to promote an entry to a root.
     * This is enforced by lineage.h's own narrow surface, not tested
     * directly here (there is no function call that would do it). */

    pompom_lineage_close(l);

    /* Reopen, verify persistence round-trips. */
    pompom_lineage_t *l2 = pompom_lineage_open(path);
    CHECK("reopen", l2 != NULL);
    CHECK("count persists", pompom_lineage_count(l2) == 5);
    pompom_lineage_entry_t e2;
    CHECK("find after reopen", pompom_lineage_find(l2, set_abc, 3, &e2) == 0 && e2.shape_state == POMPOM_LINEAGE_DIVERGED);
    pompom_lineage_entry_t e_scored2;
    CHECK("the scoring tag persists across reopen",
          pompom_lineage_find(l2, set_scored, 1, &e_scored2) == 0 &&
          pompom_lineage_entry_verify_score(&e_scored2, scoring_key) == 0);
    pompom_lineage_close(l2);
    unlink(path);

    printf("\n  %d/%d passed%s\n", total - fails, total, fails ? " (FAILED)" : "");
    return fails ? 1 : 0;
}
