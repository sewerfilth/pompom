/*
 * fabric_test.c — the lineage fabric (§7.2 generalization): a scoped
 * registry of registries. Ports lineage_test.c's own cases onto a
 * single scope (same semantics must hold per-scope), then adds
 * multi-scope coverage: independent roots, independent caps,
 * isolation between scopes.
 */
#include "pompom/fabric.h"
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
    snprintf(path, sizeof(path), "/tmp/pompom_fabric_test_%d.pfab", (int)getpid());
    unlink(path);

    pompom_fabric_t *f = pompom_fabric_create(path);
    CHECK("fabric create", f != NULL);
    CHECK("create fails if the file already exists", pompom_fabric_create(path) == NULL);
    CHECK("fresh fabric has no scopes", pompom_fabric_scope_count(f) == 0);

    /* --- Ported lineage_test.c cases, run against one scope --- */
    pompom_fabric_scope_t *sa = pompom_fabric_scope_create(f, "tenant-A", "root-A", 16);
    CHECK("scope create", sa != NULL);
    CHECK("scope create fails on a taken name", pompom_fabric_scope_create(f, "tenant-A", "root-X", 16) == NULL);
    CHECK("scope name stored", strcmp(pompom_fabric_scope_name(sa), "tenant-A") == 0);
    CHECK("scope root id stored", strcmp(pompom_fabric_scope_root_id(sa), "root-A") == 0);
    CHECK("scope count is 1", pompom_fabric_scope_count(f) == 1);

    uint8_t alice[POMPOM_KEYCARD_ID_LEN], bob[POMPOM_KEYCARD_ID_LEN], carol[POMPOM_KEYCARD_ID_LEN];
    fill_id(alice, 1);
    fill_id(bob, 2);
    fill_id(carol, 3);

    uint8_t manifest_a[32], manifest_ab[32], manifest_abc[32];
    memset(manifest_a, 0xBB, 32);
    memset(manifest_ab, 0xCC, 32);
    memset(manifest_abc, 0xDD, 32);

    /* Tri-state, UNANCHORED case — ported from lineage_test.c. */
    uint8_t manifest_bob[32];
    memset(manifest_bob, 0xEE, 32);
    uint8_t set_bob[][POMPOM_KEYCARD_ID_LEN] = { { 0 } };
    memcpy(set_bob[0], bob, POMPOM_KEYCARD_ID_LEN);
    int rbob = pompom_fabric_record(sa, manifest_bob, set_bob, 1, "unrelated", 0);
    CHECK("record a non-root entry before any reference exists", rbob == 0);
    pompom_lineage_entry_t e_bob;
    CHECK("that entry is UNANCHORED, not MATCHED", pompom_fabric_find(sa, set_bob, 1, &e_bob) == 0 &&
          e_bob.shape_state == POMPOM_LINEAGE_UNANCHORED);

    uint8_t set_a[][POMPOM_KEYCARD_ID_LEN] = { { 0 } };
    memcpy(set_a[0], alice, POMPOM_KEYCARD_ID_LEN);
    int r1 = pompom_fabric_record(sa, manifest_a, set_a, 1, "primary", 1);
    CHECK("record root/reference entry", r1 == 0);

    CHECK("the earlier UNANCHORED entry stays UNANCHORED, not reclassified",
          pompom_fabric_find(sa, set_bob, 1, &e_bob) == 0 && e_bob.shape_state == POMPOM_LINEAGE_UNANCHORED);

    uint8_t manifest_carol2[32];
    memset(manifest_carol2, 0xFE, 32);
    uint8_t set_carol2[][POMPOM_KEYCARD_ID_LEN] = { { 0 } };
    memcpy(set_carol2[0], carol, POMPOM_KEYCARD_ID_LEN);
    int rcarol2 = pompom_fabric_record(sa, manifest_carol2, set_carol2, 1, "primary", 1);
    CHECK("a second reference entry is rejected", rcarol2 != 0);

    uint8_t set_ab[2][POMPOM_KEYCARD_ID_LEN];
    memcpy(set_ab[0], alice, POMPOM_KEYCARD_ID_LEN);
    memcpy(set_ab[1], bob, POMPOM_KEYCARD_ID_LEN);
    int r2 = pompom_fabric_record(sa, manifest_ab, set_ab, 2, "primary", 0);
    CHECK("record a same-shape descendant", r2 == 0);

    uint8_t set_abc[3][POMPOM_KEYCARD_ID_LEN];
    memcpy(set_abc[0], alice, POMPOM_KEYCARD_ID_LEN);
    memcpy(set_abc[1], bob, POMPOM_KEYCARD_ID_LEN);
    memcpy(set_abc[2], carol, POMPOM_KEYCARD_ID_LEN);
    int r3 = pompom_fabric_record(sa, manifest_abc, set_abc, 3, "shared-with-carol", 0);
    CHECK("record a divergent-shape descendant", r3 == 0);

    CHECK("entry count is 4", pompom_fabric_entry_count(sa) == 4);

    pompom_lineage_entry_t e;
    CHECK("find {alice}", pompom_fabric_find(sa, set_a, 1, &e) == 0 && e.shape_state == POMPOM_LINEAGE_MATCHED);
    CHECK("find {alice,bob} is not diverged (same shape)", pompom_fabric_find(sa, set_ab, 2, &e) == 0 && e.shape_state == POMPOM_LINEAGE_MATCHED);
    CHECK("find {alice,bob,carol} is diverged (different shape)", pompom_fabric_find(sa, set_abc, 3, &e) == 0 && e.shape_state == POMPOM_LINEAGE_DIVERGED);
    CHECK("found entry carries the right manifest", memcmp(e.manifest, manifest_abc, 32) == 0);

    uint8_t set_ba[2][POMPOM_KEYCARD_ID_LEN];
    memcpy(set_ba[0], bob, POMPOM_KEYCARD_ID_LEN);
    memcpy(set_ba[1], alice, POMPOM_KEYCARD_ID_LEN);
    CHECK("find is order-independent", pompom_fabric_find(sa, set_ba, 2, &e) == 0);

    int rdup = pompom_fabric_record(sa, manifest_ab, set_ba, 2, "primary", 0);
    CHECK("re-recording the same id set is rejected", rdup != 0);

    /* Scoring, ported from lineage_test.c's own coverage. */
    uint8_t scoring_key[32], wrong_key[32];
    for (int i = 0; i < 32; i++) scoring_key[i] = (uint8_t)(i * 9 + 3);
    for (int i = 0; i < 32; i++) wrong_key[i] = (uint8_t)(i * 9 + 4);

    CHECK("an unscored entry fails verify with any key",
          pompom_lineage_entry_verify_score(&e, scoring_key) != 0);

    uint8_t manifest_scored[32];
    memset(manifest_scored, 0x44, 32);
    uint8_t set_scored[][POMPOM_KEYCARD_ID_LEN] = { { 0 } };
    memcpy(set_scored[0], carol, POMPOM_KEYCARD_ID_LEN);
    int rscored = pompom_fabric_record_scored(sa, scoring_key, manifest_scored, set_scored, 1, "scored-entry", 0);
    CHECK("record_scored succeeds", rscored == 0);

    pompom_lineage_entry_t e_scored;
    pompom_fabric_find(sa, set_scored, 1, &e_scored);
    CHECK("a scored entry verifies with the same key",
          pompom_lineage_entry_verify_score(&e_scored, scoring_key) == 0);
    CHECK("a scored entry fails verify with the wrong key",
          pompom_lineage_entry_verify_score(&e_scored, wrong_key) != 0);

    pompom_lineage_entry_t tampered_scored = e_scored;
    tampered_scored.manifest[0] ^= 0xFF;
    CHECK("a hand-edited scored entry fails verify even with the right key",
          pompom_lineage_entry_verify_score(&tampered_scored, scoring_key) != 0);

    /* --- New: multi-scope coverage --- */
    pompom_fabric_scope_t *sb = pompom_fabric_scope_create(f, "tenant-B", "root-B", 2);
    CHECK("second scope create", sb != NULL);
    CHECK("scope count is 2", pompom_fabric_scope_count(f) == 2);

    uint8_t manifest_b1[32];
    memset(manifest_b1, 0x11, 32);
    int rb1 = pompom_fabric_record(sb, manifest_b1, set_a, 1, "primary", 1);
    CHECK("record into the second scope", rb1 == 0);
    CHECK("second scope's entries are isolated from the first", pompom_fabric_entry_count(sb) == 1 && pompom_fabric_entry_count(sa) == 5);

    /* tenant-B's own cap (2) is independent from tenant-A's (16). */
    uint8_t manifest_b2[32];
    memset(manifest_b2, 0x22, 32);
    int rb2 = pompom_fabric_record(sb, manifest_b2, set_ab, 2, "primary", 0);
    CHECK("fill tenant-B's own (smaller) cap", rb2 == 0);
    uint8_t manifest_b3[32];
    memset(manifest_b3, 0x33, 32);
    int rb3 = pompom_fabric_record(sb, manifest_b3, set_abc, 3, "primary", 0);
    CHECK("tenant-B's own cap is enforced independently of tenant-A's", rb3 != 0);

    /* Same direction-id set recorded in two different scopes does not
     * collide — scopes are independent lineages, not a shared one. */
    CHECK("tenant-A's {alice} entry is unaffected by tenant-B's own {alice}",
          pompom_fabric_find(sa, set_a, 1, &e) == 0 && memcmp(e.manifest, manifest_a, 32) == 0);
    CHECK("tenant-B's {alice} entry is its own", pompom_fabric_find(sb, set_a, 1, &e) == 0 && memcmp(e.manifest, manifest_b1, 32) == 0);

    CHECK("opening a scope by name returns the same data", pompom_fabric_scope_open(f, "tenant-A") != NULL);
    CHECK("opening an unknown scope name fails", pompom_fabric_scope_open(f, "no-such-scope") == NULL);

    pompom_fabric_close(f);

    /* Reopen, verify persistence round-trips across both scopes. */
    pompom_fabric_t *f2 = pompom_fabric_open(path);
    CHECK("reopen", f2 != NULL);
    CHECK("scope count persists", pompom_fabric_scope_count(f2) == 2);
    pompom_fabric_scope_t *sa2 = pompom_fabric_scope_open(f2, "tenant-A");
    pompom_fabric_scope_t *sb2 = pompom_fabric_scope_open(f2, "tenant-B");
    CHECK("both scopes reopen", sa2 != NULL && sb2 != NULL);
    CHECK("tenant-A's entries persist", pompom_fabric_entry_count(sa2) == 5);
    CHECK("tenant-B's entries persist", pompom_fabric_entry_count(sb2) == 2);
    pompom_lineage_entry_t e2;
    CHECK("find after reopen", pompom_fabric_find(sa2, set_abc, 3, &e2) == 0 && e2.shape_state == POMPOM_LINEAGE_DIVERGED);
    pompom_lineage_entry_t e_scored2;
    CHECK("the scoring tag persists across reopen",
          pompom_fabric_find(sa2, set_scored, 1, &e_scored2) == 0 &&
          pompom_lineage_entry_verify_score(&e_scored2, scoring_key) == 0);
    pompom_fabric_close(f2);
    unlink(path);

    printf("\n  %d/%d passed%s\n", total - fails, total, fails ? " (FAILED)" : "");
    return fails ? 1 : 0;
}
