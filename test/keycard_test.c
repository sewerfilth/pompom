/*
 * keycard_test.c — the keycard data ratchet's core mechanism
 * (pompom_keycard_derive / pompom_keycard_additive), checked against
 * the exact properties docs/KEYCARD-DATA-RATCHET.md §3 claims:
 * order-independence, membership-dependence, no shortcut between
 * manifests, and duplicate-id rejection.
 */
#include "pompom/keycard.h"
#include "pompom/vault.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* memmem isn't portable (absent on mingw, needs _GNU_SOURCE on glibc) — a
 * small needle-in-haystack search instead. */
static int contains_bytes(const uint8_t *hay, size_t hay_len, const uint8_t *needle, size_t needle_len) {
    if (needle_len > hay_len) return 0;
    for (size_t i = 0; i + needle_len <= hay_len; i++) {
        if (memcmp(hay + i, needle, needle_len) == 0) return 1;
    }
    return 0;
}

static int fails = 0, total = 0;
#define CHECK(name, cond) do { \
    total++; \
    if (!(cond)) { printf("  [FAIL] %s\n", name); fails++; } \
    else printf("  [PASS] %s\n", name); \
} while (0)

static pompom_keycard_direction_t mk(uint8_t id_seed, uint8_t value_seed) {
    pompom_keycard_direction_t d;
    for (int i = 0; i < POMPOM_KEYCARD_ID_LEN; i++) d.id[i] = (uint8_t)(id_seed * 7 + i);
    for (int i = 0; i < POMPOM_KEYCARD_VALUE_LEN; i++) d.value[i] = (uint8_t)(value_seed * 13 + i);
    return d;
}

int main(void) {
    uint8_t root[32];
    for (int i = 0; i < 32; i++) root[i] = (uint8_t)(i * 5 + 1);

    pompom_keycard_direction_t alice = mk(1, 101);
    pompom_keycard_direction_t bob   = mk(2, 102);
    pompom_keycard_direction_t carol = mk(3, 103);

    uint8_t file_a[32], file_b[32], file_c[32], file_c2[32], file_d[32];

    pompom_keycard_direction_t set_a[] = { alice };
    pompom_keycard_direction_t set_b[] = { bob };
    pompom_keycard_direction_t set_ab[] = { alice, bob };
    pompom_keycard_direction_t set_ba[] = { bob, alice }; /* same set, reversed input order */
    pompom_keycard_direction_t set_abc[] = { alice, bob, carol };

    int ra = pompom_keycard_derive(root, set_a, 1, file_a);
    int rb = pompom_keycard_derive(root, set_b, 1, file_b);
    int rc = pompom_keycard_derive(root, set_ab, 2, file_c);
    int rc2 = pompom_keycard_derive(root, set_ba, 2, file_c2);
    int rd = pompom_keycard_derive(root, set_abc, 3, file_d);

    CHECK("derive succeeds for every well-formed set", ra == 0 && rb == 0 && rc == 0 && rc2 == 0 && rd == 0);
    CHECK("order-independent: {Alice,Bob} == {Bob,Alice}", memcmp(file_c, file_c2, 32) == 0);
    CHECK("membership-dependent: {Alice} != {Bob}", memcmp(file_a, file_b, 32) != 0);
    CHECK("membership-dependent: {Alice} != {Alice,Bob}", memcmp(file_a, file_c, 32) != 0);
    CHECK("membership-dependent: {Alice,Bob} != {Alice,Bob,Carol}", memcmp(file_c, file_d, 32) != 0);

    /* No shortcut: File C isn't derivable from File A and File B's
     * outputs by any obvious combination — it's a fresh derivation
     * over the root and both directions' own values, not over A/B's
     * prior outputs at all. */
    uint8_t xor_ab[32], concat_hash_check[32];
    for (int i = 0; i < 32; i++) xor_ab[i] = file_a[i] ^ file_b[i];
    memcpy(concat_hash_check, file_a, 16);
    memcpy(concat_hash_check + 16, file_b, 16);
    CHECK("File C is not XOR(File A, File B)", memcmp(file_c, xor_ab, 32) != 0);
    CHECK("File C is not a truncated concat of A and B", memcmp(file_c, concat_hash_check, 32) != 0);

    /* Isolation under assumed compromise (keycard.h's own threat
     * model stance): a captured direction derives a valid manifest
     * on its own — that replay is accepted, not a defect — but
     * neither it nor its output exposes a sibling direction's value
     * or a manifest the captured direction isn't a member of. */
    CHECK("a captured direction derives a valid solo manifest (accepted replay)", ra == 0);
    CHECK("the solo manifest does not literally contain the other direction's raw value",
          !contains_bytes(file_a, 32, bob.value, POMPOM_KEYCARD_VALUE_LEN));
    CHECK("the solo manifest does not literally contain the root",
          !contains_bytes(file_a, 32, root, 32));
    /* Deriving {Alice,Bob} genuinely needs Bob's own value — holding
     * only Alice's capture plus the (public) fact that Bob exists is
     * not enough; this is the same "no shortcut" property above,
     * restated as the isolation guarantee it actually backs. */
    pompom_keycard_direction_t bob_wrong_value = mk(2, 199); /* Bob's id, not Bob's value */
    pompom_keycard_direction_t set_ab_forged[] = { alice, bob_wrong_value };
    uint8_t file_c_forged[32];
    pompom_keycard_derive(root, set_ab_forged, 2, file_c_forged);
    CHECK("a forged direction (right id, wrong value) derives a different manifest than the genuine set",
          memcmp(file_c, file_c_forged, 32) != 0);

    /* Duplicate id: not a well-formed set. */
    pompom_keycard_direction_t alice_again = mk(1, 222); /* same id as alice, different value */
    pompom_keycard_direction_t set_dup[] = { alice, alice_again };
    uint8_t dummy[32];
    int rdup = pompom_keycard_derive(root, set_dup, 2, dummy);
    CHECK("duplicate direction id rejected", rdup != 0);

    /* Different roots never collide for the same direction set. */
    uint8_t root2[32];
    memcpy(root2, root, 32);
    root2[0] ^= 0xFF;
    uint8_t file_a_root2[32];
    pompom_keycard_derive(root2, set_a, 1, file_a_root2);
    CHECK("different root, same directions -> different manifest", memcmp(file_a, file_a_root2, 32) != 0);

    /* Additive mutation: order matters (unlike derive's set), and the
     * result differs from the root. */
    uint8_t next1[32], next2[32];
    pompom_keycard_additive(root, "hello", 5, next1);
    pompom_keycard_additive(root, "world", 5, next2);
    CHECK("additive mutation changes the root", memcmp(root, next1, 32) != 0);
    CHECK("additive mutation is input-sensitive", memcmp(next1, next2, 32) != 0);

    uint8_t chained_ab[32], chained_ba[32], tmp[32];
    pompom_keycard_additive(root, "A", 1, tmp);
    pompom_keycard_additive(tmp, "B", 1, chained_ab);
    pompom_keycard_additive(root, "B", 1, tmp);
    pompom_keycard_additive(tmp, "A", 1, chained_ba);
    CHECK("additive mutation is order-sensitive (unlike derive)", memcmp(chained_ab, chained_ba, 32) != 0);

    /* Real vault-derived directions, not synthetic bytes: two
     * separate entries in one vault, each holder scoring their own
     * token, feeding pompom_keycard_direction_from_vault directly. */
    char path[64];
    snprintf(path, sizeof(path), "/tmp/pompom_keycard_test_%d.ppv", (int)getpid());
    unlink(path);
    uint8_t lower[32];
    for (int i = 0; i < 32; i++) lower[i] = (uint8_t)(i * 3 + 7);
    pompom_vault_t *v = pompom_vault_create(path, lower);
    CHECK("vault create", v != NULL);

    char alice_code[POMPOM_VAULT_CODE], bob_code[POMPOM_VAULT_CODE];
    uint8_t alice_token[32], bob_token[32];
    int re_a = pompom_vault_enrol(v, "alice-direction", 15, alice_code, alice_token);
    int re_b = pompom_vault_enrol(v, "bob-direction", 13, bob_code, bob_token);
    CHECK("enrol both direction holders", re_a == POMPOM_VAULT_OK && re_b == POMPOM_VAULT_OK);

    uint8_t alice_value[32], alice_next[32], bob_value[32], bob_next[32];
    int rs_a = pompom_vault_score(v, alice_code, alice_token, alice_value, alice_next);
    int rs_b = pompom_vault_score(v, bob_code, bob_token, bob_value, bob_next);
    CHECK("both score their own entry", rs_a == POMPOM_VAULT_OK && rs_b == POMPOM_VAULT_OK);
    pompom_vault_close(v);
    unlink(path);

    pompom_keycard_direction_t va, vb;
    pompom_keycard_direction_from_vault(alice_code, alice_value, &va);
    pompom_keycard_direction_from_vault(bob_code, bob_value, &vb);
    CHECK("vault-derived directions get different ids", memcmp(va.id, vb.id, POMPOM_KEYCARD_ID_LEN) != 0);

    uint8_t manifest_a[32], manifest_ab[32], manifest_ab2[32];
    pompom_keycard_direction_t set_va[] = { va };
    pompom_keycard_direction_t set_vab[] = { va, vb };
    pompom_keycard_direction_t set_vba[] = { vb, va };
    int rva = pompom_keycard_derive(root, set_va, 1, manifest_a);
    int rvab = pompom_keycard_derive(root, set_vab, 2, manifest_ab);
    int rvab2 = pompom_keycard_derive(root, set_vba, 2, manifest_ab2);
    CHECK("derive succeeds with vault-derived directions", rva == 0 && rvab == 0 && rvab2 == 0);
    CHECK("vault-derived directions: order-independent too", memcmp(manifest_ab, manifest_ab2, 32) == 0);
    CHECK("vault-derived directions: membership-dependent too", memcmp(manifest_a, manifest_ab, 32) != 0);
    /* Same code derived twice must get the same id — the bridge
     * function itself has to be deterministic, not just derive(). */
    pompom_keycard_direction_t va_again;
    pompom_keycard_direction_from_vault(alice_code, alice_value, &va_again);
    CHECK("direction_from_vault is deterministic for the same code", memcmp(va.id, va_again.id, POMPOM_KEYCARD_ID_LEN) == 0);

    /* Governance (§7.4): authorize() is derive()+compare, nothing more. */
    uint8_t gov_root[32];
    for (int i = 0; i < 32; i++) gov_root[i] = (uint8_t)(i * 11 + 2);
    pompom_keycard_direction_t gov_a = mk(10, 201);
    pompom_keycard_direction_t gov_b = mk(11, 202);
    pompom_keycard_direction_t gov_set[] = { gov_a, gov_b };
    uint8_t expected_gov_manifest[32];
    pompom_keycard_derive(gov_root, gov_set, 2, expected_gov_manifest);

    int auth_ok = pompom_keycard_authorize(gov_root, gov_set, 2, expected_gov_manifest);
    CHECK("authorize succeeds with the exact governance set", auth_ok == 0);

    pompom_keycard_direction_t wrong_set[] = { gov_a }; /* missing gov_b */
    int auth_bad = pompom_keycard_authorize(gov_root, wrong_set, 1, expected_gov_manifest);
    CHECK("authorize fails with an incomplete governance set", auth_bad != 0);

    pompom_keycard_direction_t imposter = mk(99, 203);
    pompom_keycard_direction_t imposter_set[] = { imposter };
    int auth_imposter = pompom_keycard_authorize(gov_root, imposter_set, 1, expected_gov_manifest);
    CHECK("authorize fails for an unrelated direction set", auth_imposter != 0);

    printf("\n  %d/%d passed%s\n", total - fails, total, fails ? " (FAILED)" : "");
    return fails ? 1 : 0;
}
