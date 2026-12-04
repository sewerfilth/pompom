#include "pompom/vault.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int fails = 0, total = 0;
#define CHECK(name, cond) do { \
    total++; \
    if (!(cond)) { printf("  [FAIL] %s\n", name); fails++; } \
    else printf("  [PASS] %s\n", name); \
} while (0)

static const uint8_t lower[32] = {
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
};

static void tmp_path(char *out, size_t n) {
    snprintf(out, n, "/tmp/pompom_vault_test_%d.ppv", (int)getpid());
}

int main(void) {
    char path[256];
    tmp_path(path, sizeof(path));
    unlink(path);
    char lockp[300];
    snprintf(lockp, sizeof(lockp), "%s.lock", path);
    unlink(lockp);

    pompom_vault_t *v = pompom_vault_create(path, lower);
    CHECK("create", v != NULL);

    char code[POMPOM_VAULT_CODE];
    uint8_t token[32];
    int rc = pompom_vault_enrol(v, "alice", 5, code, token);
    CHECK("enrol ok", rc == POMPOM_VAULT_OK);

    char code2[POMPOM_VAULT_CODE];
    pompom_vault_code(lower, "alice", 5, code2);
    CHECK("code deterministic", strcmp(code, code2) == 0);
    CHECK("code shape", strlen(code) == 14 && code[4] == '-' && code[9] == '-');

    uint8_t value1[32], next1[32];
    rc = pompom_vault_score(v, code, token, value1, next1);
    CHECK("first score ok", rc == POMPOM_VAULT_OK);

    /* replay of the burned token: must not reproduce value1 */
    uint8_t value_replay[32], next_replay[32];
    rc = pompom_vault_score(v, code, token, value_replay, next_replay);
    CHECK("replay returns OK (indistinguishable)", rc == POMPOM_VAULT_OK);
    CHECK("replay does not reproduce the real value",
          memcmp(value1, value_replay, 32) != 0);

    /* the fresh token keeps working */
    uint8_t value2[32], next2[32];
    rc = pompom_vault_score(v, code, next1, value2, next2);
    CHECK("rolled-forward token ok", rc == POMPOM_VAULT_OK);
    CHECK("rolled-forward value differs from the first", memcmp(value1, value2, 32) != 0);

    /* an unknown code is rejected the same way as a wrong token, silently */
    uint8_t badv[32], badn[32];
    rc = pompom_vault_score(v, "AAAA-AAAA-AAAA", token, badv, badn);
    CHECK("unknown code returns OK (no distinguishing signal)", rc == POMPOM_VAULT_OK);

    /* a second name must land on its own entry and not collide silently */
    char code3[POMPOM_VAULT_CODE];
    uint8_t token3[32];
    rc = pompom_vault_enrol(v, "bob", 3, code3, token3);
    CHECK("second enrol ok", rc == POMPOM_VAULT_OK);
    CHECK("different names, different codes", strcmp(code, code3) != 0);

    /* re-enrolling the same name a second time must fail cleanly */
    char code4[POMPOM_VAULT_CODE];
    uint8_t token4[32];
    rc = pompom_vault_enrol(v, "alice", 5, code4, token4);
    CHECK("re-enrol of a used slot is rejected", rc == POMPOM_VAULT_REJECTED);

    /* derivative keys: a child's secret descends from the parent's spent value.
     * derive burns the parent token (same as a passing score), so take the
     * child's token before touching the parent again. */
    char dcode[POMPOM_VAULT_CODE];
    uint8_t dtoken[32];
    rc = pompom_vault_derive(v, code3, token3, "bob's device", 12, dcode, dtoken);
    CHECK("derive ok", rc == POMPOM_VAULT_OK);
    CHECK("child code differs from parent", strcmp(dcode, code3) != 0);

    /* second-level derive, before scoring the child, so dtoken is still live */
    char dcode2[POMPOM_VAULT_CODE];
    uint8_t dtoken2[32];
    rc = pompom_vault_derive(v, dcode, dtoken, "grandchild", 10, dcode2, dtoken2);
    CHECK("second-level derive ok", rc == POMPOM_VAULT_OK);
    CHECK("grandchild code differs from child", strcmp(dcode, dcode2) != 0);

    uint8_t dvalue[32], dnext[32];
    rc = pompom_vault_score(v, dcode2, dtoken2, dvalue, dnext);
    CHECK("grandchild scores", rc == POMPOM_VAULT_OK);

    /* the parent (bob) token that derive spent no longer scores */
    uint8_t bob_replay_value[32], bob_replay_next[32];
    rc = pompom_vault_score(v, code3, token3, bob_replay_value, bob_replay_next);
    CHECK("derive spent the parent's token like a score", rc == POMPOM_VAULT_OK);
    CHECK("the spent parent's value is not reproduced",
          memcmp(bob_replay_value, dvalue, 32) != 0);

    pompom_vault_attempt_t log[8];
    uint64_t n = pompom_vault_attempts(v, log, 8);
    /* score x4, derive x2 (each logs its parent), grandchild score,
     * stale-parent replay: 8 attempts; enrol logs none */
    CHECK("attempt count", n == 8);
    CHECK("attempt order and pass/fail",
          n == 8 && log[0].passed == 1 && log[1].passed == 0 &&
          log[2].passed == 1 && log[3].passed == 0 && log[4].passed == 1 &&
          log[5].passed == 1 && log[6].passed == 1 && log[7].passed == 0);

    pompom_vault_close(v);

    /* reopen under the same lower key and confirm state survived */
    v = pompom_vault_open(path, lower);
    CHECK("reopen", v != NULL);
    uint8_t value3[32], next3[32];
    rc = pompom_vault_score(v, code, next2, value3, next3);
    CHECK("state survives close/reopen", rc == POMPOM_VAULT_OK);

    /* wrong lower key cannot open the file at all */
    uint8_t other[32];
    memcpy(other, lower, 32);
    other[0] ^= 1;
    pompom_vault_t *bad = pompom_vault_open(path, other);
    CHECK("wrong lower key cannot open", bad == NULL);

    /* cross-vault derivation: a second file, a different lower key, seeded
     * from an entry scored in the first */
    char path2[300];
    snprintf(path2, sizeof(path2), "%s.2", path);
    char lockp2[320];
    snprintf(lockp2, sizeof(lockp2), "%s.lock", path2);
    unlink(path2);
    unlink(lockp2);
    uint8_t other_lower[32];
    memcpy(other_lower, lower, 32);
    other_lower[31] ^= 1;
    pompom_vault_t *v2 = pompom_vault_create(path2, other_lower);
    CHECK("second vault create", v2 != NULL);

    char icode[POMPOM_VAULT_CODE];
    uint8_t itoken[32];
    rc = pompom_vault_enrol(v, "identity", 8, icode, itoken);
    CHECK("identity enrol ok", rc == POMPOM_VAULT_OK);

    char rcode[POMPOM_VAULT_CODE];
    uint8_t rtoken[32];
    rc = pompom_vault_derive_into(v, icode, itoken, v2, "receipt", 7, rcode, rtoken);
    CHECK("derive_into ok", rc == POMPOM_VAULT_OK);

    uint8_t rvalue[32], rnext[32];
    rc = pompom_vault_score(v2, rcode, rtoken, rvalue, rnext);
    CHECK("derived entry scores in its own vault", rc == POMPOM_VAULT_OK);

    /* the identity token derive_into spent no longer scores in v */
    uint8_t ireplay_value[32], ireplay_next[32];
    rc = pompom_vault_score(v, icode, itoken, ireplay_value, ireplay_next);
    CHECK("derive_into spent the parent's token like a score", rc == POMPOM_VAULT_OK);
    CHECK("the spent identity value is not reproduced",
          memcmp(ireplay_value, rvalue, 32) != 0);

    /* re-deriving into an already-real name is rejected cleanly */
    char icode2[POMPOM_VAULT_CODE];
    uint8_t itoken2[32];
    rc = pompom_vault_enrol(v, "identity2", 9, icode2, itoken2);
    CHECK("identity2 enrol ok", rc == POMPOM_VAULT_OK);
    char rcode_again[POMPOM_VAULT_CODE];
    uint8_t rtoken_again[32];
    rc = pompom_vault_derive_into(v, icode2, itoken2, v2, "receipt", 7, rcode_again, rtoken_again);
    CHECK("derive_into into a taken child name is rejected", rc == POMPOM_VAULT_REJECTED);

    pompom_vault_close(v2);
    unlink(path2);
    unlink(lockp2);

    pompom_vault_close(v);
    unlink(path);
    unlink(lockp);
    char logp[300];
    snprintf(logp, sizeof(logp), "%s.log", path);
    unlink(logp);

    printf("\n  %d/%d passed%s\n", total - fails, total, fails ? " (FAILED)" : "");
    return fails ? 1 : 0;
}
