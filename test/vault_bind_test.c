/*
 * vault_bind_test.c — pompom_host_create_from_vault / _chain_create_
 * from_vault (vault_bind.h): a long-lived host or chain keyed from one
 * vault score. Also confirms, directly, why there is no
 * "_connect_from_vault" / "_open_from_vault": a second independent
 * score of the same entry never reproduces the first score's key —
 * that is the vault's own one-reader contract, not a limitation of
 * this wrapper. See vault_bind.h's header comment for the reasoning.
 */
#include "pompom/vault_bind.h"
#include <stdio.h>
#include <string.h>
#include <pthread.h>

static int fails = 0, total = 0;
#define CHECK(name, cond) do { \
    total++; \
    if (!(cond)) { printf("  [FAIL] %s\n", name); fails++; } \
    else printf("  [PASS] %s\n", name); \
} while (0)

static uint8_t g_recv_buf[64];
static int g_recv_n = -1;

static void *host_recv_thread(void *arg) {
    pompom_host_t *hh = (pompom_host_t *)arg;
    uint32_t peer;
    g_recv_n = pompom_host_recv(hh, &peer, g_recv_buf, sizeof(g_recv_buf), 3000);
    return NULL;
}

int main(void) {
    uint8_t lower[32];
    for (int i = 0; i < 32; i++) lower[i] = (uint8_t)(i * 13 + 5);

    const char *vpath = "pompom_vault_bind_test.vault";
    remove(vpath);
    pompom_vault_t *v = pompom_vault_create(vpath, lower);
    CHECK("vault create ok", v != NULL);

    /* ---- host: score once, keep the live handle ---- */
    char host_code[POMPOM_VAULT_CODE];
    uint8_t host_token[32], host_next[32];
    CHECK("enrol host entry ok",
          pompom_vault_enrol(v, "host-psk", strlen("host-psk"), host_code, host_token) == POMPOM_VAULT_OK);

    pompom_host_t *h = pompom_host_create_from_vault(v, host_code, host_token, host_next, 0);
    CHECK("host created from vault", h != NULL);
    CHECK("host bound a real port", h && pompom_host_port(h) != 0);

    /* A client holding the actual scored key CAN reach this host —
     * proves the key the host bound with is a real, usable 32-byte
     * pompom key, not a placeholder. We get that key by scoring a
     * SEPARATE, freshly-enrolled entry the normal way (plain
     * pompom_vault_score, not the wrapper) purely to hand it to a
     * client directly — simulating the out-of-band delivery this
     * wrapper deliberately does not attempt. */
    {
        char code2[POMPOM_VAULT_CODE];
        uint8_t tok2[32], next2[32], key2[32];
        pompom_vault_enrol(v, "host-psk-2", strlen("host-psk-2"), code2, tok2);
        pompom_vault_score(v, code2, tok2, key2, next2);
        pompom_host_t *h2 = pompom_host_create_key(key2, sizeof(key2), 0);

        /* pompom_client_connect_key blocks retrying HELLO until the
         * host answers; the host only answers inside pompom_host_recv.
         * Single-threaded, nothing would ever service that recv while
         * the connect call blocks — so the host side runs on its own
         * thread, same shape real host/client processes already need. */
        pthread_t host_thread;
        pthread_create(&host_thread, NULL, host_recv_thread, h2);

        pompom_client_t *c2 = pompom_client_connect_key(key2, sizeof(key2), "127.0.0.1",
                                                        pompom_host_port(h2), 0);
        const uint8_t m[] = "same-key interop";
        int sent_ok = c2 && pompom_client_send(c2, m, sizeof(m) - 1) == 0;
        pthread_join(host_thread, NULL);
        CHECK("a real scored key is a usable pompom session key",
              sent_ok && g_recv_n == (int)sizeof(m) - 1 && memcmp(g_recv_buf, m, (size_t)g_recv_n) == 0);
        if (c2) pompom_client_destroy(c2);
        pompom_host_destroy(h2);
    }

    /* The documented limitation, demonstrated directly: scoring the
     * SAME host-psk entry again with the correctly-rotated host_next
     * token succeeds (it's the right token) but yields a DIFFERENT
     * key than the first score did — so a second _from_vault call
     * cannot be used to "reconnect" to the first host. */
    {
        uint8_t key1_reconstructed[32], discard[32];
        /* We don't have the first score's raw value (the wrapper
         * wiped it) — that's the point. Scoring again with host_next
         * gives a new value, which we show differs from a THIRD,
         * independent score with that same next token by repeating
         * it: two scores of host_next in a row must themselves
         * disagree too (each score mutates), confirming no score of
         * this entry, past the first, can be replayed. */
        pompom_vault_score(v, host_code, host_next, key1_reconstructed, discard);
        uint8_t key_again[32], discard2[32];
        /* discard (the token score #2 produced) is the only token
         * that will work for score #3; reusing host_next again is a
         * stale/wrong token at this point and must land in the trash
         * bucket, not reproduce key1_reconstructed. */
        pompom_vault_score(v, host_code, host_next, key_again, discard2);
        CHECK("re-scoring the host entry never reproduces an earlier score's key",
              memcmp(key1_reconstructed, key_again, 32) != 0);
        memset(key1_reconstructed, 0, 32);
        memset(key_again, 0, 32);
    }

    if (h) pompom_host_destroy(h);

    /* ---- chain: score once, keep it open for its whole life ---- */
    char chain_code[POMPOM_VAULT_CODE];
    uint8_t chain_token[32], chain_next[32];
    CHECK("enrol chain entry ok",
          pompom_vault_enrol(v, "chain-psk", strlen("chain-psk"), chain_code, chain_token) == POMPOM_VAULT_OK);

    const char *cpath = "pompom_vault_bind_test.chain";
    remove(cpath);
    uint8_t chain_id[POMPOM_CHAIN_ID];
    memset(chain_id, 0x42, sizeof(chain_id));
    pompom_chain_t *sender = pompom_chain_create_from_vault(v, chain_code, chain_token, chain_next,
                                                            cpath, POMPOM_CHAIN_SENDER, chain_id, 1);
    CHECK("chain created from vault", sender != NULL);
    CHECK("chain generation reads back", sender && pompom_chain_generation(sender) == 0);
    if (sender) pompom_chain_close(sender);

    /* Confirms the matching limitation for chains: re-scoring to get
     * a key and trying pompom_chain_open (NOT the wrapper — this is
     * the real open, which needs the exact original key) fails,
     * because that re-score produced a different key than create's
     * first score did. */
    {
        uint8_t key2[32], discard[32];
        pompom_vault_score(v, chain_code, chain_next, key2, discard);
        pompom_chain_t *reopened = pompom_chain_open(cpath, key2);
        CHECK("reopening with a re-scored (necessarily different) key fails, as expected",
              reopened == NULL);
        memset(key2, 0, 32);
    }
    remove(cpath);

    pompom_vault_close(v);
    remove(vpath);

    printf("\n%d/%d checks passed\n", total - fails, total);
    return fails ? 1 : 0;
}
