/* One message over a chain, sender and receiver in one process. The two
 * "wires" here are function calls; in use they are your transport.
 * Run: ./pompom_chain_example <empty-directory> */
#include "pompom/chain.h"

#include <stdio.h>

#define BEACONS 3

typedef struct { pompom_chain_t *receiver; pompom_beacon_t *beacon[BEACONS]; } link_t;

static void deliver(void *ctx, unsigned b, const uint8_t *pkt, size_t len) {
    link_t *l = ctx;
    uint8_t report[POMPOM_SET_MAX_PACKET];
    size_t n;
    pompom_beacon_push(l->beacon[b], pkt, len);
    while ((n = pompom_beacon_report(l->beacon[b], report)) != 0)
        pompom_chain_push(l->receiver, b, report, n);
}

int main(int argc, char **argv) {
    static const uint8_t psk[32] = { 1 };          /* use 32 random bytes */
    static const uint8_t id[POMPOM_CHAIN_ID] = "alice-to-bob";
    char sp[512], rp[512];
    if (argc != 2) { fprintf(stderr, "usage: %s <empty-directory>\n", argv[0]); return 2; }
    snprintf(sp, sizeof(sp), "%s/sender", argv[1]);
    snprintf(rp, sizeof(rp), "%s/receiver", argv[1]);

    pompom_chain_t *s = pompom_chain_create(sp, POMPOM_CHAIN_SENDER, psk, id, BEACONS);
    link_t l = { pompom_chain_create(rp, POMPOM_CHAIN_RECEIVER, psk, id, BEACONS), { 0 } };
    if (!s || !l.receiver) { fprintf(stderr, "cannot create chains (not empty?)\n"); return 1; }
    for (unsigned i = 0; i < BEACONS; i++) {
        pompom_beacon_assignment_t a;
        pompom_chain_assignment(l.receiver, i, &a);   /* reopen after every commit */
        l.beacon[i] = pompom_beacon_open(&a);
    }

    uint8_t out[64], ack[POMPOM_CHAIN_ACK];
    size_t n = 0;
    int ok = pompom_chain_seal(s, "hello, bob", 10, deliver, &l) == POMPOM_CHAIN_OK &&
             pompom_chain_compile(l.receiver) == POMPOM_CHAIN_OK &&
             pompom_chain_message(l.receiver, out, sizeof(out), &n, NULL) == POMPOM_CHAIN_OK;
    if (ok) {
        printf("received %zu bytes: %.*s\n", n, (int)n, (const char *)out);
        ok = pompom_chain_consumed(l.receiver) == POMPOM_CHAIN_OK &&
             pompom_chain_last_ack(l.receiver, ack) == POMPOM_CHAIN_OK &&
             pompom_chain_ack(s, ack, sizeof(ack)) == POMPOM_CHAIN_OK;
        printf("both ends at generation %llu\n", (unsigned long long)pompom_chain_generation(s));
    }
    for (unsigned i = 0; i < BEACONS; i++) pompom_beacon_close(l.beacon[i]);
    pompom_chain_close(s);
    pompom_chain_close(l.receiver);
    return ok ? 0 : 1;
}
