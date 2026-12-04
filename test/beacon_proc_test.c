/* A beacon run as a separate, sandboxed process (pompom_beacon_runner),
 * driven over a pipe by pompom_beacon_proc_*, carrying one real message
 * through a real chain end to end. */
#include "pompom/beacon_proc.h"
#include "pompom/chain.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#ifndef RUNNER_PATH
#define RUNNER_PATH "build/arm/pompom_beacon_runner"
#endif

static int fails = 0, total = 0;
#define CHECK(name, cond) do { \
    total++; \
    if (!(cond)) { printf("  [FAIL] %s\n", name); fails++; } \
    else printf("  [PASS] %s\n", name); \
} while (0)

static const uint8_t psk[32] = { 7, 7, 7 };
static const uint8_t id[POMPOM_CHAIN_ID] = "beacon-proc-test";

typedef struct { pompom_chain_t *rx; pompom_beacon_proc_t *proc[2]; } link_t;

static void deliver(void *ctx, unsigned b, const uint8_t *pkt, size_t len) {
    link_t *l = ctx;
    uint8_t report[POMPOM_SET_MAX_PACKET];
    size_t n;
    if (pompom_beacon_proc_push(l->proc[b], pkt, len) != 0) return;
    /* the child answers synchronously per push in this test's traffic pattern;
     * give it generous slack for a cross-arch (e.g. Rosetta) process start */
    for (int tries = 0; tries < 500; tries++) {
        while ((n = pompom_beacon_proc_report(l->proc[b], report)) != 0)
            pompom_chain_push(l->rx, b, report, n);
        usleep(5000);
    }
}

int main(void) {
    const char *sp = "/tmp/pompom_bp_s", *rp = "/tmp/pompom_bp_r";
    unlink(sp); unlink(rp);
    unlink("/tmp/pompom_bp_s.lock"); unlink("/tmp/pompom_bp_r.lock");
    unlink("/tmp/pompom_bp_s.log"); unlink("/tmp/pompom_bp_r.log");

    pompom_chain_t *s = pompom_chain_create(sp, POMPOM_CHAIN_SENDER, psk, id, 2);
    link_t l = { pompom_chain_create(rp, POMPOM_CHAIN_RECEIVER, psk, id, 2), { 0 } };
    CHECK("chains created", s != NULL && l.rx != NULL);

    for (unsigned i = 0; i < 2; i++) {
        pompom_beacon_assignment_t a;
        pompom_chain_assignment(l.rx, i, &a);
        l.proc[i] = pompom_beacon_proc_open(RUNNER_PATH, &a);
    }
    CHECK("both beacon processes spawned", l.proc[0] != NULL && l.proc[1] != NULL);

    int ok = pompom_chain_seal(s, "through a sandboxed child process", 34, deliver, &l) == POMPOM_CHAIN_OK;
    CHECK("seal + deliver via the runner processes", ok);

    int cr = pompom_chain_compile(l.rx);
    CHECK("receiver compiled the set the runner processes verified", cr == POMPOM_CHAIN_OK);

    uint8_t out[64]; size_t n; 
    int mr = pompom_chain_message(l.rx, out, sizeof(out), &n, NULL);
    CHECK("message matches", mr == POMPOM_CHAIN_OK && n == 34 && memcmp(out, "through a sandboxed child process", 34) == 0);

    uint8_t ack[POMPOM_CHAIN_ACK];
    int ar = pompom_chain_last_ack(l.rx, ack) == POMPOM_CHAIN_OK &&
             pompom_chain_ack(s, ack, sizeof(ack)) == POMPOM_CHAIN_OK;
    CHECK("ack collapses both ends", ar && pompom_chain_generation(s) == pompom_chain_generation(l.rx));

    for (unsigned i = 0; i < 2; i++) pompom_beacon_proc_close(l.proc[i]);
    pompom_chain_close(s);
    pompom_chain_close(l.rx);
    unlink(sp); unlink(rp);
    unlink("/tmp/pompom_bp_s.lock"); unlink("/tmp/pompom_bp_r.lock");
    unlink("/tmp/pompom_bp_s.log"); unlink("/tmp/pompom_bp_r.log");

    printf("\n  %d/%d passed%s\n", total - fails, total, fails ? " (FAILED)" : "");
    return fails ? 1 : 0;
}
