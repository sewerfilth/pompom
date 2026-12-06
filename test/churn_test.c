/*
 * churn_test.c — in-memory churn + collision check.
 *
 * Deliberately not a disk benchmark: pompom_wal_* already covers
 * durability cost (test/bench.c's "WAL checkpoint/recover"). This
 * exercises the *algorithm*, not a storage backend — repeatedly
 * ratcheting one state purely in RAM, at a scale a $500 machine with
 * 8 GB of RAM can run without ever touching a disk sector, then
 * checking a specific correctness property a pure throughput number
 * can't show: that no two states anywhere in the run (early vs. late
 * — "beginning" vs. "end") ever produced the same keystream block.
 * That's the actual thing a state-reconstruction design needs to be
 * true, not just fast.
 *
 * Numbers reported are rough on purpose (ops/sec, and a speed-per-
 * dollar estimate against a stated reference machine cost) — the
 * point is an order-of-magnitude sanity check, not a precise
 * benchmark; see docs/WHITEPAPER.md for how this is used there.
 */
#include "pompom/cipher.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Reference machine this estimate is scaled against — a deliberately
 * low-end box, not the fastest thing available, so the number means
 * "this is viable on cheap hardware," not "this is as fast as possible." */
#define REF_MACHINE_USD 500.0

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int cmp_blocks(const void *a, const void *b) {
    return memcmp(a, b, 32);
}

/* Churns `n` ratchets purely in memory, records the first 32 bytes of
 * the post-ratchet keystream block each time, then sorts and scans
 * for any duplicate — a collision between any two states in the run,
 * beginning or end, would show up as adjacent-equal after sort. */
static int churn_and_check_overlap(uint8_t backend, size_t n, double *ops_per_sec) {
    uint8_t key[32], nonce[16];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i * 17 + 1);
    for (int i = 0; i < 16; i++) nonce[i] = (uint8_t)(i * 13 + 3);

    pompom_state_t st;
    pompom_stream_init_backend(&st, key, nonce, backend);

    uint8_t (*seen)[32] = malloc(n * 32);
    if (!seen) { *ops_per_sec = 0.0; return -1; }

    double t0 = now_sec();
    for (size_t i = 0; i < n; i++) {
        pompom_ratchet(&st, &i, sizeof(i));
        uint8_t block[64];
        pompom_block(&st, block);
        memcpy(seen[i], block, 32);
    }
    double t1 = now_sec();
    *ops_per_sec = (double)n / (t1 - t0);

    qsort(seen, n, 32, cmp_blocks);
    int collision = 0;
    for (size_t i = 1; i < n; i++) {
        if (memcmp(seen[i - 1], seen[i], 32) == 0) { collision = 1; break; }
    }

    free(seen);
    return collision; /* 0 = no overlap found (good), 1 = collision */
}

int main(void) {
    const size_t N = 200000; /* in-memory only; ~6.4MB for the record array, fits easily in 8GB */

    printf("=== pompom churn test (in-memory, no disk) ===\n\n");
    printf("  %zu ratchets/backend, reference machine: $%.0f\n\n", N, REF_MACHINE_USD);

    int fails = 0;
    static const struct { const char *name; uint8_t backend; } backends[] = {
        { "blake3", POMPOM_BACKEND_BLAKE3 },
        { "sha3",   POMPOM_BACKEND_SHA3 },
    };

    for (size_t b = 0; b < sizeof(backends) / sizeof(backends[0]); b++) {
        double ops;
        int collision = churn_and_check_overlap(backends[b].backend, N, &ops);
        double per_dollar = ops / REF_MACHINE_USD;

        printf("  [%s] %-6s  %10.0f ratchets/sec   ~%.0f ratchets/sec per $%.0f of reference hardware\n",
               collision == 0 ? "PASS" : "FAIL", backends[b].name, ops, per_dollar, REF_MACHINE_USD);
        printf("         no beginning/end-state keystream overlap in %zu states: %s\n",
               N, collision == 0 ? "confirmed" : "COLLISION FOUND");
        if (collision != 0) fails++;
    }

    printf("\n  %zu/%zu backends passed%s\n",
           sizeof(backends) / sizeof(backends[0]) - fails,
           sizeof(backends) / sizeof(backends[0]), fails ? " (FAILED)" : "");
    return fails ? 1 : 0;
}
