#include "pompom/largefile.h"
#include "pompom/chain.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fails = 0, total = 0;
#define CHECK(name, cond) do { \
    total++; \
    if (!(cond)) { printf("  [FAIL] %s\n", name); fails++; } \
    else printf("  [PASS] %s\n", name); \
} while (0)

static const uint8_t psk[32] = { 9, 9, 9 };
static const uint8_t id[POMPOM_CHAIN_ID] = "largefile-test";

typedef struct { pompom_chain_t *rx_chain; pompom_beacon_t *beacon[3]; } link_t;

static void deliver(void *ctx, unsigned b, const uint8_t *pkt, size_t len) {
    link_t *l = ctx;
    uint8_t report[POMPOM_SET_MAX_PACKET];
    size_t n;
    pompom_beacon_push(l->beacon[b], pkt, len);
    while ((n = pompom_beacon_report(l->beacon[b], report)) != 0)
        pompom_chain_push(l->rx_chain, b, report, n);
}

/* run-length "compressor": trivially reversible, exercises the codec hooks
 * without pulling in a real compression library. */
/* Used both ways: as a compress-output bound (len = original size, worst case
 * no run exceeds 1) and as a decompress-output bound (len = compressed size,
 * worst case every run is the maximum, 255). The generous constant covers both. */
static size_t rl_bound(size_t len, void *ctx) { (void)ctx; return len * 255 + 8; }
static size_t rl_compress(const uint8_t *in, size_t len, uint8_t *out, size_t cap, void *ctx) {
    (void)ctx;
    size_t o = 0;
    for (size_t i = 0; i < len; ) {
        size_t run = 1;
        while (i + run < len && in[i + run] == in[i] && run < 255) run++;
        if (o + 2 > cap) return 0;
        out[o++] = (uint8_t)run; out[o++] = in[i];
        i += run;
    }
    (void)o;
    return o <= cap ? o : 0;
}
static int rl_decompress(const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                         size_t *out_len, void *ctx) {
    (void)ctx;
    size_t o = 0;
    for (size_t i = 0; i + 1 < len + 1 && i < len; i += 2) {
        uint8_t run = in[i], v = in[i + 1];
        if (o + run > cap) return -1;
        memset(out + o, v, run);
        o += run;
    }
    *out_len = o;
    return 0;
}
static const pompom_largefile_codec_t rl_codec = { rl_bound, rl_compress, rl_decompress, NULL };

static int run_transfer(const uint8_t *data, size_t len, const pompom_largefile_codec_t *codec) {
    char sp[256], rp[256];
    snprintf(sp, sizeof(sp), "/tmp/pompom_lf_s_%d", (int)getpid());
    snprintf(rp, sizeof(rp), "/tmp/pompom_lf_r_%d", (int)getpid());
    unlink(sp); unlink(rp);
    char slock[300], rlock[300], slog[300], rlog[300];
    snprintf(slock, sizeof(slock), "%s.lock", sp); snprintf(rlock, sizeof(rlock), "%s.lock", rp);
    snprintf(slog, sizeof(slog), "%s.log", sp); snprintf(rlog, sizeof(rlog), "%s.log", rp);
    unlink(slock); unlink(rlock); unlink(slog); unlink(rlog);

    pompom_chain_t *s = pompom_chain_create(sp, POMPOM_CHAIN_SENDER, psk, id, 3);
    link_t l = { pompom_chain_create(rp, POMPOM_CHAIN_RECEIVER, psk, id, 3), { 0 } };
    if (!s || !l.rx_chain) return 0;
    for (unsigned i = 0; i < 3; i++) {
        pompom_beacon_assignment_t a;
        pompom_chain_assignment(l.rx_chain, i, &a);
        l.beacon[i] = pompom_beacon_open(&a);
    }

    pompom_largefile_tx_t *tx = pompom_largefile_send_begin(data, len, codec);
    pompom_largefile_rx_t *rx = pompom_largefile_recv_begin(codec);
    int ok = tx && rx;

    unsigned total = 0, done = 0;
    pompom_largefile_send_progress(tx, &total, &done);
    int guard = (int)total * 4 + 10;
    while (ok && --guard > 0) {
        int sr = pompom_largefile_send_step(tx, s, deliver, &l);
        if (sr == POMPOM_LARGEFILE_REJECTED) { ok = 0; break; }

        static uint8_t out[POMPOM_SET_MAX_MSG]; size_t n2; uint8_t set_id[POMPOM_SET_ID];
        while (pompom_chain_compile(l.rx_chain) == POMPOM_CHAIN_OK) {
            if (pompom_chain_message(l.rx_chain, out, sizeof(out), &n2, set_id) != POMPOM_CHAIN_OK) { ok = 0; break; }
            int pr = pompom_largefile_recv_piece(rx, out, n2);
            pompom_chain_consumed(l.rx_chain);
            uint8_t ack[POMPOM_CHAIN_ACK];
            if (pompom_chain_last_ack(l.rx_chain, ack) == POMPOM_CHAIN_OK)
                pompom_chain_ack(s, ack, sizeof(ack));
            pompom_largefile_send_acked(tx);
            /* a new generation: every beacon's arrival key moved */
            for (unsigned i = 0; i < 3; i++) {
                pompom_beacon_assignment_t a;
                pompom_beacon_close(l.beacon[i]);
                pompom_chain_assignment(l.rx_chain, i, &a);
                l.beacon[i] = pompom_beacon_open(&a);
            }
            if (pr == POMPOM_LARGEFILE_DONE) goto assembled;
            if (pr == POMPOM_LARGEFILE_REJECTED) { ok = 0; goto assembled; }
        }
    }
assembled:
    if (ok) {
        const uint8_t *result; size_t result_len;
        ok = pompom_largefile_recv_result(rx, &result, &result_len) == POMPOM_LARGEFILE_OK &&
             result_len == len && (!len || memcmp(result, data, len) == 0);
    }

    for (unsigned i = 0; i < 3; i++) pompom_beacon_close(l.beacon[i]);
    pompom_chain_close(s);
    pompom_chain_close(l.rx_chain);
    pompom_largefile_send_free(tx);
    pompom_largefile_recv_free(rx);
    unlink(sp); unlink(rp); unlink(slock); unlink(rlock); unlink(slog); unlink(rlog);
    return ok;
}

int main(void) {
    /* bigger than one set (64 KiB): forces multiple pieces */
    size_t big = 200 * 1024;
    uint8_t *data = malloc(big);
    for (size_t i = 0; i < big; i++) data[i] = (uint8_t)(i * 7 + i / 997);
    CHECK("large file, no compression, many sets", run_transfer(data, big, NULL));

    /* same data, compressible, run through the RLE codec */
    for (size_t i = 0; i < big; i++) data[i] = (uint8_t)((i / 500) % 3);
    CHECK("large file, with a pluggable codec", run_transfer(data, big, &rl_codec));

    CHECK("one small piece", run_transfer((const uint8_t *)"hello", 5, NULL));
    CHECK("empty file", run_transfer(NULL, 0, NULL));

    free(data);
    printf("\n  %d/%d passed%s\n", total - fails, total, fails ? " (FAILED)" : "");
    return fails ? 1 : 0;
}
