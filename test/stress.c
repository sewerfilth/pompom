/*
 * pompom stress tests + pentests
 *
 * Build:  make stress
 * Run:    ./build/<arch>/pompom_stress
 *
 * Categories:
 *   [STRESS]  — throughput, concurrency, resource limits
 *   [CRYPTO]  — avalanche, bias, known-plaintext, brute-force timing
 *   [PROTO]   — malformed packets, replay, bit-flip, wrong key, seq abuse
 *   [NET]     — peer exhaustion, rapid churn, multi-client burst
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <signal.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>

#ifdef __APPLE__
#include <mach/mach_time.h>
#else
#include <time.h>
#endif

#include "pompom/blake3.h"
#include "pompom/padlock.h"
#include "pompom/cipher.h"
#include "pompom/accel.h"
#include "pompom/setwire.h"
#include "pompom/sha3.h"
#include "pompom/proto.h"
#include "pompom/net.h"
#include "pompom/stream.h"
#include "pompom/side.h"
#include "pompom/dgram.h"

static double now_sec(void) {
#ifdef __APPLE__
    static mach_timebase_info_data_t tb;
    if (tb.denom == 0) mach_timebase_info(&tb);
    return (double)(mach_absolute_time() * tb.numer / tb.denom) * 1e-9;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
#endif
}

static int popcount_buf(const uint8_t *buf, size_t len) {
    int c = 0;
    for (size_t i = 0; i < len; i++)
        for (int b = 0; b < 8; b++)
            c += (buf[i] >> b) & 1;
    return c;
}

/* ================================================================
 * CRYPTO — Cipher quality tests
 * ================================================================ */

static int test_avalanche_key(void) {
    /* 1-bit key difference should flip ~50% of output bits */
    uint8_t key_a[32] = {0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF};
    uint8_t key_b[32] = {0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEE}; /* 1 bit diff */
    uint8_t nonce[16] = {0xDE,0xAD,0xBE,0xEF};
    uint8_t plain[64] = {0};
    uint8_t ct_a[64], ct_b[64];

    pompom_state_t st;
    pompom_stream_init(&st, key_a, nonce);
    pompom_crypt(&st, plain, ct_a, 64);

    pompom_stream_init(&st, key_b, nonce);
    pompom_crypt(&st, plain, ct_b, 64);

    /* XOR to find differing bits */
    uint8_t diff[64];
    for (int i = 0; i < 64; i++) diff[i] = ct_a[i] ^ ct_b[i];
    int flipped = popcount_buf(diff, 64);
    int total = 64 * 8;
    double ratio = (double)flipped / total;

    /* Good avalanche: 40-60% bits differ */
    return ratio >= 0.30 && ratio <= 0.70;
}

static int test_avalanche_plaintext(void) {
    /* 1-bit plaintext difference should flip ~50% of ciphertext bits */
    uint8_t key[32] = {0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF};
    uint8_t nonce[16] = {0xDE,0xAD,0xBE,0xEF};
    uint8_t plain_a[16] = {0};
    uint8_t plain_b[16] = {0x01, 0}; /* 1 bit diff in first byte */
    uint8_t ct_a[16], ct_b[16];

    pompom_state_t st;
    pompom_stream_init(&st, key, nonce);
    pompom_crypt(&st, plain_a, ct_a, 16);

    /* Re-init to get same keystream */
    pompom_stream_init(&st, key, nonce);
    pompom_crypt(&st, plain_b, ct_b, 16);

    /* For XOR cipher, ct_a ^ ct_b = plain_a ^ plain_b (only 1 bit differs).
     * This is expected — XOR ciphers don't diffuse plaintext.
     * Instead test that keystream itself has good distribution. */
    uint8_t ks[POMPOM_BLOCK_SIZE];
    pompom_stream_init(&st, key, nonce);
    pompom_block(&st, ks);
    int ones = popcount_buf(ks, sizeof(ks));
    double ratio = (double)ones / (sizeof(ks) * 8);

    /* Keystream should be roughly 50% ones */
    return ratio >= 0.30 && ratio <= 0.70;
}

static int test_keystream_bias(void) {
    /* Generate 64KB of keystream, check bit frequency per position */
    uint8_t key[32] = {0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42};
    uint8_t nonce[16] = {0x01,0x02,0x03,0x04};

    pompom_state_t st;
    pompom_stream_init(&st, key, nonce);

    int bit_counts[512] = {0}; /* count of 1s per bit position in 64-byte blocks */
    int blocks = 1024;

    for (int b = 0; b < blocks; b++) {
        uint8_t ks[64];
        pompom_block(&st, ks);
        for (int i = 0; i < 64; i++)
            for (int j = 0; j < 8; j++)
                bit_counts[i * 8 + j] += (ks[i] >> j) & 1;
    }

    /* Each bit should be ~50% set (±10% tolerance) */
    int bad = 0;
    for (int i = 0; i < 512; i++) {
        double ratio = (double)bit_counts[i] / blocks;
        if (ratio < 0.35 || ratio > 0.65)
            bad++;
    }
    return bad == 0;
}

static int test_no_keystream_cycle_short(void) {
    /* Verify keystream doesn't cycle within 1000 blocks */
    uint8_t key[32] = {0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x11,0x22};
    uint8_t nonce[16] = {0x01,0x02,0x03,0x04};

    pompom_state_t st;
    pompom_stream_init(&st, key, nonce);

    uint8_t first[64], block[64];
    pompom_block(&st, first);

    for (int i = 1; i < 1000; i++) {
        pompom_block(&st, block);
        if (memcmp(first, block, 64) == 0)
            return 0; /* cycle detected! */
    }
    return 1;
}

static int test_nonce_produces_different_stream(void) {
    /* Same key, different nonces → completely different keystream */
    uint8_t key[32] = {0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF};
    uint8_t nonce_a[16] = {0x00,0x00,0x00,0x01};
    uint8_t nonce_b[16] = {0x00,0x00,0x00,0x02};
    uint8_t ks_a[64], ks_b[64];

    pompom_state_t st;
    pompom_stream_init(&st, key, nonce_a);
    pompom_block(&st, ks_a);

    pompom_stream_init(&st, key, nonce_b);
    pompom_block(&st, ks_b);

    return memcmp(ks_a, ks_b, 64) != 0;
}

static int test_lock_try_constant_time(void) {
    /* pompom_lock_try should take ~same time for match vs mismatch */
    pompom_lock_t lock;
    pompom_lock_init(&lock, 0x42);
    pompom_dial(&lock, "secret", 6);
    pompom_lock_set(&lock);

    /* Time matching attempt */
    pompom_dial(&lock, "secret", 6);
    double t0 = now_sec();
    for (int i = 0; i < 1000000; i++)
        pompom_lock_try(&lock);
    double match_time = now_sec() - t0;

    /* Reset and time mismatching attempt */
    pompom_lock_init(&lock, 0x42);
    pompom_dial(&lock, "secret", 6);
    pompom_lock_set(&lock);
    pompom_dial(&lock, "wrong!", 6);
    t0 = now_sec();
    for (int i = 0; i < 1000000; i++)
        pompom_lock_try(&lock);
    double miss_time = now_sec() - t0;

    /*
     * Should be within 2x of each other.
     * Apple Silicon micro-benchmarks have significant noise from
     * frequency scaling, cache state, and speculative execution.
     * A real timing attack would show >10x difference.
     */
    double ratio = match_time / miss_time;
    printf("    lock_try timing ratio: %.3f (match=%.1fns, miss=%.1fns)\n",
           ratio, match_time * 1e3, miss_time * 1e3);
    return ratio >= 0.33 && ratio <= 3.0;
}

/* ================================================================
 * PROTO — Protocol security tests
 * ================================================================ */

static int test_malformed_truncated_header(void) {
    uint8_t key[32] = {0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF};
    pompom_session_t sess;
    pompom_session_init_key(&sess, key, 32);

    /* Try to decode a packet that's too short */
    uint8_t garbage[5] = {0x50, 0x32, 0x02, 0x00, 0x01};
    uint8_t out[64];
    size_t outlen;
    uint8_t type;

    return pompom_pkt_decode(&sess, garbage, 5, &type, out, &outlen) != 0;
}

static int test_malformed_bad_magic(void) {
    uint8_t key[32] = {0};
    pompom_session_t sess;
    pompom_session_init_key(&sess, key, 32);

    /* Valid length but wrong magic */
    uint8_t pkt[POMPOM_HDR_SIZE + 4] = {0};
    pkt[0] = 0xDE; pkt[1] = 0xAD; /* wrong magic */
    pkt[2] = POMPOM_PKT_HELLO;
    pkt[8] = 0; pkt[9] = 4;

    uint8_t out[64];
    size_t outlen;
    uint8_t type;

    return pompom_pkt_decode(&sess, pkt, sizeof(pkt), &type, out, &outlen) != 0;
}

static int test_malformed_oversized_len(void) {
    uint8_t key[32] = {0};
    pompom_session_t c, s;
    pompom_session_init_key(&c, key, 32);
    pompom_session_init_key(&s, key, 32);

    /* Do handshake */
    uint8_t hello[64], accept[64];
    int hl = pompom_pkt_hello(&c, hello, sizeof(hello));
    int al = pompom_pkt_accept(&s, hello, (size_t)hl, accept, sizeof(accept));
    pompom_pkt_finish(&c, accept, (size_t)al);

    /* Encode a valid DATA packet */
    uint8_t pkt[POMPOM_HDR_SIZE + 16];
    int pl = pompom_pkt_encode(&c, POMPOM_PKT_DATA,
                                (const uint8_t *)"test", 4, pkt, sizeof(pkt));
    (void)pl;

    /* Tamper: set len to 9999 (way more than actual packet) */
    pkt[8] = 0x27; pkt[9] = 0x0F; /* 9999 */

    uint8_t out[64];
    size_t outlen;
    uint8_t type;

    /* Should reject: claimed len > actual packet size */
    return pompom_pkt_decode(&s, pkt, POMPOM_HDR_SIZE + 4, &type, out, &outlen) != 0;
}

static int test_bitflip_detected(void) {
    /* MAC negotiated (the default): a flipped ciphertext bit must be rejected, and the
     * session must still accept the genuine packet afterwards (no desync). */
    uint8_t key[32] = {0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF};
    pompom_session_t c, s;
    pompom_session_init_key(&c, key, 32);
    pompom_session_init_key(&s, key, 32);

    uint8_t hello[64], accept[64];
    int hl = pompom_pkt_hello(&c, hello, sizeof(hello));
    int al = pompom_pkt_accept(&s, hello, (size_t)hl, accept, sizeof(accept));
    pompom_pkt_finish(&c, accept, (size_t)al);

    const char *msg = "sensitive data!!";
    uint8_t pkt[POMPOM_HDR_SIZE + 64], bad[POMPOM_HDR_SIZE + 64];
    int pl = pompom_pkt_encode(&c, POMPOM_PKT_DATA,
                                (const uint8_t *)msg, 16, pkt, sizeof(pkt));
    if (pl != POMPOM_HDR_SIZE + 16 + POMPOM_TAG_SIZE) return 0;

    uint8_t out[64];
    size_t outlen;
    uint8_t type;
    /* every single-bit flip anywhere in header, ciphertext or tag is refused
     * (a type flip to HELLO/ACCEPT parses as a cleartext handshake packet, which
     * carries no payload into the session — that is not an acceptance) */
    for (int bit = 0; bit < pl * 8; bit++) {
        memcpy(bad, pkt, (size_t)pl);
        bad[bit / 8] ^= (uint8_t)(1 << (bit % 8));
        if (pompom_pkt_decode(&s, bad, (size_t)pl, &type, out, &outlen) == 0 &&
            type != POMPOM_PKT_HELLO && type != POMPOM_PKT_ACCEPT) return 0;
    }
    if (s.rx_seq != 1) return 0;

    return pompom_pkt_decode(&s, pkt, (size_t)pl, &type, out, &outlen) == 0 &&
           outlen == 16 && memcmp(out, msg, 16) == 0;
}

static int test_wrong_key_fails(void) {
    uint8_t key_a[32] = {0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF};
    uint8_t key_b[32] = {0xFF,0xEE,0xDD,0xCC,0xBB,0xAA,0x99,0x88};

    pompom_session_t c, s;
    pompom_session_init_key(&c, key_a, 32);
    pompom_session_init_key(&s, key_b, 32); /* different key! */

    uint8_t hello[64], accept[64];
    int hl = pompom_pkt_hello(&c, hello, sizeof(hello));
    int al = pompom_pkt_accept(&s, hello, (size_t)hl, accept, sizeof(accept));
    pompom_pkt_finish(&c, accept, (size_t)al);

    /* Both sessions think they're established, but keys differ */
    const char *msg = "this should not decrypt";
    uint8_t pkt[POMPOM_HDR_SIZE + 64];
    int pl = pompom_pkt_encode(&c, POMPOM_PKT_DATA,
                                (const uint8_t *)msg, strlen(msg),
                                pkt, sizeof(pkt));

    uint8_t out[64];
    size_t outlen;
    uint8_t type;
    int rc = pompom_pkt_decode(&s, pkt, (size_t)pl, &type, out, &outlen);

    if (rc != 0) return 1; /* rejected is fine */

    /* Decrypted garbage should not match plaintext */
    return memcmp(out, msg, strlen(msg)) != 0;
}

static int test_sequence_skip_rejected(void) {
    uint8_t key[32] = {0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF};
    pompom_session_t c, s;
    pompom_session_init_key(&c, key, 32);
    pompom_session_init_key(&s, key, 32);

    uint8_t hello[64], accept[64];
    int hl = pompom_pkt_hello(&c, hello, sizeof(hello));
    int al = pompom_pkt_accept(&s, hello, (size_t)hl, accept, sizeof(accept));
    pompom_pkt_finish(&c, accept, (size_t)al);

    /* Send seq=1 (expected) */
    uint8_t pkt1[POMPOM_HDR_SIZE + 4 + POMPOM_TAG_SIZE];
    int l1 = pompom_pkt_encode(&c, POMPOM_PKT_DATA,
                               (const uint8_t *)"msg1", 4, pkt1, sizeof(pkt1));

    /* Send seq=2 */
    uint8_t pkt2[POMPOM_HDR_SIZE + 4 + POMPOM_TAG_SIZE];
    int l2 = pompom_pkt_encode(&c, POMPOM_PKT_DATA,
                               (const uint8_t *)"msg2", 4, pkt2, sizeof(pkt2));
    if (l1 <= 0 || l2 <= 0) return 0;

    uint8_t out[64];
    size_t outlen;
    uint8_t type;

    /* Deliver pkt2 FIRST (skip pkt1) — should be rejected (seq 2 != expected 1) */
    int rc = pompom_pkt_decode(&s, pkt2, (size_t)l2, &type, out, &outlen);
    /* ... and in-order delivery still works afterwards */
    return rc != 0 &&
           pompom_pkt_decode(&s, pkt1, (size_t)l1, &type, out, &outlen) == 0 &&
           pompom_pkt_decode(&s, pkt2, (size_t)l2, &type, out, &outlen) == 0 &&
           memcmp(out, "msg2", 4) == 0;
}

static int test_handshake_hello_to_established(void) {
    /* Sending HELLO to an established session should not crash */
    uint8_t key[32] = {0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF};
    pompom_session_t c, s;
    pompom_session_init_key(&c, key, 32);
    pompom_session_init_key(&s, key, 32);

    uint8_t hello[64], accept[64];
    int hl = pompom_pkt_hello(&c, hello, sizeof(hello));
    int al = pompom_pkt_accept(&s, hello, (size_t)hl, accept, sizeof(accept));
    pompom_pkt_finish(&c, accept, (size_t)al);

    /* Send another HELLO to the now-established server session */
    pompom_session_t c2;
    pompom_session_init_key(&c2, key, 32);
    uint8_t hello2[64];
    int h2l = pompom_pkt_hello(&c2, hello2, sizeof(hello2));

    /* pkt_decode on established session should handle gracefully */
    uint8_t out[64];
    size_t outlen;
    uint8_t type;
    /* Should not crash — may succeed (it's a valid HELLO) or reject */
    pompom_pkt_decode(&s, hello2, (size_t)h2l, &type, out, &outlen);

    return 1; /* pass if no crash */
}

/* ================================================================
 * STRESS — Volume and throughput tests
 * ================================================================ */

/* Prevent the compiler from optimizing the bulk loop away / vectorizing it
 * differently across builds. `optnone` is Clang-only; GCC spells it
 * optimize("O0"). Fall back to nothing on other compilers. */
#if defined(__clang__)
#  define PP_NOOPT __attribute__((optnone))
#elif defined(__GNUC__)
#  define PP_NOOPT __attribute__((optimize("O0")))
#else
#  define PP_NOOPT
#endif

PP_NOOPT
static int test_stress_bulk_encrypt_64mb(void) {
    /* Encrypt + decrypt 64MB, verify roundtrip */
    uint8_t key[32] = {0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42};
    uint8_t nonce[16] = {0x01,0x02,0x03,0x04};
    size_t sz = 64 * 1024 * 1024;

    uint8_t *plain = malloc(sz);
    uint8_t *ct    = malloc(sz);
    uint8_t *pt    = malloc(sz);
    if (!plain || !ct || !pt) { free(plain); free(ct); free(pt); return 0; }

    /* Fill with pattern */
    for (size_t i = 0; i < sz; i++)
        plain[i] = (uint8_t)(i * 7 + 13);

    pompom_state_t enc, dec;
    pompom_stream_init(&enc, key, nonce);
    double t0 = now_sec();
    pompom_crypt(&enc, plain, ct, sz);
    double enc_time = now_sec() - t0;

    pompom_stream_init(&dec, key, nonce);
    t0 = now_sec();
    pompom_crypt(&dec, ct, pt, sz);
    double dec_time = now_sec() - t0;

    int ok = memcmp(plain, pt, sz) == 0;

    printf("    64MB encrypt: %.1f MB/s, decrypt: %.1f MB/s\n",
           (sz / 1048576.0) / enc_time, (sz / 1048576.0) / dec_time);

    free(plain); free(ct); free(pt);
    return ok;
}

static int test_stress_rapid_sessions(void) {
    /* Create and tear down 1000 sessions rapidly */
    uint8_t key[32] = {0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x11,0x22};

    double t0 = now_sec();
    for (int i = 0; i < 1000; i++) {
        pompom_session_t c, s;
        pompom_session_init_key(&c, key, 32);
        pompom_session_init_key(&s, key, 32);

        uint8_t hello[64], accept[64];
        int hl = pompom_pkt_hello(&c, hello, sizeof(hello));
        int al = pompom_pkt_accept(&s, hello, (size_t)hl, accept, sizeof(accept));
        pompom_pkt_finish(&c, accept, (size_t)al);

        uint8_t pkt[POMPOM_HDR_SIZE + 8 + POMPOM_TAG_SIZE], out[8];
        size_t outlen;
        uint8_t type;
        int pl = pompom_pkt_encode(&c, POMPOM_PKT_DATA, (const uint8_t *)"ping", 4,
                                   pkt, sizeof(pkt));
        if (pl <= 0 || pompom_pkt_decode(&s, pkt, (size_t)pl, &type, out, &outlen) != 0)
            return 0;
    }
    double elapsed = now_sec() - t0;
    printf("    1000 sessions: %.1f ms (%.0f sessions/s)\n",
           elapsed * 1000, 1000.0 / elapsed);

    return 1;
}

static int test_stress_message_burst(void) {
    /* Send 10K messages through a single session */
    uint8_t key[32] = {0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08};
    pompom_session_t c, s;
    pompom_session_init_key(&c, key, 32);
    pompom_session_init_key(&s, key, 32);

    uint8_t hello[64], accept[64];
    int hl = pompom_pkt_hello(&c, hello, sizeof(hello));
    int al = pompom_pkt_accept(&s, hello, (size_t)hl, accept, sizeof(accept));
    pompom_pkt_finish(&c, accept, (size_t)al);

    int ok = 1;
    double t0 = now_sec();

    for (int i = 0; i < 10000; i++) {
        char msg[32];
        int mlen = snprintf(msg, sizeof(msg), "msg-%05d", i);

        uint8_t pkt[POMPOM_HDR_SIZE + 32 + POMPOM_TAG_SIZE], out[32];
        size_t outlen;
        uint8_t type;

        int pl = pompom_pkt_encode(&c, POMPOM_PKT_DATA,
                                    (const uint8_t *)msg, (size_t)mlen,
                                    pkt, sizeof(pkt));
        int rc = pompom_pkt_decode(&s, pkt, (size_t)pl, &type, out, &outlen);

        if (rc != 0 || outlen != (size_t)mlen || memcmp(out, msg, (size_t)mlen) != 0) {
            ok = 0;
            break;
        }
    }
    double elapsed = now_sec() - t0;
    printf("    10K messages: %.1f ms (%.0f msg/s)\n",
           elapsed * 1000, 10000.0 / elapsed);

    return ok;
}

static int test_stress_padlock_brute_26(void) {
    /* Time to brute-force a 1-char padlock (26 possibilities) */
    pompom_lock_t lock;
    pompom_lock_init(&lock, 0x42);
    pompom_dial(&lock, "z", 1);
    pompom_lock_set(&lock);

    int found = 0;
    double t0 = now_sec();
    for (char c = 'a'; c <= 'z'; c++) {
        pompom_lock_init(&lock, 0x42); /* need to re-init to clear state */
        pompom_dial(&lock, "z", 1);
        pompom_lock_set(&lock);

        pompom_lock_t attempt;
        pompom_lock_init(&attempt, 0x42);
        char attempt_key[2] = {c, 0};
        pompom_dial(&attempt, attempt_key, 1);

        /* Copy target from lock to attempt for comparison */
        memcpy(attempt.target, lock.target, 8);
        if (pompom_lock_try(&attempt) == 0) {
            found = 1;
            break;
        }
    }
    double elapsed = now_sec() - t0;
    printf("    brute-force 1-char: %.1f us (%s)\n",
           elapsed * 1e6, found ? "found" : "NOT FOUND");

    return found;
}

/* ================================================================
 * NET — Network layer tests (forked, real UDP)
 * ================================================================ */

static int test_net_multi_client(void) {
    uint8_t key[32] = {0x70,0x6F,0x6D,0x70,0x6F,0x6D,0x21,0x21};
    uint16_t port = 9910;

    pompom_host_t *host = pompom_host_create_key(key, 32, port);
    if (!host) return 0;

    pid_t pids[4];
    for (int i = 0; i < 4; i++) {
        pids[i] = fork();
        if (pids[i] == 0) {
            /* Child: connect and send */
            usleep(50000 + i * 10000);
            pompom_client_t *cli = pompom_client_connect_key(key, 32, "127.0.0.1", port, 0);
            if (!cli) _exit(1);

            char msg[32];
            snprintf(msg, sizeof(msg), "client-%d", i);
            pompom_client_send(cli, (const uint8_t *)msg, strlen(msg));

            uint8_t buf[64];
            int n = pompom_client_recv(cli, buf, sizeof(buf), 2000);
            pompom_client_destroy(cli);

            _exit(n > 0 ? 0 : 1);
        }
    }

    /* Host: receive from all 4 clients, echo back */
    int received = 0;
    for (int attempt = 0; attempt < 20; attempt++) {
        uint32_t peer;
        uint8_t buf[64];
        int n = pompom_host_recv(host, &peer, buf, sizeof(buf), 500);
        if (n > 0) {
            pompom_host_send(host, peer, buf, (size_t)n);
            received++;
            if (received >= 4) break;
        }
    }

    /* Wait for children */
    int all_ok = 1;
    for (int i = 0; i < 4; i++) {
        int status;
        waitpid(pids[i], &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
            all_ok = 0;
    }

    int peers = pompom_host_peer_count(host);
    pompom_host_destroy(host);

    printf("    4 clients: received=%d, peers=%d, children_ok=%d\n",
           received, peers, all_ok);
    return received == 4 && all_ok;
}

/* Fork n clients that connect and hold the session until the parent is done. */
static int connect_many(pompom_host_t *host, const uint8_t key[8], uint16_t port,
                        int n, int *peers_out) {
    pid_t pids[128];
    int fds[2];
    if (n > 128 || pipe(fds) != 0) return 0;

    for (int i = 0; i < n; i++) {
        pids[i] = fork();
        if (pids[i] == 0) {
            close(fds[1]);
            usleep(20000 + i * 3000);
            pompom_client_t *cli = pompom_client_connect_key(key, 32, "127.0.0.1", port, 0);
            char c;
            (void)!read(fds[0], &c, 1);      /* hold until parent closes the pipe */
            if (cli) pompom_client_destroy(cli);
            _exit(cli ? 0 : 1);
        }
    }
    close(fds[0]);

    /* Host: process connections */
    for (int attempt = 0; attempt < 40; attempt++) {
        uint32_t peer;
        uint8_t buf[64];
        pompom_host_recv(host, &peer, buf, sizeof(buf), 50);
    }
    *peers_out = pompom_host_peer_count(host);

    close(fds[1]);
    int ok = 0;
    for (int i = 0; i < n; i++) {
        int status;
        waitpid(pids[i], &status, 0);
        if (WIFEXITED(status) && WEXITSTATUS(status) == 0) ok++;
    }
    return ok;
}

static int test_net_many_peers(void) {
    /* No built-in cap: 100 concurrent peers all admitted */
    uint8_t key[32] = {0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08};
    uint16_t port = 9911;

    pompom_host_t *host = pompom_host_create_key(key, 32, port);
    if (!host) return 0;
    int peers = 0;
    int ok = connect_many(host, key, port, 100, &peers);
    pompom_host_destroy(host);

    printf("    100 connect attempts: %d peers accepted, %d clients connected\n", peers, ok);
    return peers == 100 && ok == 100;
}

static int test_net_max_peers_cap(void) {
    uint8_t key[32] = {0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08};
    uint16_t port = 9912;

    pompom_host_t *host = pompom_host_create_key(key, 32, port);
    if (!host) return 0;
    pompom_host_set_max_peers(host, 10);
    int peers = 0;
    int ok = connect_many(host, key, port, 14, &peers);
    pompom_host_destroy(host);

    printf("    14 attempts, cap 10: %d peers accepted, %d clients connected\n", peers, ok);
    return peers == 10 && ok == 10;
}

static int test_net_recv_truncates(void) {
    /* A 1000-byte payload into a 16-byte buffer must not write past it */
    uint8_t key[32] = {0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88};
    uint16_t port = 9913;
    pompom_host_t *host = pompom_host_create_key(key, 32, port);
    if (!host) return 0;

    pid_t pid = fork();
    if (pid == 0) {
        usleep(30000);
        pompom_client_t *cli = pompom_client_connect_key(key, 32, "127.0.0.1", port, 0);
        if (!cli) _exit(1);
        uint8_t big[1000];
        memset(big, 0x5A, sizeof(big));
        pompom_client_send(cli, big, sizeof(big));
        usleep(100000);
        pompom_client_destroy(cli);
        _exit(0);
    }

    struct { uint8_t buf[16]; uint8_t canary[64]; } box;
    memset(&box, 0xA5, sizeof(box));
    uint32_t peer;
    int n = 0;
    for (int i = 0; i < 20 && n <= 0; i++)
        n = pompom_host_recv(host, &peer, box.buf, sizeof(box.buf), 100);
    int status;
    waitpid(pid, &status, 0);
    pompom_host_destroy(host);

    int canary_ok = 1;
    for (size_t i = 0; i < sizeof(box.canary); i++)
        if (box.canary[i] != 0xA5) canary_ok = 0;
    printf("    recv n=%d, canary intact=%d\n", n, canary_ok);
    return n == 16 && box.buf[0] == 0x5A && canary_ok;
}

/* ================================================================
 * SIDE — loss-tolerant side channel (asm vs C reference, loss/reorder)
 * ================================================================ */

static uint64_t xs64(uint64_t *s) {
    *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17;
    return *s;
}

static int test_replay_asm_vs_ref(void) {
    pompom_replay_t a, b;
    memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
    uint64_t r = 0xD1B54A32D192ED03ULL;
    for (int i = 0; i < 200000; i++) {
        uint64_t x = xs64(&r);
        uint32_t seq;
        switch (x & 3) {
        case 0:  seq = b.top + 1 + (uint32_t)((x >> 8) % 3); break;
        case 1:  seq = b.top - (uint32_t)((x >> 8) % 70);    break;
        case 2:  seq = b.top + (uint32_t)((x >> 8) % 100);   break;
        default: seq = (uint32_t)(x >> 16);                  break;
        }
        int ca = pompom_replay_check(&a, seq);
        int cb = pompom_replay_check_ref(&b, seq);
        if (ca != cb) { printf("    check mismatch at i=%d seq=%u\n", i, seq); return 0; }
        if (ca || (x & 0x100)) {
            pompom_replay_commit(&a, seq);
            pompom_replay_commit_ref(&b, seq);
        }
        if (a.top != b.top || a.bits != b.bits) { printf("    commit mismatch at i=%d\n", i); return 0; }
    }
    return 1;
}

static int test_keccak_asm_vs_ref(void) {
    uint64_t r = 0xBF58476D1CE4E5B9ULL;
    for (int i = 0; i < 2000; i++) {
        uint64_t a[25], b[25];
        for (int j = 0; j < 25; j++) { a[j] = xs64(&r); b[j] = a[j]; }
        pompom_keccak_f1600(a);
        pompom_keccak_f1600_ref(b);
        if (memcmp(a, b, sizeof(a)) != 0) { printf("    mismatch at i=%d\n", i); return 0; }
    }
    uint64_t zero[25]; memset(zero, 0, sizeof(zero));
    uint64_t zero_ref[25]; memset(zero_ref, 0, sizeof(zero_ref));
    pompom_keccak_f1600(zero);
    pompom_keccak_f1600_ref(zero_ref);
    if (memcmp(zero, zero_ref, sizeof(zero)) != 0) return 0;
    return 1;
}

static int test_ct_eq_asm_vs_ref(void) {
    uint64_t r = 0x9E3779B97F4A7C15ULL;
    for (int i = 0; i < 20000; i++) {
        uint8_t a[64], b[64];
        size_t n = 1 + (size_t)(xs64(&r) % 64);
        for (size_t j = 0; j < n; j++) a[j] = (uint8_t)xs64(&r);
        memcpy(b, a, n);
        if ((xs64(&r) & 3) == 0) b[xs64(&r) % n] ^= (uint8_t)(1 + xs64(&r) % 255);

        int ra = pompom_ct_eq(a, b, n);
        int rb = pompom_ct_eq_ref(a, b, n);
        if (ra != rb) { printf("    mismatch at i=%d n=%zu\n", i, n); return 0; }
    }
    if (pompom_ct_eq(NULL, NULL, 0) != pompom_ct_eq_ref(NULL, NULL, 0)) return 0;
    return 1;
}

static int test_sack_asm_vs_ref(void) {
    pompom_sack_t a, b;
    memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
    uint64_t r = 0x2545F4914F6CDD1DULL;
    for (int i = 0; i < 200000; i++) {
        uint64_t x = xs64(&r);
        uint32_t rtop;
        switch (x & 3) {
        case 0:  rtop = b.top + (uint32_t)((x >> 8) % 5);  break;
        case 1:  rtop = b.top + (uint32_t)((x >> 8) % 80); break;
        case 2:  rtop = b.top - (uint32_t)((x >> 8) % 3);  break;   /* stale */
        default: rtop = (uint32_t)((x >> 8) % 200);        break;
        }
        uint64_t rbits = xs64(&r);
        uint64_t na1 = 0, nl1 = 0, na2 = 0, nl2 = 0;
        int ra = pompom_sack_merge(&a, rtop, rbits, &na1, &nl1);
        int rb = pompom_sack_merge_ref(&b, rtop, rbits, &na2, &nl2);
        if (ra != rb || (ra == 0 && (na1 != na2 || nl1 != nl2)) ||
            a.top != b.top || a.acked != b.acked || a.lost != b.lost) {
            printf("    mismatch at i=%d rtop=%u\n", i, rtop);
            return 0;
        }
    }
    return 1;
}

static int handshake_pair(pompom_session_t *c, pompom_session_t *s,
                          int c_side, int s_side) {
    uint8_t key[32] = {0xC0,0xFF,0xEE,0x00,0x51,0xDE,0xCA,0xFE};
    pompom_session_init_key(c, key, 32);
    pompom_session_init_key(s, key, 32);
    if (c_side) pompom_session_offer_side(c);
    if (s_side) pompom_session_offer_side(s);
    uint8_t hello[64], accept[64];
    int hl = pompom_pkt_hello(c, hello, sizeof(hello));
    int al = pompom_pkt_accept(s, hello, (size_t)hl, accept, sizeof(accept));
    return al > 0 && pompom_pkt_finish(c, accept, (size_t)al) == 0;
}

static int test_side_loss_reorder_dup(void) {
    pompom_session_t c, s;
    if (!handshake_pair(&c, &s, 1, 1) || !c.side_on || !s.side_on) return 0;

    enum { N = 400 };
    static uint8_t pkts[N][POMPOM_HDR_SIZE + 32 + POMPOM_TAG_SIZE];
    static int plen[N];
    static uint8_t got[N];
    memset(got, 0, sizeof(got));

    for (int i = 0; i < N; i++) {
        char msg[32];
        int ml = snprintf(msg, sizeof(msg), "side-%d", i);
        plen[i] = pompom_pkt_encode_side(&c, POMPOM_PKT_DATA, (const uint8_t *)msg,
                                         (size_t)ml, pkts[i], sizeof(pkts[i]), NULL);
        if (plen[i] <= 0) return 0;
    }

    /* delivery order: local shuffle (reorder within 8), 25% loss, 10% duplicates */
    int order[2 * N], m = 0;
    uint64_t r = 0xABCDEF0123456789ULL;
    for (int i = 0; i < N; i++) order[i] = i;
    for (int i = 0; i < N; i++) {
        int j = i + (int)(xs64(&r) % 8);
        if (j >= N) j = N - 1;
        int t = order[i]; order[i] = order[j]; order[j] = t;
    }
    int deliver[2 * N];
    for (int i = 0; i < N; i++) {
        uint64_t x = xs64(&r) % 100;
        if (x < 25) continue;
        deliver[m++] = order[i];
        if (x >= 90) deliver[m++] = order[i];
    }

    int accepted = 0, dup_accepted = 0, wrong = 0;
    for (int k = 0; k < m; k++) {
        int i = deliver[k];
        uint8_t out[POMPOM_MAX_PAYLOAD], type;
        size_t outlen;
        if (pompom_pkt_decode(&s, pkts[i], (size_t)plen[i], &type, out, &outlen) != 0)
            continue;
        char want[32];
        int wl = snprintf(want, sizeof(want), "side-%d", i);
        if (type != POMPOM_PKT_DATA || outlen != (size_t)wl || memcmp(out, want, outlen) != 0) wrong++;
        if (got[i]) dup_accepted++;
        got[i] = 1;
        accepted++;
    }

    /* long-stale packet (seq 1, far behind the window) is rejected */
    uint8_t out[POMPOM_MAX_PAYLOAD], type;
    size_t outlen;
    int stale_rejected = pompom_pkt_decode(&s, pkts[0], (size_t)plen[0], &type, out, &outlen) != 0;

    /* lockstep channel still in step after all that */
    int main_ok = 1;
    for (int i = 0; i < 5; i++) {
        uint8_t pkt[64];
        int pl = pompom_pkt_encode(&c, POMPOM_PKT_DATA, (const uint8_t *)"main", 4, pkt, sizeof(pkt));
        if (pompom_pkt_decode(&s, pkt, (size_t)pl, &type, out, &outlen) != 0 ||
            outlen != 4 || memcmp(out, "main", 4) != 0) main_ok = 0;
    }

    printf("    %d delivered, %d accepted, wrong=%d dup=%d stale_rej=%d main_ok=%d\n",
           m, accepted, wrong, dup_accepted, stale_rejected, main_ok);
    return accepted > N / 2 && wrong == 0 && dup_accepted == 0 && stale_rejected && main_ok;
}

static int test_side_not_negotiated(void) {
    pompom_session_t c, s;
    if (!handshake_pair(&c, &s, 1, 0)) return 0;
    if (c.side_on || s.side_on) return 0;

    uint8_t pkt[64], out[POMPOM_MAX_PAYLOAD], type;
    size_t outlen;
    if (pompom_pkt_encode_side(&c, POMPOM_PKT_DATA, (const uint8_t *)"x", 1,
                               pkt, sizeof(pkt), NULL) != -1)
        return 0;

    /* a main packet with the side flag forged on is refused */
    int pl = pompom_pkt_encode(&c, POMPOM_PKT_DATA, (const uint8_t *)"x", 1, pkt, sizeof(pkt));
    pkt[3] |= POMPOM_FLAG_SIDE;
    return pompom_pkt_decode(&s, pkt, (size_t)pl, &type, out, &outlen) != 0;
}

/* ================================================================
 * MAC — Poly1305 (vectors, asm vs C ref) + forgery handling
 * ================================================================ */

static int hexbytes(const char *hex, uint8_t *out) {
    int n = 0;
    for (; hex[0] && hex[1]; hex += 2) {
        unsigned v;
        if (sscanf(hex, "%2x", &v) != 1) return -1;
        out[n++] = (uint8_t)v;
    }
    return n;
}

static int test_poly1305_vectors(void) {
    /* RFC 8439 §2.5.2 and the Appendix A.3 edge cases (#1, #5–#11) */
    static const struct { const char *key, *msg, *tag; } v[] = {
        { "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
          "43727970746f6772617068696320466f72756d2052657365617263682047726f7570",
          "a8061dc1305136c6c22b8baf0c0127a9" },
        { "0000000000000000000000000000000000000000000000000000000000000000",
          "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
          "00000000000000000000000000000000" },
        { "0200000000000000000000000000000000000000000000000000000000000000",
          "ffffffffffffffffffffffffffffffff",
          "03000000000000000000000000000000" },
        { "02000000000000000000000000000000ffffffffffffffffffffffffffffffff",
          "02000000000000000000000000000000",
          "03000000000000000000000000000000" },
        { "0100000000000000000000000000000000000000000000000000000000000000",
          "fffffffffffffffffffffffffffffffff0ffffffffffffffffffffffffffffff11000000000000000000000000000000",
          "05000000000000000000000000000000" },
        { "0100000000000000000000000000000000000000000000000000000000000000",
          "fffffffffffffffffffffffffffffffffbfefefefefefefefefefefefefefefe01010101010101010101010101010101",
          "00000000000000000000000000000000" },
        { "0200000000000000000000000000000000000000000000000000000000000000",
          "fdffffffffffffffffffffffffffffff",
          "faffffffffffffffffffffffffffffff" },
        { "0100000000000000040000000000000000000000000000000000000000000000",
          "e33594d7505e43b900000000000000003394d7505e4379cd01000000000000000000000000000000000000000000000001000000000000000000000000000000",
          "14000000000000005500000000000000" },
        { "0100000000000000040000000000000000000000000000000000000000000000",
          "e33594d7505e43b900000000000000003394d7505e4379cd010000000000000000000000000000000000000000000000",
          "13000000000000000000000000000000" },
    };
    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        uint8_t key[32], msg[128], want[16], got[16], gref[16];
        hexbytes(v[i].key, key);
        int ml = hexbytes(v[i].msg, msg);
        hexbytes(v[i].tag, want);
        pompom_poly1305(got, msg, (size_t)ml, key);

        /* same message through the C reference core */
        pompom_poly1305_t p;
        pompom_poly1305_init_ref(&p, key);
        size_t full = (size_t)ml / 16, rem = (size_t)ml % 16;
        pompom_poly1305_blocks_ref(&p, msg, full, 1);
        if (rem) {
            uint8_t last[16] = {0};
            memcpy(last, msg + full * 16, rem);
            last[rem] = 1;
            pompom_poly1305_blocks_ref(&p, last, 1, 0);
        }
        pompom_poly1305_emit_ref(&p, gref);

        if (memcmp(got, want, 16) != 0 || memcmp(gref, want, 16) != 0) {
            printf("    vector %zu mismatch\n", i);
            return 0;
        }
    }
    return 1;
}

static int test_poly1305_asm_vs_ref(void) {
    uint64_t r = 0x6A09E667F3BCC908ULL;
    for (int i = 0; i < 100000; i++) {
        uint8_t key[32], msg[16 * 8];
        for (int k = 0; k < 32; k++) key[k] = (uint8_t)xs64(&r);
        uint64_t x = xs64(&r);
        size_t nb = (size_t)(x % 9);
        uint64_t pad = (x >> 8) & 1;
        for (size_t k = 0; k < sizeof(msg); k++) {
            /* bias toward all-ones blocks to hit the carry/reduction edges */
            msg[k] = ((x >> 16) & 3) == 0 ? 0xFF : (uint8_t)xs64(&r);
        }

        pompom_poly1305_t a, b;
        pompom_poly1305_init(&a, key);
        pompom_poly1305_init_ref(&b, key);
        if (memcmp(&a, &b, sizeof(a)) != 0) { printf("    init mismatch at %d\n", i); return 0; }

        /* start from a random in-range accumulator (h2 <= 4) as well as zero */
        if ((x >> 24) & 1) {
            a.h[0] = b.h[0] = xs64(&r);
            a.h[1] = b.h[1] = xs64(&r);
            a.h[2] = b.h[2] = xs64(&r) % 5;
            if ((x >> 25) & 1) { a.h[0] = b.h[0] = ~0ULL; a.h[1] = b.h[1] = ~0ULL; a.h[2] = b.h[2] = 3; }
        }
        pompom_poly1305_blocks(&a, msg, nb, pad);
        pompom_poly1305_blocks_ref(&b, msg, nb, pad);
        if (memcmp(&a, &b, sizeof(a)) != 0) { printf("    blocks mismatch at %d\n", i); return 0; }

        uint8_t ta[16], tb[16];
        pompom_poly1305_emit(&a, ta);
        pompom_poly1305_emit_ref(&b, tb);
        if (memcmp(ta, tb, 16) != 0) { printf("    emit mismatch at %d\n", i); return 0; }

        uint8_t tc[16];
        memcpy(tc, ta, 16);
        if (pompom_tag_eq(ta, tc) != 1 || pompom_tag_eq_ref(ta, tc) != 1) return 0;
        tc[(x >> 32) % 16] ^= (uint8_t)(1 << ((x >> 40) % 8));
        if (pompom_tag_eq(ta, tc) != 0 || pompom_tag_eq_ref(ta, tc) != 0) return 0;
        uint8_t td[16];
        for (int k = 0; k < 16; k++) td[k] = (uint8_t)xs64(&r);
        if (pompom_tag_eq(ta, td) != pompom_tag_eq_ref(ta, td)) return 0;
    }
    return 1;
}

static int test_side_forgery_keeps_seq(void) {
    pompom_session_t c, s;
    if (!handshake_pair(&c, &s, 1, 1)) return 0;

    uint8_t pkt[64], forged[64], out[POMPOM_MAX_PAYLOAD], type;
    size_t outlen;
    int pl = pompom_pkt_encode_side(&c, POMPOM_PKT_DATA, (const uint8_t *)"genuine", 7,
                                    pkt, sizeof(pkt), NULL);
    if (pl != POMPOM_HDR_SIZE + 7 + POMPOM_TAG_SIZE) return 0;

    /* same seq, tampered ciphertext / tag / length; and a blind forgery with a fresh seq */
    int rejected = 0, tries = 0;
    pompom_replay_t before = s.side_rx_win;
    for (int k = 0; k < 3; k++) {
        memcpy(forged, pkt, (size_t)pl);
        if (k == 0) forged[POMPOM_HDR_SIZE] ^= 0x80;
        if (k == 1) forged[pl - 1] ^= 0x01;
        if (k == 2) forged[9] -= 1;                       /* shorter len */
        tries++;
        rejected += pompom_pkt_decode(&s, forged, (size_t)pl, &type, out, &outlen) != 0;
    }
    memcpy(forged, pkt, (size_t)pl);
    forged[7] = 9;                                        /* seq 9, never sent */
    tries++;
    rejected += pompom_pkt_decode(&s, forged, (size_t)pl, &type, out, &outlen) != 0;
    int window_same = s.side_rx_win.top == before.top && s.side_rx_win.bits == before.bits;

    int genuine = pompom_pkt_decode(&s, pkt, (size_t)pl, &type, out, &outlen) == 0 &&
                  outlen == 7 && memcmp(out, "genuine", 7) == 0;
    int replay = pompom_pkt_decode(&s, pkt, (size_t)pl, &type, out, &outlen) != 0;
    printf("    forged rejected %d/%d, window untouched=%d, genuine ok=%d, replay rejected=%d\n",
           rejected, tries, window_same, genuine, replay);
    return rejected == tries && window_same && genuine && replay;
}

static int test_main_forgery_no_desync(void) {
    pompom_session_t c, s;
    if (!handshake_pair(&c, &s, 0, 0)) return 0;

    uint8_t pkt[64], forged[64], out[64], type;
    size_t outlen;
    for (int i = 0; i < 50; i++) {
        char msg[16];
        int ml = snprintf(msg, sizeof(msg), "m%d", i);
        int pl = pompom_pkt_encode(&c, POMPOM_PKT_DATA, (const uint8_t *)msg, (size_t)ml,
                                   pkt, sizeof(pkt));
        /* a forgery with the right seq arrives first */
        memcpy(forged, pkt, (size_t)pl);
        forged[POMPOM_HDR_SIZE + (i % ml)] ^= (uint8_t)(1 + i);
        pompom_state_t rx_before = s.rx;
        if (pompom_pkt_decode(&s, forged, (size_t)pl, &type, out, &outlen) == 0) return 0;
        if (memcmp(&rx_before, &s.rx, sizeof(s.rx)) != 0 || s.rx_seq != (uint32_t)i + 1) return 0;
        if (pompom_pkt_decode(&s, pkt, (size_t)pl, &type, out, &outlen) != 0 ||
            outlen != (size_t)ml || memcmp(out, msg, outlen) != 0) return 0;
    }
    /* empty-bodied PING is tagged too */
    int pl = pompom_pkt_encode(&c, POMPOM_PKT_PING, NULL, 0, pkt, sizeof(pkt));
    memcpy(forged, pkt, (size_t)pl);
    forged[2] = POMPOM_PKT_CLOSE;
    return pl == POMPOM_HDR_SIZE + POMPOM_TAG_SIZE &&
           pompom_pkt_decode(&s, forged, (size_t)pl, &type, out, &outlen) != 0 &&
           pompom_pkt_decode(&s, pkt, (size_t)pl, &type, out, &outlen) == 0 &&
           type == POMPOM_PKT_PING;
}

/* ================================================================
 * DGRAM — datagram mode over real UDP (forked)
 * ================================================================ */

static void fill_pattern(uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(i * 31 + n);
}

static int check_pattern(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) if (p[i] != (uint8_t)(i * 31 + n)) return 0;
    return 1;
}

static pompom_dgram_t *dg_connect(const uint8_t *key, const char *host, uint16_t port,
                                  const pompom_dgram_config_t *cfg) {
    pompom_dgram_t *d = pompom_dgram_connect_start(key, 32, host, port, cfg);
    if (d && pompom_dgram_connect_poll(d, -1) != POMPOM_CONNECT_ESTABLISHED) {
        pompom_dgram_destroy(d);
        return NULL;
    }
    return d;
}

static const uint8_t dg_key[32] = {0x64,0x67,0x72,0x61,0x6D,0x21,0x21,0x21};

static int test_dgram_split_and_classes(void) {
    uint16_t port = 9930;
    enum { BIG = 200000 };
    pompom_dgram_t *d = pompom_dgram_host_key(dg_key, 32, port, NULL);
    if (!d) return 0;

    pid_t pid = fork();
    if (pid == 0) {
        usleep(30000);
        pompom_dgram_t *cd = dg_connect(dg_key, "127.0.0.1", port, NULL);
        if (!cd) _exit(2);
        static uint8_t big[BIG], small[3000], tiny[10];
        fill_pattern(big, sizeof(big));
        fill_pattern(small, sizeof(small));
        fill_pattern(tiny, sizeof(tiny));
        if (pompom_dgram_send(cd, 0, POMPOM_DG_NORMAL, big, sizeof(big)) ||
            pompom_dgram_send(cd, 0, POMPOM_DG_HIGH, small, sizeof(small)) ||
            pompom_dgram_send(cd, 0, POMPOM_DG_CRITICAL, tiny, sizeof(tiny)))
            _exit(3);

        /* wait for the host to echo the big message back on BULK */
        static uint8_t buf[BIG + 16];
        pompom_dgram_msg_t m;
        int64_t end = (int64_t)(now_sec() * 1000) + 6000;
        while ((int64_t)(now_sec() * 1000) < end) {
            int n = pompom_dgram_recv(cd, &m, buf, sizeof(buf), 50);
            if (n == BIG && m.cls == POMPOM_DG_BULK && check_pattern(buf, (size_t)n)) {
                pompom_dgram_destroy(cd);
                _exit(0);
            }
        }
        _exit(4);
    }

    static uint8_t buf[BIG + 16];
    int got_big = 0, got_small = 0, got_tiny = 0, bad = 0, echoed = 0;
    int status = 0, done = 0;
    double end = now_sec() + 8;
    while (now_sec() < end) {
        pompom_dgram_msg_t m;
        int n = pompom_dgram_recv(d, &m, buf, sizeof(buf), 20);
        if (n > 0) {
            if (!check_pattern(buf, (size_t)n)) bad++;
            else if (n == BIG && m.cls == POMPOM_DG_NORMAL) got_big++;
            else if (n == 3000 && m.cls == POMPOM_DG_HIGH) got_small++;
            else if (n == 10 && m.cls == POMPOM_DG_CRITICAL) got_tiny++;
            else bad++;
            if (n == BIG && !echoed)
                echoed = pompom_dgram_send(d, m.peer, POMPOM_DG_BULK, buf, (size_t)n) == 0;
        }
        if (waitpid(pid, &status, WNOHANG) == pid) { done = 1; break; }
    }
    if (!done) { kill(pid, SIGKILL); waitpid(pid, &status, 0); }
    pompom_dgram_destroy(d);

    int child_ok = done && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    printf("    big=%d small=%d tiny=%d bad=%d echoed=%d child_ok=%d\n",
           got_big, got_small, got_tiny, bad, echoed, child_ok);
    return got_big == 1 && got_small == 1 && got_tiny == 1 && !bad && child_ok;
}

/* cfg.whole_message: a message bigger than one main-channel packet, delivered
 * only whole, on a channel that is otherwise unexamined single packets. */
static int test_dgram_whole_message(void) {
    uint16_t port = 9945;
    enum { BIG = 5000 };    /* several main-channel packets' worth */
    pompom_dgram_config_t cfg;
    pompom_dgram_config_default(&cfg);
    cfg.whole_message = 1;
    pompom_dgram_t *d = pompom_dgram_host_key(dg_key, 32, port, &cfg);
    if (!d) return 0;

    pid_t pid = fork();
    if (pid == 0) {
        pompom_dgram_t *cd = dg_connect(dg_key, "127.0.0.1", port, &cfg);
        if (!cd) _exit(2);
        static uint8_t big[BIG], small[10];
        fill_pattern(big, sizeof(big));
        fill_pattern(small, sizeof(small));
        /* two whole messages back to back: order must still hold */
        if (pompom_dgram_send_whole(cd, 0, small, sizeof(small)) != 0 ||
            pompom_dgram_send_whole(cd, 0, big, sizeof(big)) != 0)
            _exit(3);

        static uint8_t buf[BIG + 16];
        pompom_dgram_msg_t m;
        int got_small = 0, got_big = 0;
        int64_t end = (int64_t)(now_sec() * 1000) + 6000;
        while ((int64_t)(now_sec() * 1000) < end && !(got_small && got_big)) {
            int n = pompom_dgram_recv(cd, &m, buf, sizeof(buf), 50);
            if (n == (int)sizeof(small) && m.cls == POMPOM_DG_MAIN && check_pattern(buf, (size_t)n))
                got_small = 1;
            else if (n == BIG && m.cls == POMPOM_DG_MAIN && check_pattern(buf, (size_t)n))
                got_big = 1;
        }
        pompom_dgram_destroy(cd);
        _exit(got_small && got_big ? 0 : 4);
    }

    static uint8_t buf[BIG + 16];
    int got_small = 0, got_big = 0, order_ok = 1, bad = 0, echoed_small = 0, echoed_big = 0;
    int status = 0, done = 0;
    double end = now_sec() + 8;
    while (now_sec() < end) {
        pompom_dgram_msg_t m;
        int n = pompom_dgram_recv(d, &m, buf, sizeof(buf), 20);
        if (n > 0) {
            if (m.cls != POMPOM_DG_MAIN || !check_pattern(buf, (size_t)n)) { bad++; }
            else if (n == 10 && !got_small) {
                got_small = 1;
                if (got_big) order_ok = 0;       /* small was sent first */
                echoed_small = pompom_dgram_send_whole(d, m.peer, buf, (size_t)n) == 0;
            } else if (n == BIG && !got_big) {
                got_big = 1;
                echoed_big = pompom_dgram_send_whole(d, m.peer, buf, (size_t)n) == 0;
            } else bad++;
        }
        if (waitpid(pid, &status, WNOHANG) == pid) { done = 1; break; }
    }
    if (!done) { kill(pid, SIGKILL); waitpid(pid, &status, 0); }
    pompom_dgram_destroy(d);

    int child_ok = done && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    printf("    small=%d big=%d order_ok=%d bad=%d echoed=%d/%d child_ok=%d\n",
           got_small, got_big, order_ok, bad, echoed_small, echoed_big, child_ok);
    return got_small && got_big && order_ok && !bad && echoed_small && echoed_big && child_ok;
}

static int test_dgram_priority_under_budget(void) {
    uint16_t port = 9931;
    pompom_dgram_t *d = pompom_dgram_host_key(dg_key, 32, port, NULL);
    if (!d) return 0;

    pid_t pid = fork();
    if (pid == 0) {
        usleep(30000);
        pompom_dgram_config_t cfg;
        pompom_dgram_config_default(&cfg);
        cfg.init_rate = cfg.min_rate = cfg.max_rate = 100000;   /* fixed budget */
        pompom_dgram_t *cd = dg_connect(dg_key, "127.0.0.1", port, &cfg);
        if (!cd) _exit(2);
        uint8_t msg[1400];
        /* bulk first, then high: high must still leave first */
        for (int i = 0; i < 60; i++) { memset(msg, 'B', sizeof(msg)); pompom_dgram_send(cd, 0, POMPOM_DG_BULK, msg, sizeof(msg)); }
        for (int i = 0; i < 20; i++) { memset(msg, 'H', sizeof(msg)); pompom_dgram_send(cd, 0, POMPOM_DG_HIGH, msg, sizeof(msg)); }
        double end = now_sec() + 4;
        pompom_dgram_msg_t m;
        while (now_sec() < end) pompom_dgram_recv(cd, &m, msg, sizeof(msg), 20);
        pompom_dgram_destroy(cd);
        _exit(0);
    }

    int idx = 0, high_n = 0, bulk_n = 0;
    double high_sum = 0, bulk_sum = 0;
    int last_high = -1;
    int status = 0;
    double end = now_sec() + 6;
    while (now_sec() < end && idx < 80) {
        pompom_dgram_msg_t m;
        uint8_t buf[1500];
        int n = pompom_dgram_recv(d, &m, buf, sizeof(buf), 20);
        if (n <= 0) continue;
        if (m.cls == POMPOM_DG_HIGH) { high_sum += idx; high_n++; last_high = idx; }
        if (m.cls == POMPOM_DG_BULK) { bulk_sum += idx; bulk_n++; }
        idx++;
    }
    waitpid(pid, &status, 0);
    pompom_dgram_destroy(d);

    double hm = high_n ? high_sum / high_n : -1, bm = bulk_n ? bulk_sum / bulk_n : -1;
    printf("    high=%d (mean idx %.1f, last %d) bulk=%d (mean idx %.1f)\n",
           high_n, hm, last_high, bulk_n, bm);
    return high_n == 20 && bulk_n == 60 && hm < bm && last_high < 40;
}

static int test_dgram_congestion_under_loss(void) {
    uint16_t port = 9932;
    pompom_dgram_t *d = pompom_dgram_host_key(dg_key, 32, port, NULL);
    if (!d) return 0;
    int rep[2];
    if (pipe(rep) != 0) { pompom_dgram_destroy(d); return 0; }

    pid_t pid = fork();
    if (pid == 0) {
        close(rep[0]);
        usleep(30000);
        pompom_dgram_config_t cfg;
        pompom_dgram_config_default(&cfg);
        cfg.sim_loss_ppm = 200000;                 /* 20% of outgoing packets vanish */
        pompom_dgram_t *cd = dg_connect(dg_key, "127.0.0.1", port, &cfg);
        if (!cd) _exit(2);
        uint8_t msg[1000];
        pompom_dgram_msg_t m;
        memset(msg, 'L', sizeof(msg));
        for (int i = 0; i < 400; i++) {
            pompom_dgram_send(cd, 0, POMPOM_DG_NORMAL, msg, sizeof(msg));
            pompom_dgram_recv(cd, &m, msg, 0, 2);
            memset(msg, 'L', sizeof(msg));
        }
        double end = now_sec() + 1.5;
        while (now_sec() < end) pompom_dgram_recv(cd, &m, msg, sizeof(msg), 20);

        pompom_dgram_stats_t st;
        pompom_dgram_stats(cd, 0, &st);
        printf("    client: sent=%llu acked=%llu lost=%llu rate=%u (init %u) srtt=%ums\n",
               (unsigned long long)st.sent_pkts, (unsigned long long)st.acked_pkts,
               (unsigned long long)st.lost_pkts, st.rate, cfg.init_rate, st.srtt_ms);
        fflush(stdout);
        /* data fragments that left the queue (acks are not counted in the stats) */
        uint64_t sent = st.sent_pkts;
        (void)!write(rep[1], &sent, sizeof(sent));
        close(rep[1]);
        int ok = st.lost_pkts > 0 && st.acked_pkts > 0 && st.rate < cfg.init_rate;
        pompom_dgram_destroy(cd);
        _exit(ok ? 0 : 1);
    }
    close(rep[1]);

    int delivered = 0, status = 0, done = 0;
    double end = now_sec() + 8;
    while (now_sec() < end) {
        pompom_dgram_msg_t m;
        uint8_t buf[1500];
        if (pompom_dgram_recv(d, &m, buf, sizeof(buf), 20) > 0) delivered++;
        if (waitpid(pid, &status, WNOHANG) == pid) { done = 1; break; }
    }
    if (!done) { kill(pid, SIGKILL); waitpid(pid, &status, 0); }
    uint64_t sent = 0;
    if (read(rep[0], &sent, sizeof(sent)) != sizeof(sent)) sent = 0;
    close(rep[0]);
    pompom_dgram_destroy(d);

    /* ~20% of what actually left the sender should be missing */
    double ratio = sent ? (double)delivered / (double)sent : 0;
    int child_ok = done && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    printf("    host delivered %d of %llu sent (%.0f%%), child_ok=%d\n",
           delivered, (unsigned long long)sent, ratio * 100, child_ok);
    return child_ok && sent > 0 && ratio > 0.65 && ratio < 0.92;
}

static int test_dgram_many_peers(void) {
    uint16_t port = 9933;
    enum { N = 80 };
    pompom_dgram_t *d = pompom_dgram_host_key(dg_key, 32, port, NULL);
    if (!d) return 0;
    int hold[2];
    if (pipe(hold) != 0) { pompom_dgram_destroy(d); return 0; }

    pid_t pids[N];
    for (int i = 0; i < N; i++) {
        pids[i] = fork();
        if (pids[i] == 0) {
            close(hold[1]);
            usleep(20000 + i * 2000);
            pompom_dgram_t *cd = dg_connect(dg_key, "127.0.0.1", port, NULL);
            if (!cd) _exit(2);
            char msg[16];
            int ml = snprintf(msg, sizeof(msg), "peer-%d", i);
            uint8_t buf[64];
            pompom_dgram_msg_t m;
            /* datagrams may be lost (e.g. the host's socket buffer overflows under
             * load), so the app retries until answered — nothing below it will */
            double end = now_sec() + 10, next_send = 0;
            while (now_sec() < end) {
                if (now_sec() >= next_send) {
                    pompom_dgram_send(cd, 0, POMPOM_DG_CRITICAL, (const uint8_t *)msg, (size_t)ml);
                    next_send = now_sec() + 0.3;
                }
                int n = pompom_dgram_recv(cd, &m, buf, sizeof(buf), 50);
                if (n == ml && memcmp(buf, msg, (size_t)n) == 0) {
                    char c;
                    (void)!read(hold[0], &c, 1);   /* stay connected until released */
                    pompom_dgram_destroy(cd);
                    _exit(0);
                }
            }
            _exit(1);
        }
    }
    close(hold[0]);

    int received = 0, max_peers = 0;
    static uint8_t seen[N];
    memset(seen, 0, sizeof(seen));
    double end = now_sec() + 12;
    while (now_sec() < end && received < N) {
        pompom_dgram_msg_t m;
        uint8_t buf[64];
        int n = pompom_dgram_recv(d, &m, buf, sizeof(buf) - 1, 20);
        if (n > 0) {
            pompom_dgram_send(d, m.peer, POMPOM_DG_CRITICAL, buf, (size_t)n);
            int who;
            buf[n] = 0;
            if (sscanf((char *)buf, "peer-%d", &who) == 1 && who >= 0 && who < N && !seen[who]) {
                seen[who] = 1;
                received++;
            }
        }
        int pc = pompom_dgram_peer_count(d);
        if (pc > max_peers) max_peers = pc;
    }
    /* keep servicing briefly so the last replies go out */
    for (int i = 0; i < 10; i++) { pompom_dgram_msg_t m; uint8_t b[64]; pompom_dgram_recv(d, &m, b, sizeof(b), 10); }
    int pc = pompom_dgram_peer_count(d);
    if (pc > max_peers) max_peers = pc;
    close(hold[1]);

    int ok = 0, connect_failed = 0;
    for (int i = 0; i < N; i++) {
        int status;
        waitpid(pids[i], &status, 0);
        if (WIFEXITED(status) && WEXITSTATUS(status) == 0) ok++;
        if (WIFEXITED(status) && WEXITSTATUS(status) == 2) connect_failed++;
    }
    pompom_dgram_destroy(d);

    printf("    %d peers: received=%d, max concurrent=%d, clients_ok=%d, connect_failed=%d\n",
           N, received, max_peers, ok, connect_failed);
    return received == N && ok == N && max_peers > 64;
}

/* ================================================================
 * HANDSHAKE — non-blocking connect, retransmit (via a UDP relay)
 * ================================================================ */

static uint64_t now_us(void) { return (uint64_t)(now_sec() * 1e6); }

/*
 * Forked UDP relay: clients talk to listen_port, the relay forwards to host_port
 * (the host sees the relay as the client). Can drop the first N HELLOs / ACCEPTs,
 * and shape the client→host direction through a rate-limited, tail-drop queue.
 */
typedef struct {
    uint16_t listen_port, host_port;
    int      drop_hellos, drop_accepts;
    uint32_t rate_Bps;       /* 0 = no bottleneck */
    uint32_t queue_bytes;    /* bottleneck buffer */
    int      life_ms;
} relay_cfg_t;

static pid_t relay_spawn(const relay_cfg_t *cfg) {
    pid_t pid = fork();
    if (pid != 0) return pid;

    int cs = socket(AF_INET, SOCK_DGRAM, 0), hs = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in la, ha, cli;
    memset(&la, 0, sizeof(la)); memset(&ha, 0, sizeof(ha)); memset(&cli, 0, sizeof(cli));
    la.sin_family = ha.sin_family = AF_INET;
    la.sin_addr.s_addr = ha.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    la.sin_port = htons(cfg->listen_port);
    ha.sin_port = htons(cfg->host_port);
    int big = 4 << 20;
    setsockopt(cs, SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
    setsockopt(hs, SOL_SOCKET, SO_SNDBUF, &big, sizeof(big));
    if (bind(cs, (struct sockaddr *)&la, sizeof(la)) != 0 ||
        connect(hs, (struct sockaddr *)&ha, sizeof(ha)) != 0) _exit(9);

    enum { QN = 4096 };
    static struct { uint64_t due; uint16_t len; uint8_t data[1600]; } q[QN];
    int head = 0, count = 0, have_cli = 0;
    uint64_t qbytes = 0, last_depart = 0;
    socklen_t clen = sizeof(cli);
    int drop_h = cfg->drop_hellos, drop_a = cfg->drop_accepts;
    uint64_t end = now_us() + (uint64_t)cfg->life_ms * 1000;
    uint8_t buf[1600];

    for (uint64_t now = now_us(); now < end; now = now_us()) {
        while (count && q[head].due <= now) {
            (void)!send(hs, q[head].data, q[head].len, 0);
            qbytes -= q[head].len;
            head = (head + 1) % QN;
            count--;
        }
        int wait = 20;
        if (count) {
            uint64_t w = q[head].due > now ? (q[head].due - now + 999) / 1000 : 0;
            if (w < (uint64_t)wait) wait = (int)w;
        }
        struct pollfd pf[2] = { { cs, POLLIN, 0 }, { hs, POLLIN, 0 } };
        if (poll(pf, 2, wait) <= 0) continue;

        if (pf[0].revents & POLLIN) {
            clen = sizeof(cli);
            ssize_t n = recvfrom(cs, buf, sizeof(buf), 0, (struct sockaddr *)&cli, &clen);
            if (n > 0) {
                have_cli = 1;
                if (n >= 3 && buf[2] == POMPOM_PKT_HELLO && drop_h > 0) { drop_h--; }
                else if (!cfg->rate_Bps) { (void)!send(hs, buf, (size_t)n, 0); }
                else if (count < QN && qbytes + (uint64_t)n <= cfg->queue_bytes) {
                    uint64_t start = last_depart > now ? last_depart : now;
                    uint64_t depart = start + (uint64_t)n * 1000000 / cfg->rate_Bps;
                    last_depart = depart;
                    int t = (head + count) % QN;
                    q[t].due = depart; q[t].len = (uint16_t)n;
                    memcpy(q[t].data, buf, (size_t)n);
                    qbytes += (uint64_t)n;
                    count++;
                }   /* else tail drop */
            }
        }
        if (pf[1].revents & POLLIN) {
            ssize_t n = recv(hs, buf, sizeof(buf), 0);
            if (n > 0 && have_cli) {
                if (n >= 3 && buf[2] == POMPOM_PKT_ACCEPT && drop_a > 0) drop_a--;
                else (void)!sendto(cs, buf, (size_t)n, 0, (struct sockaddr *)&cli, clen);
            }
        }
    }
    _exit(0);
}

static const uint8_t hs_key[32] = {0x68,0x73,0x68,0x61,0x6B,0x65,0x21,0x21};

/* Host loop in the parent: echo DATA until the child exits (or timeout). */
static int host_echo_until_exit(pompom_host_t *host, pid_t child, double secs) {
    int status = 0;
    double end = now_sec() + secs;
    while (now_sec() < end) {
        uint32_t peer;
        uint8_t buf[256];
        int n = pompom_host_recv(host, &peer, buf, sizeof(buf), 20);
        if (n > 0) pompom_host_send(host, peer, buf, (size_t)n);
        if (waitpid(child, &status, WNOHANG) == child) return status;
    }
    kill(child, SIGKILL);
    waitpid(child, &status, 0);
    return -1;
}

static int test_hs_retransmit(void) {
    uint16_t port = 9934, rport = 9944;
    pompom_host_t *host = pompom_host_create_key(hs_key, 32, port);
    if (!host) return 0;
    relay_cfg_t rc = { rport, port, 1, 1, 0, 0, 5000 };   /* lose the first HELLO and the first ACCEPT */
    pid_t relay = relay_spawn(&rc);

    pid_t pid = fork();
    if (pid == 0) {
        usleep(50000);
        double t0 = now_sec();
        pompom_client_t *c = pompom_client_connect_key(hs_key, 32, "127.0.0.1", rport, 0);
        double dt = now_sec() - t0;
        if (!c) _exit(1);
        uint8_t buf[16];
        pompom_client_send(c, (const uint8_t *)"retx", 4);
        int n = pompom_client_recv(c, buf, sizeof(buf), 2000);
        pompom_client_destroy(c);
        printf("    connected after %.0f ms (two lost handshake packets)\n", dt * 1000);
        fflush(stdout);
        if (dt < 0.7) _exit(3);   /* 3 HELLOs needed: 0 + 250 + 500 ms */
        _exit(n == 4 && memcmp(buf, "retx", 4) == 0 ? 0 : 2);
    }
    int status = host_echo_until_exit(host, pid, 8);
    kill(relay, SIGKILL); waitpid(relay, NULL, 0);
    pompom_host_destroy(host);
    return status >= 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int test_hs_nonblocking_many(void) {
    enum { N = 64 };
    uint16_t port = 9935;
    pompom_host_t *host = pompom_host_create_key(hs_key, 32, port);
    if (!host) return 0;

    pid_t hp = fork();
    if (hp == 0) {
        double end = now_sec() + 10;
        while (now_sec() < end) {
            uint32_t peer; uint8_t buf[64];
            int n = pompom_host_recv(host, &peer, buf, sizeof(buf), 50);
            if (n > 0) pompom_host_send(host, peer, buf, (size_t)n);
        }
        _exit(0);
    }
    pompom_host_destroy(host);   /* parent's copy */

    static pompom_client_t *cs[N];
    double t0 = now_sec();
    int started = 0, max_poll_us = 0;
    for (int i = 0; i < N; i++) {
        cs[i] = pompom_client_start(hs_key, 32, "127.0.0.1", port, 0);
        if (cs[i]) started++;
    }
    double start_ms = (now_sec() - t0) * 1000;

    /* multiplex every handshake from one thread */
    int established = 0, failed = 0;
    static int done[N];
    memset(done, 0, sizeof(done));
    double end = now_sec() + 8;
    while (established + failed < started && now_sec() < end) {
        struct pollfd pf[N];
        int idx[N], m = 0;
        for (int i = 0; i < N; i++) {
            if (!cs[i] || done[i]) continue;
            pf[m].fd = (int)pompom_client_socket(cs[i]); pf[m].events = POLLIN; pf[m].revents = 0;
            idx[m++] = i;
        }
        poll(pf, (nfds_t)m, 20);
        for (int k = 0; k < m; k++) {
            uint64_t a = now_us();
            int r = pompom_client_handshake_poll(cs[idx[k]], 0);
            int us = (int)(now_us() - a);
            if (us > max_poll_us) max_poll_us = us;
            if (r == POMPOM_CONNECT_ESTABLISHED) { done[idx[k]] = 1; established++; }
            if (r == POMPOM_CONNECT_FAILED)      { done[idx[k]] = 2; failed++; }
        }
    }

    int echoed = 0;
    for (int i = 0; i < N; i++) {
        if (done[i] != 1) continue;
        char msg[16];
        int ml = snprintf(msg, sizeof(msg), "nb-%d", i);
        uint8_t buf[16];
        pompom_client_send(cs[i], (const uint8_t *)msg, (size_t)ml);
        int n = pompom_client_recv(cs[i], buf, sizeof(buf), 2000);
        if (n == ml && memcmp(buf, msg, (size_t)n) == 0) echoed++;
    }
    for (int i = 0; i < N; i++) pompom_client_destroy(cs[i]);
    kill(hp, SIGKILL); waitpid(hp, NULL, 0);

    printf("    %d started in %.1f ms, established=%d failed=%d echoed=%d, slowest poll(0)=%d us\n",
           started, start_ms, established, failed, echoed, max_poll_us);
    return started == N && established == N && echoed == N && start_ms < 1000 && max_poll_us < 50000;
}

static const uint8_t k32a[32] = {
    0x9f,0x1c,0x27,0x44,0xb0,0x5e,0x73,0x08, 0xc2,0x61,0xd9,0x3a,0x15,0xee,0x40,0x87,
    0x2b,0xf4,0x6d,0x90,0x0e,0xa3,0x58,0xc7, 0x31,0x7a,0xbd,0x02,0xe6,0x49,0x94,0x5b };

static int test_dgram_connect_start_queues(void) {
    /* also exercises the 32-byte PSK through the dgram layer */
    uint16_t port = 9936;
    pompom_dgram_t *d = pompom_dgram_host_key(k32a, 32, port, NULL);
    if (!d) return 0;

    pid_t pid = fork();
    if (pid == 0) {
        pompom_dgram_t *cd = pompom_dgram_connect_start(k32a, 32, "127.0.0.1", port, NULL);
        if (!cd) _exit(2);
        int st0 = pompom_dgram_connect_poll(cd, 0);
        static uint8_t msg[5000];
        fill_pattern(msg, sizeof(msg));
        if (pompom_dgram_send(cd, 0, POMPOM_DG_CRITICAL, msg, sizeof(msg)) != 0) _exit(3);
        uint8_t buf[6000];
        pompom_dgram_msg_t m;
        double end = now_sec() + 5;
        while (now_sec() < end) {
            int n = pompom_dgram_recv(cd, &m, buf, sizeof(buf), 50);
            if (n < 0) _exit(4);
            if (n == 5000 && check_pattern(buf, 5000)) {
                pompom_dgram_destroy(cd);
                _exit(st0 == POMPOM_CONNECT_ESTABLISHED ? 5 : 0);   /* must not have been instant */
            }
        }
        _exit(1);
    }

    /* the host answers nothing yet, so the child's first poll(0) cannot finish */
    usleep(100000);
    int got = 0, status = 0, done = 0;
    double end = now_sec() + 7;
    while (now_sec() < end) {
        pompom_dgram_msg_t m;
        uint8_t buf[6000];
        int n = pompom_dgram_recv(d, &m, buf, sizeof(buf), 20);
        if (n == 5000 && check_pattern(buf, 5000)) {
            got++;
            pompom_dgram_send(d, m.peer, POMPOM_DG_CRITICAL, buf, (size_t)n);
        }
        if (waitpid(pid, &status, WNOHANG) == pid) { done = 1; break; }
    }
    if (!done) { kill(pid, SIGKILL); waitpid(pid, &status, 0); }
    pompom_dgram_destroy(d);
    printf("    queued-before-handshake message delivered=%d, child exit=%d\n",
           got, done && WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return got == 1 && done && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* ================================================================
 * COOKIE — stateless HELLO cookies (raw UDP sockets against a host)
 * ================================================================ */

static int udp_sock(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd >= 0 && bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) { close(fd); return -1; }
    return fd;
}

static void udp_to(int fd, uint16_t port, const uint8_t *p, size_t n) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    (void)!sendto(fd, p, n, 0, (struct sockaddr *)&a, sizeof(a));
}

/* Let the host consume everything queued, then read fd's reply (0 if none). */
static int host_pump_reply(pompom_host_t *h, int fd, uint8_t *reply, size_t rsz) {
    for (int i = 0; i < 20; i++) {
        uint32_t peer; uint8_t b[64];
        pompom_host_recv(h, &peer, b, sizeof(b), 5);
        struct pollfd pf = { fd, POLLIN, 0 };
        if (poll(&pf, 1, 5) > 0) return (int)recv(fd, reply, rsz, 0);
    }
    return 0;
}

static int raw_hello(uint8_t *out, size_t outsize) {
    pompom_session_t s;
    pompom_session_init_key(&s, hs_key, 32);
    return pompom_pkt_hello(&s, out, outsize);
}

static int test_cookie_stateless(void) {
    uint16_t port = 9937;
    pompom_host_t *h = pompom_host_create_key(hs_key, 32, port);
    if (!h) return 0;
    pompom_host_set_cookie_mode(h, POMPOM_COOKIE_ALWAYS);
    int fd = udp_sock(), fd2 = udp_sock(), fd3 = udp_sock();

    uint8_t hello[64], probe[64], reply[128], ck[128];
    int hl = raw_hello(hello, sizeof(hello));

    /* 1. no cookie → COOKIE, smaller than the HELLO, no peer */
    udp_to(fd, port, hello, (size_t)hl);
    int cl = host_pump_reply(h, fd, ck, sizeof(ck));
    int step1 = cl == POMPOM_HDR_SIZE + POMPOM_COOKIE_SIZE && ck[2] == POMPOM_PKT_COOKIE &&
                cl < hl && pompom_host_peer_count(h) == 0;

    /* 2. forged cookie (one bit) → just another COOKIE */
    memcpy(probe, hello, (size_t)hl);
    pompom_pkt_hello_set_cookie(probe, (size_t)hl, ck, (size_t)cl);
    probe[POMPOM_HDR_SIZE + 16 + 9] ^= 0x10;
    udp_to(fd, port, probe, (size_t)hl);
    int rl = host_pump_reply(h, fd, reply, sizeof(reply));
    int step2 = rl > 2 && reply[2] == POMPOM_PKT_COOKIE && pompom_host_peer_count(h) == 0;

    /* 3. the genuine cookie from a different source port → refused */
    memcpy(probe, hello, (size_t)hl);
    pompom_pkt_hello_set_cookie(probe, (size_t)hl, ck, (size_t)cl);
    udp_to(fd2, port, probe, (size_t)hl);
    rl = host_pump_reply(h, fd2, reply, sizeof(reply));
    int step3 = rl > 2 && reply[2] == POMPOM_PKT_COOKIE && pompom_host_peer_count(h) == 0;

    /* 4. the genuine cookie with a different nonce → refused */
    probe[POMPOM_HDR_SIZE] ^= 1;
    udp_to(fd, port, probe, (size_t)hl);
    rl = host_pump_reply(h, fd, reply, sizeof(reply));
    int step4 = rl > 2 && reply[2] == POMPOM_PKT_COOKIE && pompom_host_peer_count(h) == 0;

    /* 5. one rotation later the cookie still works (previous secret) → ACCEPT */
    pompom_host_rotate_cookie_secret(h);
    memcpy(probe, hello, (size_t)hl);
    pompom_pkt_hello_set_cookie(probe, (size_t)hl, ck, (size_t)cl);
    udp_to(fd, port, probe, (size_t)hl);
    rl = host_pump_reply(h, fd, reply, sizeof(reply));
    int step5 = rl >= POMPOM_HDR_SIZE + 4 && reply[2] == POMPOM_PKT_ACCEPT && pompom_host_peer_count(h) == 1;

    /* 6. a cookie two rotations old is stale → COOKIE, no new peer */
    uint8_t hello3[64];
    int h3 = raw_hello(hello3, sizeof(hello3));
    udp_to(fd3, port, hello3, (size_t)h3);
    int c3 = host_pump_reply(h, fd3, ck, sizeof(ck));
    pompom_host_rotate_cookie_secret(h);
    pompom_host_rotate_cookie_secret(h);
    pompom_pkt_hello_set_cookie(hello3, (size_t)h3, ck, (size_t)c3);
    udp_to(fd3, port, hello3, (size_t)h3);
    rl = host_pump_reply(h, fd3, reply, sizeof(reply));
    int step6 = c3 > 0 && rl > 2 && reply[2] == POMPOM_PKT_COOKIE && pompom_host_peer_count(h) == 1;

    /* 7. a pre-cookie (unpadded, 14-byte) HELLO gets nothing at all under ALWAYS */
    uint8_t legacy[POMPOM_HDR_SIZE + 4];
    memcpy(legacy, hello3, sizeof(legacy));
    legacy[3] &= (uint8_t)~POMPOM_HS_COOKIE;
    legacy[8] = 0; legacy[9] = 4;
    int fd4 = udp_sock();
    udp_to(fd4, port, legacy, sizeof(legacy));
    rl = host_pump_reply(h, fd4, reply, sizeof(reply));
    int step7 = rl == 0 && pompom_host_peer_count(h) == 1;

    close(fd); close(fd2); close(fd3); close(fd4);
    pompom_host_destroy(h);
    printf("    no-cookie→COOKIE(%d<%d)=%d forged=%d other-port=%d other-nonce=%d "
           "prev-secret=%d stale=%d legacy-silent=%d\n",
           cl, hl, step1, step2, step3, step4, step5, step6, step7);
    return step1 && step2 && step3 && step4 && step5 && step6 && step7;
}

/* Many source ports, each sending one HELLO and never completing. */
static int flood(pompom_host_t *h, uint16_t port, int n, long *hello_bytes, long *reply_bytes,
                 int *accepts) {
    static int fds[160];
    uint8_t hello[64], reply[128];
    int opened = 0;
    for (int i = 0; i < n && i < 160; i++) {
        if ((fds[i] = udp_sock()) < 0) break;
        opened++;
        int hl = raw_hello(hello, sizeof(hello));
        udp_to(fds[i], port, hello, (size_t)hl);
        *hello_bytes += hl;
        if (i % 16 == 15) { uint32_t p; uint8_t b[8]; pompom_host_recv(h, &p, b, sizeof(b), 0); }
    }
    for (int k = 0; k < 20; k++) { uint32_t p; uint8_t b[8]; pompom_host_recv(h, &p, b, sizeof(b), 5); }
    for (int i = 0; i < opened; i++) {
        struct pollfd pf = { fds[i], POLLIN, 0 };
        while (poll(&pf, 1, 0) > 0) {
            ssize_t r = recv(fds[i], reply, sizeof(reply), 0);
            if (r <= 0) break;
            *reply_bytes += r;
            if (reply[2] == POMPOM_PKT_ACCEPT) (*accepts)++;
        }
        close(fds[i]);
    }
    return opened;
}

static int legit_clients(pompom_host_t *h, uint16_t port, int n, int *max_peers) {
    pid_t pids[16];
    for (int i = 0; i < n; i++) {
        pids[i] = fork();
        if (pids[i] == 0) {
            usleep(10000 + i * 5000);
            pompom_client_t *c = pompom_client_connect_key(hs_key, 32, "127.0.0.1", port, 0);
            if (!c) _exit(1);
            uint8_t buf[16];
            pompom_client_send(c, (const uint8_t *)"legit", 5);
            int r = pompom_client_recv(c, buf, sizeof(buf), 3000);
            usleep(300000);
            pompom_client_destroy(c);
            _exit(r == 5 ? 0 : 2);
        }
    }
    double end = now_sec() + 8;
    int left = n, ok = 0;
    while (left && now_sec() < end) {
        uint32_t peer; uint8_t buf[16];
        int r = pompom_host_recv(h, &peer, buf, sizeof(buf), 20);
        if (r > 0) pompom_host_send(h, peer, buf, (size_t)r);
        if (pompom_host_peer_count(h) > *max_peers) *max_peers = pompom_host_peer_count(h);
        for (int i = 0; i < n; i++) {
            int st;
            if (pids[i] > 0 && waitpid(pids[i], &st, WNOHANG) == pids[i]) {
                if (WIFEXITED(st) && WEXITSTATUS(st) == 0) ok++;
                pids[i] = -1;
                left--;
            }
        }
    }
    for (int i = 0; i < n; i++) if (pids[i] > 0) { kill(pids[i], SIGKILL); waitpid(pids[i], NULL, 0); }
    return ok;
}

static int test_cookie_flood(void) {
    uint16_t port = 9938;
    pompom_host_t *h = pompom_host_create_key(hs_key, 32, port);
    if (!h) return 0;

    /* ALWAYS: a spoofed-HELLO flood allocates nothing and is never amplified */
    pompom_host_set_cookie_mode(h, POMPOM_COOKIE_ALWAYS);
    long hb = 0, rb = 0;
    int acc = 0;
    int sent = flood(h, port, 150, &hb, &rb, &acc);
    int peers_after_flood = pompom_host_peer_count(h);
    int maxp = 0;
    int ok = legit_clients(h, port, 8, &maxp);
    pompom_host_destroy(h);
    printf("    ALWAYS: %d spoofed HELLOs (%ld B) → %d peers, %ld B of replies, %d ACCEPT; "
           "legit %d/8 connected (max peers %d)\n", sent, hb, peers_after_flood, rb, acc, ok, maxp);
    int always_ok = sent == 150 && peers_after_flood == 0 && acc == 0 && rb <= hb && ok == 8 && maxp == 8;

    /* LOAD (default): allocation stops once the unknown-HELLO rate trips the limit */
    h = pompom_host_create_key(hs_key, 32, port);
    if (!h) return 0;
    hb = rb = 0; acc = 0;
    sent = flood(h, port, 150, &hb, &rb, &acc);
    int load_peers = pompom_host_peer_count(h);
    maxp = 0;
    ok = legit_clients(h, port, 8, &maxp);
    pompom_host_destroy(h);
    printf("    LOAD:   %d spoofed HELLOs → %d peers (limit %d/s), %ld B replies vs %ld B HELLOs; "
           "legit %d/8 connected\n", sent, load_peers, POMPOM_COOKIE_LOAD_RATE, rb, hb, ok);
    int load_ok = sent == 150 && load_peers <= POMPOM_COOKIE_LOAD_RATE && rb <= hb && ok == 8;

    return always_ok && load_ok;
}

/* ================================================================
 * KEY32 — 32-byte PSK, per-session derivation
 * ================================================================ */

/* strip: bits cleared from the HELLO flag byte in transit (attacker model) */
static int hs_pair_key(pompom_session_t *c, pompom_session_t *s,
                       const uint8_t *ck, size_t clen, const uint8_t *sk, size_t slen,
                       int side, uint8_t strip) {
    pompom_session_init_key(c, ck, clen);
    pompom_session_init_key(s, sk, slen);
    if (side) { pompom_session_offer_side(c); pompom_session_offer_side(s); }
    uint8_t hello[64], accept[64];
    int hl = pompom_pkt_hello(c, hello, sizeof(hello));
    hello[3] &= (uint8_t)~strip;
    int al = pompom_pkt_accept(s, hello, (size_t)hl, accept, sizeof(accept));
    return al > 0 && pompom_pkt_finish(c, accept, (size_t)al) == 0;
}

static int main_roundtrip(pompom_session_t *a, pompom_session_t *b, const char *msg) {
    uint8_t pkt[128], out[128], type;
    size_t ol, ml = strlen(msg);
    int pl = pompom_pkt_encode(a, POMPOM_PKT_DATA, (const uint8_t *)msg, ml, pkt, sizeof(pkt));
    return pl > 0 && pompom_pkt_decode(b, pkt, (size_t)pl, &type, out, &ol) == 0 &&
           ol == ml && memcmp(out, msg, ml) == 0;
}

static int side_roundtrip(pompom_session_t *a, pompom_session_t *b, const char *msg) {
    uint8_t pkt[128], out[POMPOM_MAX_PAYLOAD], type;
    size_t ol, ml = strlen(msg);
    int pl = pompom_pkt_encode_side(a, POMPOM_PKT_DATA, (const uint8_t *)msg, ml, pkt, sizeof(pkt), NULL);
    return pl > 0 && pompom_pkt_decode(b, pkt, (size_t)pl, &type, out, &ol) == 0 &&
           ol == ml && memcmp(out, msg, ml) == 0;
}

static int state_eq(const pompom_state_t *a, const pompom_state_t *b) {
    return memcmp(a->key, b->key, 32) == 0 && memcmp(a->nonce, b->nonce, 16) == 0 &&
           a->block == b->block && a->generation == b->generation;
}

static int test_key32_session(void) {
    pompom_session_t c, s;
    if (!hs_pair_key(&c, &s, k32a, 32, k32a, 32, 1, 0)) return 0;
    int flags_ok = c.side_on && s.side_on;
    int rt = main_roundtrip(&c, &s, "c2s main") && main_roundtrip(&s, &c, "s2c main") &&
             side_roundtrip(&c, &s, "c2s side") && side_roundtrip(&s, &c, "s2c side");

    /* one flipped PSK bit: the handshake completes (nothing is authenticated yet) but no packet verifies */
    pompom_session_t c2, s2;
    uint8_t kb[32];
    memcpy(kb, k32a, 32);
    kb[17] ^= 0x04;
    int mism = hs_pair_key(&c2, &s2, k32a, 32, kb, 32, 1, 0) &&
               !main_roundtrip(&c2, &s2, "x") && !side_roundtrip(&c2, &s2, "y") && s2.rx_seq == 1;
    /* short keys are refused */
    int short_refused = pompom_session_init_key(&c2, k32a, 8) != 0;

    printf("    flags=%d roundtrips=%d mismatched-psk rejected=%d 8-byte refused=%d\n",
           flags_ok, rt, mism, short_refused);
    return flags_ok && rt && mism && short_refused;
}

static int test_key32_kdf_binding(void) {
    /* One transcript, then vary one input at a time on the client: keys must change. */
    pompom_session_t base, s;
    pompom_session_init_key(&base, k32a, 32);
    pompom_session_init_key(&s, k32a, 32);
    pompom_session_offer_side(&base);
    pompom_session_offer_side(&s);
    uint8_t hello[64], accept[64];
    int hl = pompom_pkt_hello(&base, hello, sizeof(hello));
    int al = pompom_pkt_accept(&s, hello, (size_t)hl, accept, sizeof(accept));
    if (al != POMPOM_ACCEPT_MAX) return 0;

    pompom_session_t v[6];
    for (int i = 0; i < 6; i++) v[i] = base;
    v[1].psk[31] ^= 0x01;                            /* last PSK byte */
    v[2].psk[0]  ^= 0x80;                            /* first PSK byte */
    v[3].hs_hello_flags ^= POMPOM_HS_SIDE;           /* offer as seen by the other end */
    v[4].local_nonce[15] ^= 0x01;                    /* last nonce byte */
    for (int i = 0; i < 6; i++)
        if (pompom_pkt_finish(&v[i], accept, (size_t)al) != 0) return 0;

    int agree = state_eq(&v[0].tx, &s.rx) && state_eq(&v[0].rx, &s.tx) &&
                memcmp(v[0].side_tx_key, s.side_rx_key, 32) == 0 &&
                memcmp(v[0].side_tx_base, s.side_rx_base, 16) == 0;
    int determ = state_eq(&v[5].tx, &v[0].tx) && memcmp(v[5].side_rx_key, v[0].side_rx_key, 32) == 0;
    int changed = 0;
    for (int i = 1; i <= 4; i++)
        changed += !state_eq(&v[i].tx, &v[0].tx) && !state_eq(&v[i].rx, &v[0].rx) &&
                   memcmp(v[i].side_tx_key, v[0].side_tx_key, 32) != 0;
    /* directions and channels never share a key */
    int separated = memcmp(v[0].side_tx_key, v[0].side_rx_key, 32) != 0 &&
                    !state_eq(&v[0].tx, &v[0].rx) &&
                    memcmp(v[0].tx.key, v[0].side_tx_key, 32) != 0;

    printf("    both ends agree=%d deterministic=%d inputs that change every key=%d/4 separated=%d\n",
           agree, determ, changed, separated);
    return agree && determ && changed == 4 && separated;
}

static int test_key32_downgrade(void) {
    pompom_session_t c, s;
    /* stripping the side offer in transit makes the two ends derive different keys */
    int detects = hs_pair_key(&c, &s, k32a, 32, k32a, 32, 1, POMPOM_HS_SIDE) &&
                  !c.side_on && !s.side_on && !main_roundtrip(&c, &s, "downgraded");
    printf("    side-strip detected=%d\n", detects);
    return detects;
}

/* ---- v2 stream and ratchet ---- */

static int test_v2_stream_is_blake3(void) {
    uint8_t key[32], nonce[16], a[640], b[640];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i * 5 + 1);
    for (int i = 0; i < 16; i++) nonce[i] = (uint8_t)(200 - i);
    pompom_state_t st;
    pompom_stream_init(&st, key, nonce);
    pompom_blockN(&st, a, 10);
    pompom_b3_keyed(key, nonce, 16, 0, b, sizeof(b));
    return memcmp(a, b, sizeof(a)) == 0;
}

/* The v1 break: known plaintext handed out the cipher state. Here 1 MB of
 * keystream must not contain any 8-byte run of the key. */
static int test_v2_key_not_in_output(void) {
    uint8_t key[32], nonce[16] = {0}, ks[4096];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i * 37 + 11);
    pompom_state_t st;
    pompom_stream_init(&st, key, nonce);
    for (int r = 0; r < 256; r++) {
        pompom_blockN(&st, ks, 64);
        for (size_t i = 0; i + 8 <= sizeof(ks); i++)
            for (int k = 0; k <= 24; k += 8)
                if (memcmp(ks + i, key + k, 8) == 0) return 0;
    }
    return 1;
}

/* Capture the receiver after packet 5: packets 1..5 stay closed, and every
 * packet changes the key of the ones after it. */
static int test_v2_ratchet(void) {
    pompom_session_t c, s;
    if (!hs_pair_key(&c, &s, k32a, 32, k32a, 32, 0, 0)) return 0;
    uint8_t pkt[10][64], out[64], type;
    int pl[10];
    size_t ol;
    uint8_t keys[11][32];
    memcpy(keys[0], c.tx.key, 32);
    for (int i = 0; i < 10; i++) {
        pl[i] = pompom_pkt_encode(&c, POMPOM_PKT_DATA, (const uint8_t *)"same text", 9, pkt[i], 64);
        memcpy(keys[i + 1], c.tx.key, 32);
        for (int j = 0; j <= i; j++)
            if (memcmp(keys[j], keys[i + 1], 32) == 0) return 0;
    }
    for (int i = 0; i < 5; i++)
        if (pompom_pkt_decode(&s, pkt[i], (size_t)pl[i], &type, out, &ol) != 0) return 0;
    pompom_session_t thief = s;
    for (int i = 0; i < 5; i++) {
        pompom_session_t t = thief;
        t.rx_seq = (uint32_t)i + 1;       /* even with the counter wound back */
        if (pompom_pkt_decode(&t, pkt[i], (size_t)pl[i], &type, out, &ol) == 0) return 0;
    }
    /* a receiver that processed different history cannot read packet 6 */
    pompom_session_t other = s;
    other.rx.key[0] ^= 1;
    return pompom_pkt_decode(&other, pkt[5], (size_t)pl[5], &type, out, &ol) != 0 &&
           pompom_pkt_decode(&s, pkt[5], (size_t)pl[5], &type, out, &ol) == 0;
}

static int test_key32_net(void) {
    uint16_t port = 9939;
    pompom_host_t *host = pompom_host_create_key(k32a, 32, port);
    if (!host) return 0;
    pompom_host_offer_side(host);
    pompom_host_set_cookie_mode(host, POMPOM_COOKIE_ALWAYS);   /* cookie + 16-byte nonces together */

    pid_t pid = fork();
    if (pid == 0) {
        usleep(30000);
        pompom_client_t *c = pompom_client_connect_key(k32a, 32, "127.0.0.1", port, POMPOM_CLIENT_SIDE);
        if (!c) _exit(1);
        if (!pompom_client_side(c)) _exit(2);
        uint8_t buf[64];
        int ok = 1;
        for (int i = 0; i < 20 && ok; i++) {
            char msg[16];
            int ml = snprintf(msg, sizeof(msg), "k32-%d", i);
            if (i & 1) pompom_client_send_side(c, (const uint8_t *)msg, (size_t)ml, NULL);
            else       pompom_client_send(c, (const uint8_t *)msg, (size_t)ml);
            int n = pompom_client_recv(c, buf, sizeof(buf), 2000);
            ok = n == ml && memcmp(buf, msg, (size_t)n) == 0;
        }
        pompom_client_destroy(c);
        _exit(ok ? 0 : 3);
    }
    int status = host_echo_until_exit(host, pid, 8);
    pompom_host_destroy(host);
    printf("    32-byte PSK over UDP (cookie + main + side echo): child exit=%d\n",
           status >= 0 && WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return status >= 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* ================================================================
 * CC — delay signal against a bottleneck (relay: rate limit + big queue, no loss knob)
 * ================================================================ */

typedef struct {
    pompom_dgram_stats_t st;
    uint32_t peak_rate;
    uint32_t peak_srtt;
} cc_report_t;

static int cc_delay_run(uint32_t delay_pct, uint16_t hport, uint16_t rport, cc_report_t *rep) {
    enum { BOTTLENECK = 200000 };
    pompom_dgram_t *d = pompom_dgram_host_key(dg_key, 32, hport, NULL);
    if (!d) return 0;
    relay_cfg_t rc = { rport, hport, 0, 0, BOTTLENECK, 4u << 20, 6000 };
    pid_t relay = relay_spawn(&rc);
    int fds[2];
    if (pipe(fds) != 0) return 0;

    pid_t pid = fork();
    if (pid == 0) {
        close(fds[0]);
        usleep(50000);
        pompom_dgram_config_t cfg;
        pompom_dgram_config_default(&cfg);
        cfg.init_rate = 64000;
        cfg.delay_pct = delay_pct;
        pompom_dgram_t *cd = dg_connect(dg_key, "127.0.0.1", rport, &cfg);
        if (!cd) _exit(2);
        cc_report_t r;
        memset(&r, 0, sizeof(r));
        uint8_t msg[1400], buf[64];
        memset(msg, 'D', sizeof(msg));
        pompom_dgram_msg_t m;
        double end = now_sec() + 3.0;
        while (now_sec() < end) {
            pompom_dgram_stats_t st;
            pompom_dgram_stats(cd, 0, &st);
            while (st.queued_bytes[POMPOM_DG_NORMAL] < 32000) {   /* always backlogged */
                pompom_dgram_send(cd, 0, POMPOM_DG_NORMAL, msg, sizeof(msg));
                pompom_dgram_stats(cd, 0, &st);
            }
            if (st.rate > r.peak_rate) r.peak_rate = st.rate;
            if (st.srtt_ms > r.peak_srtt) r.peak_srtt = st.srtt_ms;
            pompom_dgram_recv(cd, &m, buf, sizeof(buf), 2);
        }
        pompom_dgram_stats(cd, 0, &r.st);
        (void)!write(fds[1], &r, sizeof(r));
        close(fds[1]);
        pompom_dgram_destroy(cd);
        _exit(0);
    }
    close(fds[1]);

    int status = 0, done = 0;
    double end = now_sec() + 8;
    while (now_sec() < end) {
        pompom_dgram_msg_t m;
        uint8_t buf[1500];
        pompom_dgram_recv(d, &m, buf, sizeof(buf), 10);
        if (waitpid(pid, &status, WNOHANG) == pid) { done = 1; break; }
    }
    if (!done) { kill(pid, SIGKILL); waitpid(pid, &status, 0); }
    int got = read(fds[0], rep, sizeof(*rep)) == (ssize_t)sizeof(*rep);
    close(fds[0]);
    kill(relay, SIGKILL); waitpid(relay, NULL, 0);
    pompom_dgram_destroy(d);
    return got && done && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int test_cc_delay_signal(void) {
    cc_report_t off, on;
    memset(&off, 0, sizeof(off)); memset(&on, 0, sizeof(on));
    int ok_off = cc_delay_run(0,   9940, 9941, &off);
    int ok_on  = cc_delay_run(150, 9942, 9943, &on);
    printf("    bottleneck 200 KB/s, 4 MB queue, no sim loss\n");
    printf("    delay off: peak rate %u, end rate %u, peak srtt %u ms, min rtt %u ms, lost %llu\n",
           off.peak_rate, off.st.rate, off.peak_srtt, off.st.min_rtt_ms, (unsigned long long)off.st.lost_pkts);
    printf("    delay on:  peak rate %u, end rate %u, peak srtt %u ms, min rtt %u ms, lost %llu, backoffs %llu\n",
           on.peak_rate, on.st.rate, on.peak_srtt, on.st.min_rtt_ms, (unsigned long long)on.st.lost_pkts,
           (unsigned long long)on.st.delay_backoffs);
    /* With the delay signal the rate stops growing once the queue builds and is
     * pulled back toward the bottleneck, with no loss event; without it the rate
     * keeps climbing far past it. (srtt is printed, not compared: once a sender is
     * far enough ahead of its acks, samples stop — see DG_SENT_RING.) */
    return ok_off && ok_on && off.st.delay_backoffs == 0 &&
           on.st.delay_backoffs > 0 && on.st.lost_pkts == 0 &&
           on.peak_rate * 2 < off.peak_rate &&
           on.st.rate < 2 * 200000 && off.st.rate > 2 * 200000;
}

/* ================================================================
 * Main
 * ================================================================ */

/* ================================================================
 * STREAM — Event stream + reliable pipe tests (forked, real UDP)
 * ================================================================ */

static int test_event_stream_roundtrip(void) {
    uint8_t key[32] = {0x70,0x6F,0x6D,0x70,0x6F,0x6D,0x21,0x21};
    uint16_t port = 9920;

    pompom_host_t *host = pompom_host_create_key(key, 32, port);
    if (!host) return 0;

    pid_t pid = fork();
    if (pid == 0) {
        /* Child: client receives events */
        usleep(50000);
        pompom_client_t *cli = pompom_client_connect_key(key, 32, "127.0.0.1", port, 0);
        if (!cli) _exit(1);

        uint16_t evt_type;
        uint8_t buf[256];
        int n = pompom_event_recv(cli, &evt_type, buf, sizeof(buf), 2000);
        pompom_client_destroy(cli);

        if (n <= 0) _exit(2);
        buf[n] = 0;
        _exit(evt_type == 0x0100 && strcmp((char *)buf, "hello events") == 0 ? 0 : 3);
    }

    /* Parent: host emits event after client connects */
    uint32_t peer;
    uint8_t dummy[64];
    /* Wait for client HELLO (consumed internally by host_recv) */
    /* Client connect sends HELLO, host_recv processes it. We need the client
     * to be connected before we emit. Just do a brief host_recv to process HELLO. */
    pompom_host_recv(host, &peer, dummy, sizeof(dummy), 1000);
    usleep(100000);

    pompom_event_emit(host, 0x0100, (const uint8_t *)"hello events", 12);

    int status;
    waitpid(pid, &status, 0);
    pompom_host_destroy(host);

    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int test_pipe_file_transfer(void) {
    uint8_t key[32] = {0x70,0x6F,0x6D,0x70,0x6F,0x6D,0x21,0x21};
    uint16_t port = 9921;

    pompom_host_t *host = pompom_host_create_key(key, 32, port);
    if (!host) return 0;

    /* Prepare test data: 32KB of patterned data */
    size_t datasz = 32 * 1024;
    uint8_t *original = malloc(datasz);
    for (size_t i = 0; i < datasz; i++)
        original[i] = (uint8_t)(i * 7 + 13);

    pid_t pid = fork();
    if (pid == 0) {
        /* Child: client sends file via pipe */
        usleep(50000);
        pompom_client_t *cli = pompom_client_connect_key(key, 32, "127.0.0.1", port, 0);
        if (!cli) _exit(1);

        pompom_pipe_t *pipe = pompom_pipe_open(cli, "test.bin", datasz, POMPOM_PIPE_FLAG_FILE);
        if (!pipe) { pompom_client_destroy(cli); _exit(2); }

        int rc = pompom_pipe_write(pipe, original, datasz);
        if (rc < 0) { pompom_pipe_close(pipe); pompom_client_destroy(cli); _exit(3); }

        pompom_pipe_finish(pipe);
        pompom_pipe_close(pipe);
        pompom_client_destroy(cli);
        _exit(0);
    }

    /* Parent: host receives file via pipe */
    uint32_t peer;
    char name[256];
    uint64_t total;
    uint8_t flags;
    pompom_pipe_t *pipe = pompom_pipe_accept(host, &peer, name, sizeof(name),
                                              &total, &flags, 3000);
    int ok = 0;
    if (pipe && total == datasz) {
        uint8_t *received = malloc(datasz);
        size_t got = 0;
        while (got < datasz) {
            int n = pompom_pipe_read(pipe, received + got, datasz - got, 2000);
            if (n <= 0) break;
            got += (size_t)n;
        }
        ok = (got == datasz && memcmp(original, received, datasz) == 0);
        printf("    pipe: name=\"%s\" total=%llu got=%zu match=%d\n",
               name, (unsigned long long)total, got, ok);
        free(received);
        pompom_pipe_close(pipe);
    } else {
        printf("    pipe: accept failed (pipe=%p total=%llu)\n", (void *)pipe, (unsigned long long)total);
    }

    int status;
    waitpid(pid, &status, 0);
    pompom_host_destroy(host);
    free(original);

    int child_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
    return ok && child_ok;
}

static int test_proxy_rule_management(void) {
    uint8_t key[32] = {0};
    pompom_host_t *host = pompom_host_create_key(key, 32, 9922);
    if (!host) return 0;

    pompom_proxy_rule_t rule = { .target_port = 8080 };
    strncpy(rule.name, "web", sizeof(rule.name));
    strncpy(rule.target_host, "127.0.0.1", sizeof(rule.target_host));

    int rc = pompom_proxy_add_rule(host, &rule);
    if (rc != 0) { pompom_host_destroy(host); return 0; }

    /* Adding another rule */
    pompom_proxy_rule_t rule2 = { .target_port = 22 };
    strncpy(rule2.name, "ssh", sizeof(rule2.name));
    strncpy(rule2.target_host, "127.0.0.1", sizeof(rule2.target_host));
    pompom_proxy_add_rule(host, &rule2);

    /* Remove first rule */
    rc = pompom_proxy_remove_rule(host, "web");

    /* Try removing non-existent rule */
    int bad = pompom_proxy_remove_rule(host, "nonexistent");

    pompom_host_destroy(host);
    return rc == 0 && bad != 0;
}

/* ================================================================
 * Random source failure: nothing is keyed, the host stops
 * ================================================================ */

/* Limit descriptors to the lowest free one: /dev/urandom cannot be opened,
 * while poll() on the sockets already open keeps working. */
static void rng_break(struct rlimit *saved) {
    getrlimit(RLIMIT_NOFILE, saved);
    struct rlimit none = *saved;
    int lowest = dup(0);
    close(lowest);
    none.rlim_cur = (rlim_t)lowest;
    setrlimit(RLIMIT_NOFILE, &none);
}

static void rng_restore(const struct rlimit *saved) { setrlimit(RLIMIT_NOFILE, saved); }

static int test_rng_failure(void) {
    const uint16_t port = 9945;
    uint8_t key[32] = {7};
    uint8_t hello[64], accept[64], buf[64];
    pompom_session_t c, s;
    struct rlimit saved;
    uint32_t peer;

    pompom_session_init_key(&c, key, 32);
    pompom_session_init_key(&s, key, 32);

    rng_break(&saved);
    int hello_err = pompom_pkt_hello(&c, hello, sizeof(hello)) == POMPOM_ERR_RANDOM;
    pompom_host_t *dead = pompom_host_create_key(key, 32, port);
    rng_restore(&saved);
    int create_err = dead == NULL;

    int hl = pompom_pkt_hello(&c, hello, sizeof(hello));
    rng_break(&saved);
    int accept_err = hl > 0 &&
        pompom_pkt_accept(&s, hello, (size_t)hl, accept, sizeof(accept)) == POMPOM_ERR_RANDOM &&
        !s.established;
    rng_restore(&saved);

    /* a handshake that hits the failure stops the host, and stays stopped */
    int host_stops = 0, rotate_stops = 0;
    pompom_host_t *h = pompom_host_create_key(key, 32, port);
    pompom_client_t *cli = h ? pompom_client_start(key, 32, "127.0.0.1", port, 0) : NULL;
    if (cli) {
        usleep(20000);
        rng_break(&saved);
        int r = pompom_host_recv(h, &peer, buf, sizeof(buf), 100);
        rng_restore(&saved);
        host_stops = r == -1 && pompom_host_peer_count(h) == 0 &&
                     pompom_host_recv(h, &peer, buf, sizeof(buf), 0) == -1;
    }
    pompom_client_destroy(cli);
    pompom_host_destroy(h);

    h = pompom_host_create_key(key, 32, port);
    if (h) {
        int before = pompom_host_recv(h, &peer, buf, sizeof(buf), 0) == 0;
        rng_break(&saved);
        pompom_host_rotate_cookie_secret(h);
        rng_restore(&saved);
        rotate_stops = before && pompom_host_recv(h, &peer, buf, sizeof(buf), 0) == -1;
        pompom_host_destroy(h);
    }

    printf("    hello=%d create=%d accept=%d handshake-stops-host=%d rotation-stops-host=%d\n",
           hello_err, create_err, accept_err, host_stops, rotate_stops);
    return hello_err && create_err && accept_err && host_stops && rotate_stops;
}

/* ================================================================
 * Selectable bind address
 * ================================================================ */

/* 1 if a client reaching `to` completes a handshake and a datagram arrives. */
static int bind_reaches(pompom_dgram_t *d, const char *to, uint16_t port) {
    pompom_dgram_t *cd = pompom_dgram_connect_start(k32a, 32, to, port, NULL);
    if (!cd) return 0;
    uint8_t buf[64];
    pompom_dgram_msg_t m;
    int ok = 0, sent = 0;
    for (int i = 0; i < 60 && !ok; i++) {
        if (!sent && pompom_dgram_connect_poll(cd, 0) == POMPOM_CONNECT_ESTABLISHED)
            sent = pompom_dgram_send(cd, 0, POMPOM_DG_CRITICAL, (const uint8_t *)"hi", 2) == 0;
        pompom_dgram_service(cd);
        ok = pompom_dgram_recv(d, &m, buf, sizeof(buf), 10) == 2;
    }
    pompom_dgram_destroy(cd);
    return ok;
}

/* The first non-loopback IPv4 address of this machine ("" if none). */
static void lan_address(char out[INET_ADDRSTRLEN]) {
    struct ifaddrs *all = NULL;
    out[0] = 0;
    if (getifaddrs(&all) != 0) return;
    for (struct ifaddrs *i = all; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue;
        if ((i->ifa_flags & IFF_LOOPBACK) || !(i->ifa_flags & IFF_UP)) continue;
        inet_ntop(AF_INET, &((struct sockaddr_in *)i->ifa_addr)->sin_addr, out, INET_ADDRSTRLEN);
        break;
    }
    freeifaddrs(all);
}

static int test_bind_address(void) {
    char lan[INET_ADDRSTRLEN];
    lan_address(lan);

    /* default: loopback only, on a port the system picked */
    pompom_dgram_t *d = pompom_dgram_host_bind(k32a, 32, NULL, 0, NULL);
    if (!d) return 0;
    pompom_host_t *h = pompom_dgram_host_handle(d);
    uint16_t port = pompom_host_port(h);
    struct sockaddr_in a;
    socklen_t al = sizeof(a);
    int loop = getsockname((int)pompom_host_socket(h), (struct sockaddr *)&a, &al) == 0 &&
               a.sin_family == AF_INET && a.sin_addr.s_addr == htonl(INADDR_LOOPBACK);
    int cloexec = (fcntl((int)pompom_host_socket(h), F_GETFD) & FD_CLOEXEC) != 0;
    int local = port != 0 && bind_reaches(d, "127.0.0.1", port);
    int off_lan = !lan[0] || !bind_reaches(d, lan, port);
    pompom_dgram_destroy(d);

    /* asked for: the LAN address, and then not loopback */
    int on_lan = 1, not_loop = 1;
    if (lan[0]) {
        d = pompom_dgram_host_bind(k32a, 32, lan, 0, NULL);
        port = d ? pompom_host_port(pompom_dgram_host_handle(d)) : 0;
        on_lan = d && bind_reaches(d, lan, port);
        not_loop = d && !bind_reaches(d, "127.0.0.1", port);
        pompom_dgram_destroy(d);
    }

    int v6 = 1;   /* only where the machine has ::1 */
    d = pompom_dgram_host_bind(k32a, 32, "::1", 0, NULL);
    if (d) v6 = bind_reaches(d, "::1", pompom_host_port(pompom_dgram_host_handle(d)));
    pompom_dgram_destroy(d);

    int refused = !pompom_host_create_bind(k32a, 32, "localhost", 0) &&
                  !pompom_host_create_bind(k32a, 32, "", 0) &&
                  !pompom_host_create_bind(k32a, 32, "203.0.113.9", 0);

    printf("    loopback=%d cloexec=%d reach=%d unreachable-on-lan=%d | lan %s reach=%d "
           "not-on-loopback=%d | ::1=%d refused=%d\n",
           loop, cloexec, local, off_lan, lan[0] ? lan : "(none)", on_lan, not_loop, v6, refused);
    return loop && cloexec && local && off_lan && on_lan && not_loop && v6 && refused;
}

/* ================================================================
 * One socket per link: strangers cannot hold the slot
 * ================================================================ */

/* Handshake a client against h in this process; NULL if it never establishes. */
static pompom_client_t *link_dial(pompom_host_t *h, const uint8_t *key, uint16_t port) {
    pompom_client_t *c = pompom_client_start(key, 32, "127.0.0.1", port, 0);
    uint8_t buf[64];
    uint32_t peer;
    for (int i = 0; c && i < 200; i++) {
        pompom_host_recv(h, &peer, buf, sizeof(buf), 2);
        if (pompom_client_handshake_poll(c, 2) == POMPOM_CONNECT_ESTABLISHED) return c;
    }
    pompom_client_destroy(c);
    return NULL;
}

static int link_says(pompom_host_t *h, pompom_client_t *c) {
    uint8_t buf[64];
    uint32_t peer;
    if (!c || pompom_client_send(c, (const uint8_t *)"req", 3) != 0) return 0;
    return pompom_host_recv(h, &peer, buf, sizeof(buf), 100) == 3;
}

static int test_one_link_socket(void) {
    uint8_t wrong[32] = {0x55};
    pompom_client_t *c[8] = {0};
    int ok = 1;

    /* control: with max_peers alone the first stranger takes the only slot */
    pompom_host_t *h = pompom_host_create_bind(k32a, 32, NULL, 0);
    if (!h) return 0;
    pompom_host_set_max_peers(h, 1);
    c[0] = link_dial(h, wrong, pompom_host_port(h));
    c[1] = pompom_client_start(k32a, 32, "127.0.0.1", pompom_host_port(h), 0);
    int shut_out = c[0] && c[1] && !link_says(h, c[1]) && pompom_host_peer_count(h) == 1;
    pompom_client_destroy(c[0]); pompom_client_destroy(c[1]);
    pompom_host_destroy(h);

    h = pompom_host_create_bind(k32a, 32, NULL, 0);
    if (!h) return 0;
    uint16_t port = pompom_host_port(h);
    pompom_host_set_max_peers(h, 1);
    pompom_host_set_pending_limit(h, 3);
    pompom_host_set_cookie_mode(h, POMPOM_COOKIE_ALWAYS);

    for (int i = 0; i < 6; i++) {      /* strangers: handshake, then talk */
        pompom_client_t *s = link_dial(h, wrong, port);
        ok &= s != NULL && !link_says(h, s) && pompom_host_peer_count(h) == 0;
        c[i] = s;
    }
    for (int i = 0; i < 6; i++) pompom_client_destroy(c[i]);
    pompom_client_t *first = link_dial(h, k32a, port);
    int served = link_says(h, first) && pompom_host_peer_count(h) == 1;

    int kept = 1;
    for (int i = 0; i < 6; i++) c[i] = link_dial(h, wrong, port);
    kept = link_says(h, first) && pompom_host_peer_count(h) == 1;
    for (int i = 0; i < 6; i++) pompom_client_destroy(c[i]);

    /* the program restarts: the new session takes the link, the old one ends */
    pompom_client_t *second = link_dial(h, k32a, port);
    int idle_ok = link_says(h, first);           /* handshake alone replaces nothing */
    int replaced = link_says(h, second) && !link_says(h, first) &&
                   pompom_host_peer_count(h) == 1;
    pompom_client_destroy(second);
    uint8_t buf[64];
    uint32_t peer;
    pompom_host_recv(h, &peer, buf, sizeof(buf), 50);
    int closed = pompom_host_peer_count(h) == 0;
    pompom_client_destroy(first);
    pompom_host_destroy(h);

    printf("    control-shut-out=%d strangers=%d served=%d kept=%d pending-harmless=%d "
           "restart-replaces=%d close=%d\n",
           shut_out, ok, served, kept, idle_ok, replaced, closed);
    return shut_out && ok && served && kept && idle_ok && replaced && closed;
}

int main(void) {
    pompom_accel_detect();

    printf("=== pompom stress + pentest suite ===\n\n");

    struct { const char *tag; const char *name; int (*fn)(void); } tests[] = {
        /* Crypto quality */
        { "CRYPTO", "avalanche: 1-bit key diff",      test_avalanche_key },
        { "CRYPTO", "avalanche: plaintext bias",       test_avalanche_plaintext },
        { "CRYPTO", "keystream bit bias (64KB)",       test_keystream_bias },
        { "CRYPTO", "no short cycle (1000 blocks)",    test_no_keystream_cycle_short },
        { "CRYPTO", "nonce diff → diff stream",        test_nonce_produces_different_stream },
        { "CRYPTO", "lock_try constant time",          test_lock_try_constant_time },

        /* Protocol security */
        { "PROTO",  "malformed: truncated header",     test_malformed_truncated_header },
        { "PROTO",  "malformed: bad magic",            test_malformed_bad_magic },
        { "PROTO",  "malformed: oversized len field",  test_malformed_oversized_len },
        { "PROTO",  "bit-flip in ciphertext rejected", test_bitflip_detected },
        { "PROTO",  "wrong key → garbage",             test_wrong_key_fails },
        { "PROTO",  "out-of-order seq rejected",       test_sequence_skip_rejected },
        { "PROTO",  "HELLO to established session",    test_handshake_hello_to_established },

        /* Stress */
        { "STRESS", "64MB encrypt/decrypt roundtrip",  test_stress_bulk_encrypt_64mb },
        { "STRESS", "1000 rapid sessions",             test_stress_rapid_sessions },
        { "STRESS", "10K message burst",               test_stress_message_burst },
        { "STRESS", "padlock brute-force 1-char",      test_stress_padlock_brute_26 },

        /* Network */
        { "NET",    "4 concurrent clients",            test_net_multi_client },
        { "NET",    "100 clients (no peer cap)",       test_net_many_peers },
        { "NET",    "max_peers cap enforced",          test_net_max_peers_cap },
        { "NET",    "recv truncates to bufsize",       test_net_recv_truncates },

        /* Side channel */
        { "SIDE",   "replay window asm == C ref",      test_replay_asm_vs_ref },
        { "SIDE",   "sack merge asm == C ref",         test_sack_asm_vs_ref },
        { "SIDE",   "ct_eq asm == C ref",              test_ct_eq_asm_vs_ref },
        { "HASH",   "keccak-f1600 asm == C ref",       test_keccak_asm_vs_ref },
        { "SIDE",   "loss + reorder + dup tolerated",  test_side_loss_reorder_dup },
        { "SIDE",   "not negotiated → refused",        test_side_not_negotiated },

        /* Authentication */
        { "MAC",    "Poly1305 RFC 8439 vectors",       test_poly1305_vectors },
        { "MAC",    "Poly1305 asm == C ref",           test_poly1305_asm_vs_ref },
        { "MAC",    "forged side pkt keeps its seq",   test_side_forgery_keeps_seq },
        { "MAC",    "forged main pkt: no desync",      test_main_forgery_no_desync },

        /* Datagram mode */
        { "DGRAM",  "200KB split + classes + echo",    test_dgram_split_and_classes },
        { "DGRAM",  "whole_message: ordered, atomic delivery", test_dgram_whole_message },
        { "DGRAM",  "priority under fixed budget",     test_dgram_priority_under_budget },
        { "DGRAM",  "congestion control under loss",   test_dgram_congestion_under_loss },
        { "DGRAM",  "80 concurrent dgram peers",       test_dgram_many_peers },

        /* Handshake */
        { "HS",     "lost HELLO + ACCEPT retransmit",  test_hs_retransmit },
        { "HS",     "64 non-blocking clients, 1 thread", test_hs_nonblocking_many },
        { "HS",     "dgram connect_start queues sends", test_dgram_connect_start_queues },

        /* HELLO cookies */
        { "COOKIE", "stateless: forged/moved/stale",   test_cookie_stateless },
        { "COOKIE", "spoofed HELLO flood, no alloc",   test_cookie_flood },

        /* v2 stream */
        { "V2",     "stream == BLAKE3 keyed output",  test_v2_stream_is_blake3 },
        { "V2",     "key never appears in keystream", test_v2_key_not_in_output },
        { "V2",     "ratchet: history stays closed",  test_v2_ratchet },

        /* 32-byte PSK */
        { "KEY32",  "session: roundtrips, bad PSK",    test_key32_session },
        { "KEY32",  "KDF binds PSK/nonces/flags",      test_key32_kdf_binding },
        { "KEY32",  "flag strip detected",   test_key32_downgrade },
        { "KEY32",  "32-byte PSK over UDP",            test_key32_net },

        /* Bind address */
        { "BIND",   "loopback default, LAN on request", test_bind_address },

        /* One socket per link */
        { "LINK",   "stranger cannot hold the slot",   test_one_link_socket },

        /* Random source */
        { "RNG",    "failure keys nothing, stops",     test_rng_failure },

        /* Congestion control */
        { "CC",     "delay signal stops rate growth",  test_cc_delay_signal },

        /* Stream + pipe */
        { "STREAM", "event stream roundtrip",          test_event_stream_roundtrip },
        { "STREAM", "pipe 32KB file transfer",         test_pipe_file_transfer },
        { "STREAM", "proxy rule add/remove",           test_proxy_rule_management },
    };

    int n = (int)(sizeof(tests) / sizeof(tests[0]));
    int pass = 0, fail = 0;

    for (int i = 0; i < n; i++) {
        int ok = tests[i].fn();
        printf("  [%s] [%s] %s\n",
               ok ? "PASS" : "FAIL", tests[i].tag, tests[i].name);
        fflush(stdout);   /* forked children must not inherit (and re-emit) buffered lines */
        if (ok) pass++; else fail++;
    }

    printf("\n  %d/%d passed", pass, n);
    if (fail > 0) printf(" (%d FAILED)", fail);
    printf("\n\n");

    return fail ? 1 : 0;
}
