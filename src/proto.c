#include "pompom/proto.h"
#include "pompom/accel.h"
#include "prand.h"

#include <string.h>
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#endif

/* ---- Endian helpers ---- */

static void put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v);
}

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static uint16_t get16(const uint8_t *p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t get32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

/* ---- Nonce generation ---- */

#ifdef _WIN32
int pp_fill_random(uint8_t *buf, size_t len) {
    if (BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0)
        return 0;
    memset(buf, 0, len);
    return -1;
}
#elif defined(__SWITCH__)
#include <switch.h>
int pp_fill_random(uint8_t *buf, size_t len) {
    randomGet(buf, len);   /* cannot fail: libnx aborts instead */
    return 0;
}
#else
int pp_fill_random(uint8_t *buf, size_t len) {
    int flags = O_RDONLY;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd;
    do fd = open("/dev/urandom", flags); while (fd < 0 && errno == EINTR);
    size_t got = 0;
    while (fd >= 0 && got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n > 0) got += (size_t)n;
        else if (n == 0 || errno != EINTR) break;
    }
    if (fd >= 0) close(fd);
    if (got == len) return 0;
    memset(buf, 0, len);
    return -1;
}
#endif

/* ---- Key derivation from PSK + nonces ---- */

/*
 * 32-byte PSK session derivation (C over pompom primitives; once per session).
 *
 *   cv = (K[0..8], "pK32")                                  12-byte chaining value
 *   for each 12-byte block B of
 *       K[8..20], K[20..32], cn[0..12], cn[12..16]‖sn[0..8],
 *       sn[8..16]‖hello_flags‖accept_flags‖0x80‖0x00:
 *     ks  = first block of pompom_init(cv.key ^ B[0..8], cv.nonce ^ B[8..12])
 *     cv ^= ks[0..12]                                        (Davies–Meyer feed-forward)
 *   (key8, nonce4) per use = pompom_side_derive(cv.key, cv.nonce, label):
 *     POMPOM_MAIN_LABEL_C2S / _S2C → init of the rolling main tx/rx states
 *     POMPOM_SIDE_LABEL_C2S / _S2C → side key + base (per-packet states)
 *   Each packet's Poly1305 key is the head of one of these keystreams, so the
 *   MAC keys inherit the same domain separation.
 *
 * cn/sn are the 16-byte client/server nonces (nonce ‖ ext). Binding both flag
 * bytes as they went over the wire means a stripped or altered offer derives
 * different keys on the two ends, and the first tag fails.
 *
 * What this buys: each session runs under fresh 8-byte lane keys, and the PSK
 * itself is never a lane key that one broken session would expose. What it does
 * not: the cipher state is 8 lanes (+ front/t/seed) and the chaining value is
 * 96 bits, so this is no 256-bit construction — a session is as strong as
 * pompom under one 8-byte key, no more.
 */
#define KDF32_IV 0x704B3332u   /* "pK32" */

static void kdf32_absorb(uint8_t cvk[8], uint8_t cvn[4], const uint8_t b[12]) {
    uint8_t k[8], n[4], ks[POMPOM_BLOCK_SIZE];
    pompom_state_t st;
    for (int i = 0; i < 8; i++) k[i] = cvk[i] ^ b[i];
    for (int i = 0; i < 4; i++) n[i] = cvn[i] ^ b[8 + i];
    pompom_init(&st, k, n);
    pompom_blockN(&st, ks, 1);
    for (int i = 0; i < 8; i++) cvk[i] ^= ks[i];
    for (int i = 0; i < 4; i++) cvn[i] ^= ks[8 + i];
    memset(&st, 0, sizeof(st)); memset(ks, 0, sizeof(ks));
    memset(k, 0, sizeof(k)); memset(n, 0, sizeof(n));
}

static void derive_session(pompom_session_t *sess, int is_server) {
    uint8_t mk_c2s[8], mn_c2s[4], mk_s2c[8], mn_s2c[4];   /* main lane keys + nonces */
    uint8_t sk_c2s[8], sb_c2s[4], sk_s2c[8], sb_s2c[4];   /* side keys + bases */

    if (sess->key_len == 32) {
        uint8_t cn[16], sn[16], cvk[8], cvn[4], b[12];
        memcpy(cn,     is_server ? sess->remote_nonce : sess->local_nonce, 4);
        memcpy(cn + 4, is_server ? sess->remote_ext   : sess->local_ext, 12);
        memcpy(sn,     is_server ? sess->local_nonce  : sess->remote_nonce, 4);
        memcpy(sn + 4, is_server ? sess->local_ext    : sess->remote_ext, 12);

        memcpy(cvk, sess->key32, 8);
        put32(cvn, KDF32_IV);
        kdf32_absorb(cvk, cvn, sess->key32 + 8);
        kdf32_absorb(cvk, cvn, sess->key32 + 20);
        kdf32_absorb(cvk, cvn, cn);
        memcpy(b, cn + 12, 4); memcpy(b + 4, sn, 8);
        kdf32_absorb(cvk, cvn, b);
        memcpy(b, sn + 8, 8);
        b[8] = sess->hs_hello_flags; b[9] = sess->hs_accept_flags; b[10] = 0x80; b[11] = 0;
        kdf32_absorb(cvk, cvn, b);

        pompom_side_derive(cvk, cvn, POMPOM_MAIN_LABEL_C2S, mk_c2s, mn_c2s);
        pompom_side_derive(cvk, cvn, POMPOM_MAIN_LABEL_S2C, mk_s2c, mn_s2c);
        if (sess->side_on) {
            pompom_side_derive(cvk, cvn, POMPOM_SIDE_LABEL_C2S, sk_c2s, sb_c2s);
            pompom_side_derive(cvk, cvn, POMPOM_SIDE_LABEL_S2C, sk_s2c, sb_s2c);
        }
        memset(cn, 0, sizeof(cn)); memset(sn, 0, sizeof(sn));
        memset(cvk, 0, sizeof(cvk)); memset(cvn, 0, sizeof(cvn)); memset(b, 0, sizeof(b));
    } else {
        /*
         * 8-byte compatibility mode (unchanged wire behaviour): the PSK is the
         * lane key; directional nonces are c^s and ~(c^s). Both sides agree on
         * which nonce is "client" — is_server only picks tx vs rx.
         */
        const uint8_t *client_n = is_server ? sess->remote_nonce : sess->local_nonce;
        const uint8_t *server_n = is_server ? sess->local_nonce  : sess->remote_nonce;
        for (int i = 0; i < 4; i++) {
            mn_c2s[i] = client_n[i] ^ server_n[i];
            mn_s2c[i] = (uint8_t)~mn_c2s[i];
        }
        memcpy(mk_c2s, sess->key, 8);
        memcpy(mk_s2c, sess->key, 8);
        /* Side keys derived under distinct labels, so per-packet keystreams
         * never run under the main channel's key/nonce pair. */
        if (sess->side_on) {
            pompom_side_derive(sess->key, mn_c2s, POMPOM_SIDE_LABEL_C2S, sk_c2s, sb_c2s);
            pompom_side_derive(sess->key, mn_c2s, POMPOM_SIDE_LABEL_S2C, sk_s2c, sb_s2c);
        }
    }

    pompom_init(&sess->tx, is_server ? mk_s2c : mk_c2s, is_server ? mn_s2c : mn_c2s);
    pompom_init(&sess->rx, is_server ? mk_c2s : mk_s2c, is_server ? mn_c2s : mn_s2c);

    if (sess->side_on) {
        memcpy(sess->side_tx_key,  is_server ? sk_s2c : sk_c2s, 8);
        memcpy(sess->side_rx_key,  is_server ? sk_c2s : sk_s2c, 8);
        memcpy(sess->side_tx_base, is_server ? sb_s2c : sb_c2s, 4);
        memcpy(sess->side_rx_base, is_server ? sb_c2s : sb_s2c, 4);
        sess->side_tx_seq = 0;
        memset(&sess->side_rx_win, 0, sizeof(sess->side_rx_win));
    }
    memset(mk_c2s, 0, 8); memset(mk_s2c, 0, 8); memset(sk_c2s, 0, 8); memset(sk_s2c, 0, 8);

    sess->tx_seq = 1;
    sess->rx_seq = 1;
    sess->established = 1;
}

/* ---- Packet authentication ---- */

/* tag = Poly1305(otk, header ‖ 0^6 ‖ ciphertext) */
static void pkt_tag(const uint8_t otk[POMPOM_POLY1305_KEY], const uint8_t *pkt,
                    size_t len, uint8_t tag[POMPOM_TAG_SIZE]) {
    pompom_poly1305_t p;
    uint8_t hdr[16] = {0};
    memcpy(hdr, pkt, POMPOM_HDR_SIZE);
    pompom_poly1305_init(&p, otk);
    pompom_poly1305_blocks(&p, hdr, 1, 1);
    pompom_poly1305_final(&p, pkt + POMPOM_HDR_SIZE, len, tag);
}

/* 1 if the tag after the payload is valid under otk. */
static int pkt_verify(const uint8_t otk[POMPOM_POLY1305_KEY], const uint8_t *pkt, size_t len) {
    uint8_t tag[POMPOM_TAG_SIZE];
    pkt_tag(otk, pkt, len, tag);
    int ok = pompom_tag_eq(tag, pkt + POMPOM_HDR_SIZE + len);
    memset(tag, 0, sizeof(tag));
    return ok;
}

/* ---- Header encode/decode ---- */

static void write_hdr(uint8_t *out, uint8_t type, uint8_t flags,
                       uint32_t seq, uint16_t len) {
    put16(out + 0, POMPOM_PROTO_MAGIC);
    out[2] = type;
    out[3] = flags;
    put32(out + 4, seq);
    put16(out + 8, len);
}

/* ---- Public API ---- */

void pompom_session_init(pompom_session_t *sess, const uint8_t key[8]) {
    memset(sess, 0, sizeof(*sess));
    memcpy(sess->key, key, 8);
    sess->key_len = 8;
    sess->mac_offer = 1;
}

int pompom_session_init_key(pompom_session_t *sess, const uint8_t *key, size_t key_len) {
    if (!POMPOM_KEY_LEN_OK(key_len))
        return -1;
    if (key_len == 8) {
        pompom_session_init(sess, key);
        return 0;
    }
    if (key_len != 32)
        return -1;
    memset(sess, 0, sizeof(*sess));
    memcpy(sess->key32, key, 32);
    sess->key_len = 32;
    sess->mac_offer = 1;
    return 0;
}

void pompom_session_offer_side(pompom_session_t *sess) {
    sess->side_offer = 1;
}

void pompom_session_offer_mac(pompom_session_t *sess, int offer) {
    sess->mac_offer = (offer || sess->key_len == 32) ? 1 : 0;
}

void pompom_session_reset(pompom_session_t *sess) {
    uint8_t key[8], key32[32];
    uint8_t len = sess->key_len, offer = sess->side_offer, mac = sess->mac_offer;
    memcpy(key, sess->key, 8);
    memcpy(key32, sess->key32, 32);
    memset(sess, 0, sizeof(*sess));
    memcpy(sess->key, key, 8);
    memcpy(sess->key32, key32, 32);
    sess->key_len = len;
    sess->side_offer = offer;
    sess->mac_offer = mac;
    memset(key, 0, sizeof(key)); memset(key32, 0, sizeof(key32));
}

static uint8_t hs_flags(const pompom_session_t *sess, int offer) {
    return (uint8_t)(((offer ? sess->side_offer : sess->side_on) ? POMPOM_HS_SIDE : 0) |
                     ((offer ? sess->mac_offer  : sess->mac_on)  ? POMPOM_HS_MAC  : 0) |
                     (sess->key_len == 32 ? POMPOM_HS_KEY32 : 0));
}

/* ACCEPT body: nonce (+ ext with a 32-byte PSK) */
static size_t accept_body(const pompom_session_t *sess) {
    return sess->key_len == 32 ? 16 : 4;
}

int pompom_pkt_hello(pompom_session_t *sess,
                     uint8_t *out, size_t outsize) {
    if (!POMPOM_KEY_LEN_OK(sess->key_len) ||
        outsize < POMPOM_HDR_SIZE + POMPOM_HELLO_BODY)
        return -1;

    if (pp_fill_random(sess->local_nonce, 4) != 0 ||
        pp_fill_random(sess->local_ext, 12) != 0)
        return POMPOM_ERR_RANDOM;
    sess->hs_hello_flags = hs_flags(sess, 1) | POMPOM_HS_COOKIE;

    uint8_t *body = out + POMPOM_HDR_SIZE;
    write_hdr(out, POMPOM_PKT_HELLO, sess->hs_hello_flags, 0, POMPOM_HELLO_BODY);
    memcpy(body, sess->local_nonce, 4);
    memcpy(body + 4, sess->local_ext, 12);
    memset(body + 16, 0, POMPOM_COOKIE_SIZE);

    return POMPOM_HDR_SIZE + POMPOM_HELLO_BODY;
}

int pompom_pkt_cookie(const uint8_t cookie[POMPOM_COOKIE_SIZE],
                      uint8_t *out, size_t outsize) {
    if (outsize < POMPOM_HDR_SIZE + POMPOM_COOKIE_SIZE)
        return -1;
    write_hdr(out, POMPOM_PKT_COOKIE, 0, 0, POMPOM_COOKIE_SIZE);
    memcpy(out + POMPOM_HDR_SIZE, cookie, POMPOM_COOKIE_SIZE);
    return POMPOM_HDR_SIZE + POMPOM_COOKIE_SIZE;
}

const uint8_t *pompom_pkt_hello_cookie(const uint8_t *hello_pkt, size_t hello_len) {
    if (hello_len < POMPOM_HDR_SIZE + POMPOM_HELLO_BODY ||
        !(hello_pkt[3] & POMPOM_HS_COOKIE) ||
        get16(hello_pkt + 8) < POMPOM_HELLO_BODY)
        return NULL;
    return hello_pkt + POMPOM_HDR_SIZE + 16;
}

int pompom_pkt_hello_set_cookie(uint8_t *hello_pkt, size_t hello_len,
                                const uint8_t *cookie_pkt, size_t cookie_len) {
    if (cookie_len < POMPOM_HDR_SIZE + POMPOM_COOKIE_SIZE ||
        get16(cookie_pkt) != POMPOM_PROTO_MAGIC || cookie_pkt[2] != POMPOM_PKT_COOKIE ||
        get16(cookie_pkt + 8) < POMPOM_COOKIE_SIZE)
        return -1;
    if (!pompom_pkt_hello_cookie(hello_pkt, hello_len))
        return -1;
    memcpy(hello_pkt + POMPOM_HDR_SIZE + 16, cookie_pkt + POMPOM_HDR_SIZE, POMPOM_COOKIE_SIZE);
    return 0;
}

int pompom_pkt_accept(pompom_session_t *sess,
                      const uint8_t *hello_pkt, size_t hello_len,
                      uint8_t *out, size_t outsize) {
    int    k32  = sess->key_len == 32;
    size_t body = accept_body(sess);
    if (!POMPOM_KEY_LEN_OK(sess->key_len) ||
        hello_len < POMPOM_HDR_SIZE + 4 || outsize < POMPOM_HDR_SIZE + body)
        return -1;
    if (get16(hello_pkt) != POMPOM_PROTO_MAGIC || hello_pkt[2] != POMPOM_PKT_HELLO)
        return -1;

    uint8_t hf = hello_pkt[3];
    if (k32 != ((hf & POMPOM_HS_KEY32) != 0))
        return -1;   /* PSK sizes differ: the two ends could never agree on keys */
    if (k32 && (!(hf & POMPOM_HS_MAC) || hello_len < POMPOM_HDR_SIZE + 16 ||
                get16(hello_pkt + 8) < 16))
        return -1;

    /* Extract client nonce */
    memcpy(sess->remote_nonce, hello_pkt + POMPOM_HDR_SIZE, 4);
    if (k32) memcpy(sess->remote_ext, hello_pkt + POMPOM_HDR_SIZE + 4, 12);

    /* Generate server nonce */
    if (pp_fill_random(sess->local_nonce, 4) != 0 ||
        (k32 && pp_fill_random(sess->local_ext, 12) != 0))
        return POMPOM_ERR_RANDOM;

    /* Side channel only if both ends want it */
    sess->side_on = sess->side_offer && (hf & POMPOM_HS_SIDE);
    sess->mac_on  = sess->mac_offer  && (hf & POMPOM_HS_MAC);
    sess->hs_hello_flags  = hf;
    sess->hs_accept_flags = hs_flags(sess, 0);

    /* Derive session keys (we are server) */
    derive_session(sess, 1);

    /* Write ACCEPT */
    write_hdr(out, POMPOM_PKT_ACCEPT, sess->hs_accept_flags, 0, (uint16_t)body);
    memcpy(out + POMPOM_HDR_SIZE, sess->local_nonce, 4);
    if (k32) memcpy(out + POMPOM_HDR_SIZE + 4, sess->local_ext, 12);

    return (int)(POMPOM_HDR_SIZE + body);
}

int pompom_pkt_reaccept(const pompom_session_t *sess,
                        const uint8_t *hello_pkt, size_t hello_len,
                        uint8_t *out, size_t outsize) {
    int    k32  = sess->key_len == 32;
    size_t body = accept_body(sess);
    if (!sess->established || hello_len < POMPOM_HDR_SIZE + (k32 ? 16 : 4) ||
        outsize < POMPOM_HDR_SIZE + body)
        return -1;
    if (get16(hello_pkt) != POMPOM_PROTO_MAGIC || hello_pkt[2] != POMPOM_PKT_HELLO)
        return -1;
    if (memcmp(hello_pkt + POMPOM_HDR_SIZE, sess->remote_nonce, 4) != 0 ||
        (k32 && memcmp(hello_pkt + POMPOM_HDR_SIZE + 4, sess->remote_ext, 12) != 0))
        return -1;

    write_hdr(out, POMPOM_PKT_ACCEPT, sess->hs_accept_flags, 0, (uint16_t)body);
    memcpy(out + POMPOM_HDR_SIZE, sess->local_nonce, 4);
    if (k32) memcpy(out + POMPOM_HDR_SIZE + 4, sess->local_ext, 12);
    return (int)(POMPOM_HDR_SIZE + body);
}

int pompom_pkt_finish(pompom_session_t *sess,
                      const uint8_t *accept_pkt, size_t accept_len) {
    int k32 = sess->key_len == 32;
    if (!POMPOM_KEY_LEN_OK(sess->key_len) ||
        accept_len < POMPOM_HDR_SIZE + accept_body(sess))
        return -1;
    if (get16(accept_pkt) != POMPOM_PROTO_MAGIC || accept_pkt[2] != POMPOM_PKT_ACCEPT)
        return -1;

    uint8_t af = accept_pkt[3];
    if (k32 != ((af & POMPOM_HS_KEY32) != 0))
        return -1;   /* PSK sizes differ */
    if (k32 && (!(af & POMPOM_HS_MAC) || get16(accept_pkt + 8) < 16))
        return -1;

    /* Extract server nonce */
    memcpy(sess->remote_nonce, accept_pkt + POMPOM_HDR_SIZE, 4);
    if (k32) memcpy(sess->remote_ext, accept_pkt + POMPOM_HDR_SIZE + 4, 12);

    sess->side_on = sess->side_offer && (af & POMPOM_HS_SIDE);
    sess->mac_on  = sess->mac_offer  && (af & POMPOM_HS_MAC);
    sess->hs_accept_flags = af;

    /* Derive session keys (we are client) */
    derive_session(sess, 0);

    return 0;
}

int pompom_pkt_encode(pompom_session_t *sess,
                      uint8_t type,
                      const uint8_t *data, size_t len,
                      uint8_t *out, size_t outsize) {
    if (!sess->established)
        return -1;
    if (len > POMPOM_MAX_PAYLOAD)
        return -1;
    size_t tag = sess->mac_on ? POMPOM_TAG_SIZE : 0;
    if (outsize < POMPOM_HDR_SIZE + len + tag)
        return -1;

    /* Write header */
    write_hdr(out, type, 0, sess->tx_seq, (uint16_t)len);

    if (sess->mac_on) {
        /* one-time key = next 32 bytes of the rolling stream, then encrypt-then-MAC */
        uint8_t otk[POMPOM_POLY1305_KEY];
        pompom_blockN(&sess->tx, otk, 2);
        if (len > 0)
            pompom_crypt(&sess->tx, data, out + POMPOM_HDR_SIZE, len);
        pkt_tag(otk, out, len, out + POMPOM_HDR_SIZE + len);
        memset(otk, 0, sizeof(otk));
    } else if (len > 0) {
        pompom_crypt(&sess->tx, data, out + POMPOM_HDR_SIZE, len);
    }

    sess->tx_seq++;
    return (int)(POMPOM_HDR_SIZE + len + tag);
}

int pompom_pkt_encode_side(pompom_session_t *sess,
                           uint8_t type,
                           const uint8_t *data, size_t len,
                           uint8_t *out, size_t outsize,
                           uint32_t *seq_out) {
    if (!sess->established || !sess->side_on)
        return -1;
    if (type != POMPOM_PKT_DATA && type != POMPOM_PKT_PING)
        return -1;
    if (len > POMPOM_MAX_PAYLOAD || outsize < POMPOM_HDR_SIZE + len + POMPOM_TAG_SIZE)
        return -1;

    uint32_t seq = sess->side_tx_seq + 1;
    if (seq == 0)
        return -1;   /* side sequence space exhausted — re-handshake */

    write_hdr(out, type, POMPOM_FLAG_SIDE, seq, (uint16_t)len);

    pompom_state_t st;
    uint8_t otk[POMPOM_POLY1305_KEY];
    pompom_side_init(&st, sess->side_tx_key, sess->side_tx_base, seq);
    pompom_blockN(&st, otk, 2);
    if (len > 0)
        pompom_crypt(&st, data, out + POMPOM_HDR_SIZE, len);
    pkt_tag(otk, out, len, out + POMPOM_HDR_SIZE + len);
    memset(&st, 0, sizeof(st));
    memset(otk, 0, sizeof(otk));

    sess->side_tx_seq = seq;
    if (seq_out) *seq_out = seq;
    return (int)(POMPOM_HDR_SIZE + len + POMPOM_TAG_SIZE);
}

int pompom_pkt_decode(pompom_session_t *sess,
                      const uint8_t *pkt, size_t pktlen,
                      uint8_t *type,
                      uint8_t *out, size_t *outlen) {
    if (pktlen < POMPOM_HDR_SIZE)
        return -1;

    /* Validate magic */
    if (get16(pkt) != POMPOM_PROTO_MAGIC)
        return -1;

    uint8_t  pkt_type = pkt[2];
    uint8_t  flags    = pkt[3];
    uint32_t seq      = get32(pkt + 4);
    uint16_t len      = get16(pkt + 8);

    if (len > POMPOM_MAX_PAYLOAD)
        return -1;
    if (pktlen < (size_t)(POMPOM_HDR_SIZE + len))
        return -1;

    /* Handshake packets are unencrypted */
    if (pkt_type == POMPOM_PKT_HELLO || pkt_type == POMPOM_PKT_ACCEPT ||
        pkt_type == POMPOM_PKT_COOKIE) {
        *type = pkt_type;
        if (len > 0 && out)
            memcpy(out, pkt + POMPOM_HDR_SIZE, len);
        *outlen = len;
        return 0;
    }

    /* Encrypted packets require established session */
    if (!sess->established)
        return -1;

    /* Side channel: per-packet state, replay window instead of lockstep */
    if (flags & POMPOM_FLAG_SIDE) {
        if (!sess->side_on)
            return -1;
        if (pkt_type != POMPOM_PKT_DATA && pkt_type != POMPOM_PKT_PING)
            return -1;
        if (pktlen < (size_t)(POMPOM_HDR_SIZE + len + POMPOM_TAG_SIZE))
            return -1;
        if (!pompom_replay_check(&sess->side_rx_win, seq))
            return -1;

        /* parse → check → verify → decrypt → commit */
        pompom_state_t st;
        uint8_t otk[POMPOM_POLY1305_KEY];
        pompom_side_init(&st, sess->side_rx_key, sess->side_rx_base, seq);
        pompom_blockN(&st, otk, 2);
        int ok = pkt_verify(otk, pkt, len);
        if (ok && len > 0)
            pompom_crypt(&st, pkt + POMPOM_HDR_SIZE, out, len);
        memset(&st, 0, sizeof(st));
        memset(otk, 0, sizeof(otk));
        if (!ok)
            return -1;

        pompom_replay_commit(&sess->side_rx_win, seq);
        *type = pkt_type;
        *outlen = len;
        return 0;
    }

    /* Reject out-of-order / replay: rolling cipher requires sequential processing */
    if (seq != sess->rx_seq)
        return -1;

    if (sess->mac_on) {
        if (pktlen < (size_t)(POMPOM_HDR_SIZE + len + POMPOM_TAG_SIZE))
            return -1;
        /* verify on a copy: a forgery must not advance the rolling state */
        pompom_state_t st = sess->rx;
        uint8_t otk[POMPOM_POLY1305_KEY];
        pompom_blockN(&st, otk, 2);
        int ok = pkt_verify(otk, pkt, len);
        memset(otk, 0, sizeof(otk));
        if (!ok) {
            memset(&st, 0, sizeof(st));
            return -1;
        }
        if (len > 0)
            pompom_crypt(&st, pkt + POMPOM_HDR_SIZE, out, len);
        sess->rx = st;
        memset(&st, 0, sizeof(st));
    } else if (len > 0) {
        pompom_crypt(&sess->rx, pkt + POMPOM_HDR_SIZE, out, len);
    }

    *type = pkt_type;
    *outlen = len;
    sess->rx_seq++;

    return 0;
}
