#include "pompom/proto.h"
#include "pompom/blake3.h"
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

#define KDF_SESSION "pompom 2 session keys"
#define KDF_KEY_ID  "pompom 2 upper key id"

void pompom_key_id(const uint8_t psk[POMPOM_PSK_SIZE], uint8_t id[POMPOM_ID_SIZE]) {
    pompom_b3_derive(KDF_KEY_ID, psk, POMPOM_PSK_SIZE, id, POMPOM_ID_SIZE);
}

static void derive_session(pompom_session_t *sess, int is_server) {
    /* material = psk ‖ client nonce ‖ server nonce ‖ hello flags ‖ accept flags */
    uint8_t m[POMPOM_PSK_SIZE + 2 * POMPOM_NONCE_SIZE + 2];
    /* out = main c2s, main s2c, side c2s, side s2c, side base c2s, side base s2c */
    uint8_t k[4 * POMPOM_KEY_SIZE + 2 * POMPOM_NONCE_SIZE];
    static const uint8_t zero[POMPOM_NONCE_SIZE];
    const uint8_t *cn = is_server ? sess->remote_nonce : sess->local_nonce;
    const uint8_t *sn = is_server ? sess->local_nonce : sess->remote_nonce;

    memcpy(m, sess->psk, POMPOM_PSK_SIZE);
    memcpy(m + 32, cn, POMPOM_NONCE_SIZE);
    memcpy(m + 48, sn, POMPOM_NONCE_SIZE);
    m[64] = sess->hs_hello_flags;
    m[65] = sess->hs_accept_flags;
    pompom_b3_derive(KDF_SESSION, m, sizeof(m), k, sizeof(k));

    int tx = is_server ? 1 : 0, rx = 1 - tx;
    pompom_stream_init(&sess->tx, k + 32 * tx, zero);
    pompom_stream_init(&sess->rx, k + 32 * rx, zero);

    if (sess->side_on) {
        memcpy(sess->side_tx_key,  k + 64 + 32 * tx, 32);
        memcpy(sess->side_rx_key,  k + 64 + 32 * rx, 32);
        memcpy(sess->side_tx_base, k + 128 + 16 * tx, 16);
        memcpy(sess->side_rx_base, k + 128 + 16 * rx, 16);
        sess->side_tx_seq = 0;
        memset(&sess->side_rx_win, 0, sizeof(sess->side_rx_win));
    }
    pompom_wipe(m, sizeof(m));
    pompom_wipe(k, sizeof(k));

    sess->tx_seq = 1;
    sess->rx_seq = 1;
    sess->established = 1;
}

/* The packet's one-time Poly1305 key: the head of its first keystream block. */
static void packet_otk(pompom_state_t *st, uint8_t otk[POMPOM_POLY1305_KEY]) {
    uint8_t ks[POMPOM_BLOCK_SIZE];
    pompom_block(st, ks);
    memcpy(otk, ks, POMPOM_POLY1305_KEY);
    pompom_wipe(ks, sizeof(ks));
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

int pompom_session_init_key(pompom_session_t *sess, const uint8_t *key, size_t key_len) {
    if (!key || !POMPOM_KEY_LEN_OK(key_len))
        return -1;
    memset(sess, 0, sizeof(*sess));
    memcpy(sess->psk, key, POMPOM_PSK_SIZE);
    return 0;
}

void pompom_session_offer_side(pompom_session_t *sess) {
    sess->side_offer = 1;
}

void pompom_session_reset(pompom_session_t *sess) {
    uint8_t psk[POMPOM_PSK_SIZE];
    uint8_t offer = sess->side_offer;
    memcpy(psk, sess->psk, sizeof(psk));
    pompom_wipe(sess, sizeof(*sess));
    memcpy(sess->psk, psk, sizeof(psk));
    sess->side_offer = offer;
    pompom_wipe(psk, sizeof(psk));
}

static uint8_t hs_flags(const pompom_session_t *sess, int offer) {
    return (uint8_t)((offer ? sess->side_offer : sess->side_on) ? POMPOM_HS_SIDE : 0);
}

int pompom_pkt_hello(pompom_session_t *sess,
                     uint8_t *out, size_t outsize) {
    if (outsize < POMPOM_HDR_SIZE + POMPOM_HELLO_BODY)
        return -1;
    if (pp_fill_random(sess->local_nonce, POMPOM_NONCE_SIZE) != 0)
        return POMPOM_ERR_RANDOM;
    sess->hs_hello_flags = hs_flags(sess, 1) | POMPOM_HS_COOKIE;

    uint8_t *body = out + POMPOM_HDR_SIZE;
    write_hdr(out, POMPOM_PKT_HELLO, sess->hs_hello_flags, 0, POMPOM_HELLO_BODY);
    memcpy(body, sess->local_nonce, POMPOM_NONCE_SIZE);
    memset(body + POMPOM_NONCE_SIZE, 0, POMPOM_COOKIE_SIZE);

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
    return hello_pkt + POMPOM_HDR_SIZE + POMPOM_NONCE_SIZE;
}

int pompom_pkt_hello_set_cookie(uint8_t *hello_pkt, size_t hello_len,
                                const uint8_t *cookie_pkt, size_t cookie_len) {
    if (cookie_len < POMPOM_HDR_SIZE + POMPOM_COOKIE_SIZE ||
        get16(cookie_pkt) != POMPOM_PROTO_MAGIC || cookie_pkt[2] != POMPOM_PKT_COOKIE ||
        get16(cookie_pkt + 8) < POMPOM_COOKIE_SIZE)
        return -1;
    if (!pompom_pkt_hello_cookie(hello_pkt, hello_len))
        return -1;
    memcpy(hello_pkt + POMPOM_HDR_SIZE + POMPOM_NONCE_SIZE,
           cookie_pkt + POMPOM_HDR_SIZE, POMPOM_COOKIE_SIZE);
    return 0;
}

/* 1 if pkt is a well-formed HELLO or ACCEPT of this type carrying a nonce. */
static int hs_ok(const uint8_t *pkt, size_t len, uint8_t type) {
    return len >= POMPOM_HDR_SIZE + POMPOM_NONCE_SIZE &&
           get16(pkt) == POMPOM_PROTO_MAGIC && pkt[2] == type &&
           get16(pkt + 8) >= POMPOM_NONCE_SIZE;
}

static int write_accept(const pompom_session_t *sess, uint8_t *out) {
    write_hdr(out, POMPOM_PKT_ACCEPT, sess->hs_accept_flags, 0, POMPOM_NONCE_SIZE);
    memcpy(out + POMPOM_HDR_SIZE, sess->local_nonce, POMPOM_NONCE_SIZE);
    return POMPOM_ACCEPT_MAX;
}

int pompom_pkt_accept(pompom_session_t *sess,
                      const uint8_t *hello_pkt, size_t hello_len,
                      uint8_t *out, size_t outsize) {
    if (outsize < POMPOM_ACCEPT_MAX || !hs_ok(hello_pkt, hello_len, POMPOM_PKT_HELLO))
        return -1;

    uint8_t hf = hello_pkt[3];
    memcpy(sess->remote_nonce, hello_pkt + POMPOM_HDR_SIZE, POMPOM_NONCE_SIZE);
    if (pp_fill_random(sess->local_nonce, POMPOM_NONCE_SIZE) != 0)
        return POMPOM_ERR_RANDOM;

    /* Side channel only if both ends want it */
    sess->side_on = sess->side_offer && (hf & POMPOM_HS_SIDE);
    sess->hs_hello_flags  = hf;
    sess->hs_accept_flags = hs_flags(sess, 0);

    derive_session(sess, 1);
    return write_accept(sess, out);
}

int pompom_pkt_reaccept(const pompom_session_t *sess,
                        const uint8_t *hello_pkt, size_t hello_len,
                        uint8_t *out, size_t outsize) {
    if (!sess->established || outsize < POMPOM_ACCEPT_MAX ||
        !hs_ok(hello_pkt, hello_len, POMPOM_PKT_HELLO) ||
        memcmp(hello_pkt + POMPOM_HDR_SIZE, sess->remote_nonce, POMPOM_NONCE_SIZE) != 0)
        return -1;
    return write_accept(sess, out);
}

int pompom_pkt_finish(pompom_session_t *sess,
                      const uint8_t *accept_pkt, size_t accept_len) {
    if (!hs_ok(accept_pkt, accept_len, POMPOM_PKT_ACCEPT))
        return -1;
    uint8_t af = accept_pkt[3];
    memcpy(sess->remote_nonce, accept_pkt + POMPOM_HDR_SIZE, POMPOM_NONCE_SIZE);
    sess->side_on = sess->side_offer && (af & POMPOM_HS_SIDE);
    sess->hs_accept_flags = af;
    derive_session(sess, 0);
    return 0;
}

int pompom_pkt_encode(pompom_session_t *sess,
                      uint8_t type,
                      const uint8_t *data, size_t len,
                      uint8_t *out, size_t outsize) {
    if (!sess->established || sess->tx_seq == 0)
        return -1;   /* tx_seq 0 = sequence space exhausted */
    if (len > POMPOM_MAX_PAYLOAD || outsize < POMPOM_HDR_SIZE + len + POMPOM_TAG_SIZE)
        return -1;

    write_hdr(out, type, 0, sess->tx_seq, (uint16_t)len);

    uint8_t otk[POMPOM_POLY1305_KEY];
    packet_otk(&sess->tx, otk);
    if (len > 0)
        pompom_crypt(&sess->tx, data, out + POMPOM_HDR_SIZE, len);
    pkt_tag(otk, out, len, out + POMPOM_HDR_SIZE + len);
    pompom_wipe(otk, sizeof(otk));
    pompom_ratchet(&sess->tx, out + POMPOM_HDR_SIZE + len, POMPOM_TAG_SIZE);

    sess->tx_seq++;
    return (int)(POMPOM_HDR_SIZE + len + POMPOM_TAG_SIZE);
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
    packet_otk(&st, otk);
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
        packet_otk(&st, otk);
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

    if (pktlen < (size_t)(POMPOM_HDR_SIZE + len + POMPOM_TAG_SIZE))
        return -1;
    {
        /* verify on a copy: a forgery must not advance the rolling state */
        pompom_state_t st = sess->rx;
        uint8_t otk[POMPOM_POLY1305_KEY];
        packet_otk(&st, otk);
        int ok = pkt_verify(otk, pkt, len);
        pompom_wipe(otk, sizeof(otk));
        if (ok) {
            if (len > 0)
                pompom_crypt(&st, pkt + POMPOM_HDR_SIZE, out, len);
            pompom_ratchet(&st, pkt + POMPOM_HDR_SIZE + len, POMPOM_TAG_SIZE);
            sess->rx = st;
        }
        pompom_wipe(&st, sizeof(st));
        if (!ok)
            return -1;
    }

    *type = pkt_type;
    *outlen = len;
    sess->rx_seq++;

    return 0;
}
