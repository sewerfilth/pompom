#ifndef POMPOM_PROTO_H
#define POMPOM_PROTO_H

#include <stdint.h>
#include <stddef.h>
#include "pompom/cipher.h"
#include "pompom/side.h"
#include "pompom/mac.h"

/* ---- Wire format ---- */

#define POMPOM_PROTO_MAGIC  0x5032   /* "P2" on the wire (big-endian) */
#define POMPOM_HDR_SIZE     10
#define POMPOM_MAX_PAYLOAD  1444     /* fits in standard MTU (1500-20-8-12-16 tag) */
#define POMPOM_MAX_PACKET   (POMPOM_HDR_SIZE + POMPOM_MAX_PAYLOAD + POMPOM_TAG_SIZE)

#define POMPOM_PKT_HELLO    0x00     /* handshake init  (cleartext) */
#define POMPOM_PKT_ACCEPT   0x01     /* handshake reply (cleartext) */
#define POMPOM_PKT_DATA     0x02     /* encrypted payload */
#define POMPOM_PKT_PING     0x03     /* encrypted keepalive (empty body) */
#define POMPOM_PKT_CLOSE    0x04     /* encrypted session close */
#define POMPOM_PKT_COOKIE   0x05     /* stateless HELLO cookie (cleartext) */

/*
 * The lower key: 32 random bytes, shared in advance, never sent. The upper id
 * (pompom_key_id) is derived from it one-way and is safe to show.
 */
#define POMPOM_PSK_SIZE     32
#define POMPOM_ID_SIZE      16
#define POMPOM_KEY_LEN_OK(n) ((n) == POMPOM_PSK_SIZE)

/*
 * Returned by pompom_pkt_hello and pompom_pkt_accept when the OS random source
 * fails. No packet is written and the session is not established. Hosts and
 * clients built on this codec stop: see pompom_host_recv and
 * pompom_client_start.
 */
#define POMPOM_ERR_RANDOM   (-2)

/*
 * Packet layout (all multi-byte fields big-endian):
 *
 *  0      2    3    4        8      10
 *  ┌──────┬────┬────┬────────┬──────┐
 *  │magic │type│flag│  seq   │ len  │  <- header (10 bytes)
 *  ├──────┴────┴────┴────────┴──────┤
 *  │         payload (len bytes)    │  <- encrypted for DATA/PING/CLOSE
 *  ├────────────────────────────────┤
 *  │         tag (16 bytes)         │  <- side packets always; main if MAC negotiated
 *  └────────────────────────────────┘
 *
 * flag byte:
 *   HELLO/ACCEPT: POMPOM_HS_SIDE   — side channel offered / accepted
 *   DATA/PING:    POMPOM_FLAG_SIDE — side-channel packet: `seq` is the side
 *                 counter, payload keyed per packet (see pompom/side.h)
 *
 * Every encrypted packet is tagged (encrypt-then-MAC, Poly1305). The first
 * keystream block of a packet supplies its one-time key; the payload uses the
 * blocks after it. tag = Poly1305(otk, header ‖ 0^6 ‖ ciphertext).
 * Receivers check the tag before decrypting or touching session state.
 *
 * Main channel: lockstep, and ratcheted — after each packet both ends replace
 * the direction's key using that packet's tag as the receipt. Each packet
 * therefore changes the key of every packet after it.
 *
 * Handshake bodies (cleartext):
 *   HELLO   [nonce:16][cookie:20]   cookie all-zero until the host asks for one
 *   COOKIE  [cookie:20]             host → client, no state kept
 *   ACCEPT  [nonce:16]
 *
 * Keys: all session keys are derived from the PSK, both nonces and both
 * handshake flag bytes — see derive_session in proto.c. A stripped or altered
 * offer derives different keys on the two ends, and the first tag fails.
 */

#define POMPOM_HS_SIDE      0x01
#define POMPOM_HS_COOKIE    0x04     /* HELLO sender can answer a COOKIE */
#define POMPOM_FLAG_SIDE    0x01

#define POMPOM_COOKIE_SIZE  20
#define POMPOM_HELLO_BODY   (POMPOM_NONCE_SIZE + POMPOM_COOKIE_SIZE)
#define POMPOM_ACCEPT_MAX   (POMPOM_HDR_SIZE + POMPOM_NONCE_SIZE)

/* ---- Session ---- */

typedef struct {
    pompom_state_t tx;           /* outbound rolling state */
    pompom_state_t rx;           /* inbound rolling state */
    uint32_t       tx_seq;       /* next outbound sequence number */
    uint32_t       rx_seq;       /* next expected inbound sequence */
    uint8_t        psk[POMPOM_PSK_SIZE];
    uint8_t        established;  /* 1 after handshake complete */

    /* Handshake state */
    uint8_t  local_nonce[POMPOM_NONCE_SIZE];
    uint8_t  remote_nonce[POMPOM_NONCE_SIZE];
    uint8_t  hs_hello_flags;     /* flag bytes as sent/received, bound into the KDF */
    uint8_t  hs_accept_flags;

    /* Side channel (loss-tolerant; optional; keys do not ratchet) */
    uint8_t         side_offer;
    uint8_t         side_on;
    uint8_t         side_tx_key[POMPOM_KEY_SIZE];
    uint8_t         side_rx_key[POMPOM_KEY_SIZE];
    uint8_t         side_tx_base[POMPOM_NONCE_SIZE];
    uint8_t         side_rx_base[POMPOM_NONCE_SIZE];
    uint32_t        side_tx_seq;         /* last side seq sent (0 = none) */
    pompom_replay_t side_rx_win;         /* replay window over peer's side seqs */
} pompom_session_t;

/* ---- Packet codec (transport-agnostic) ---- */

/*
 * Encode a HELLO packet (client → server).
 * Writes to `out`, returns bytes written or -1 on error.
 * Generates a random local nonce and stores it in sess.
 */
int pompom_pkt_hello(pompom_session_t *sess,
                     uint8_t *out, size_t outsize);

/*
 * Encode an ACCEPT packet (server → client).
 * Call after receiving a HELLO.
 * Generates server nonce, derives session keys, marks established.
 */
int pompom_pkt_accept(pompom_session_t *sess,
                      const uint8_t *hello_pkt, size_t hello_len,
                      uint8_t *out, size_t outsize);

/* Server: encode a COOKIE packet. Returns bytes written or -1. */
int pompom_pkt_cookie(const uint8_t cookie[POMPOM_COOKIE_SIZE],
                      uint8_t *out, size_t outsize);

/* The cookie field of a padded HELLO, or NULL for a pre-cookie HELLO. */
const uint8_t *pompom_pkt_hello_cookie(const uint8_t *hello_pkt, size_t hello_len);

/* Client: copy the cookie from a COOKIE packet into an encoded HELLO (in place). 0 or -1. */
int pompom_pkt_hello_set_cookie(uint8_t *hello_pkt, size_t hello_len,
                                const uint8_t *cookie_pkt, size_t cookie_len);

/*
 * Server: rebuild the ACCEPT for a retransmitted HELLO (same client nonce) on an
 * already-accepted session, so a lost ACCEPT can be recovered. Returns bytes
 * written, or -1 if the HELLO does not match this session.
 */
int pompom_pkt_reaccept(const pompom_session_t *sess,
                        const uint8_t *hello_pkt, size_t hello_len,
                        uint8_t *out, size_t outsize);

/*
 * Finalize handshake on the client side after receiving ACCEPT.
 * Derives session keys and marks established.
 */
int pompom_pkt_finish(pompom_session_t *sess,
                      const uint8_t *accept_pkt, size_t accept_len);

/*
 * Encode a DATA packet: header + encrypt payload + tag.
 * `out` needs POMPOM_HDR_SIZE + len + POMPOM_TAG_SIZE bytes.
 * Returns total packet size or -1 on error.
 */
int pompom_pkt_encode(pompom_session_t *sess,
                      uint8_t type,
                      const uint8_t *data, size_t len,
                      uint8_t *out, size_t outsize);

/*
 * Encode a side-channel packet (DATA or PING). Each packet has its own
 * keystream, so it may be lost, reordered or duplicated without affecting
 * any other packet. Requires the side channel to be negotiated.
 * Returns total packet size or -1. If seq_out is non-NULL it receives the
 * side sequence number used.
 */
int pompom_pkt_encode_side(pompom_session_t *sess,
                           uint8_t type,
                           const uint8_t *data, size_t len,
                           uint8_t *out, size_t outsize,
                           uint32_t *seq_out);

/*
 * Decode any received packet (main or side channel).
 * `out` must hold POMPOM_MAX_PAYLOAD bytes.
 * On success: writes decrypted payload to `out`, sets `*outlen`,
 *             sets `*type` to the packet type, returns 0.
 * On failure: returns -1 (bad magic, replay, too short, etc.).
 * pompom_pkt_is_side() tells which channel a packet belongs to.
 */
int pompom_pkt_decode(pompom_session_t *sess,
                      const uint8_t *pkt, size_t pktlen,
                      uint8_t *type,
                      uint8_t *out, size_t *outlen);

static inline int pompom_pkt_is_side(const uint8_t *pkt, size_t pktlen) {
    return pktlen >= POMPOM_HDR_SIZE && pkt[2] > POMPOM_PKT_ACCEPT &&
           (pkt[3] & POMPOM_FLAG_SIDE);
}

/* ---- Session lifecycle ---- */

/* Initialize with the 32-byte pre-shared key. 0, or -1 for another size. */
int  pompom_session_init_key(pompom_session_t *sess, const uint8_t *key, size_t key_len);

/* The visible upper id of a pre-shared key. */
void pompom_key_id(const uint8_t psk[POMPOM_PSK_SIZE], uint8_t id[POMPOM_ID_SIZE]);

/* Offer (client) / accept (server) the side channel. Call before the handshake. */
void pompom_session_offer_side(pompom_session_t *sess);

/* Reset session (clear cipher state, keep key and offers). */
void pompom_session_reset(pompom_session_t *sess);

#endif
