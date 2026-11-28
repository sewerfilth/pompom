#ifndef POMPOM_PROTO_H
#define POMPOM_PROTO_H

#include <stdint.h>
#include <stddef.h>
#include "pompom/cipher.h"
#include "pompom/side.h"
#include "pompom/mac.h"

/* ---- Wire format ---- */

#define POMPOM_PROTO_MAGIC  0x5050   /* "PP" on the wire (big-endian) */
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
 * Build with -DPOMPOM_REQUIRE_KEY32 to refuse the 8-byte compatibility mode:
 * session_init_key, host and client creation reject an 8-byte key, and a session
 * made with pompom_session_init cannot handshake.
 */
#ifdef POMPOM_REQUIRE_KEY32
  #define POMPOM_KEY_LEN_OK(n) ((n) == 32)
#else
  #define POMPOM_KEY_LEN_OK(n) ((n) == 8 || (n) == 32)
#endif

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
 *                 POMPOM_HS_MAC    — main-channel tags offered / accepted
 *   DATA/PING:    POMPOM_FLAG_SIDE — side-channel packet: `seq` is the side
 *                 counter, payload keyed per packet (see pompom/side.h)
 *
 * Authentication (encrypt-then-MAC, Poly1305 — pompom/mac.h):
 *   Each packet's keystream starts with 32 bytes that become that packet's
 *   one-time Poly1305 key; the payload is encrypted with the keystream that
 *   follows. tag = Poly1305(otk, header ‖ 0^6 ‖ ciphertext) — the header is
 *   padded to one block, and its len field fixes the ciphertext length.
 *   Side: keystream from pompom_side_init(side_key, base, seq).
 *   Main: the next 32 bytes of the rolling state; the receiver verifies on a
 *   copy and commits state + rx_seq only after the tag checks out.
 *   Receivers check the tag before decrypting or touching any session state,
 *   so a forged packet changes nothing (it does not consume its seq).
 *
 * Old peers never set POMPOM_HS_MAC, so they keep the untagged main channel.
 * The flag travels in the cleartext handshake: with 8-byte keys an on-path
 * attacker can strip it (downgrade). The side channel is always tagged.
 *
 * Handshake bodies (cleartext):
 *   HELLO   [nonce:4][ext:12][cookie:20]   POMPOM_HS_COOKIE set; cookie all-zero
 *                                           until the host asks for one.
 *                                           (Pre-cookie peers send [nonce:4] only;
 *                                           pre-cookie hosts read only the nonce.)
 *   COOKIE  [cookie:20]                    host → client, no state kept. 30 bytes on
 *                                           the wire vs the 46-byte HELLO it answers,
 *                                           and only sent to padded HELLOs.
 *   ACCEPT  [nonce:4]                      8-byte PSK
 *           [nonce:4][ext:12]              32-byte PSK (POMPOM_HS_KEY32)
 * The client copies the cookie into its HELLO and resends it verbatim otherwise.
 *
 * Keys:
 *   8-byte PSK (compatibility): the PSK is the lane key of every session's
 *     main states, nonces are 4 bytes, MAC optional — the pre-existing scheme.
 *   32-byte PSK: HELLO/ACCEPT set POMPOM_HS_KEY32 and carry 16-byte nonces
 *     (nonce ‖ ext); MAC is mandatory. All session keys (main tx/rx lane keys,
 *     side keys/bases, hence every per-packet MAC key) are derived from the PSK,
 *     both nonces and both handshake flag bytes — see derive_session in proto.c.
 *     Peers must use the same PSK size; a mismatch is refused in the handshake.
 */

#define POMPOM_HS_SIDE      0x01
#define POMPOM_HS_MAC       0x02
#define POMPOM_HS_COOKIE    0x04     /* HELLO is padded and its sender can answer a COOKIE */
#define POMPOM_HS_KEY32     0x08     /* 32-byte PSK: 16-byte nonces, derived session keys */
#define POMPOM_FLAG_SIDE    0x01

#define POMPOM_COOKIE_SIZE  20
#define POMPOM_HELLO_BODY   (4 + 12 + POMPOM_COOKIE_SIZE)
#define POMPOM_ACCEPT_MAX   (POMPOM_HDR_SIZE + 16)

/* Derivation labels (arbitrary, distinct, != 0, != ~0). */
#define POMPOM_SIDE_LABEL_C2S 0x53446373u   /* "SDcs" */
#define POMPOM_SIDE_LABEL_S2C 0x53447363u   /* "SDsc" */
#define POMPOM_MAIN_LABEL_C2S 0x4D4E6373u   /* "MNcs"  32-byte PSK only */
#define POMPOM_MAIN_LABEL_S2C 0x4D4E7363u   /* "MNsc" */

/* ---- Session ---- */

typedef struct {
    pompom_state_t tx;           /* outbound cipher state */
    pompom_state_t rx;           /* inbound cipher state */
    uint32_t       tx_seq;       /* next outbound sequence number */
    uint32_t       rx_seq;       /* next expected inbound sequence */
    uint8_t        key[8];       /* pre-shared key (8-byte mode) */
    uint8_t        key32[32];    /* pre-shared key (32-byte mode) */
    uint8_t        key_len;      /* 8 or 32 */
    uint8_t        established;  /* 1 after handshake complete */

    /* Handshake state */
    uint8_t  local_nonce[4];
    uint8_t  remote_nonce[4];
    uint8_t  local_ext[12];      /* nonce extension (32-byte mode) */
    uint8_t  remote_ext[12];
    uint8_t  hs_hello_flags;     /* flag bytes as sent/received, bound into the 32-byte KDF */
    uint8_t  hs_accept_flags;

    /* Main-channel authentication */
    uint8_t  mac_offer;          /* we offer/accept tags (default on) */
    uint8_t  mac_on;             /* both ends agreed */

    /* Side channel (loss-tolerant; optional) */
    uint8_t         side_offer;          /* we offer/accept the side channel */
    uint8_t         side_on;             /* both ends agreed */
    uint8_t         side_tx_key[8];
    uint8_t         side_rx_key[8];
    uint8_t         side_tx_base[4];
    uint8_t         side_rx_base[4];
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
 * Encode a DATA packet: header + encrypt payload (+ tag if MAC negotiated).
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

/* Initialize session with an 8-byte pre-shared key (compatibility mode, see above). */
void pompom_session_init(pompom_session_t *sess, const uint8_t key[8]);

/* Initialize with an 8- or 32-byte pre-shared key (32 recommended). 0, or -1 for another size. */
int  pompom_session_init_key(pompom_session_t *sess, const uint8_t *key, size_t key_len);

/* Offer (client) / accept (server) the side channel. Call before the handshake. */
void pompom_session_offer_side(pompom_session_t *sess);

/* Offer (1, the default) or refuse (0) main-channel tags. Call before the handshake.
 * Refusing only exists to interoperate with / test against pre-MAC behaviour;
 * ignored for 32-byte keys (MAC is mandatory there). */
void pompom_session_offer_mac(pompom_session_t *sess, int offer);

/* Reset session (clear cipher state, keep key and offers). */
void pompom_session_reset(pompom_session_t *sess);

#endif
