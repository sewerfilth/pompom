#ifndef POMPOM_NET_H
#define POMPOM_NET_H

#include <stdint.h>
#include <stddef.h>
#include "pompom/side.h"

/* Channels reported by the *_recv_ex functions. */
#define POMPOM_CHAN_MAIN 0   /* lockstep: ordered, a lost packet stalls the session */
#define POMPOM_CHAN_SIDE 1   /* loss-tolerant: per-packet keystream, replay window */

/* ================================================================
 * Host (server)
 *
 * Usage:
 *   pompom_host_t *h = pompom_host_create(key, 9900);
 *   while (running) {
 *       uint32_t peer;
 *       int n = pompom_host_recv(h, &peer, buf, sizeof(buf), 1000);
 *       if (n > 0) pompom_host_send(h, peer, buf, n);  // echo
 *   }
 *   pompom_host_destroy(h);
 *
 * Handshakes are handled transparently — recv only returns
 * decrypted DATA payloads. Peers live in hash tables: there is no
 * built-in cap (see pompom_host_set_max_peers / set_idle_timeout).
 * ================================================================ */

typedef struct pompom_host pompom_host_t;

/* Bind a UDP host on the given port with an 8-byte pre-shared key (compatibility mode). */
pompom_host_t *pompom_host_create(const uint8_t key[8], uint16_t port);

/*
 * Bind with an 8- or 32-byte PSK. 32 bytes is recommended: session keys are then
 * derived per handshake and tags are mandatory (see pompom/proto.h). Clients must
 * use the same PSK size. Returns NULL on bad key_len, bind failure or a failure
 * of the OS random source.
 */
pompom_host_t *pompom_host_create_key(const uint8_t *key, size_t key_len, uint16_t port);

/*
 * pompom_host_create and pompom_host_create_key listen on EVERY network
 * interface. This one listens on a single numeric address:
 *   bind_addr NULL        loopback, 127.0.0.1 (use this unless asked otherwise)
 *   "::1"                 IPv6 loopback
 *   a local address       that interface only, e.g. "192.168.1.20" or
 *                         "fe80::1%en0"; names are not resolved
 * port 0 lets the system choose (see pompom_host_port). On Windows the port is
 * held exclusively; the socket is not inherited by launched programs, and asks
 * for a large receive buffer (clients do too).
 * Returns NULL on bad key_len, an address that is not numeric or not ours, bind
 * failure or a failure of the OS random source.
 */
pompom_host_t *pompom_host_create_bind(const uint8_t *key, size_t key_len,
                                       const char *bind_addr, uint16_t port);

/* The UDP port the host listens on (0 if it cannot be read). */
uint16_t pompom_host_port(const pompom_host_t *host);

/* Destroy host, close socket, free all peers. */
void pompom_host_destroy(pompom_host_t *host);

/* The UDP socket (int fd on POSIX, SOCKET on Windows) for poll/select/epoll. */
intptr_t pompom_host_socket(const pompom_host_t *host);

/* Limit concurrent peers (0 = unlimited, the default). HELLOs beyond it are ignored. */
void pompom_host_set_max_peers(pompom_host_t *host, size_t max_peers);

/* Drop peers silent for idle_ms (0 = never, the default). Swept during recv. */
void pompom_host_set_idle_timeout(pompom_host_t *host, uint32_t idle_ms);

/*
 * For a socket that serves one link (or a few). A HELLO proves nothing about the
 * key, so without this a stranger's handshakes can fill max_peers and shut the
 * real peer out. With pending > 0:
 *   - max_peers counts only CONFIRMED peers: those that have sent a packet whose
 *     tag verified. Only they appear in peer_count, peers and broadcast;
 *   - unconfirmed peers are limited to `pending`; the oldest makes room;
 *   - a newly confirmed peer over max_peers replaces the longest silent one, so
 *     a restarted program takes its link back at once.
 * Use with 32-byte keys (or negotiated main tags) and POMPOM_COOKIE_ALWAYS. Call
 * before the first receive. 0 = off (the default).
 */
void pompom_host_set_pending_limit(pompom_host_t *host, size_t pending);

/* Accept the side channel from peers that handshake after this call. */
void pompom_host_offer_side(pompom_host_t *host);

/*
 * HELLO cookies. A host that demands a cookie keeps no state for a HELLO from
 * an unknown address: it answers with a (smaller) COOKIE carrying
 *   Poly1305_r(family ‖ port ‖ addr ‖ HELLO nonce+ext ‖ epoch) + pompom_k(counter)
 * and only allocates a peer when a HELLO echoes a valid cookie — proving the
 * client receives at its source address. Secrets rotate every
 * POMPOM_COOKIE_ROTATE_MS; the previous secret is still accepted, so a cookie
 * lives 1–2 periods.
 *
 *   POMPOM_COOKIE_OFF     never ask (pre-cookie behaviour; spoofed HELLOs allocate)
 *   POMPOM_COOKIE_LOAD    default: ask while more than POMPOM_COOKIE_LOAD_RATE
 *                         HELLOs/s arrive from unknown addresses, and for 5 s after
 *   POMPOM_COOKIE_ALWAYS  always ask
 *
 * Pre-cookie clients (unpadded HELLO) cannot answer a cookie: under ALWAYS they
 * cannot connect, under LOAD only while the host is not under load.
 */
#define POMPOM_COOKIE_OFF        0
#define POMPOM_COOKIE_LOAD       1
#define POMPOM_COOKIE_ALWAYS     2
#define POMPOM_COOKIE_LOAD_RATE  64
#define POMPOM_COOKIE_ROTATE_MS  30000

void pompom_host_set_cookie_mode(pompom_host_t *host, int mode);

/* Rotate the cookie secret now (the current one becomes "previous"). */
void pompom_host_rotate_cookie_secret(pompom_host_t *host);

/* Testing: silently drop this share (parts per million) of outgoing side packets. */
void pompom_host_set_sim_loss(pompom_host_t *host, uint32_t ppm);

/*
 * Receive the next DATA payload from any peer, on either channel.
 * Handshakes (HELLO/ACCEPT) and keepalives are consumed internally.
 * Returns payload bytes written to buf (truncated to bufsize), 0 on
 * timeout, -1 on error. Sets *peer_id to the sending peer's ID.
 * A failure of the OS random source (during a handshake or a cookie secret
 * rotation) is sticky: every later call returns -1 and the host must be
 * destroyed.
 * timeout_ms: -1 = block forever, 0 = non-blocking.
 */
int pompom_host_recv(pompom_host_t *host, uint32_t *peer_id,
                     uint8_t *buf, size_t bufsize, int timeout_ms);

/* As pompom_host_recv; *chan (if non-NULL) gets POMPOM_CHAN_MAIN or _SIDE. */
int pompom_host_recv_ex(pompom_host_t *host, uint32_t *peer_id,
                        uint8_t *buf, size_t bufsize, int timeout_ms,
                        uint8_t *chan);

/* Send encrypted DATA to a specific peer. Returns 0 or -1. */
int pompom_host_send(pompom_host_t *host, uint32_t peer_id,
                     const uint8_t *data, size_t len);

/* Send on the side channel (may be lost). seq_out (optional) gets the side seq. */
int pompom_host_send_side(pompom_host_t *host, uint32_t peer_id,
                          const uint8_t *data, size_t len, uint32_t *seq_out);

/* Send encrypted DATA to all connected peers. Returns 0 or -1. */
int pompom_host_broadcast(pompom_host_t *host,
                          const uint8_t *data, size_t len);

/* Disconnect a peer (sends CLOSE, removes session). */
void pompom_host_kick(pompom_host_t *host, uint32_t peer_id);

/* Number of currently connected peers. */
int pompom_host_peer_count(const pompom_host_t *host);

/* Copy up to max connected peer IDs into ids. Returns the number copied. */
size_t pompom_host_peers(const pompom_host_t *host, uint32_t *ids, size_t max);

/* 1 if the peer negotiated the side channel, 0 if not, -1 if no such peer. */
int pompom_host_peer_side(const pompom_host_t *host, uint32_t peer_id);

/* Snapshot of the peer's side-channel receive window (for selective acks). 0 or -1. */
int pompom_host_peer_window(const pompom_host_t *host, uint32_t peer_id,
                            pompom_replay_t *out);

/* ================================================================
 * Client
 *
 * Usage:
 *   pompom_client_t *c = pompom_client_connect(key, "127.0.0.1", 9900);
 *   pompom_client_send(c, data, len);
 *   int n = pompom_client_recv(c, buf, sizeof(buf), 5000);
 *   pompom_client_destroy(c);
 *
 * connect() blocks until the handshake (HELLO → ACCEPT) completes. For an
 * event loop, use pompom_client_start() + pompom_client_handshake_poll():
 *
 *   pompom_client_t *c = pompom_client_start(key, 8, "127.0.0.1", 9900, 0);
 *   // add pompom_client_socket(c) to your poll set; when readable or on a
 *   // timer (HELLO is retransmitted from inside poll), call:
 *   switch (pompom_client_handshake_poll(c, 0)) { ... }
 *
 * Until established, sends fail (-1) and recv finishes the handshake first.
 * ================================================================ */

typedef struct pompom_client pompom_client_t;

/* pompom_client_handshake_poll results */
#define POMPOM_CONNECT_FAILED      (-1)
#define POMPOM_CONNECT_PENDING       0
#define POMPOM_CONNECT_ESTABLISHED   1

/* pompom_client_start flags */
#define POMPOM_CLIENT_SIDE  0x01   /* offer the side channel */

/* A started handshake fails if not established within this long. */
#define POMPOM_CONNECT_TIMEOUT_MS 5000

/*
 * Begin connecting without blocking: resolves host, sends the first HELLO and
 * returns. key_len is 8 (compatibility) or 32 (recommended). Returns NULL on
 * immediate failure (resolve, socket, bad arguments, random source).
 */
pompom_client_t *pompom_client_start(const uint8_t *key, size_t key_len,
                                     const char *host, uint16_t port, uint32_t flags);

/*
 * Drive the handshake for up to timeout_ms (0 = just process what is pending,
 * -1 = until it resolves). Retransmits HELLO (250 ms, doubling to 1 s) and
 * gives up after POMPOM_CONNECT_TIMEOUT_MS from start.
 * Returns POMPOM_CONNECT_PENDING, _ESTABLISHED or _FAILED (sticky).
 */
int pompom_client_handshake_poll(pompom_client_t *client, int timeout_ms);

/* The UDP socket (int fd on POSIX, SOCKET on Windows) for poll/select/epoll. */
intptr_t pompom_client_socket(const pompom_client_t *client);

/*
 * Connect to a pompom host. Blocks until the handshake completes
 * (pompom_client_start + pompom_client_handshake_poll(c, -1)).
 * Returns NULL on failure (timeout, network error).
 */
pompom_client_t *pompom_client_connect(const uint8_t key[8],
                                       const char *host, uint16_t port);

/* Blocking connect with an 8- or 32-byte PSK and POMPOM_CLIENT_* flags. */
pompom_client_t *pompom_client_connect_key(const uint8_t *key, size_t key_len,
                                           const char *host, uint16_t port, uint32_t flags);

/* Connect and offer the side channel. Check pompom_client_side() for the outcome. */
pompom_client_t *pompom_client_connect_side(const uint8_t key[8],
                                            const char *host, uint16_t port);

/* Destroy client, close socket. */
void pompom_client_destroy(pompom_client_t *client);

/* Send encrypted DATA to the host. Returns 0 or -1. */
int pompom_client_send(pompom_client_t *client,
                       const uint8_t *data, size_t len);

/* Send on the side channel (may be lost). seq_out (optional) gets the side seq. */
int pompom_client_send_side(pompom_client_t *client,
                            const uint8_t *data, size_t len, uint32_t *seq_out);

/*
 * Receive the next DATA payload from the host, on either channel.
 * Returns payload bytes (truncated to bufsize), 0 on timeout,
 * -1 on error/disconnect.
 */
int pompom_client_recv(pompom_client_t *client,
                       uint8_t *buf, size_t bufsize, int timeout_ms);

/* As pompom_client_recv; *chan (if non-NULL) gets POMPOM_CHAN_MAIN or _SIDE. */
int pompom_client_recv_ex(pompom_client_t *client,
                          uint8_t *buf, size_t bufsize, int timeout_ms,
                          uint8_t *chan);

/* 1 if the side channel was negotiated, else 0. */
int pompom_client_side(const pompom_client_t *client);

/* Testing: silently drop this share (parts per million) of outgoing side packets. */
void pompom_client_set_sim_loss(pompom_client_t *client, uint32_t ppm);

/* Snapshot of the side-channel receive window (for selective acks). 0 or -1. */
int pompom_client_window(const pompom_client_t *client, pompom_replay_t *out);

#endif
