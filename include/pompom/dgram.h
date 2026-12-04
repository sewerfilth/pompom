#ifndef POMPOM_DGRAM_H
#define POMPOM_DGRAM_H

#include <stdint.h>
#include <stddef.h>
#include "pompom/net.h"

/* ================================================================
 * Datagram mode — loss-tolerant messaging over the side channel
 *
 * Messages of any size up to max_message are split into fragments,
 * queued per peer in one of four priority classes, and flushed on each
 * class's base tick under a per-peer congestion-controlled send rate.
 * Nothing is retransmitted: if any fragment is lost the message is
 * dropped. Receivers echo their side-channel replay window as a
 * selective ack; senders merge it (asm: pompom_sack_merge) to measure
 * loss and RTT, and adapt the rate AIMD-style.
 *
 * The main (lockstep) channel is still available: DATA arriving on it
 * is returned by pompom_dgram_recv with cls = POMPOM_DG_MAIN, and the
 * underlying host/client handles can send on it directly.
 *
 * Usage (host):
 *   pompom_dgram_config_t cfg; pompom_dgram_config_default(&cfg);
 *   pompom_dgram_t *d = pompom_dgram_host_key(key, 32, 9900, &cfg);
 *   pompom_dgram_msg_t m;
 *   while (running) {
 *       int n = pompom_dgram_recv(d, &m, buf, sizeof(buf), 50);
 *       if (n > 0) pompom_dgram_send(d, m.peer, POMPOM_DG_NORMAL, buf, n);
 *   }
 *
 * Usage (client):
 *   pompom_dgram_t *d = pompom_dgram_connect_start(key, 32, "127.0.0.1", 9900, NULL);
 *   pompom_dgram_send(d, 0, POMPOM_DG_HIGH, state, len);
 *
 * Not thread-safe; one thread drives an endpoint. Call pompom_dgram_recv
 * or pompom_dgram_service regularly — ticks, acks and expiry run there.
 * ================================================================ */

#define POMPOM_DG_CLASSES   4
#define POMPOM_DG_CRITICAL  0   /* highest; bypasses the congestion budget */
#define POMPOM_DG_HIGH      1
#define POMPOM_DG_NORMAL    2
#define POMPOM_DG_BULK      3   /* lowest; first to starve and drop */
#define POMPOM_DG_MAIN      0xFF /* recv only: arrived on the lockstep channel */

typedef struct {
    /* Base tick per class, ms. 0 = flush as soon as sent. */
    uint32_t tick_ms[POMPOM_DG_CLASSES];
    /* Per-peer queue cap per class, bytes. Oldest fragments drop first. */
    uint32_t queue_bytes[POMPOM_DG_CLASSES];
    uint32_t max_message;        /* largest message accepted, bytes */
    uint32_t reasm_timeout_ms;   /* incomplete messages dropped after this */
    uint32_t init_rate;          /* congestion controller, bytes/sec */
    uint32_t min_rate;
    uint32_t max_rate;
    uint32_t sack_interval_ms;   /* how often receivers report their window */
    uint32_t max_peers;          /* host: 0 = unlimited */
    uint32_t idle_timeout_ms;    /* host: drop silent peers, 0 = never */
    uint32_t sim_loss_ppm;       /* testing: drop this share of outgoing packets */
    /*
     * Delay signal (Vegas/LEDBAT-style), 0 = off (the default). When srtt exceeds
     * the windowed min RTT by this many percent — and by at least
     * sack_interval_ms + 5 ms, since acks are delayed up to sack_interval_ms —
     * the rate stops growing and backs off by 1/16 once per srtt, before any loss.
     * Off by default: RTT samples include ack delay and it has only been exercised
     * against the test bottleneck, not real paths. 150–200 is a reasonable start.
     */
    uint32_t delay_pct;
    /*
     * Off (0, the default): the main channel is exactly as above — whatever
     * the caller sends with pompom_host_send/pompom_client_send arrives as
     * one pompom_dgram_recv result with cls = POMPOM_DG_MAIN, unexamined.
     *
     * On (1): both ends frame every main-channel packet as one piece of a
     * whole message (pompom_dgram_send_whole is then the only thing that
     * may send on the main channel — a raw host/client send here is read as
     * a malformed piece and the peer is dropped). pompom_dgram_recv then
     * returns a whole message only once every piece of it has arrived, in
     * order, same as today's cls = POMPOM_DG_MAIN — of any size up to
     * max_message, not just one main-channel packet's worth.
     *
     * This does not add loss recovery: the main channel is still lockstep
     * ("a lost packet stalls the session", net.h) and still has no disk
     * state — it is the chunk sets in pompom/chain.h that are durable
     * across a crash, not this. Set the same value on both ends.
     */
    uint32_t whole_message;
} pompom_dgram_config_t;

typedef struct pompom_dgram pompom_dgram_t;

typedef struct {
    uint32_t peer;   /* host: sending peer id; client: 0 */
    uint8_t  cls;    /* POMPOM_DG_* class, or POMPOM_DG_MAIN */
    size_t   len;    /* full message length (may exceed the bytes returned) */
} pompom_dgram_msg_t;

typedef struct {
    uint32_t rate;               /* current send rate, bytes/sec */
    uint32_t srtt_ms;            /* smoothed RTT (0 = no sample yet) */
    uint32_t min_rtt_ms;         /* windowed minimum RTT (0 = no sample yet) */
    uint64_t delay_backoffs;     /* rate reductions from the delay signal */
    uint64_t sent_pkts, acked_pkts, lost_pkts;
    uint64_t sent_bytes;
    uint64_t queued_bytes[POMPOM_DG_CLASSES];
    uint64_t dropped_frags[POMPOM_DG_CLASSES];   /* queue overflow / send failure */
    uint64_t msgs_delivered, msgs_expired;       /* receive side */
} pompom_dgram_stats_t;

void pompom_dgram_config_default(pompom_dgram_config_t *cfg);

/* 32-byte PSK. */
pompom_dgram_t *pompom_dgram_host_key(const uint8_t *key, size_t key_len, uint16_t port,
                                      const pompom_dgram_config_t *cfg);
/* As pompom_dgram_host_key, listening on one address only (NULL = loopback);
 * see pompom_host_create_bind. */
pompom_dgram_t *pompom_dgram_host_bind(const uint8_t *key, size_t key_len,
                                       const char *bind_addr, uint16_t port,
                                       const pompom_dgram_config_t *cfg);
void pompom_dgram_destroy(pompom_dgram_t *d);

/*
 * Non-blocking client: returns at once with the handshake in progress.
 * Drive it with pompom_dgram_connect_poll, or just pompom_dgram_recv /
 * pompom_dgram_service (both advance it). Messages sent before establishment
 * are QUEUED (subject to queue_bytes) and flushed once the side channel is up;
 * if the handshake fails, or the host does not grant the side channel, they are
 * discarded and recv/service return -1. key_len must be 32. (Blocking with a
 * 32-byte key: connect_start, then pompom_dgram_connect_poll(d, -1).)
 */
pompom_dgram_t *pompom_dgram_connect_start(const uint8_t *key, size_t key_len, const char *host,
                                           uint16_t port, const pompom_dgram_config_t *cfg);

/* Returns POMPOM_CONNECT_PENDING / _ESTABLISHED / _FAILED (host endpoints: established). */
int pompom_dgram_connect_poll(pompom_dgram_t *d, int timeout_ms);

/* The UDP socket of the underlying host/client, for poll/select/epoll. */
intptr_t pompom_dgram_socket(const pompom_dgram_t *d);

/*
 * Queue a message (len >= 1). peer is ignored on a client.
 * Returns 0, or -1 (unknown peer, no side channel, too large, bad class).
 */
int pompom_dgram_send(pompom_dgram_t *d, uint32_t peer, uint8_t cls,
                      const uint8_t *msg, size_t len);

/* Host: queue to every peer. Returns 0 if all queued, else -1. */
int pompom_dgram_broadcast(pompom_dgram_t *d, uint8_t cls,
                           const uint8_t *msg, size_t len);

/*
 * Wait up to timeout_ms for a complete message, servicing ticks, acks and
 * expiry meanwhile. Returns bytes copied into buf (truncated to bufsize;
 * info->len has the full size), 0 on timeout, -1 on error/disconnect.
 */
int pompom_dgram_recv(pompom_dgram_t *d, pompom_dgram_msg_t *info,
                      uint8_t *buf, size_t bufsize, int timeout_ms);

/* Only once cfg.whole_message was set to 1 at creation. Sends msg as one or
 * more main-channel packets; pompom_dgram_recv on the far end returns it
 * whole, with cls = POMPOM_DG_MAIN, once every piece has arrived. 0 on
 * success, or -1 if msg does not fit in max_message, or a send failed partway
 * through — in which case, same as any lost main-channel packet, the peer is
 * left with a stalled partial message (net.h: "a lost packet stalls the
 * session"); this layer adds no retry. Host: peer is the peer id; client:
 * ignored. */
int pompom_dgram_send_whole(pompom_dgram_t *d, uint32_t peer, const uint8_t *msg, size_t len);

/* Run due ticks, acks and expiry without receiving. Returns ms until next due work,
 * or -1 if a client's handshake failed. */
int pompom_dgram_service(pompom_dgram_t *d);

/* Per-peer statistics (peer ignored on a client). 0 or -1. */
int pompom_dgram_stats(const pompom_dgram_t *d, uint32_t peer, pompom_dgram_stats_t *out);

int pompom_dgram_peer_count(const pompom_dgram_t *d);

/* Underlying transports (the other is NULL), e.g. for main-channel sends. */
pompom_host_t   *pompom_dgram_host_handle(pompom_dgram_t *d);
pompom_client_t *pompom_dgram_client_handle(pompom_dgram_t *d);

#endif
