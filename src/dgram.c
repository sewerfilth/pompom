#include "pompom/dgram.h"
#include "pompom/proto.h"
#include "pmap.h"
#include "ptime.h"

#include <stdlib.h>
#include <string.h>

/*
 * Side-channel payload kinds:
 *   FRAG: [kind:1][cls:1][msg_id:4][idx:2][cnt:2][data]
 *   SACK: [kind:1][top:4][bits:8]                  (receiver's replay window)
 */
#define DG_KIND_FRAG   0x01
#define DG_KIND_SACK   0x02
#define DG_FRAG_HDR    10
#define DG_FRAG_DATA   (POMPOM_MAX_PAYLOAD - DG_FRAG_HDR)
#define DG_SACK_LEN    13
#define DG_WIRE_OVERHEAD (POMPOM_HDR_SIZE + POMPOM_TAG_SIZE + 28)   /* pompom header + tag + IP/UDP, for rate accounting */

/* cfg.whole_message framing, main channel only: magic:4 "PDW1" | total:4 |
 * index:4 | whole_len:8 | piece_len:4, then piece_len bytes of data. Pieces
 * arrive in order (the main channel is lockstep), so no bitmap is needed. */
#define DG_WHOLE_MAGIC   "PDW1"
#define DG_WHOLE_HDR     24
#define DG_WHOLE_DATA    (POMPOM_MAX_PAYLOAD - DG_WHOLE_HDR)

/* Send records by seq. An ack for a seq more than this many sends old finds its
 * slot reused and is ignored (no RTT sample, no loss/ack accounting), so this
 * bounds the in-flight packets the controller can see: 1024 ≈ 1.4 MB in flight. */
#define DG_SENT_RING   1024
#define DG_REASM_SLOTS 8
#define DG_GC_MS       250
#define DG_MINRTT_WIN_MS 10000   /* min RTT = min over this window and the previous one */
#define DG_DELAY_SLACK_MS 5

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)(v >> 16)); put16(p + 2, (uint16_t)v); }
static uint16_t get16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t get32(const uint8_t *p) { return ((uint32_t)get16(p) << 16) | get16(p + 2); }
static void put64(uint8_t *p, uint64_t v) { put32(p, (uint32_t)(v >> 32)); put32(p + 4, (uint32_t)v); }
static uint64_t get64(const uint8_t *p) { return (uint64_t)get32(p) << 32 | get32(p + 4); }

typedef struct dg_frag {
    struct dg_frag *next;
    uint16_t        len;
    uint8_t         data[];
} dg_frag_t;

typedef struct {
    dg_frag_t *head, *tail;
    size_t     bytes;
} dg_queue_t;

typedef struct {
    uint32_t seq;
    uint32_t bytes;
    uint64_t sent_ms;
    uint8_t  ctl;      /* ack packet: feeds the rate controller, not the data stats */
} dg_sent_t;

typedef struct {
    uint8_t   used;
    uint8_t   cls;
    uint16_t  cnt, got;
    uint32_t  msg_id;
    uint32_t  last_len;
    uint64_t  first_ms;
    uint64_t *have;    /* bitmap, ceil(cnt/64) words */
    uint8_t  *buf;     /* cnt * DG_FRAG_DATA */
} dg_reasm_t;

typedef struct {
    uint32_t      id;
    dg_queue_t    q[POMPOM_DG_CLASSES];
    uint32_t      next_msg_id;

    /* congestion control */
    int64_t       tokens;          /* bytes; may dip negative (CRITICAL) */
    uint64_t      refill_ms;
    uint32_t      rate, ssthresh;
    uint32_t      srtt_ms;
    uint32_t      last_rtt_ms;                 /* latest sample (0 = none) */
    uint32_t      min_rtt_cur, min_rtt_prev;   /* UINT32_MAX = none */
    uint64_t      min_rtt_win_ms;
    uint64_t      last_md_ms;
    pompom_sack_t sack;
    dg_sent_t     sent[DG_SENT_RING];

    /* ack reporting */
    uint32_t      rx_since_sack;
    uint64_t      last_sack_ms;

    dg_reasm_t    reasm[DG_REASM_SLOTS];

    /* cfg.whole_message: the main-channel piece in progress, if any */
    uint8_t       whole_active;
    uint32_t      whole_total, whole_index;
    uint64_t      whole_len;
    uint8_t      *whole_buf;

    pompom_dgram_stats_t st;
} dg_peer_t;

struct pompom_dgram {
    pompom_host_t        *host;
    pompom_client_t      *client;
    pompom_dgram_config_t cfg;
    pp_map_t              peers;     /* host: hash(id) → dg_peer_t* */
    dg_peer_t            *solo;      /* client */
    uint64_t              next_due[POMPOM_DG_CLASSES];
    uint64_t              last_gc_ms;
    uint32_t              max_frags;
    int                   conn;      /* client: POMPOM_CONNECT_* incl. side-channel check */
};

/* Client: advance the handshake; established only with the side channel granted. */
static int client_ready(pompom_dgram_t *d, int timeout_ms) {
    if (d->host || d->conn != POMPOM_CONNECT_PENDING) return d->host ? POMPOM_CONNECT_ESTABLISHED : d->conn;
    int r = pompom_client_handshake_poll(d->client, timeout_ms);
    if (r == POMPOM_CONNECT_ESTABLISHED && !pompom_client_side(d->client))
        r = POMPOM_CONNECT_FAILED;
    if (r == POMPOM_CONNECT_ESTABLISHED) {
        /* the queue waited; don't let the wait count as banked tokens */
        d->solo->refill_ms = d->solo->last_sack_ms = pp_now_ms();
    }
    if (r == POMPOM_CONNECT_FAILED) {
        for (int c = 0; c < POMPOM_DG_CLASSES; c++) {
            dg_frag_t *f = d->solo->q[c].head;
            while (f) { dg_frag_t *nx = f->next; free(f); f = nx; }
            memset(&d->solo->q[c], 0, sizeof(d->solo->q[c]));
        }
    }
    d->conn = r;
    return r;
}

/* ---- config ---- */

void pompom_dgram_config_default(pompom_dgram_config_t *c) {
    static const uint32_t ticks[POMPOM_DG_CLASSES]  = { 0, 10, 33, 100 };
    static const uint32_t queues[POMPOM_DG_CLASSES] = { 256u << 10, 2u << 20, 2u << 20, 8u << 20 };
    memset(c, 0, sizeof(*c));
    memcpy(c->tick_ms, ticks, sizeof(ticks));
    memcpy(c->queue_bytes, queues, sizeof(queues));
    c->max_message      = 1u << 20;
    c->reasm_timeout_ms = 3000;
    c->init_rate        = 256u << 10;
    c->min_rate         = 16u << 10;
    c->max_rate         = 100u << 20;
    c->sack_interval_ms = 20;
}

/* ---- transport ---- */

static int tx_side(pompom_dgram_t *d, uint32_t peer, const uint8_t *p, size_t n, uint32_t *seq) {
    return d->host ? pompom_host_send_side(d->host, peer, p, n, seq)
                   : pompom_client_send_side(d->client, p, n, seq);
}

/* ---- peers ---- */

static int peer_eq(const void *val, const void *key) {
    return ((const dg_peer_t *)val)->id == *(const uint32_t *)key;
}

static dg_peer_t *peer_new(pompom_dgram_t *d, uint32_t id) {
    dg_peer_t *P = calloc(1, sizeof(*P));
    if (!P) return NULL;
    P->id = id;
    P->rate = d->cfg.init_rate;
    P->ssthresh = d->cfg.max_rate;
    P->refill_ms = P->last_sack_ms = P->min_rtt_win_ms = pp_now_ms();
    P->min_rtt_cur = P->min_rtt_prev = UINT32_MAX;
    return P;
}

static uint32_t min_rtt(const dg_peer_t *P) {
    return P->min_rtt_cur < P->min_rtt_prev ? P->min_rtt_cur : P->min_rtt_prev;
}

static void rtt_sample(dg_peer_t *P, uint32_t rtt, uint64_t now) {
    P->srtt_ms = P->srtt_ms ? (7 * P->srtt_ms + rtt) / 8 : (rtt ? rtt : 1);
    if (rtt == 0) rtt = 1;
    P->last_rtt_ms = rtt;
    if (now - P->min_rtt_win_ms >= DG_MINRTT_WIN_MS) {   /* two-bucket windowed min */
        P->min_rtt_prev = P->min_rtt_cur;
        P->min_rtt_cur = rtt;
        P->min_rtt_win_ms = now;
    } else if (rtt < P->min_rtt_cur) {
        P->min_rtt_cur = rtt;
    }
}

static void peer_free(dg_peer_t *P) {
    for (int c = 0; c < POMPOM_DG_CLASSES; c++) {
        dg_frag_t *f = P->q[c].head;
        while (f) { dg_frag_t *nx = f->next; free(f); f = nx; }
    }
    for (int i = 0; i < DG_REASM_SLOTS; i++) { free(P->reasm[i].have); free(P->reasm[i].buf); }
    free(P->whole_buf);
    free(P);
}

static dg_peer_t *peer_get(pompom_dgram_t *d, uint32_t id, int create) {
    if (d->client) return d->solo;
    dg_peer_t *P = pp_map_get(&d->peers, pp_hash64(id), peer_eq, &id);
    if (P || !create) return P;
    if (pompom_host_peer_side(d->host, id) != 1) return NULL;
    P = peer_new(d, id);
    if (P && pp_map_put(&d->peers, pp_hash64(id), P) < 0) { peer_free(P); P = NULL; }
    return P;
}

/* ---- create / destroy ---- */

static pompom_dgram_t *dgram_new(const pompom_dgram_config_t *cfg) {
    pompom_dgram_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    if (cfg) d->cfg = *cfg; else pompom_dgram_config_default(&d->cfg);
    if (d->cfg.min_rate == 0) d->cfg.min_rate = 1;
    if (d->cfg.max_rate < d->cfg.min_rate) d->cfg.max_rate = d->cfg.min_rate;
    if (d->cfg.init_rate < d->cfg.min_rate) d->cfg.init_rate = d->cfg.min_rate;
    if (d->cfg.sack_interval_ms == 0) d->cfg.sack_interval_ms = 1;
    uint64_t mf = ((uint64_t)d->cfg.max_message + DG_FRAG_DATA - 1) / DG_FRAG_DATA;
    d->max_frags = mf > 0xFFFF ? 0xFFFF : (uint32_t)mf;
    d->last_gc_ms = pp_now_ms();
    return d;
}

/* Datagram mode over a host; takes the host (NULL passes through as failure). */
static pompom_dgram_t *dgram_serve(pompom_host_t *host, const pompom_dgram_config_t *cfg) {
    if (!host) return NULL;
    pompom_dgram_t *d = dgram_new(cfg);
    if (!d) { pompom_host_destroy(host); return NULL; }
    d->host = host;
    pompom_host_offer_side(d->host);
    pompom_host_set_max_peers(d->host, d->cfg.max_peers);
    pompom_host_set_idle_timeout(d->host, d->cfg.idle_timeout_ms);
    pompom_host_set_sim_loss(d->host, d->cfg.sim_loss_ppm);
    return d;
}

pompom_dgram_t *pompom_dgram_host_key(const uint8_t *key, size_t key_len, uint16_t port,
                                      const pompom_dgram_config_t *cfg) {
    return dgram_serve(pompom_host_create_key(key, key_len, port), cfg);
}

pompom_dgram_t *pompom_dgram_host_bind(const uint8_t *key, size_t key_len,
                                       const char *bind_addr, uint16_t port,
                                       const pompom_dgram_config_t *cfg) {
    return dgram_serve(pompom_host_create_bind(key, key_len, bind_addr, port), cfg);
}

pompom_dgram_t *pompom_dgram_connect_start(const uint8_t *key, size_t key_len, const char *host,
                                           uint16_t port, const pompom_dgram_config_t *cfg) {
    pompom_dgram_t *d = dgram_new(cfg);
    if (!d) return NULL;
    d->client = pompom_client_start(key, key_len, host, port, POMPOM_CLIENT_SIDE);
    if (!d->client || !(d->solo = peer_new(d, 0))) {
        pompom_client_destroy(d->client);
        free(d);
        return NULL;
    }
    d->conn = POMPOM_CONNECT_PENDING;
    pompom_client_set_sim_loss(d->client, d->cfg.sim_loss_ppm);
    return d;
}

int pompom_dgram_connect_poll(pompom_dgram_t *d, int timeout_ms) {
    return client_ready(d, timeout_ms);
}

intptr_t pompom_dgram_socket(const pompom_dgram_t *d) {
    return d->host ? pompom_host_socket(d->host) : pompom_client_socket(d->client);
}

void pompom_dgram_destroy(pompom_dgram_t *d) {
    if (!d) return;
    for (size_t i = 0; i < d->peers.cap; i++)
        if (d->peers.slots[i].val) peer_free(d->peers.slots[i].val);
    pp_map_free(&d->peers);
    if (d->solo) peer_free(d->solo);
    pompom_host_destroy(d->host);
    pompom_client_destroy(d->client);
    free(d);
}

/* ---- send path ---- */

static void refill(pompom_dgram_t *d, dg_peer_t *P, uint64_t now) {
    int64_t cap = (int64_t)P->rate / 10;                    /* 100 ms of burst */
    int64_t mtu2 = 2 * (POMPOM_MAX_PAYLOAD + DG_WIRE_OVERHEAD);
    if (cap < mtu2) cap = mtu2;
    (void)d;
    P->tokens += (int64_t)((uint64_t)P->rate * (now - P->refill_ms) / 1000);
    P->refill_ms = now;
    if (P->tokens > cap) P->tokens = cap;
}

static void flush_class(pompom_dgram_t *d, dg_peer_t *P, int c, uint64_t now) {
    dg_queue_t *q = &P->q[c];
    while (q->head) {
        dg_frag_t *f = q->head;
        int64_t cost = f->len + DG_WIRE_OVERHEAD;
        if (c != POMPOM_DG_CRITICAL && P->tokens < cost) break;

        uint32_t seq = 0;
        if (tx_side(d, P->id, f->data, f->len, &seq) == 0) {
            dg_sent_t *e = &P->sent[seq % DG_SENT_RING];
            e->seq = seq; e->bytes = (uint32_t)cost; e->sent_ms = now; e->ctl = 0;
            P->st.sent_pkts++;
            P->st.sent_bytes += (uint64_t)cost;
        } else {
            P->st.dropped_frags[c]++;
        }
        P->tokens -= cost;

        q->head = f->next;
        if (!q->head) q->tail = NULL;
        q->bytes -= f->len;
        free(f);
    }
}

static void flush_peer(pompom_dgram_t *d, dg_peer_t *P, const uint8_t *due, uint64_t now) {
    if (d->client && d->conn != POMPOM_CONNECT_ESTABLISHED)
        return;   /* queued until the handshake completes */
    refill(d, P, now);
    for (int c = 0; c < POMPOM_DG_CLASSES; c++)   /* strict priority */
        if (due[c]) flush_class(d, P, c, now);
    /* CRITICAL may overdraw, but never bank more than one burst of debt */
    int64_t floor = -(int64_t)(P->rate / 10 + 2 * (POMPOM_MAX_PAYLOAD + DG_WIRE_OVERHEAD));
    if (P->tokens < floor) P->tokens = floor;
}

static int enqueue(pompom_dgram_t *d, dg_peer_t *P, uint8_t cls,
                   const uint8_t *msg, size_t len, uint64_t now) {
    size_t cnt = (len + DG_FRAG_DATA - 1) / DG_FRAG_DATA;
    uint32_t id = ++P->next_msg_id;
    dg_queue_t *q = &P->q[cls];

    for (size_t i = 0; i < cnt; i++) {
        size_t off = i * DG_FRAG_DATA;
        size_t n = len - off < DG_FRAG_DATA ? len - off : DG_FRAG_DATA;
        dg_frag_t *f = malloc(sizeof(*f) + DG_FRAG_HDR + n);
        if (!f) return -1;
        f->next = NULL;
        f->len = (uint16_t)(DG_FRAG_HDR + n);
        f->data[0] = DG_KIND_FRAG;
        f->data[1] = cls;
        put32(f->data + 2, id);
        put16(f->data + 6, (uint16_t)i);
        put16(f->data + 8, (uint16_t)cnt);
        memcpy(f->data + DG_FRAG_HDR, msg + off, n);
        if (q->tail) q->tail->next = f; else q->head = f;
        q->tail = f;
        q->bytes += f->len;
    }

    /* Over the cap: shed oldest fragments (latest data wins). */
    while (q->bytes > d->cfg.queue_bytes[cls] && q->head) {
        dg_frag_t *f = q->head;
        q->head = f->next;
        if (!q->head) q->tail = NULL;
        q->bytes -= f->len;
        free(f);
        P->st.dropped_frags[cls]++;
    }

    if (d->cfg.tick_ms[cls] == 0) {
        uint8_t due[POMPOM_DG_CLASSES] = {0};
        due[cls] = 1;
        flush_peer(d, P, due, now);
    }
    return 0;
}

int pompom_dgram_send(pompom_dgram_t *d, uint32_t peer, uint8_t cls,
                      const uint8_t *msg, size_t len) {
    if (cls >= POMPOM_DG_CLASSES || len == 0 || len > d->cfg.max_message)
        return -1;
    if (len + ((len + DG_FRAG_DATA - 1) / DG_FRAG_DATA) * DG_FRAG_HDR > d->cfg.queue_bytes[cls])
        return -1;   /* would be shed before it could leave */
    dg_peer_t *P = peer_get(d, peer, 1);
    if (!P) return -1;
    return enqueue(d, P, cls, msg, len, pp_now_ms());
}

int pompom_dgram_send_whole(pompom_dgram_t *d, uint32_t peer, const uint8_t *msg, size_t len) {
    if (!d->cfg.whole_message || (len && !msg) || len > d->cfg.max_message) return -1;
    uint32_t total = len ? (uint32_t)((len + DG_WHOLE_DATA - 1) / DG_WHOLE_DATA) : 1;
    uint8_t pkt[POMPOM_MAX_PAYLOAD];
    for (uint32_t i = 0; i < total; i++) {
        size_t off = (size_t)i * DG_WHOLE_DATA;
        size_t n = i + 1 < total ? DG_WHOLE_DATA : len - off;
        memcpy(pkt, DG_WHOLE_MAGIC, 4);
        put32(pkt + 4, total);
        put32(pkt + 8, i);
        put64(pkt + 12, (uint64_t)len);
        put32(pkt + 20, (uint32_t)n);
        if (n) memcpy(pkt + DG_WHOLE_HDR, msg + off, n);
        int r = d->host ? pompom_host_send(d->host, peer, pkt, DG_WHOLE_HDR + n)
                        : pompom_client_send(d->client, pkt, DG_WHOLE_HDR + n);
        if (r < 0) return -1;
    }
    return 0;
}

int pompom_dgram_broadcast(pompom_dgram_t *d, uint8_t cls,
                           const uint8_t *msg, size_t len) {
    if (!d->host) return pompom_dgram_send(d, 0, cls, msg, len);
    int n = pompom_host_peer_count(d->host);
    if (n <= 0) return 0;
    uint32_t *ids = malloc((size_t)n * sizeof(*ids));
    if (!ids) return -1;
    size_t got = pompom_host_peers(d->host, ids, (size_t)n);
    int err = 0;
    for (size_t i = 0; i < got; i++)
        if (pompom_dgram_send(d, ids[i], cls, msg, len) < 0) err = -1;
    free(ids);
    return err;
}

/* ---- acks + congestion control ---- */

static void send_sack(pompom_dgram_t *d, dg_peer_t *P, uint64_t now) {
    pompom_replay_t w;
    int ok = d->host ? pompom_host_peer_window(d->host, P->id, &w)
                     : pompom_client_window(d->client, &w);
    if (ok < 0) return;
    uint8_t pkt[DG_SACK_LEN];
    pkt[0] = DG_KIND_SACK;
    put32(pkt + 1, w.top);
    put32(pkt + 5, (uint32_t)(w.bits >> 32));
    put32(pkt + 9, (uint32_t)w.bits);
    uint32_t seq = 0;
    if (tx_side(d, P->id, pkt, sizeof(pkt), &seq) == 0) {
        dg_sent_t *e = &P->sent[seq % DG_SENT_RING];
        e->seq = seq; e->bytes = DG_SACK_LEN + DG_WIRE_OVERHEAD; e->sent_ms = now; e->ctl = 1;
    }
    P->rx_since_sack = 0;
    P->last_sack_ms = now;
}

static void on_sack(pompom_dgram_t *d, dg_peer_t *P, const uint8_t *p, uint64_t now) {
    uint32_t top  = get32(p + 1);
    uint64_t bits = ((uint64_t)get32(p + 5) << 32) | get32(p + 9);
    uint64_t na, nl;
    if (top > P->sack.top + DG_SENT_RING * 4u && P->sack.top != 0)
        return;   /* implausible jump */
    if (pompom_sack_merge(&P->sack, top, bits, &na, &nl) < 0)
        return;

    uint64_t acked_bytes = 0;
    for (uint64_t m = na; m; m &= m - 1) {
        unsigned i = (unsigned)__builtin_ctzll(m);
        uint32_t seq = top - i;
        const dg_sent_t *e = &P->sent[seq % DG_SENT_RING];
        if (e->seq != seq) continue;
        acked_bytes += e->bytes;
        if (!e->ctl) P->st.acked_pkts++;
        if (m == na)     /* lowest bit = newest seq → freshest RTT sample */
            rtt_sample(P, (uint32_t)(now - e->sent_ms), now);
    }
    uint32_t lost = (uint32_t)__builtin_popcountll(nl);   /* any loss is a congestion signal */
    for (uint64_t m = nl; m; m &= m - 1) {
        uint32_t seq = top - (unsigned)__builtin_ctzll(m);
        const dg_sent_t *e = &P->sent[seq % DG_SENT_RING];
        if (e->seq == seq && !e->ctl) P->st.lost_pkts++;
    }

    uint32_t srtt = P->srtt_ms ? P->srtt_ms : 100;
    const pompom_dgram_config_t *c = &d->cfg;

    /*
     * delay signal: queueing shows up as RTT rising above the path's min RTT.
     * The latest sample stops growth at once (srtt lags slow start's doubling by
     * several RTTs); the backoff below waits for srtt, so one noisy sample only
     * pauses growth.
     */
    int delayed = 0, hold = 0;
    uint64_t thr_ms = 0;
    uint32_t base = min_rtt(P);
    if (c->delay_pct && base != UINT32_MAX && P->srtt_ms) {
        uint64_t floor = (uint64_t)base + c->sack_interval_ms + DG_DELAY_SLACK_MS;
        thr_ms = (uint64_t)base * c->delay_pct / 100;
        if (thr_ms < floor) thr_ms = floor;
        delayed = P->srtt_ms > thr_ms;
        hold    = P->last_rtt_ms > thr_ms;
    }

    if (lost && now - P->last_md_ms >= (srtt < 20 ? 20 : srtt)) {
        /* multiplicative decrease, once per RTT */
        uint32_t r = (uint32_t)((uint64_t)P->rate * 7 / 10);
        P->rate = P->ssthresh = r < c->min_rate ? c->min_rate : r;
        P->last_md_ms = now;
    } else if (delayed) {
        /* no increase; leave slow start; decrease once per srtt, scaled by how far
         * srtt is over the threshold: ×15/16 when barely over, at most ×1/2 */
        P->ssthresh = P->rate;
        if (now - P->last_md_ms >= (srtt < 20 ? 20 : srtt)) {
            uint64_t num = thr_ms, den = P->srtt_ms;
            if (num * 16 > den * 15) num = den * 15 / 16;
            if (num * 2 < den)       num = den / 2;
            uint32_t r = (uint32_t)((uint64_t)P->rate * num / den);
            P->rate = P->ssthresh = r < c->min_rate ? c->min_rate : r;
            P->last_md_ms = now;
            P->st.delay_backoffs++;
        }
    } else if (hold) {
        P->ssthresh = P->rate;   /* queue building: leave slow start, don't grow */
    } else if (!lost && acked_bytes) {
        uint64_t inc = P->rate < P->ssthresh
            ? acked_bytes * 1000 / srtt                                             /* slow start: ~2x per RTT */
            : (uint64_t)POMPOM_MAX_PAYLOAD * acked_bytes * 1000 / ((uint64_t)P->rate * srtt + 1);  /* +1 MTU/s per RTT */
        uint64_t r = (uint64_t)P->rate + (inc ? inc : 1);
        P->rate = r > c->max_rate ? c->max_rate : (uint32_t)r;
    }
}

/* ---- receive path ---- */

static void reasm_drop(dg_reasm_t *r) {
    free(r->have); free(r->buf);
    memset(r, 0, sizeof(*r));
}

static int deliver(pompom_dgram_msg_t *info, uint8_t *buf, size_t bufsize,
                   uint32_t peer, uint8_t cls, const uint8_t *msg, size_t len) {
    size_t copy = len < bufsize ? len : bufsize;
    if (copy) memcpy(buf, msg, copy);
    if (info) { info->peer = peer; info->cls = cls; info->len = len; }
    return (int)copy;
}

/* Returns bytes delivered (> 0) when this fragment completes a message, else 0. */
static int on_frag(pompom_dgram_t *d, dg_peer_t *P, const uint8_t *p, size_t n,
                   pompom_dgram_msg_t *info, uint8_t *buf, size_t bufsize, uint64_t now) {
    uint8_t  cls = p[1];
    uint32_t id  = get32(p + 2);
    uint16_t idx = get16(p + 6);
    uint16_t cnt = get16(p + 8);
    size_t   dl  = n - DG_FRAG_HDR;
    const uint8_t *data = p + DG_FRAG_HDR;

    if (cls >= POMPOM_DG_CLASSES || cnt == 0 || idx >= cnt || cnt > d->max_frags || dl == 0)
        return 0;
    if (idx + 1 < cnt && dl != DG_FRAG_DATA)
        return 0;

    if (cnt == 1) {
        P->st.msgs_delivered++;
        return deliver(info, buf, bufsize, P->id, cls, data, dl);
    }

    dg_reasm_t *r = NULL, *oldest = &P->reasm[0], *free_slot = NULL;
    for (int i = 0; i < DG_REASM_SLOTS; i++) {
        dg_reasm_t *s = &P->reasm[i];
        if (!s->used) { if (!free_slot) free_slot = s; continue; }
        if (s->msg_id == id) { r = s; break; }
        if (!oldest->used || s->first_ms < oldest->first_ms) oldest = s;
    }
    if (!r) {
        if (!free_slot) { reasm_drop(oldest); P->st.msgs_expired++; free_slot = oldest; }
        r = free_slot;
        r->have = calloc(((size_t)cnt + 63) / 64, sizeof(uint64_t));
        r->buf  = malloc((size_t)cnt * DG_FRAG_DATA);
        if (!r->have || !r->buf) { reasm_drop(r); return 0; }
        r->used = 1; r->cls = cls; r->cnt = cnt; r->msg_id = id; r->first_ms = now;
    }
    if (r->cnt != cnt || r->cls != cls) return 0;

    uint64_t bit = (uint64_t)1 << (idx & 63);
    if (r->have[idx >> 6] & bit) return 0;
    r->have[idx >> 6] |= bit;
    memcpy(r->buf + (size_t)idx * DG_FRAG_DATA, data, dl);
    if (idx + 1 == cnt) r->last_len = (uint32_t)dl;
    if (++r->got < cnt) return 0;

    size_t total = (size_t)(cnt - 1) * DG_FRAG_DATA + r->last_len;
    int rc = deliver(info, buf, bufsize, P->id, cls, r->buf, total);
    P->st.msgs_delivered++;
    reasm_drop(r);
    return rc > 0 ? rc : 1;   /* bufsize 0 still counts as delivered */
}

/* ---- service loop ---- */

static void service_peer(pompom_dgram_t *d, dg_peer_t *P, const uint8_t *due, uint64_t now, int gc) {
    flush_peer(d, P, due, now);
    if (P->rx_since_sack && now - P->last_sack_ms >= d->cfg.sack_interval_ms)
        send_sack(d, P, now);
    if (gc) {
        for (int i = 0; i < DG_REASM_SLOTS; i++) {
            dg_reasm_t *r = &P->reasm[i];
            if (r->used && now - r->first_ms >= d->cfg.reasm_timeout_ms) {
                reasm_drop(r);
                P->st.msgs_expired++;
            }
        }
    }
}

int pompom_dgram_service(pompom_dgram_t *d) {
    if (d->client) {
        int r = client_ready(d, 0);
        if (r == POMPOM_CONNECT_FAILED) return -1;
        if (r == POMPOM_CONNECT_PENDING) return 10;   /* HELLO retransmits run inside the poll */
    }
    uint64_t now = pp_now_ms();
    uint8_t due[POMPOM_DG_CLASSES];
    uint64_t wake = now + d->cfg.sack_interval_ms;

    for (int c = 0; c < POMPOM_DG_CLASSES; c++) {
        due[c] = now >= d->next_due[c];
        if (due[c]) d->next_due[c] = now + d->cfg.tick_ms[c];
        if (d->cfg.tick_ms[c] && d->next_due[c] < wake) wake = d->next_due[c];
    }

    int gc = now - d->last_gc_ms >= DG_GC_MS;
    if (gc) d->last_gc_ms = now;
    if (d->last_gc_ms + DG_GC_MS < wake) wake = d->last_gc_ms + DG_GC_MS;

    int backlog = 0;
    if (d->solo) {
        service_peer(d, d->solo, due, now, gc);
        for (int c = 0; c < POMPOM_DG_CLASSES; c++) backlog |= d->solo->q[c].head != NULL;
    }
    for (size_t i = 0; i < d->peers.cap; ) {
        dg_peer_t *P = d->peers.slots[i].val;
        if (!P) { i++; continue; }
        if (gc && pompom_host_peer_side(d->host, P->id) < 0) {   /* host dropped it */
            pp_map_del(&d->peers, pp_hash64(P->id), P);
            peer_free(P);
            continue;   /* backward shift may have moved an entry into slot i */
        }
        service_peer(d, P, due, now, gc);
        for (int c = 0; c < POMPOM_DG_CLASSES; c++) backlog |= P->q[c].head != NULL;
        i++;
    }

    /* token-starved backlog: come back soon rather than at the next tick */
    if (backlog && now + 5 < wake) wake = now + 5;
    return (int)(wake - now);
}

/* Pieces of a cfg.whole_message main-channel message. Returns bytes
 * delivered (> 0) once the last piece lands, else 0. A malformed or
 * out-of-order piece resets whatever was in progress and is otherwise
 * silent — same as any lost main-channel packet, the partial message is
 * simply gone (net.h: "a lost packet stalls the session"); no disconnect. */
static int on_whole(pompom_dgram_t *d, dg_peer_t *P, const uint8_t *pkt, size_t n,
                    pompom_dgram_msg_t *info, uint8_t *buf, size_t bufsize) {
    int bad = n < DG_WHOLE_HDR || memcmp(pkt, DG_WHOLE_MAGIC, 4) != 0;
    uint32_t total = 0, index = 0, piece_len = 0;
    uint64_t whole_len = 0;
    if (!bad) {
        total = get32(pkt + 4); index = get32(pkt + 8);
        whole_len = get64(pkt + 12); piece_len = get32(pkt + 20);
        bad = !total || index >= total || piece_len > DG_WHOLE_DATA ||
              n != DG_WHOLE_HDR + (size_t)piece_len || whole_len > d->cfg.max_message ||
              whole_len > (uint64_t)total * DG_WHOLE_DATA;
    }
    if (!bad && index == 0) {
        free(P->whole_buf);
        P->whole_buf = malloc(whole_len ? whole_len : 1);
        bad = !P->whole_buf;
        if (!bad) { P->whole_active = 1; P->whole_total = total; P->whole_len = whole_len; P->whole_index = 0; }
    } else if (!bad) {
        bad = !P->whole_active || index != P->whole_index || total != P->whole_total ||
              whole_len != P->whole_len;
    }
    if (bad) {
        free(P->whole_buf);
        P->whole_buf = NULL;
        P->whole_active = 0;
        return 0;
    }
    size_t off = (size_t)index * DG_WHOLE_DATA;
    if (piece_len) memcpy(P->whole_buf + off, pkt + DG_WHOLE_HDR, piece_len);
    P->whole_index = index + 1;
    if (P->whole_index < P->whole_total) return 0;

    int r = deliver(info, buf, bufsize, d->host ? P->id : 0, POMPOM_DG_MAIN,
                    P->whole_buf, (size_t)P->whole_len);
    free(P->whole_buf);
    P->whole_buf = NULL;
    P->whole_active = 0;
    return r;
}

int pompom_dgram_recv(pompom_dgram_t *d, pompom_dgram_msg_t *info,
                      uint8_t *buf, size_t bufsize, int timeout_ms) {
    int64_t deadline = pp_deadline(timeout_ms);
    uint8_t pkt[POMPOM_MAX_PAYLOAD];

    for (;;) {
        int wait = pompom_dgram_service(d);
        if (wait < 0) return -1;
        int left = pp_remaining_ms(deadline);
        if (left >= 0 && left < wait) wait = left;

        uint32_t peer = 0;
        uint8_t chan = POMPOM_CHAN_MAIN;
        int n = d->host ? pompom_host_recv_ex(d->host, &peer, pkt, sizeof(pkt), wait, &chan)
                        : pompom_client_recv_ex(d->client, pkt, sizeof(pkt), wait, &chan);
        if (n < 0) return -1;

        if (n > 0) {
            uint64_t now = pp_now_ms();
            dg_peer_t *P = peer_get(d, peer, 1);
            if (chan == POMPOM_CHAN_MAIN) {
                if (!d->cfg.whole_message)
                    return deliver(info, buf, bufsize, d->host ? peer : 0,
                                   POMPOM_DG_MAIN, pkt, (size_t)n);
                if (P) {
                    int r = on_whole(d, P, pkt, (size_t)n, info, buf, bufsize);
                    if (r > 0) return r;
                }
                goto next;
            }
            if (P) {
                P->rx_since_sack++;
                if (pkt[0] == DG_KIND_SACK && n >= DG_SACK_LEN) {
                    on_sack(d, P, pkt, now);
                } else if (pkt[0] == DG_KIND_FRAG && n > DG_FRAG_HDR) {
                    int r = on_frag(d, P, pkt, (size_t)n, info, buf, bufsize, now);
                    if (r > 0) return r;
                }
            }
        }
next:
        if (deadline >= 0 && pp_remaining_ms(deadline) == 0) {
            pompom_dgram_service(d);
            return 0;
        }
    }
}

/* ---- introspection ---- */

int pompom_dgram_stats(const pompom_dgram_t *d, uint32_t peer, pompom_dgram_stats_t *out) {
    const dg_peer_t *P = d->client ? d->solo
                                   : pp_map_get(&d->peers, pp_hash64(peer), peer_eq, &peer);
    if (!P) return -1;
    *out = P->st;
    out->rate = P->rate;
    out->srtt_ms = P->srtt_ms;
    out->min_rtt_ms = min_rtt(P) == UINT32_MAX ? 0 : min_rtt(P);
    for (int c = 0; c < POMPOM_DG_CLASSES; c++) out->queued_bytes[c] = P->q[c].bytes;
    return 0;
}

int pompom_dgram_peer_count(const pompom_dgram_t *d) {
    return d->host ? pompom_host_peer_count(d->host) : 1;
}

pompom_host_t   *pompom_dgram_host_handle(pompom_dgram_t *d)   { return d->host; }
pompom_client_t *pompom_dgram_client_handle(pompom_dgram_t *d) { return d->client; }
