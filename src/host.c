#include "pompom/net.h"
#include "pompom/proto.h"
#include "pompom/compat.h"
#include "pmap.h"
#include "ptime.h"
#include "prand.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* One cookie secret per rotation period (see pompom_host_set_cookie_mode). */
typedef struct {
    uint8_t  live;
    uint8_t  key[8], base[4];   /* pompom PRF for the per-cookie pad s */
    uint8_t  r[16];             /* Poly1305 multiplier, fixed per secret */
    uint32_t epoch;
} cookie_secret_t;

typedef struct {
    struct sockaddr_storage addr;
    socklen_t               addr_len;
    uint64_t                addr_hash;
    pompom_session_t        session;
    uint32_t                id;
    uint64_t                last_seen_ms;
    uint8_t                 confirmed;   /* sent a packet whose tag verified */
} peer_t;

struct pompom_host {
    pp_socket_t fd;
    uint8_t     key[32];     /* PSK, key_len bytes */
    size_t      key_len;
    pp_map_t    by_id;       /* hash(id)   → peer_t* */
    pp_map_t    by_addr;     /* hash(addr) → peer_t* */
    uint32_t    next_id;
    int         peer_count;
    size_t      max_peers;   /* 0 = unlimited */
    size_t      pending_max; /* 0 = off; see pompom_host_set_pending_limit */
    size_t      confirmed_count;
    uint32_t    idle_ms;     /* 0 = never expire */
    uint64_t    last_sweep_ms;
    uint8_t     side_offer;
    uint32_t    sim_loss_ppm;
    uint32_t    sim_rng;
    uint8_t     rng_failed;  /* sticky: the OS random source failed, stop */

    /* stateless HELLO cookies */
    int             cookie_mode;
    cookie_secret_t ck[2];            /* [0] current, [1] previous */
    uint32_t        ck_counter;       /* per-cookie PRF input, never repeats under a secret */
    uint64_t        ck_rotated_ms;
    uint64_t        load_win_ms;      /* 1 s window of unknown-address HELLOs */
    uint32_t        load_hellos;
    uint64_t        cookie_until_ms;  /* LOAD mode: cookies demanded until then */
};

/* ---- Peer management ---- */

typedef struct {
    const struct sockaddr_storage *addr;
    socklen_t                      len;
} addr_key_t;

/* The identifying bytes (family, port, address) — not padding. buf is zero-filled. */
static size_t addr_bytes(const struct sockaddr_storage *addr, uint8_t buf[20]) {
    size_t n = 0;
    memset(buf, 0, 20);
    buf[0] = (uint8_t)addr->ss_family;
    if (addr->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)addr;
        memcpy(buf + 2, &a->sin_port, 2);
        memcpy(buf + 4, &a->sin_addr, 4);
        n = 8;
    } else if (addr->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)addr;
        memcpy(buf + 2, &a->sin6_port, 2);
        memcpy(buf + 4, &a->sin6_addr, 16);
        n = 20;
    }
    return n;
}

static uint64_t addr_hash(const struct sockaddr_storage *addr) {
    uint8_t buf[20];
    return pp_hash_bytes(buf, addr_bytes(addr, buf));
}

/* ---- Stateless HELLO cookies ----
 *
 * cookie = counter:4 ‖ tag:16
 * tag    = Poly1305(key = r ‖ s, msg = addr:20 ‖ HELLO nonce+ext:16 ‖ epoch:4)
 *   r    = the secret's fixed 128-bit multiplier
 *   s    = first 16 keystream bytes of pompom_side_init(secret.key, secret.base, counter)
 *
 * This is the Wegman–Carter shape of Poly1305-AES with pompom as the pad PRF:
 * r is reused across cookies, but every cookie gets a fresh pad because the
 * host's counter never repeats under one secret (rotation also resets it).
 * Forging needs the pad, i.e. breaking pompom as a PRF under an 8-byte key.
 */

/* 0, or -1 if the random source failed (*s is then unchanged). */
static int cookie_secret_new(cookie_secret_t *s, uint32_t epoch) {
    cookie_secret_t n = {0};
    if (pp_fill_random(n.key, sizeof(n.key)) != 0 ||
        pp_fill_random(n.base, sizeof(n.base)) != 0 ||
        pp_fill_random(n.r, sizeof(n.r)) != 0)
        return -1;
    n.live = 1;
    n.epoch = epoch;
    *s = n;
    memset(&n, 0, sizeof(n));
    return 0;
}

/* A failed rotation keeps the old secrets and stops the host (rng_failed). */
static int cookie_rotate(pompom_host_t *h, uint64_t now) {
    cookie_secret_t next;
    if (cookie_secret_new(&next, h->ck[0].epoch + 1) != 0) {
        h->rng_failed = 1;
        return -1;
    }
    h->ck[1] = h->ck[0];
    h->ck[0] = next;
    memset(&next, 0, sizeof(next));
    h->ck_counter = 0;
    h->ck_rotated_ms = now;
    return 0;
}

static void cookie_tag(const cookie_secret_t *s, const struct sockaddr_storage *from,
                       const uint8_t *hello, uint32_t counter, uint8_t tag[POMPOM_TAG_SIZE]) {
    uint8_t msg[20 + 16 + 4], key[POMPOM_POLY1305_KEY], ks[POMPOM_BLOCK_SIZE];
    pompom_state_t st;
    addr_bytes(from, msg);
    memcpy(msg + 20, hello + POMPOM_HDR_SIZE, 16);
    msg[36] = (uint8_t)(s->epoch >> 24); msg[37] = (uint8_t)(s->epoch >> 16);
    msg[38] = (uint8_t)(s->epoch >> 8);  msg[39] = (uint8_t)s->epoch;

    pompom_side_init(&st, s->key, s->base, counter);
    pompom_blockN(&st, ks, 1);
    memcpy(key, s->r, 16);
    memcpy(key + 16, ks, 16);
    pompom_poly1305(tag, msg, sizeof(msg), key);
    memset(&st, 0, sizeof(st)); memset(ks, 0, sizeof(ks)); memset(key, 0, sizeof(key));
}

static int cookie_make(pompom_host_t *h, const struct sockaddr_storage *from,
                       const uint8_t *hello, uint8_t cookie[POMPOM_COOKIE_SIZE]) {
    if (h->ck_counter == UINT32_MAX && cookie_rotate(h, pp_now_ms()) != 0)
        return -1;   /* never reuse a pad */
    uint32_t c = h->ck_counter++;
    cookie[0] = (uint8_t)(c >> 24); cookie[1] = (uint8_t)(c >> 16);
    cookie[2] = (uint8_t)(c >> 8);  cookie[3] = (uint8_t)c;
    cookie_tag(&h->ck[0], from, hello, c, cookie + 4);
    return 0;
}

/* 1 if cookie was issued to this address + HELLO under the current or previous secret. */
static int cookie_ok(const pompom_host_t *h, const struct sockaddr_storage *from,
                     const uint8_t *hello, const uint8_t *cookie) {
    uint32_t c = ((uint32_t)cookie[0] << 24) | ((uint32_t)cookie[1] << 16) |
                 ((uint32_t)cookie[2] << 8) | cookie[3];
    int ok = 0;
    for (int i = 0; i < 2; i++) {
        if (!h->ck[i].live) continue;
        uint8_t tag[POMPOM_TAG_SIZE];
        cookie_tag(&h->ck[i], from, hello, c, tag);
        ok |= pompom_tag_eq(tag, cookie + 4);
    }
    return ok;
}

/* Decide whether this unknown-address HELLO must carry a cookie (meters load). */
static int cookie_needed(pompom_host_t *h, uint64_t now) {
    if (now - h->ck_rotated_ms >= POMPOM_COOKIE_ROTATE_MS) {
        int stale = now - h->ck_rotated_ms >= 2 * (uint64_t)POMPOM_COOKIE_ROTATE_MS;
        if (cookie_rotate(h, now) != 0) return 1;
        if (stale) h->ck[1].live = 0;   /* idle for 2+ periods: previous is expired too */
    }
    if (h->cookie_mode == POMPOM_COOKIE_OFF)    return 0;
    if (h->cookie_mode == POMPOM_COOKIE_ALWAYS) return 1;
    if (now - h->load_win_ms >= 1000) { h->load_win_ms = now; h->load_hellos = 0; }
    if (++h->load_hellos > POMPOM_COOKIE_LOAD_RATE) h->cookie_until_ms = now + 5000;
    return now < h->cookie_until_ms;
}

static int addr_eq(const void *val, const void *key) {
    const peer_t *p = val;
    const addr_key_t *k = key;
    const struct sockaddr_storage *addr = k->addr;
    if (p->addr_len != k->len || p->addr.ss_family != addr->ss_family) return 0;
    if (addr->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)addr;
        const struct sockaddr_in *b = (const struct sockaddr_in *)&p->addr;
        return a->sin_port == b->sin_port && a->sin_addr.s_addr == b->sin_addr.s_addr;
    }
    if (addr->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)addr;
        const struct sockaddr_in6 *b = (const struct sockaddr_in6 *)&p->addr;
        return a->sin6_port == b->sin6_port && memcmp(&a->sin6_addr, &b->sin6_addr, 16) == 0;
    }
    return 0;
}

static int id_eq(const void *val, const void *key) {
    return ((const peer_t *)val)->id == *(const uint32_t *)key;
}

static peer_t *find_peer_by_addr(pompom_host_t *h,
                                  const struct sockaddr_storage *addr,
                                  socklen_t addr_len) {
    addr_key_t k = { addr, addr_len };
    return pp_map_get(&h->by_addr, addr_hash(addr), addr_eq, &k);
}

static peer_t *find_peer_by_id(const pompom_host_t *h, uint32_t id) {
    return pp_map_get(&h->by_id, pp_hash64(id), id_eq, &id);
}

static void remove_peer(pompom_host_t *h, peer_t *p);

/* 1 if p counts as a connected peer (with a pending limit: once confirmed). */
static int peer_visible(const pompom_host_t *h, const peer_t *p) {
    return !h->pending_max || p->confirmed;
}

/* The oldest unconfirmed peer, or the longest silent confirmed one. */
static peer_t *stalest_peer(const pompom_host_t *h, int confirmed) {
    peer_t *best = NULL;
    for (size_t i = 0; i < h->by_id.cap; i++) {
        peer_t *p = h->by_id.slots[i].val;
        if (!p || p->confirmed != confirmed) continue;
        if (!best || (confirmed ? p->last_seen_ms < best->last_seen_ms : p->id < best->id))
            best = p;
    }
    return best;
}

/* p proved it holds the key. Over max_peers, it replaces the stalest peer. */
static void confirm_peer(pompom_host_t *h, peer_t *p) {
    if (h->max_peers && h->confirmed_count >= h->max_peers) {
        peer_t *old = stalest_peer(h, 1);
        if (old) remove_peer(h, old);
    }
    p->confirmed = 1;
    h->confirmed_count++;
}

static peer_t *alloc_peer(pompom_host_t *h,
                           const struct sockaddr_storage *addr,
                           socklen_t addr_len) {
    if (h->pending_max) {
        if ((size_t)h->peer_count - h->confirmed_count >= h->pending_max) {
            peer_t *old = stalest_peer(h, 0);
            if (old) remove_peer(h, old);
        }
    } else if (h->max_peers && (size_t)h->peer_count >= h->max_peers) {
        return NULL;
    }

    peer_t *p = calloc(1, sizeof(*p));
    if (!p) return NULL;

    memcpy(&p->addr, addr, addr_len);
    p->addr_len = addr_len;
    p->addr_hash = addr_hash(addr);
    pompom_session_init_key(&p->session, h->key, h->key_len);
    if (h->side_offer) pompom_session_offer_side(&p->session);
    p->id = ++h->next_id;
    if (p->id == 0) p->id = ++h->next_id;       /* 0 is never a valid peer id */
    p->last_seen_ms = pp_now_ms();

    if (pp_map_put(&h->by_id, pp_hash64(p->id), p) < 0) { free(p); return NULL; }
    if (pp_map_put(&h->by_addr, p->addr_hash, p) < 0) {
        pp_map_del(&h->by_id, pp_hash64(p->id), p);
        free(p);
        return NULL;
    }
    h->peer_count++;
    return p;
}

static void remove_peer(pompom_host_t *h, peer_t *p) {
    pp_map_del(&h->by_id, pp_hash64(p->id), p);
    pp_map_del(&h->by_addr, p->addr_hash, p);
    if (p->confirmed) h->confirmed_count--;
    memset(p, 0, sizeof(*p));
    free(p);
    h->peer_count--;
}

static void sweep_idle(pompom_host_t *h, uint64_t now) {
    uint32_t every = h->idle_ms / 4 < 100 ? 100 : h->idle_ms / 4;
    if (now - h->last_sweep_ms < every) return;
    h->last_sweep_ms = now;

    /* Removal shifts entries, so restart the scan from the removed slot. */
    for (size_t i = 0; i < h->by_id.cap; ) {
        peer_t *p = h->by_id.slots[i].val;
        if (p && now - p->last_seen_ms >= h->idle_ms) {
            remove_peer(h, p);
            continue;
        }
        i++;
    }
}

/* ---- Public API ---- */

pompom_host_t *pompom_host_create(const uint8_t key[8], uint16_t port) {
    return pompom_host_create_key(key, 8, port);
}

/* A host with its secrets but no socket yet. */
static pompom_host_t *host_new(const uint8_t *key, size_t key_len) {
    if (!key || !POMPOM_KEY_LEN_OK(key_len)) return NULL;
    pp_net_init();

    pompom_host_t *h = calloc(1, sizeof(*h));
    if (!h) return NULL;
    memcpy(h->key, key, key_len);
    h->key_len = key_len;
    h->cookie_mode = POMPOM_COOKIE_LOAD;
    if (cookie_secret_new(&h->ck[0], 1) != 0) { free(h); return NULL; }
    h->ck_rotated_ms = h->load_win_ms = pp_now_ms();
    h->fd = PP_INVALID_SOCKET;
    return h;
}

pompom_host_t *pompom_host_create_key(const uint8_t *key, size_t key_len, uint16_t port) {
    pompom_host_t *h = host_new(key, key_len);
    if (!h) return NULL;

    h->fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (h->fd == PP_INVALID_SOCKET) {
        h->fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (h->fd == PP_INVALID_SOCKET) { free(h); return NULL; }

        struct sockaddr_in addr4;
        memset(&addr4, 0, sizeof(addr4));
        addr4.sin_family = AF_INET;
        addr4.sin_port = htons(port);
        addr4.sin_addr.s_addr = INADDR_ANY;
        if (bind(h->fd, (struct sockaddr *)&addr4, sizeof(addr4)) < 0) {
            pp_close_socket(h->fd); free(h); return NULL;
        }
    } else {
        int off = 0;
        setsockopt(h->fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&off, sizeof(off));

        struct sockaddr_in6 addr6;
        memset(&addr6, 0, sizeof(addr6));
        addr6.sin6_family = AF_INET6;
        addr6.sin6_port = htons(port);
        addr6.sin6_addr = in6addr_any;
        if (bind(h->fd, (struct sockaddr *)&addr6, sizeof(addr6)) < 0) {
            pp_close_socket(h->fd); free(h); return NULL;
        }
    }

    pp_never_block(h->fd);
    return h;
}

pompom_host_t *pompom_host_create_bind(const uint8_t *key, size_t key_len,
                                       const char *bind_addr, uint16_t port) {
    pompom_host_t *h = host_new(key, key_len);
    if (!h) return NULL;

    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags    = AI_NUMERICHOST;   /* an address, never a name to look up */
    if (bind_addr && !*bind_addr) goto fail;
    if (getaddrinfo(bind_addr ? bind_addr : "127.0.0.1", port_str, &hints, &res) != 0)
        goto fail;

    h->fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (h->fd == PP_INVALID_SOCKET) goto fail;
    pp_no_inherit(h->fd);
    pp_grow_rcvbuf(h->fd);
    pp_never_block(h->fd);
#ifdef _WIN32
    {   /* no other socket may share or take over the port */
        BOOL on = 1;
        if (setsockopt(h->fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                       (const char *)&on, sizeof(on)) != 0)
            goto fail;
    }
#endif
    if (res->ai_family == AF_INET6 &&
        IN6_IS_ADDR_UNSPECIFIED(&((struct sockaddr_in6 *)res->ai_addr)->sin6_addr)) {
        int off = 0;   /* "::" serves IPv4 too, as pompom_host_create_key does */
        setsockopt(h->fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&off, sizeof(off));
    }
    if (bind(h->fd, res->ai_addr, (int)res->ai_addrlen) < 0) goto fail;
    freeaddrinfo(res);
    return h;

fail:
    if (res) freeaddrinfo(res);
    if (h->fd != PP_INVALID_SOCKET) pp_close_socket(h->fd);
    memset(h, 0, sizeof(*h));
    free(h);
    return NULL;
}

uint16_t pompom_host_port(const pompom_host_t *h) {
    struct sockaddr_storage addr;
    socklen_t len = sizeof(addr);
    if (getsockname(h->fd, (struct sockaddr *)&addr, &len) != 0) return 0;
    if (addr.ss_family == AF_INET)
        return ntohs(((const struct sockaddr_in *)&addr)->sin_port);
    if (addr.ss_family == AF_INET6)
        return ntohs(((const struct sockaddr_in6 *)&addr)->sin6_port);
    return 0;
}

void pompom_host_destroy(pompom_host_t *h) {
    if (!h) return;
    for (size_t i = 0; i < h->by_id.cap; i++) {
        peer_t *p = h->by_id.slots[i].val;
        if (p) { memset(p, 0, sizeof(*p)); free(p); }
    }
    pp_map_free(&h->by_id);
    pp_map_free(&h->by_addr);
    pp_close_socket(h->fd);
    free(h);
}

intptr_t pompom_host_socket(const pompom_host_t *h) { return (intptr_t)h->fd; }

void pompom_host_set_max_peers(pompom_host_t *h, size_t max_peers) { h->max_peers = max_peers; }
void pompom_host_set_idle_timeout(pompom_host_t *h, uint32_t idle_ms) { h->idle_ms = idle_ms; }
void pompom_host_set_pending_limit(pompom_host_t *h, size_t pending) { h->pending_max = pending; }
void pompom_host_offer_side(pompom_host_t *h) { h->side_offer = 1; }
void pompom_host_set_cookie_mode(pompom_host_t *h, int mode) { h->cookie_mode = mode; }
void pompom_host_rotate_cookie_secret(pompom_host_t *h) { cookie_rotate(h, pp_now_ms()); }
void pompom_host_set_sim_loss(pompom_host_t *h, uint32_t ppm) {
    h->sim_loss_ppm = ppm;
    h->sim_rng = 0x9E3779B9u ^ (uint32_t)pp_now_ms();
}

int pompom_host_recv(pompom_host_t *h, uint32_t *peer_id,
                     uint8_t *buf, size_t bufsize,
                     int timeout_ms) {
    return pompom_host_recv_ex(h, peer_id, buf, bufsize, timeout_ms, NULL);
}

int pompom_host_recv_ex(pompom_host_t *h, uint32_t *peer_id,
                        uint8_t *buf, size_t bufsize, int timeout_ms,
                        uint8_t *chan) {
    uint8_t raw[POMPOM_MAX_PACKET];
    uint8_t plain[POMPOM_MAX_PAYLOAD];
    int64_t deadline = pp_deadline(timeout_ms);

    for (;;) {
        if (h->rng_failed) return -1;
        if (h->idle_ms) sweep_idle(h, pp_now_ms());

        struct pollfd pfd = { .fd = h->fd, .events = POLLIN };
        int ready = pp_poll(&pfd, 1, pp_remaining_ms(deadline));
        if (ready < 0) return -1;
        if (ready == 0) return 0;

        struct sockaddr_storage from;
        socklen_t fromlen = sizeof(from);
        ssize_t n = recvfrom(h->fd, (char *)raw, sizeof(raw), 0,
                              (struct sockaddr *)&from, &fromlen);
        if (n < (ssize_t)POMPOM_HDR_SIZE) {
            if (n < 0) pp_recv_failed();
            if (n < 0 && pp_remaining_ms(deadline) == 0) return 0;
            continue;
        }

        /* Look up peer */
        peer_t *p = find_peer_by_addr(h, &from, fromlen);

        /* Handshake: new peer sending HELLO */
        if (!p && raw[2] == POMPOM_PKT_HELLO) {
            if (n < (ssize_t)(POMPOM_HDR_SIZE + 4) || raw[0] != 0x50 || raw[1] != 0x50)
                continue;
            int need = cookie_needed(h, pp_now_ms());
            if (h->rng_failed) return -1;
            if (need) {
                /* No allocation until the client proves it receives at this address. */
                const uint8_t *ck = pompom_pkt_hello_cookie(raw, (size_t)n);
                if (!ck) continue;   /* pre-cookie client: cannot prove it, drop */
                if (!cookie_ok(h, &from, raw, ck)) {
                    uint8_t cookie[POMPOM_COOKIE_SIZE];
                    uint8_t cpkt[POMPOM_HDR_SIZE + POMPOM_COOKIE_SIZE];
                    if (cookie_make(h, &from, raw, cookie) != 0) return -1;
                    int clen = pompom_pkt_cookie(cookie, cpkt, sizeof(cpkt));
                    if (clen > 0 && clen <= n)   /* never larger than what asked */
                        sendto(h->fd, (const char *)cpkt, (size_t)clen, 0,
                               (struct sockaddr *)&from, fromlen);
                    continue;
                }
            }
            p = alloc_peer(h, &from, fromlen);
            if (!p) continue;   /* at max_peers or OOM, ignore */

            uint8_t accept_buf[POMPOM_ACCEPT_MAX];
            int alen = pompom_pkt_accept(&p->session, raw, (size_t)n,
                                          accept_buf, sizeof(accept_buf));
            if (alen > 0)
                sendto(h->fd, (const char *)accept_buf, (size_t)alen, 0,
                       (struct sockaddr *)&from, fromlen);
            else
                remove_peer(h, p);
            if (alen == POMPOM_ERR_RANDOM) {
                h->rng_failed = 1;
                return -1;
            }
            continue;   /* handshake consumed, wait for DATA */
        }

        if (!p) continue;   /* unknown peer, not HELLO -- drop */

        /* Retransmitted HELLO (our ACCEPT was lost): resend the same ACCEPT.
         * A HELLO with a different nonce is ignored, as before. */
        if (raw[2] == POMPOM_PKT_HELLO) {
            uint8_t accept_buf[POMPOM_ACCEPT_MAX];
            int alen = pompom_pkt_reaccept(&p->session, raw, (size_t)n,
                                           accept_buf, sizeof(accept_buf));
            if (alen > 0)
                sendto(h->fd, (const char *)accept_buf, (size_t)alen, 0,
                       (struct sockaddr *)&from, fromlen);
            continue;
        }

        /* Decode packet */
        uint8_t pkt_type;
        size_t  outlen = 0;
        if (pompom_pkt_decode(&p->session, raw, (size_t)n,
                               &pkt_type, plain, &outlen) != 0)
            continue;   /* bad packet, drop */

        if (h->pending_max) {
            /* only a packet whose tag verified counts: cleartext handshake
             * types and untagged main packets prove nothing */
            if (pkt_type == POMPOM_PKT_ACCEPT || pkt_type == POMPOM_PKT_COOKIE ||
                (!p->session.mac_on && !pompom_pkt_is_side(raw, (size_t)n)))
                continue;
        }

        p->last_seen_ms = pp_now_ms();

        if (pkt_type == POMPOM_PKT_CLOSE) {
            remove_peer(h, p);
            continue;
        }
        if (h->pending_max && !p->confirmed) confirm_peer(h, p);

        if (pkt_type == POMPOM_PKT_DATA) {
            size_t copy = outlen < bufsize ? outlen : bufsize;
            if (copy) memcpy(buf, plain, copy);
            *peer_id = p->id;
            if (chan) *chan = pompom_pkt_is_side(raw, (size_t)n) ? POMPOM_CHAN_SIDE
                                                                 : POMPOM_CHAN_MAIN;
            return (int)copy;
        }
        /* PING and anything else: consumed */
    }
}

static int host_sendto(pompom_host_t *h, peer_t *p, const uint8_t *pkt, int pkt_len) {
    ssize_t sent = sendto(h->fd, (const char *)pkt, (size_t)pkt_len, 0,
                           (struct sockaddr *)&p->addr, p->addr_len);
    return sent > 0 ? 0 : -1;
}

int pompom_host_send(pompom_host_t *h, uint32_t peer_id,
                     const uint8_t *data, size_t len) {
    peer_t *p = find_peer_by_id(h, peer_id);
    if (!p) return -1;

    uint8_t pkt[POMPOM_MAX_PACKET];
    int pkt_len = pompom_pkt_encode(&p->session, POMPOM_PKT_DATA,
                                     data, len, pkt, sizeof(pkt));
    if (pkt_len < 0) return -1;
    return host_sendto(h, p, pkt, pkt_len);
}

int pompom_host_send_side(pompom_host_t *h, uint32_t peer_id,
                          const uint8_t *data, size_t len, uint32_t *seq_out) {
    peer_t *p = find_peer_by_id(h, peer_id);
    if (!p) return -1;

    uint8_t pkt[POMPOM_MAX_PACKET];
    int pkt_len = pompom_pkt_encode_side(&p->session, POMPOM_PKT_DATA,
                                          data, len, pkt, sizeof(pkt), seq_out);
    if (pkt_len < 0) return -1;
    if (h->sim_loss_ppm) {
        h->sim_rng ^= h->sim_rng << 13; h->sim_rng ^= h->sim_rng >> 17; h->sim_rng ^= h->sim_rng << 5;
        if (h->sim_rng % 1000000u < h->sim_loss_ppm) return 0;   /* "sent", lost on the wire */
    }
    return host_sendto(h, p, pkt, pkt_len);
}

int pompom_host_broadcast(pompom_host_t *h,
                          const uint8_t *data, size_t len) {
    int err = 0;
    for (size_t i = 0; i < h->by_id.cap; i++) {
        peer_t *p = h->by_id.slots[i].val;
        if (!p || !peer_visible(h, p)) continue;
        if (pompom_host_send(h, p->id, data, len) < 0)
            err = -1;
    }
    return err;
}

void pompom_host_kick(pompom_host_t *h, uint32_t peer_id) {
    peer_t *p = find_peer_by_id(h, peer_id);
    if (!p) return;

    uint8_t pkt[POMPOM_HDR_SIZE + POMPOM_TAG_SIZE];
    int pkt_len = pompom_pkt_encode(&p->session, POMPOM_PKT_CLOSE,
                                     NULL, 0, pkt, sizeof(pkt));
    if (pkt_len > 0)
        host_sendto(h, p, pkt, pkt_len);
    remove_peer(h, p);
}

int pompom_host_peer_count(const pompom_host_t *h) {
    return h->pending_max ? (int)h->confirmed_count : h->peer_count;
}

size_t pompom_host_peers(const pompom_host_t *h, uint32_t *ids, size_t max) {
    size_t n = 0;
    for (size_t i = 0; i < h->by_id.cap && n < max; i++) {
        const peer_t *p = h->by_id.slots[i].val;
        if (p && peer_visible(h, p)) ids[n++] = p->id;
    }
    return n;
}

int pompom_host_peer_side(const pompom_host_t *h, uint32_t peer_id) {
    const peer_t *p = find_peer_by_id(h, peer_id);
    return p ? p->session.side_on : -1;
}

int pompom_host_peer_window(const pompom_host_t *h, uint32_t peer_id,
                            pompom_replay_t *out) {
    const peer_t *p = find_peer_by_id(h, peer_id);
    if (!p || !p->session.side_on) return -1;
    *out = p->session.side_rx_win;
    return 0;
}
