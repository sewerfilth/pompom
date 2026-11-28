#include "pompom/net.h"
#include "pompom/proto.h"
#include "pompom/compat.h"
#include "ptime.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* HELLO retransmit: 250 ms, doubling, capped at 1 s; give up after POMPOM_CONNECT_TIMEOUT_MS. */
#define HS_RTO_INIT_MS 250
#define HS_RTO_MAX_MS  1000

struct pompom_client {
    pp_socket_t      fd;
    pompom_session_t session;
    int              state;          /* POMPOM_CONNECT_* */
    uint8_t          hello[64];
    int              hello_len;
    uint64_t         next_retx_ms;
    uint64_t         deadline_ms;
    uint32_t         rto_ms;
    uint32_t         sim_loss_ppm;
    uint32_t         sim_rng;
};

static void send_hello(pompom_client_t *c, uint64_t now) {
    /* best effort: a refused/failed send is just another lost HELLO */
    (void)!send(c->fd, (const char *)c->hello, (size_t)c->hello_len, 0);
    c->next_retx_ms = now + c->rto_ms;
    c->rto_ms = c->rto_ms * 2 > HS_RTO_MAX_MS ? HS_RTO_MAX_MS : c->rto_ms * 2;
}

pompom_client_t *pompom_client_start(const uint8_t *key, size_t key_len,
                                     const char *host, uint16_t port, uint32_t flags) {
    if (!key || !POMPOM_KEY_LEN_OK(key_len) || !host)
        return NULL;
    pp_net_init();

    /* Resolve host */
    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", port);

    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, port_str, &hints, &res) != 0)
        return NULL;

    pp_socket_t fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd == PP_INVALID_SOCKET) { freeaddrinfo(res); return NULL; }
    pp_no_inherit(fd);
    pp_grow_rcvbuf(fd);
    pp_never_block(fd);

    /* "Connect" the UDP socket so we can use send/recv */
    if (connect(fd, res->ai_addr, (int)res->ai_addrlen) < 0) {
        pp_close_socket(fd); freeaddrinfo(res); return NULL;
    }
    freeaddrinfo(res);

    pompom_client_t *c = calloc(1, sizeof(*c));
    if (!c) { pp_close_socket(fd); return NULL; }
    c->fd = fd;
    c->state = POMPOM_CONNECT_PENDING;
    pompom_session_init_key(&c->session, key, key_len);
    if (flags & POMPOM_CLIENT_SIDE) pompom_session_offer_side(&c->session);

    /* One HELLO (one nonce) for the whole attempt; retransmits resend it verbatim. */
    c->hello_len = pompom_pkt_hello(&c->session, c->hello, sizeof(c->hello));
    if (c->hello_len < 0) { pp_close_socket(fd); free(c); return NULL; }

    uint64_t now = pp_now_ms();
    c->deadline_ms = now + POMPOM_CONNECT_TIMEOUT_MS;
    c->rto_ms = HS_RTO_INIT_MS;
    send_hello(c, now);
    return c;
}

int pompom_client_handshake_poll(pompom_client_t *c, int timeout_ms) {
    int64_t deadline = pp_deadline(timeout_ms);
    uint8_t raw[POMPOM_MAX_PACKET];

    while (c->state == POMPOM_CONNECT_PENDING) {
        uint64_t now = pp_now_ms();
        if (now >= c->deadline_ms) { c->state = POMPOM_CONNECT_FAILED; break; }
        if (now >= c->next_retx_ms) send_hello(c, now);

        uint64_t due = c->next_retx_ms < c->deadline_ms ? c->next_retx_ms : c->deadline_ms;
        int wait = (int)(due - now);
        int left = pp_remaining_ms(deadline);
        if (left >= 0 && left < wait) wait = left;

        struct pollfd pfd = { .fd = c->fd, .events = POLLIN };
        if (pp_poll(&pfd, 1, wait) > 0) {
            /* Anything but a valid ACCEPT (ICMP-refused errors before the host
             * is up, strays) is ignored; the HELLO timer keeps running. */
            ssize_t n = recv(c->fd, (char *)raw, sizeof(raw), 0);
            if (n < 0) pp_recv_failed();
            if (n >= (ssize_t)(POMPOM_HDR_SIZE + 4) && raw[2] == POMPOM_PKT_ACCEPT &&
                pompom_pkt_finish(&c->session, raw, (size_t)n) == 0) {
                c->state = POMPOM_CONNECT_ESTABLISHED;
                break;
            }
            /* Host wants proof of our address: echo its cookie right away. */
            if (n > 0 && raw[2] == POMPOM_PKT_COOKIE &&
                pompom_pkt_hello_set_cookie(c->hello, (size_t)c->hello_len, raw, (size_t)n) == 0) {
                (void)!send(c->fd, (const char *)c->hello, (size_t)c->hello_len, 0);
                c->next_retx_ms = pp_now_ms() + c->rto_ms;
            }
        }
        if (deadline >= 0 && pp_remaining_ms(deadline) == 0) break;
    }
    return c->state;
}

intptr_t pompom_client_socket(const pompom_client_t *c) {
    return (intptr_t)c->fd;
}

static pompom_client_t *client_connect(const uint8_t *key, size_t key_len,
                                       const char *host, uint16_t port, uint32_t flags) {
    pompom_client_t *c = pompom_client_start(key, key_len, host, port, flags);
    if (c && pompom_client_handshake_poll(c, -1) != POMPOM_CONNECT_ESTABLISHED) {
        pompom_client_destroy(c);
        return NULL;
    }
    return c;
}

pompom_client_t *pompom_client_connect_key(const uint8_t *key, size_t key_len,
                                           const char *host, uint16_t port, uint32_t flags) {
    return client_connect(key, key_len, host, port, flags);
}

pompom_client_t *pompom_client_connect(const uint8_t key[8],
                                       const char *host, uint16_t port) {
    return client_connect(key, 8, host, port, 0);
}

pompom_client_t *pompom_client_connect_side(const uint8_t key[8],
                                            const char *host, uint16_t port) {
    return client_connect(key, 8, host, port, POMPOM_CLIENT_SIDE);
}

void pompom_client_destroy(pompom_client_t *c) {
    if (!c) return;

    /* Best-effort CLOSE */
    if (c->session.established) {
        uint8_t pkt[POMPOM_HDR_SIZE + POMPOM_TAG_SIZE];
        int pkt_len = pompom_pkt_encode(&c->session, POMPOM_PKT_CLOSE,
                                         NULL, 0, pkt, sizeof(pkt));
        if (pkt_len > 0)
            send(c->fd, (const char *)pkt, (size_t)pkt_len, 0);
    }

    pp_close_socket(c->fd);
    memset(c, 0, sizeof(*c));
    free(c);
}

int pompom_client_send(pompom_client_t *c,
                       const uint8_t *data, size_t len) {
    uint8_t pkt[POMPOM_MAX_PACKET];
    int pkt_len = pompom_pkt_encode(&c->session, POMPOM_PKT_DATA,
                                     data, len, pkt, sizeof(pkt));
    if (pkt_len < 0) return -1;

    ssize_t sent = send(c->fd, (const char *)pkt, (size_t)pkt_len, 0);
    return sent > 0 ? 0 : -1;
}

int pompom_client_send_side(pompom_client_t *c,
                            const uint8_t *data, size_t len, uint32_t *seq_out) {
    uint8_t pkt[POMPOM_MAX_PACKET];
    int pkt_len = pompom_pkt_encode_side(&c->session, POMPOM_PKT_DATA,
                                          data, len, pkt, sizeof(pkt), seq_out);
    if (pkt_len < 0) return -1;
    if (c->sim_loss_ppm) {
        c->sim_rng ^= c->sim_rng << 13; c->sim_rng ^= c->sim_rng >> 17; c->sim_rng ^= c->sim_rng << 5;
        if (c->sim_rng % 1000000u < c->sim_loss_ppm) return 0;   /* "sent", lost on the wire */
    }

    ssize_t sent = send(c->fd, (const char *)pkt, (size_t)pkt_len, 0);
    return sent > 0 ? 0 : -1;
}

int pompom_client_recv(pompom_client_t *c,
                       uint8_t *buf, size_t bufsize,
                       int timeout_ms) {
    return pompom_client_recv_ex(c, buf, bufsize, timeout_ms, NULL);
}

int pompom_client_recv_ex(pompom_client_t *c,
                          uint8_t *buf, size_t bufsize, int timeout_ms,
                          uint8_t *chan) {
    uint8_t raw[POMPOM_MAX_PACKET];
    uint8_t plain[POMPOM_MAX_PAYLOAD];
    int64_t deadline = pp_deadline(timeout_ms);

    /* Started with pompom_client_start: finish the handshake first. */
    if (c->state != POMPOM_CONNECT_ESTABLISHED) {
        int r = pompom_client_handshake_poll(c, timeout_ms);
        if (r != POMPOM_CONNECT_ESTABLISHED) return r;   /* -1 failed, 0 still pending */
    }

    for (;;) {
        struct pollfd pfd = { .fd = c->fd, .events = POLLIN };
        int ready = pp_poll(&pfd, 1, pp_remaining_ms(deadline));
        if (ready < 0) return -1;
        if (ready == 0) return 0;

        ssize_t n = recv(c->fd, (char *)raw, sizeof(raw), 0);
        if (n < (ssize_t)POMPOM_HDR_SIZE) {
            if (n < 0) pp_recv_failed();
            if (n < 0 && pp_remaining_ms(deadline) == 0) return 0;
            continue;
        }

        uint8_t pkt_type;
        size_t  outlen = 0;
        if (pompom_pkt_decode(&c->session, raw, (size_t)n,
                               &pkt_type, plain, &outlen) != 0)
            continue;

        if (pkt_type == POMPOM_PKT_CLOSE)
            return -1;

        if (pkt_type == POMPOM_PKT_DATA) {
            size_t copy = outlen < bufsize ? outlen : bufsize;
            if (copy) memcpy(buf, plain, copy);
            if (chan) *chan = pompom_pkt_is_side(raw, (size_t)n) ? POMPOM_CHAN_SIDE
                                                                 : POMPOM_CHAN_MAIN;
            return (int)copy;
        }
        /* PING, duplicate ACCEPT and anything else: consumed */
    }
}

int pompom_client_side(const pompom_client_t *c) {
    return c->session.side_on;
}

void pompom_client_set_sim_loss(pompom_client_t *c, uint32_t ppm) {
    c->sim_loss_ppm = ppm;
    c->sim_rng = 0x85EBCA6Bu ^ (uint32_t)pp_now_ms();
}

int pompom_client_window(const pompom_client_t *c, pompom_replay_t *out) {
    if (!c->session.side_on) return -1;
    *out = c->session.side_rx_win;
    return 0;
}
