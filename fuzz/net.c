/* The socket paths on loopback: a host (src/host.c, src/dgram.c) receiving from
 * strangers and from a key holder, and a client (src/client.c) receiving from
 * whoever answers its HELLO. */
#include <assert.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "guard.h"
#include "pompom/dgram.h"
#include "pompom/proto.h"

static const uint8_t key[32] = { 3 };

static int udp(struct sockaddr_in *self) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t l = sizeof(a);
    if (fd < 0 || bind(fd, (struct sockaddr *)&a, l) != 0 ||
        getsockname(fd, (struct sockaddr *)&a, &l) != 0) abort();
    if (self) *self = a;
    return fd;
}

static void send_to(int fd, const struct sockaddr_in *to, const uint8_t *p, size_t n) {
    sendto(fd, p, n, 0, (const struct sockaddr *)to, sizeof(*to));
}

static void pump(pompom_dgram_t *d) {
    static uint8_t out[4096];
    pompom_dgram_msg_t m;
    for (int i = 0; i < 4; i++) {
        int n = pompom_dgram_recv(d, &m, out, sizeof(out), 0);
        if (n <= 0) break;
        assert((size_t)n <= sizeof(out));
    }
}

/* One datagram made from the input: raw, or built on the genuine session s. */
static size_t next_packet(feed_t *f, unsigned op, pompom_session_t *s,
                          uint8_t pkt[POMPOM_MAX_PACKET]) {
    size_t n;
    const uint8_t *p = feed_bytes(f, feed_u16(f) % (POMPOM_MAX_PACKET + 1), &n);
    if (op % 4 >= 2 && s->established) {
        size_t len = n > POMPOM_MAX_PAYLOAD ? POMPOM_MAX_PAYLOAD : n;
        uint8_t frag[POMPOM_MAX_PAYLOAD];
        if (op % 4 == 2 && (op & 0x40) && len >= 4) {   /* a well-formed fragment header */
            size_t body = len - 3 > POMPOM_MAX_PAYLOAD - 10 ? POMPOM_MAX_PAYLOAD - 10 : len - 3;
            memset(frag, 0, 10);
            frag[0] = 1; frag[1] = p[0] % 4; frag[5] = p[0] >> 4;
            frag[7] = p[1] % 3; frag[9] = p[2] % 3;
            memcpy(frag + 10, p + 3, body);
            p = frag;
            len = body + 10;
        }
        int pl = (op % 4 == 2)
            ? pompom_pkt_encode_side(s, (op & 4) ? POMPOM_PKT_PING : POMPOM_PKT_DATA,
                                     p, len, pkt, POMPOM_MAX_PACKET, NULL)
            : pompom_pkt_encode(s, (op & 4) ? POMPOM_PKT_CLOSE : POMPOM_PKT_DATA,
                                p, len, pkt, POMPOM_MAX_PACKET);
        return pl < 0 ? 0 : (size_t)pl;
    }
    if (n) memcpy(pkt, p, n);
    if ((op & 8) && n >= 4) { pkt[0] = 'P'; pkt[1] = 'P'; pkt[2] = (uint8_t)((op >> 4) % 6); }
    return n;
}

static void fuzz_host(feed_t *f, unsigned cfg) {
    pompom_dgram_config_t dc;
    pompom_dgram_config_default(&dc);
    dc.max_peers = cfg & 2 ? 1 : 0;
    pompom_dgram_t *d = pompom_dgram_host_bind(key, 32, NULL, 0, &dc);
    if (!d) abort();
    pompom_host_t *h = pompom_dgram_host_handle(d);
    if (cfg & 4) pompom_host_set_pending_limit(h, 1 + (cfg >> 5));
    pompom_host_set_cookie_mode(h, (cfg >> 3) % 3);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
                              .sin_port = htons(pompom_host_port(h)) };
    int fd[3];
    pompom_session_t s[3];
    uint8_t hello[3][64];
    int hl[3] = {0};
    for (int i = 0; i < 3; i++) { fd[i] = udp(NULL); pompom_session_init_key(&s[i], key, 32); }

    while (f->n) {
        unsigned op = feed_u8(f), who = feed_u8(f) % 3;
        uint8_t pkt[POMPOM_MAX_PACKET];
        if (op % 16 == 1) {                    /* start a genuine handshake */
            pompom_session_init_key(&s[who], key, 32);
            pompom_session_offer_side(&s[who]);
            hl[who] = pompom_pkt_hello(&s[who], hello[who], sizeof(hello[who]));
            send_to(fd[who], &to, hello[who], (size_t)hl[who]);
        } else if (op % 16 == 0) {             /* take the host's answers */
            ssize_t n;
            while ((n = recv(fd[who], pkt, sizeof(pkt), MSG_DONTWAIT)) > 0) {
                if (n > 2 && pkt[2] == POMPOM_PKT_COOKIE && hl[who] > 0 &&
                    pompom_pkt_hello_set_cookie(hello[who], (size_t)hl[who], pkt, (size_t)n) == 0)
                    send_to(fd[who], &to, hello[who], (size_t)hl[who]);
                else if (n > 2 && pkt[2] == POMPOM_PKT_ACCEPT && !s[who].established)
                    pompom_pkt_finish(&s[who], pkt, (size_t)n);
            }
        } else {
            size_t n = next_packet(f, op, &s[who], pkt);
            send_to(fd[who], &to, pkt, n);
        }
        pump(d);
    }
    for (int i = 0; i < 3; i++) close(fd[i]);
    pompom_dgram_destroy(d);
}

static void fuzz_client(feed_t *f) {
    struct sockaddr_in me, from;
    int fd = udp(&me);
    pompom_dgram_t *d = pompom_dgram_connect_start(key, 32, "127.0.0.1", ntohs(me.sin_port), NULL);
    if (!d) abort();
    uint8_t pkt[POMPOM_MAX_PACKET], hello[64];
    socklen_t fl = sizeof(from);
    ssize_t hl = recvfrom(fd, hello, sizeof(hello), 0, (struct sockaddr *)&from, &fl);
    if (hl <= 0) abort();
    pompom_session_t s;
    pompom_session_init_key(&s, key, 32);
    pompom_session_offer_side(&s);

    while (f->n) {
        unsigned op = feed_u8(f);
        if (op % 16 == 1) {                    /* answer the HELLO properly */
            uint8_t acc[64];
            int al = pompom_pkt_accept(&s, hello, (size_t)hl, acc, sizeof(acc));
            if (al > 0) send_to(fd, &from, acc, (size_t)al);
        } else {
            size_t n = next_packet(f, op, &s, pkt);
            send_to(fd, &from, pkt, n);
        }
        pump(d);
        if (op & 0x80) pompom_dgram_send(d, 0, POMPOM_DG_HIGH, pkt, 1 + op);
        while (recv(fd, pkt, sizeof(pkt), MSG_DONTWAIT) > 0) {}
    }
    close(fd);
    pompom_dgram_destroy(d);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    feed_t f = { data, size };
    unsigned cfg = feed_u8(&f);
    if (cfg & 1) fuzz_client(&f);
    else fuzz_host(&f, cfg);
    return 0;
}
