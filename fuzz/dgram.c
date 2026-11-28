/* The datagram payload parsers (fragments and acks), which read bytes from any
 * peer that holds the key. The source is included to reach them directly. */
#include <assert.h>

#include "guard.h"
#include "../src/dgram.c"

static guard_t pl_g, out_g;

static void take(pompom_dgram_t *d, dg_peer_t *P, const uint8_t *src, size_t n,
                 size_t room, uint64_t now) {
    pompom_dgram_msg_t m = {0};
    const uint8_t *pkt = guard_copy(&pl_g, src, n);
    uint8_t *out = guard_at(&out_g, room);
    if (n >= DG_SACK_LEN && pkt[0] == DG_KIND_SACK) {
        on_sack(d, P, pkt, now);
    } else if (n > DG_FRAG_HDR && pkt[0] == DG_KIND_FRAG) {
        int r = on_frag(d, P, pkt, n, &m, out, room, now);
        if (r > 0) assert((size_t)r <= (room ? room : 1) &&
                          m.len <= (size_t)d->max_frags * DG_FRAG_DATA);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    feed_t f = { data, size };
    pompom_dgram_config_t cfg;
    pompom_dgram_config_default(&cfg);
    unsigned c = feed_u8(&f);
    if (c & 1) cfg.max_message = 1 + feed_u16(&f);
    if (c & 2) cfg.delay_pct = 150;
    pompom_dgram_t *d = dgram_new(&cfg);
    dg_peer_t *P = d ? peer_new(d, 0) : NULL;
    if (!P) abort();
    uint64_t now = pp_now_ms();
    uint8_t buf[POMPOM_MAX_PAYLOAD];

    while (f.n) {
        unsigned op = feed_u8(&f);
        size_t room = (op & 0x80) ? feed_u16(&f) : GUARD_ROOM;
        if (op % 4 == 0) {                 /* raw payload */
            size_t n;
            const uint8_t *p = feed_bytes(&f, feed_u16(&f) % (POMPOM_MAX_PAYLOAD + 1), &n);
            take(d, P, p, n, room, now);
        } else if (op % 4 == 1) {          /* a fragment from a short description */
            uint8_t cls = (uint8_t)feed_u8(&f);
            uint32_t id = feed_u8(&f) % 12;
            uint16_t idx = (uint16_t)((op & 4) ? feed_u16(&f) : feed_u8(&f) % 6);
            uint16_t cnt = (uint16_t)((op & 8) ? feed_u16(&f) : feed_u8(&f) % 6);
            size_t dl = (op & 16) ? feed_u16(&f) % (DG_FRAG_DATA + 1) : DG_FRAG_DATA;
            memset(buf, (int)feed_u8(&f), sizeof(buf));
            buf[0] = DG_KIND_FRAG; buf[1] = cls;
            put32(buf + 2, id); put16(buf + 6, idx); put16(buf + 8, cnt);
            take(d, P, buf, DG_FRAG_HDR + dl, room, now);
        } else if (op % 4 == 2) {          /* an ack about packets "sent" earlier */
            size_t n;
            const uint8_t *p = feed_bytes(&f, DG_SACK_LEN - 1, &n);
            memset(buf, 0, DG_SACK_LEN);
            buf[0] = DG_KIND_SACK;
            if (n) memcpy(buf + 1, p, n);
            for (uint32_t s = 1; s <= 8; s++) {
                dg_sent_t *e = &P->sent[(get32(buf + 1) - s) % DG_SENT_RING];
                e->seq = get32(buf + 1) - s; e->bytes = 100; e->sent_ms = now - s; e->ctl = 0;
            }
            take(d, P, buf, DG_SACK_LEN, room, now);
        } else {                           /* time passes: expiry */
            uint8_t due[POMPOM_DG_CLASSES] = {0};
            now += feed_u16(&f);
            service_peer(d, P, due, now, 1);
            P->rx_since_sack = 0;
        }
    }
    peer_free(P);
    pompom_dgram_destroy(d);
    return 0;
}
