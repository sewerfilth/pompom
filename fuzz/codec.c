/* The packet codec (src/proto.c) on bytes nobody authenticated, and on genuine
 * packets that were then altered. */
#include <assert.h>

#include "guard.h"
#include "pompom/proto.h"

static guard_t in_g, out_g, hs_g;

static void decode(pompom_session_t *s, const uint8_t *pkt, size_t n) {
    uint8_t type;
    size_t len = 0;
    uint8_t *in = guard_copy(&in_g, pkt, n);
    /* callers hand over exactly POMPOM_MAX_PAYLOAD bytes of room */
    uint8_t *out = guard_at(&out_g, POMPOM_MAX_PAYLOAD);
    if (pompom_pkt_decode(s, in, n, &type, out, &len) == 0)
        assert(len <= POMPOM_MAX_PAYLOAD && len + POMPOM_HDR_SIZE <= n);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    feed_t f = { data, size };
    uint8_t key[32] = { 9 }, hello[64], accept[64];
    pompom_session_t c, s;
    unsigned cfg = feed_u8(&f);
    size_t kl = (cfg & 1) ? 8 : 32;   /* both modes: the legacy one still ships */

    pompom_session_init_key(&c, key, kl);
    pompom_session_init_key(&s, key, kl);
    if (cfg & 2) { pompom_session_offer_side(&c); pompom_session_offer_side(&s); }
    if (cfg & 4) { pompom_session_offer_mac(&c, 0); pompom_session_offer_mac(&s, 0); }
    int hl = pompom_pkt_hello(&c, hello, sizeof(hello));
    assert(hl > 0);
    int al = pompom_pkt_accept(&s, hello, (size_t)hl, accept, sizeof(accept));
    assert(al > 0);
    assert(pompom_pkt_finish(&c, accept, (size_t)al) == 0);

    while (f.n) {
        unsigned op = feed_u8(&f);
        size_t n;
        const uint8_t *p = feed_bytes(&f, feed_u16(&f) % (POMPOM_MAX_PACKET + 1), &n);
        pompom_session_t t;
        switch (op % 8) {
        case 0: decode(&s, p, n); break;
        case 1: decode(&c, p, n); break;
        case 2:   /* a stranger's HELLO */
            pompom_session_init_key(&t, key, kl);
            if (cfg & 2) pompom_session_offer_side(&t);
            pompom_pkt_accept(&t, guard_copy(&hs_g, p, n), n, accept, sizeof(accept));
            break;
        case 3:   /* a forged ACCEPT */
            t = c;
            t.established = 0;
            pompom_pkt_finish(&t, guard_copy(&hs_g, p, n), n);
            break;
        case 4: pompom_pkt_reaccept(&s, guard_copy(&hs_g, p, n), n, accept, sizeof(accept)); break;
        case 5: {
            uint8_t h[64];
            memcpy(h, hello, (size_t)hl);
            pompom_pkt_hello_set_cookie(h, (size_t)hl, guard_copy(&hs_g, p, n), n);
            pompom_pkt_hello_cookie(guard_copy(&hs_g, p, n), n);
            break;
        }
        default: {   /* genuine packet from one side, bytes flipped on the way */
            pompom_session_t *a = (op & 8) ? &s : &c, *b = (op & 8) ? &c : &s;
            uint8_t pkt[POMPOM_MAX_PACKET];
            size_t len = n > POMPOM_MAX_PAYLOAD ? POMPOM_MAX_PAYLOAD : n;
            const uint8_t *body = guard_copy(&hs_g, p, len);
            int pl = (op % 8) == 6
                ? pompom_pkt_encode(a, POMPOM_PKT_DATA, body, len, pkt, sizeof(pkt))
                : pompom_pkt_encode_side(a, POMPOM_PKT_DATA, body, len, pkt, sizeof(pkt), NULL);
            if (pl < 0) break;
            unsigned at = feed_u16(&f), x = feed_u8(&f);
            int cut = (op & 16) ? (int)(feed_u16(&f) % (unsigned)(pl + 1)) : pl;
            pkt[at % (unsigned)pl] ^= (uint8_t)x;
            decode(b, pkt, (size_t)cut);
            break;
        }
        }
    }
    return 0;
}
