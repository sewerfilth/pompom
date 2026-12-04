/* The set parsers on bytes nobody authenticated, and the beacon on genuine
 * packets that were then altered. */
#include <assert.h>
#include <string.h>

#include "guard.h"
#include "pompom/beacon.h"

static guard_t in_g;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    feed_t f = { data, size };
    pompom_beacon_assignment_t a = { .index = 0, .count = 1, .key = { 4 } };
    pompom_beacon_t *b = pompom_beacon_open(&a);
    assert(b);
    while (f.n) {
        unsigned op = feed_u8(&f);
        size_t n;
        const uint8_t *p = feed_bytes(&f, feed_u16(&f) % (POMPOM_SET_MAX_PACKET + 2), &n);
        static pompom_setpkt_t s;
        uint8_t out[POMPOM_SET_MAX_PACKET];
        if (op & 1) {                       /* attacker bytes */
            pompom_beacon_push(b, guard_copy(&in_g, p, n), n);
        } else if (n >= sizeof(s)) {        /* a key holder sending odd fields */
            memcpy(&s, p, sizeof(s));
            s.generation = 0; s.beacon = 0; s.beacons = 1;
            size_t len = pompom_setpkt_write(&s, a.key, out);
            if (len) pompom_beacon_push(b, guard_copy(&in_g, out, len), len);
        }
        while (pompom_beacon_report(b, out)) {}
    }
    pompom_beacon_close(b);
    return 0;
}
