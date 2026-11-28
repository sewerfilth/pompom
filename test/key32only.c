/* Built with -DPOMPOM_REQUIRE_KEY32 (make key32only): no 8-byte entry point
 * may produce a handshake, and 32-byte keys still work. */
#include <stdio.h>

#include "pompom/dgram.h"
#include "pompom/net.h"
#include "pompom/proto.h"

#ifndef POMPOM_REQUIRE_KEY32
#error "build with -DPOMPOM_REQUIRE_KEY32"
#endif

static int failed;
#define CHECK(x) do { if (!(x)) { printf("  FAIL line %d: %s\n", __LINE__, #x); failed = 1; } } while (0)

int main(void) {
    const uint8_t k8[8] = {1}, k32[32] = {2};
    uint8_t hello[64], accept[64];
    pompom_session_t c, s;

    CHECK(pompom_session_init_key(&c, k8, 8) == -1);
    pompom_session_init(&c, k8);
    pompom_session_init(&s, k8);
    CHECK(pompom_pkt_hello(&c, hello, sizeof(hello)) == -1);
    CHECK(pompom_host_create(k8, 0) == NULL);
    CHECK(pompom_host_create_key(k8, 8, 0) == NULL);
    CHECK(pompom_host_create_bind(k8, 8, NULL, 0) == NULL);
    CHECK(pompom_client_start(k8, 8, "127.0.0.1", 9, 0) == NULL);
    CHECK(pompom_client_connect(k8, "127.0.0.1", 9) == NULL);
    CHECK(pompom_dgram_host(k8, 0, NULL) == NULL);
    CHECK(pompom_dgram_connect(k8, "127.0.0.1", 9, NULL) == NULL);

    CHECK(pompom_session_init_key(&c, k32, 32) == 0);
    CHECK(pompom_session_init_key(&s, k32, 32) == 0);
    int hl = pompom_pkt_hello(&c, hello, sizeof(hello));
    CHECK(hl > 0);
    /* a legacy session refuses to accept or finish, whatever it is sent */
    pompom_session_t legacy;
    pompom_session_init(&legacy, k8);
    CHECK(pompom_pkt_accept(&legacy, hello, (size_t)hl, accept, sizeof(accept)) == -1);
    int al = pompom_pkt_accept(&s, hello, (size_t)hl, accept, sizeof(accept));
    CHECK(al > 0);
    CHECK(pompom_pkt_finish(&legacy, accept, (size_t)al) == -1);
    CHECK(pompom_pkt_finish(&c, accept, (size_t)al) == 0);

    printf("key32only: %s\n", failed ? "FAILED" : "passed");
    return failed;
}
