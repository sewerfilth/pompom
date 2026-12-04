# pompom

A rolling stream cipher and authenticated, encrypted UDP messaging protocol, implemented in assembly with C wrappers. Ships as a static library (`libpompom.a`) for apps to link against.

## Quick start

```c
#include "pompom/net.h"

// 32-byte pre-shared key (random)
uint8_t key[32] = { /* pre-shared key */ };

// Host (server)
pompom_host_t *host = pompom_host_create_key(key, 32, 9900);
uint32_t peer;
uint8_t buf[1500];
int n = pompom_host_recv(host, &peer, buf, sizeof(buf), -1);
pompom_host_send(host, peer, buf, n);   // echo

// Client (blocking)
pompom_client_t *cli = pompom_client_connect_key(key, 32, "127.0.0.1", 9900, 0);
pompom_client_send(cli, data, len);     // encrypted + tagged
int n = pompom_client_recv(cli, buf, sizeof(buf), 5000);

// Client (event loop)
pompom_client_t *c = pompom_client_start(key, 32, "127.0.0.1", 9900, POMPOM_CLIENT_SIDE);
// poll pompom_client_socket(c); on readiness or timer:
int st = pompom_client_handshake_poll(c, 0);   // POMPOM_CONNECT_PENDING / _ESTABLISHED / _FAILED
```

### Which interfaces a host listens on

`pompom_host_create` and `pompom_host_create_key` listen on **every** network interface. `pompom_host_create_bind` (and `pompom_dgram_host_bind`) listens on one numeric address: `NULL` means loopback (`127.0.0.1`); a local-network address is used only when you pass it. Port 0 lets the system choose, and `pompom_host_port` reports it.

A socket that serves one link should also call `pompom_host_set_pending_limit`, so that handshakes from someone without the key cannot fill `max_peers`.

If the OS random source fails, nothing is keyed: `pompom_pkt_hello` and `pompom_pkt_accept` return `POMPOM_ERR_RANDOM`, creating a host or client returns `NULL`, and a running host returns -1 from then on.

## Building

Requires: C compiler (gcc/clang), assembler (as/nasm), Make.

```
make                # build libpompom.a
make test           # unit tests + bench (13 tests)
make stress         # stress + pentests (47 tests)
make examples       # host + client binaries
make ARCH=x86_64    # cross-compile
```

## Design (v2)

**Version:** v2 (wire magic `P2`). v2 does not interoperate with v1, and the v1 cipher was broken:
16 bytes of known plaintext gave up its state.

**Pre-shared key:** 32 random bytes, the only key size. `pompom_key_id` derives a 16-byte upper id
from it that is safe to show. Per session, the key, both 16-byte handshake nonces and both flag
bytes go through BLAKE3 key derivation to give the per-direction keys.

**Cipher:** keystream is BLAKE3 keyed-mode output of the stream nonce, in 64-byte blocks
(`src/cipher.c`). BLAKE3 is written in-tree: C reference plus asm compression on arm64 and x86_64
(`asm/*/b3_core.*`), checked against the official vectors (`make blake3`).

**Rolling:** after each main-channel packet both ends replace the direction's key with a one-way
function of the old key and that packet's tag (`pompom_ratchet`). Side-channel keys do not ratchet.

**Authentication:** Poly1305, encrypt-then-MAC, on every encrypted packet. The head of a packet's
first keystream block is its one-time key. Receivers verify before decrypting or committing state.

**Wire frame format:**
```
[10 bytes: header]  magic:2 "P2" | type:1 | flag:1 | seq:4 | len:2   (big-endian)
[N bytes:  ciphertext]           N <= 1444 (POMPOM_MAX_PAYLOAD)
[16 bytes: Poly1305 tag]
```

**Handshake:** HELLO(nonce:16 ‖ cookie:20) → [COOKIE → HELLO] → ACCEPT(nonce:16), cleartext.

**Limits:** someone holding the pre-shared key and a recorded handshake can derive that session
(no key exchange, so no protection after the key leaks). The WAL stores a live key; restoring an
old entry on a sender repeats keystream. v2 has had no independent review.

## License

This project is licensed under the [GNU Affero General Public License v3.0](LICENSE),
with a [licensing addendum](LICENSE-ADDENDUM.md) under which the copyright holder
reserves the right to issue future versions under revised license terms.

## Fuzzing

`make ARCH=x86_64 fuzz` (clang, Linux) builds three libFuzzer harnesses with AddressSanitizer and UndefinedBehaviorSanitizer in `build/x86_64-fuzz/`: `fuzz_codec` (the packet codec), `fuzz_dgram` (fragments and acks) and `fuzz_net` (host and client over loopback sockets). The assembly is not instrumented, so the harnesses end their buffers at unmapped pages.
