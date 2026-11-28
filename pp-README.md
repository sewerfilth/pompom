# pompom

An 8-lane rolling block cipher and authenticated, encrypted UDP messaging protocol, implemented in assembly with C wrappers. Ships as a static library (`libpompom.a`) for apps to link against.

## Quick start

```c
#include "pompom/net.h"

// 32-byte pre-shared key (recommended; 8-byte keys remain as a compatibility mode)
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

A socket that serves one link should also call `pompom_host_set_pending_limit`, so that handshakes from someone without the key cannot fill `max_peers`, and build with `KEY32ONLY=1` (`-DPOMPOM_REQUIRE_KEY32`) if the 8-byte mode must be impossible.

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

## Architecture

```
include/pompom/
  padlock.h     Digital padlock: 8-lane lock/unlock with ABC key derivation
  cipher.h      Rolling block cipher: 16-byte keystream, XOR encrypt/decrypt
  accel.h       SIMD acceleration: NEON, AES-NI, SSSE3 runtime dispatch
  profile.h     Speed profiling: timing-based biometric authentication
  mac.h         Poly1305 one-time authenticator (RFC 8439), asm core
  proto.h       Wire protocol: header, tags, handshake, cookies, key derivation
  side.h        Side channel primitives: per-packet state, replay window, SACK merge
  wal.h         Write-ahead log: cipher state checkpoint/recovery
  net.h         Host/client API: UDP sockets, peers, non-blocking connect, cookies
  dgram.h       Datagram mode: priority classes, ticks, congestion control, fragmentation

src/            C implementation
asm/arm/        ARM64 NEON + Crypto Extensions
asm/x86_64/     x86-64 SSSE3 + AES-NI
asm/x86_32/     i686 SSSE3 + AES-NI
test/           Unit tests + stress/pentests
examples/       Host + client example programs
```

## Cipher design

8 independent lanes mutate in parallel on every step. Each lane has unique rotation width, XOR salt, and S-box assignment. A cross-lane diffusion step after each block ensures full avalanche (~50% bit flip from 1-bit key change).

```
Per step:  ROL/ROR(state, lane_rot) ^ lane_salt -> S-box[lane_sbox_id]
Per block: cascade_x -> time_mix -> cascade_y -> front_evolve -> cross_lane_mix
```

Two 256-byte S-boxes (AES forward + inverse) provide the nonlinear layer. Hardware AES instructions (`AESE`/`AESD` on ARM, `AESENCLAST`/`AESDECLAST` on x86) accelerate the S-box lookups.

The cipher itself is unauthenticated; the protocol adds Poly1305 tags (below).

## Wire protocol

```
 0      2    3    4        8      10
 +------+----+----+--------+------+
 | "PP" |type|flag|  seq   | len  |  10-byte header
 +------+----+----+--------+------+
 |         payload (encrypted)    |  up to 1444 bytes (POMPOM_MAX_PAYLOAD)
 +--------------------------------+
 |         tag (16 bytes)         |  side packets always; main when negotiated
 +--------------------------------+
```

A full packet is at most 1470 bytes (`POMPOM_MAX_PACKET`), i.e. 1498 on the wire with IPv4 + UDP.

### Authentication

Encrypt-then-MAC with Poly1305 as a one-time authenticator: the first 32 bytes of each packet's keystream are that packet's Poly1305 key, the payload is encrypted with the keystream after them, and the tag covers `header ‖ 0^6 ‖ ciphertext`.

- **Main (lockstep) channel** — tags negotiated with `POMPOM_HS_MAC` (offered by default), so peers without it still interoperate untagged. The receiver verifies on a copy of the rolling state and commits state + `rx_seq` only after the tag checks out: a forgery cannot desync the session.
- **Side channel** — always tagged. Decode is parse → replay check → verify → decrypt → commit: a forged packet leaves the replay window untouched and does not consume its sequence number.
- The Poly1305 key load/clamp, block multiply/reduce, final reduction and the constant-time tag compare are asm (`asm/arm/mac_core.S`, `asm/x86_64/mac_core.asm`) with always-built C references; `make stress` checks RFC 8439 vectors and randomized asm-vs-reference equivalence.

### Handshake

```
client                                   host
HELLO  [nonce:4][ext:12][cookie:20=0] →
                                     ←  COOKIE [cookie:20]        (only when demanded; no state kept)
HELLO  [nonce:4][ext:12][cookie:20]   →
                                     ←  ACCEPT [nonce:4]          8-byte PSK
                                        ACCEPT [nonce:4][ext:12]  32-byte PSK
```

- **Non-blocking**: `pompom_client_start` sends the first HELLO and returns; `pompom_client_handshake_poll` retransmits it (250 ms, doubling to 1 s) and fails after `POMPOM_CONNECT_TIMEOUT_MS` (5 s). A host resends its ACCEPT for a retransmitted HELLO, so a lost ACCEPT recovers. `pompom_client_connect*` are blocking wrappers.
- **Cookies**: a host that demands one allocates nothing for a HELLO from an unknown address; it answers with a 30-byte COOKIE (the HELLO is 46 bytes — no amplification) and only accepts a HELLO that echoes a valid one. Cookie = `counter ‖ Poly1305_r(addr ‖ port ‖ nonce ‖ epoch) + pompom_k(counter)`, secrets rotate every 30 s and the previous one is still honoured. Modes (`pompom_host_set_cookie_mode`): `OFF`, `LOAD` (default: demanded while more than 64 unknown-address HELLOs/s arrive, and 5 s after), `ALWAYS`. Pre-cookie clients send an unpadded HELLO and cannot answer, so they can connect only while no cookie is demanded.

### Keys

- **32-byte PSK** (`*_create_key` / `*_connect_key` / `pompom_session_init_key`, recommended): HELLO/ACCEPT carry 16-byte nonces and set `POMPOM_HS_KEY32`; tags are mandatory. Per session, the PSK, both nonces and both handshake flag bytes are absorbed into a 96-bit chaining value (Davies–Meyer-style over `pompom_init`), from which the main tx/rx lane keys and the side keys/bases are derived under distinct labels. Every session therefore runs under fresh lane keys, and stripping a handshake flag makes the two ends derive different keys. This is **not** a 256-bit construction: a session is as strong as pompom under one 8-byte lane key.
- **8-byte PSK** (`pompom_host_create`, `pompom_client_connect`, … — compatibility mode): the PSK is the lane key of every session, nonces are 4 bytes and the flags are not bound, so an on-path attacker can strip `POMPOM_HS_MAC`. Both ends must use the same PSK size; a mix is refused in the handshake.

The main channel is **lockstep**: one rolling cipher state per direction, so packets must arrive in order and a lost packet stalls the session.

### Side channel (loss-tolerant, optional)

Offered in the handshake (`flag` bit `POMPOM_HS_SIDE` on HELLO/ACCEPT) and used only if both ends opt in. Side packets set `POMPOM_FLAG_SIDE` in the header and carry their own sequence counter.

- Per-direction 8-byte side keys + nonce bases are derived once per session under distinct labels (`pompom_side_derive`), so side keystreams never run under the main channel's key/nonce pair.
- Every packet gets a fresh state: `pompom_init(side_key, base ^ BE32(seq))`. Loss, reordering and duplication cost nothing.
- A 64-packet sliding replay window rejects duplicates and stale packets.
- The per-packet state init, replay window and selective-ack merge are asm (`asm/arm/side_core.S`, `asm/x86_64/side_core.asm`), checked bit-exact against C references in `make stress`. Other targets use the references.

```c
pompom_host_offer_side(host);
pompom_client_t *c = pompom_client_connect_key(key, 32, "127.0.0.1", 9900, POMPOM_CLIENT_SIDE);
pompom_client_send_side(c, data, len, NULL);                 // may be lost
uint8_t chan;
int n = pompom_host_recv_ex(host, &peer, buf, sizeof(buf), 1000, &chan);  // POMPOM_CHAN_MAIN / _SIDE
```

### Datagram mode (`pompom/dgram.h`)

A C convenience layer over the side channel:

| feature | how |
|---|---|
| priority classes | `CRITICAL`, `HIGH`, `NORMAL`, `BULK`; per-peer queue per class, strict priority on flush |
| per-class base ticks | each class flushes on its own tick (default 0 / 10 / 33 / 100 ms; 0 = immediate) |
| congestion control | per-peer token bucket; receivers echo their replay window as a selective ack, senders merge it for loss + RTT and adapt the rate AIMD-style. Optional delay signal: with `delay_pct` set, growth stops and the rate backs off gently while `srtt` exceeds the windowed min RTT by that factor. `CRITICAL` bypasses the budget |
| large messages | split into fragments (up to `max_message`, default 1 MiB), reassembled; a lost fragment drops the whole message, which expires after `reasm_timeout_ms` |
| queue overflow | per-class byte cap; oldest fragments shed first (latest data wins) |
| peers | no cap by default (hash tables); optional `max_peers` and `idle_timeout_ms` |
| non-blocking connect | `pompom_dgram_connect_start` + `pompom_dgram_connect_poll`; sends before establishment are queued |

```c
pompom_dgram_config_t cfg;
pompom_dgram_config_default(&cfg);
pompom_dgram_t *d = pompom_dgram_host_key(key, 32, 9900, &cfg);
pompom_dgram_msg_t m;
int n = pompom_dgram_recv(d, &m, buf, sizeof(buf), 50);      // services ticks/acks while waiting
if (n > 0) pompom_dgram_send(d, m.peer, POMPOM_DG_HIGH, buf, (size_t)n);
pompom_dgram_stats_t st; pompom_dgram_stats(d, m.peer, &st); // rate, srtt, min_rtt, sent/acked/lost, drops
```

`cfg.sim_loss_ppm` drops a share of outgoing packets for testing.

## Test results (ARM, Apple Silicon)

```
Unit tests:     13/13 passed
Stress/pentest: 47/47 passed (arm64 native and x86_64 under Rosetta)

Throughput:     188 MB/s bulk encrypt (NEON + AES crypto)
Cascade:        1.1 ns/byte (8 lanes, SIMD)
Messages:       ~3.8M msg/s (codec only, tagged)
```

## Target architectures

- ARM aarch64 (NEON + Crypto Extensions)
- x86_64 (SSSE3 + AES-NI)
- x86_32 / i686 (SSSE3 + AES-NI)
- Scalar fallback for all platforms
## License

This project is licensed under the [GNU Affero General Public License v3.0](LICENSE),
with a [licensing addendum](LICENSE-ADDENDUM.md) under which the copyright holder
reserves the right to issue future versions under revised license terms.

## Fuzzing

`make ARCH=x86_64 fuzz` (clang, Linux) builds three libFuzzer harnesses with AddressSanitizer and UndefinedBehaviorSanitizer in `build/x86_64-fuzz/`: `fuzz_codec` (the packet codec), `fuzz_dgram` (fragments and acks) and `fuzz_net` (host and client over loopback sockets). The assembly is not instrumented, so the harnesses end their buffers at unmapped pages.
