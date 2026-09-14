# Pompom — Claude Instructions

## What this is

8-lane SIMD stream cipher + authenticated, encrypted UDP protocol library for MoeNix's networking
stack. Replaces OpenSSL/TLS entirely — pompom IS the security layer; TLS is not used in the runtime
image and openssl is not shipped. No external dependencies; pure C11 + asm (arm64, x86_64, i686)
with C fallbacks.

Build output: `libpompom.a` + public headers under `include/pompom/`. See `pp-README.md` for the
full protocol description.

**Performance:** ~188 MB/s symmetric throughput (arm64). Handshake on the wire: HELLO 46 B +
ACCEPT 26 B (32-byte PSK), plus COOKIE 30 B + a second HELLO when the host demands a cookie.

## Cipher and protocol design (as implemented)

**Pre-shared key:** 32 bytes recommended (`pompom_host_create_key`, `pompom_client_connect_key`,
`pompom_session_init_key`). Per session, the PSK + both 16-byte handshake nonces + both handshake
flag bytes are absorbed into a 96-bit chaining value over `pompom_init`, and the main tx/rx lane
keys and side-channel keys are derived from it under distinct labels (`derive_session` in
`src/proto.c`). Not a 256-bit construction: a session is as strong as pompom under one 8-byte lane
key. **8-byte PSK** is a compatibility mode (the PSK is every session's lane key; 4-byte nonces;
handshake flags not bound, so MAC can be stripped). Both ends must use the same PSK size.

**Cipher:** 8 lanes, 16-byte keystream blocks, XOR stream (`src/cipher.c`, `asm/*/blockn.*`,
`cascade_simd.*`). Unauthenticated by itself. Do not change the core algorithm.

**Authentication:** Poly1305 (RFC 8439) one-time authenticator, encrypt-then-MAC. Each packet's
first 32 keystream bytes are its Poly1305 key; tag = Poly1305(header ‖ 0^6 ‖ ciphertext). Side
packets are always tagged; main-channel tags are negotiated with `POMPOM_HS_MAC` (default on,
mandatory with a 32-byte PSK). Receivers verify before decrypting or committing any state.

**Wire frame format:**
```
[10 bytes: header]  magic:2 "PP" | type:1 | flag:1 | seq:4 | len:2   (big-endian)
[N bytes:  ciphertext]           N <= 1444 (POMPOM_MAX_PAYLOAD)
[16 bytes: Poly1305 tag]         side packets always; main when negotiated
```
Main channel is lockstep (one rolling state per direction, `seq == rx_seq`); the optional side
channel is loss-tolerant (per-packet state from `side_key`, `base ^ seq`, 64-packet replay window).

**Handshake:** HELLO(nonce ‖ ext ‖ cookie) → [COOKIE → HELLO] → ACCEPT(nonce [‖ ext]), all
cleartext. Non-blocking client state machine with HELLO retransmit; stateless HELLO cookies
(`pompom_host_set_cookie_mode`: OFF / LOAD default / ALWAYS) so spoofed HELLOs allocate nothing.

Single cipher only — no cipher negotiation. Handshake flag bits negotiate features (side channel,
MAC, cookie capability, key size), not algorithms.

## Core rules

1. **No external deps.** No OpenSSL, libsodium, or system crypto libs. Cipher, MAC and key
   derivation live entirely in this repo. Standard constructions implemented in-repo (e.g.
   Poly1305) are preferred over inventing new ones.

2. **Per-packet hot path is asm.** Anything fundamental per packet (side state init, replay
   window, SACK merge, Poly1305 core, tag compare) is asm on arm64 + x86_64, with an always-built
   C `*_ref`, a C fallback on other arches, and an asm-vs-ref randomized test in `test/stress.c`.

3. **Ecosystem HMAC sits above pompom.** `src/common/hmac_sha256.h` (in the MoeNix tree) adds
   an HMAC-SHA256 tag inside the pompom envelope (ecosystem identity gating). This is NOT part
   of libpompom — pompom provides session transport encryption + packet authentication only.

4. **One context per session.** `pompom_session_t` / host / client / dgram objects are not
   thread-safe. The caller serializes access.

5. **No cipher negotiation.** There is one cipher. If the algorithm needs to change, bump the
   library version and update all consumers. Never add cipher-suite fields to the wire format.

6. **Pin in MoeNix versions.env.** Any API or wire change requires coordinated updates to
   `moe-netd`, `pompom-dns`, `moe-tlsproxy`, and any host-side tools (`pompom-dns-upstream`,
   `moe-tlsterm`). See `build/pompom-cute.sh` for the build recipe.

## Public C API (headers under `include/pompom/`)

```c
/* net.h — host */
pompom_host_t *pompom_host_create_key(const uint8_t *key, size_t key_len, uint16_t port);
int  pompom_host_recv_ex(pompom_host_t *, uint32_t *peer, uint8_t *buf, size_t, int timeout_ms, uint8_t *chan);
int  pompom_host_send(pompom_host_t *, uint32_t peer, const uint8_t *, size_t);
void pompom_host_set_cookie_mode(pompom_host_t *, int mode);

/* net.h — client */
pompom_client_t *pompom_client_start(const uint8_t *key, size_t key_len, const char *host, uint16_t port, uint32_t flags);
int      pompom_client_handshake_poll(pompom_client_t *, int timeout_ms);  /* PENDING / ESTABLISHED / FAILED */
intptr_t pompom_client_socket(const pompom_client_t *);
pompom_client_t *pompom_client_connect_key(const uint8_t *key, size_t key_len, const char *host, uint16_t port, uint32_t flags);

/* proto.h — transport-agnostic codec */
int pompom_session_init_key(pompom_session_t *, const uint8_t *key, size_t key_len);
int pompom_pkt_hello / pompom_pkt_accept / pompom_pkt_finish / pompom_pkt_encode / pompom_pkt_decode (...);

/* dgram.h — priority classes, fragmentation, congestion control over the side channel */
/* mac.h — Poly1305;  side.h — side-channel primitives;  stream.h — events, pipes */
```
8-byte compatibility entry points remain (`pompom_host_create`, `pompom_client_connect`,
`pompom_session_init`, `pompom_dgram_host`, `pompom_dgram_connect`).

## MoeNix consumers

| Component              | Role                                                            |
|------------------------|-----------------------------------------------------------------|
| `moe-netd`             | Pompom sessions to DNS upstreams; ecosystem HMAC verification   |
| `pompom-dns`           | UDP DNS bridge: libc plain DNS → pompom session to moe-netd     |
| `moe-tlsproxy`         | HTTP CONNECT proxy; opens pompom session to `<registry-ip>:9443` |
| `tools/moe-tlsterm`    | Host-side dev TLS terminator (not in image); receives from proxy |
| `tools/pompom-dns-upstream` | Host-side dev DNS upstream operator (not in image)         |

**Ecosystem HMAC layering (three-layer defense):**
```
Plaintext payload
  + HMAC-SHA256(payload, ecosystem_psk)    ← src/common/hmac_sha256.h in MoeNix
  → encrypted + Poly1305-tagged inside pompom session
  → on-wire UDP packet
```
Requires TWO distinct compromises to breach: session key + ecosystem PSK. Mismatches log
`ecosystem_drop reason=hmac_mismatch`.

**Runtime key files (in image):**
- `L:\system\etc\moe\pompom.key` — 32-byte session PSK (use with the `*_key(…, 32, …)` API)
- `L:\system\etc\moe\ecosystem.key` — 32-byte HMAC PSK (mode 0600)
- `L:\system\etc\moe\dns.toml` — upstream operators + trust anchors
- `L:\system\etc\moe\registry.toml` — alt-root TLD authority + domain registry

**Dev defaults:**
- Dev pompom PSK: `5005506050046005` (16 hex chars = 8 bytes → 8-byte compatibility mode)
- Dev ecosystem key: `0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`
- Dev upstream: `10.0.2.2:9953` (QEMU host-side `tools/pompom-dns-upstream`)

## Build

```sh
# MoeNix build chain (containerized):
#   build/pompom-cute.sh → moe-netd links libpompom.a from build/.cache/pompom/

make                                          # native build (arm64 → build/arm/)
make test                                     # test/bench.c unit tests + bench
make stress                                   # test/stress.c stress + pentests (UDP ports 9910–9944)
make ARCH=x86_64 CC="cc -arch x86_64" stress  # x86_64 (nasm) under Rosetta on macOS
```
Run the arm64 and x86_64 stress suites sequentially — they share UDP ports. `make clean` after
struct layout changes.

Build cache path used by MoeNix: `build/.cache/pompom/libpompom.a` + `build/.cache/pompom/include/`.

## Repo layout

- `include/pompom/` — public headers (`net.h`, `proto.h`, `mac.h`, `side.h`, `dgram.h`, `cipher.h`, …)
- `src/cipher.c` — cipher core dispatch; `asm/<arch>/blockn.*`, `cascade_simd.*` — SIMD core
- `src/proto.c` — packet codec, tags, handshake, key derivation
- `src/mac.c` + `asm/<arch>/mac_core.*` — Poly1305
- `src/side.c` + `asm/<arch>/side_core.*` — side-channel primitives
- `src/host.c`, `src/client.c` — UDP host (peers, cookies) / client (handshake state machine)
- `src/dgram.c` — datagram mode; `src/event.c`, `src/pipe.c` — streams
- `test/stress.c`, `test/bench.c` — tests
- `Makefile` — primary build (asm and C objects share `build/<arch>/<name>.o`: keep names distinct)
