# Pompom — Claude Instructions

Design, limits and the v1 migration table: `docs/POMPOM-V2.md`. Keep it current with the code.

## What this is

Rolling stream cipher + authenticated, encrypted UDP protocol library for MoeNix's networking
stack. Replaces OpenSSL/TLS entirely — pompom IS the security layer; TLS is not used in the runtime
image and openssl is not shipped. No external dependencies; pure C11 + asm (arm64, x86_64, i686)
with C fallbacks.

Build output: `libpompom.a` + public headers under `include/pompom/`. See `pp-README.md` for the
full protocol description.

## Cipher and protocol design (as implemented)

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

There is one cipher and no negotiation. The 8-lane cascade remains only in the padlock API.

## Messages as chunk sets (`pompom/chain.h`, `pompom/beacon.h`)

A transport-agnostic layer for whole messages (up to 64 KiB). The host, client and datagram APIs
do not use it yet: they send ratcheted single packets as before.

```
seal ─► packets ─► beacons (check tag + chunk hash) ─► assembler ─► atomic commit ─► ack
```

- **All or nothing:** the set key is released only by a hash of every ciphertext chunk.
- **Per-chunk generations:** each applied chunk advances the set's chain and re-scrambles the queue.
- **Collapse:** a set that compiles replaces the root using the old root, every chunk and fresh
  randomness from both ends; a ring of scar slots records it. A failed set is logged and burned.
- **Beacons:** `libpompom_beacon.a` holds one arrival key and never the root. Assignments and
  reports are flat bytes. The assembler rechecks everything.
- **Atomic:** root, generation, message and log head are one encrypted file replaced by rename.
- **Obfuscation:** the arrival tag's position is key-derived, the root is held masked in memory.
  Neither is relied on for secrecy.
- **Not covered:** restoring an old copy of the state file and log (needs a counter outside the
  machine); Windows and Switch have no storage backend (create/open return NULL); no symmetric
  design here lets someone verify without also being able to seal.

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
The v1 8-byte entry points are gone. `pompom_init` became `pompom_stream_init` (32-byte key,
16-byte nonce) and `POMPOM_BLOCK_SIZE` is now 64.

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
- Dev pompom PSK: must now be 32 bytes (the old 8-byte dev key no longer works)
- Dev ecosystem key: `0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`
- Dev upstream: `10.0.2.2:9953` (QEMU host-side `tools/pompom-dns-upstream`)

## Build

```sh
# MoeNix build chain (containerized):
#   build/pompom-cute.sh → moe-netd links libpompom.a from build/.cache/pompom/

make                                          # native build (arm64 → build/arm/)
make test                                     # test/bench.c unit tests + bench
make blake3                                   # official vectors + asm vs C reference
make chain                                    # chunk sets, beacons, atomic commit
make vault                                     # run-only dictionary of secrets
make largefile                                 # files over 64 KiB, chunked across sets
make beacon_proc                               # a beacon in its own sandboxed process
make check                                    # blake3 + test + chain + vault + largefile + beacon_proc + stress
make stress                                   # test/stress.c stress + pentests (UDP ports 9910–9945)
make ARCH=x86_64 CC="cc -arch x86_64" stress  # x86_64 (nasm) under Rosetta on macOS
```
Run the arm64 and x86_64 stress suites sequentially — they share UDP ports. `make clean` after
struct layout changes.

Build cache path used by MoeNix: `build/.cache/pompom/libpompom.a` + `build/.cache/pompom/include/`.

## Repo layout

- `include/pompom/` — public headers (`net.h`, `proto.h`, `mac.h`, `side.h`, `dgram.h`, `cipher.h`, …)
- `src/cipher.c` — rolling stream; `src/blake3.c` + `asm/<arch>/b3_core.*` — BLAKE3
- `asm/<arch>/cascade_simd.*` — 8-lane cascade (padlock API only)
- `src/chain.c` — chunk-set sealing, assembler, commit, log; `beacon/` — beacon library + set wire format
- `src/proto.c` — packet codec, tags, handshake, key derivation
- `src/mac.c` + `asm/<arch>/mac_core.*` — Poly1305
- `src/side.c` + `asm/<arch>/side_core.*` — side-channel primitives
- `src/host.c`, `src/client.c` — UDP host (peers, cookies) / client (handshake state machine)
- `src/dgram.c` — datagram mode; `src/event.c`, `src/pipe.c` — streams
- `test/stress.c`, `test/bench.c`, `test/blake3_test.c` — tests
- `Makefile` — primary build (asm and C objects share `build/<arch>/<name>.o`: keep names distinct)
