# Pompom — Claude Instructions

## What this is

8-lane SIMD-driven authenticated encryption library for MoeNix's networking stack. Replaces
OpenSSL/TLS entirely — pompom IS the security layer; TLS is not used in the runtime image and
openssl is not shipped. No external dependencies; pure C11 + POSIX.

Build output: `libpompom.a` (~57 KB static archive) + public headers under `include/pompom/`.

**Performance:** ~188 MB/s symmetric throughput; 57,000 sessions/second per core (vs 1,200 for
OpenSSL, 3,800 for BoringSSL). Handshake: 40 bytes on-wire (vs 4–8 KB for TLS).

## Cipher design

**Session key:** 32 bytes, pairwise, per-session. Established via a single round-trip handshake
(no certificate chain, no revocation, no CA).

**8-lane SIMD AEAD:** Cipher processes 8 interleaved lanes using NEON intrinsics on aarch64
(`-march=armv8-a+crypto`); AVX on x86_64. Each lane is independent; single-byte corruption
affects only 1/8 of subsequent output.

**Wire frame format:**
```
[24 bytes: session header]  ← Session ID (16 B, random) + nonce (8 B, monotonic per direction)
[16 bytes: AEAD tag]
[N bytes:  ciphertext]
```
Single cipher only — no negotiation, no downgrade attack surface.

## Core rules

1. **No external deps.** No OpenSSL, libsodium, or system crypto libs. Cipher + key schedule
   live entirely in this repo. Do not pull in external crypto.

2. **Ecosystem HMAC sits above pompom.** `src/common/hmac_sha256.h` (in the MoeNix tree) adds
   an HMAC-SHA256 tag inside the pompom envelope (ecosystem identity gating). This is NOT part
   of libpompom — pompom provides session transport encryption only.

3. **One context per session.** `pompom_session_t` is not thread-safe. Each connection owns its
   own session object; the caller serializes access. Do not share sessions across threads without
   external locking.

4. **No cipher negotiation.** There is one cipher. If the algorithm needs to change, bump the
   library version and update all consumers. Never add cipher-suite fields to the wire format.

5. **Pin in MoeNix versions.env.** Any API change requires coordinated updates to `moe-netd`,
   `pompom-dns`, `moe-tlsproxy`, and any host-side tools (`pompom-dns-upstream`, `moe-tlsterm`).
   See `build/pompom-cute.sh` for the build recipe.

## Public C API (`include/pompom/net.h`)

```c
pompom_session_t *pompom_session_new(uint8_t key[32]);

int pompom_handshake_initiator(pompom_session_t *s,
                               uint8_t *out, size_t *outlen);
int pompom_handshake_responder(pompom_session_t *s,
                               const uint8_t *in, size_t inlen,
                               uint8_t *out, size_t *outlen);

int pompom_encrypt(pompom_session_t *s, const uint8_t *in, size_t inlen,
                   uint8_t *out, size_t *outlen);
int pompom_decrypt(pompom_session_t *s, const uint8_t *in, size_t inlen,
                   uint8_t *out, size_t *outlen);

void pompom_session_free(pompom_session_t *s);
/* + 6 introspection helpers (session stats, throughput counters) */
```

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
  → encrypted inside pompom session
  → on-wire UDP/TCP packet
```
Requires TWO distinct compromises to breach: session key + ecosystem PSK. Mismatches log
`ecosystem_drop reason=hmac_mismatch`.

**Runtime key files (in image):**
- `L:\system\etc\moe\pompom.key` — 32-byte session PSK
- `L:\system\etc\moe\ecosystem.key` — 32-byte HMAC PSK (mode 0600)
- `L:\system\etc\moe\dns.toml` — upstream operators + trust anchors
- `L:\system\etc\moe\registry.toml` — alt-root TLD authority + domain registry

**Dev defaults:**
- Dev pompom PSK: `5005506050046005` (16 hex chars = 8 bytes)
- Dev ecosystem key: `0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`
- Dev upstream: `10.0.2.2:9953` (QEMU host-side `tools/pompom-dns-upstream`)

## Build

```sh
# MoeNix build chain (containerized):
#   build/pompom-cute.sh → moe-netd links libpompom.a from build/.cache/pompom/

# Direct (aarch64-targeted):
./build.sh     # → libpompom.a, CFLAGS: -O2 -march=armv8-a+crypto
make           # generic build
make test      # tests/ suite
```

Build cache path used by MoeNix: `build/.cache/pompom/libpompom.a` + `build/.cache/pompom/include/`.

## Repo layout

- `include/pompom/net.h` — public API (session lifecycle + encrypt/decrypt)
- `src/cipher.c` — 8-lane AEAD core (NEON / AVX)
- `src/frame.c` — session-header + AEAD-tag framing
- `src/key.c` — PSK → session key derivation
- `tests/` — cipher + session unit tests
- `Makefile` — primary build
- `build.sh` — aarch64-targeted wrapper (`-march=armv8-a+crypto`)
