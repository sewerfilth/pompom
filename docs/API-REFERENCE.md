# pompom — API reference for integrators

This is the finalized, consumer-facing surface of `libpompom.a` (and the
separate `libpompom_beacon.a`) — every public header under `include/pompom/`,
organized by what you're actually trying to do, not by file alphabetical
order. It assumes you are linking against pompom from another project, not
reading pompom's own source.

For design rationale, threat model, and open questions, see:
- `docs/v2/POMPOM-V2.md` — the full design document.
- `docs/v2/THREAT-MODEL.md` — claim-to-test mapping, what is and isn't proven.
- `docs/v2/WHITEPAPER.md` — the condensed public-facing writeup.
- `docs/v2/KEYCARD-DATA-RATCHET.md` — the keycard/lineage/access-token family in depth.
- `docs/v2/ARCHITECTURE.md` — the design thesis these primitives implement.
- `docs/v2/MOENIX-MIGRATION.md` — migration notes.
- `docs/working/ASM-SCOPE.md` — what's asm vs. C, scoped but still in progress.
- `docs/working/BLAKE3-MAPPING.md` / `docs/working/SHA3-MAPPING.md` —
  primitive-level planning notes, not yet a scoped project.

`docs/v2/` holds pompom v2's canonical, built design/threat-model/build
documentation. `docs/working/` holds planning and scoping documents for
work that hasn't been finished or formally scoped yet — read them as
in-progress, not as settled fact the way `docs/v2/` is. This file is the
integrator-facing companion to both — read those for rationale and depth,
this one for "which header do I include."

This document does not repeat that rationale — it tells you which header to
include, what it buys you, and what it costs (threading, platform, lifetime
rules) to use correctly.

## 0. Linking

```
make                # builds build/<arch>/libpompom.a
make beacon_proc     # also builds libpompom_beacon.a (POSIX only)
```

Link `libpompom.a` and add `-Iinclude`. No external dependencies — pompom is
standalone by design (`CLAUDE.md`), including its own BLAKE3 and SHA3/SHAKE256
(it does not call into a sibling project's copy). Windows needs `ws2_32`
(pulled in via `pompom/compat.h`); POSIX needs nothing extra.

`libpompom_beacon.a` is a separate, smaller archive for the one piece meant
to run with reduced privilege/in its own process (§6 below) — don't link it
into something that also needs full `libpompom.a` unless you specifically
want a beacon alongside the rest.

## 1. Transport: host/client over UDP (`pompom/net.h`)

The highest-level, most likely starting point: an encrypted, authenticated
UDP session with a pre-shared 32-byte key, rolling keys per packet, and an
optional loss-tolerant side channel.

```c
#include "pompom/net.h"

uint8_t key[32] = { /* 32 random bytes, shared out of band */ };

/* Server */
pompom_host_t *host = pompom_host_create_key(key, 32, 9900);
uint32_t peer;
uint8_t buf[1500];
int n = pompom_host_recv(host, &peer, buf, sizeof(buf), -1);  /* block */
if (n > 0) pompom_host_send(host, peer, buf, n);

/* Client */
pompom_client_t *c = pompom_client_connect_key(key, 32, "127.0.0.1", 9900, 0);
pompom_client_send(c, data, len);
int got = pompom_client_recv(c, buf, sizeof(buf), 5000);
```

What you get: Poly1305-authenticated, BLAKE3-keystream-encrypted packets,
automatic handshake (HELLO/ACCEPT), a per-direction key that ratchets after
every main-channel packet (captured state later does not open earlier
traffic), and an optional loss-tolerant side channel (`pompom_host_offer_side`
/ `POMPOM_CLIENT_SIDE`) for messages where strict ordering would stall things
unnecessarily.

Non-obvious things an integrator needs to know:
- `pompom_host_create_key`/`pompom_host_create` bind **every** interface.
  Use `pompom_host_create_bind` with an explicit address (or `NULL` for
  loopback) unless you actually want that.
- A socket serving only one or a few known peers should call
  `pompom_host_set_pending_limit` — otherwise an unauthenticated HELLO flood
  can fill `max_peers` before a real peer's handshake completes.
- Event-loop style (non-blocking): `pompom_host_socket`/`pompom_client_socket`
  give you an fd/SOCKET for your own poll/select/epoll; drive the client
  handshake with `pompom_client_start` + `pompom_client_handshake_poll`.
- A failure of the OS random source is **sticky** on a host: every later
  call returns -1 and the host must be destroyed and recreated.
- No forward secrecy beyond the ratchet, no post-compromise recovery: this is
  a pre-shared-key protocol. See `THREAT-MODEL.md` before using it for
  anything where the key might leak and sessions must still be protected
  going forward.

Related, same header family:
- `pompom/dgram.h` — fragmented, prioritized, congestion-controlled messaging
  over the side channel, for payloads bigger than one packet where loss is
  tolerable (no retransmission — a lost fragment drops the whole message).
- `pompom/stream.h` — fire-and-forget typed pub/sub events (WSS/SSE-like) on
  top of a host/client pair, for latest-value-wins real-time updates.

## 2. Raw cipher, if you're not using the network layer (`pompom/cipher.h`)

For embedding the keystream/ratchet primitive in your own transport or file
format, without pompom's UDP protocol:

```c
#include "pompom/cipher.h"

pompom_state_t st;
pompom_stream_init(&st, key /* 32 bytes */, nonce /* 16 bytes */);
pompom_crypt(&st, plaintext, ciphertext, len);   /* XOR keystream — not authenticated on its own */
pompom_ratchet(&st, receipt, receipt_len);        /* one-way key update; old key is gone */
```

`pompom_crypt` is unauthenticated XOR — pair it with `pompom/mac.h`'s
Poly1305 yourself (encrypt-then-MAC) if you're not going through `net.h`,
which already does this for you. A `(key, nonce)` pair — or `(key, nonce,
backend)` if you use `pompom_stream_init_backend` — must never be reused
across two different messages; reuse is a full keystream-recovery break
against XOR, no special cryptanalysis required.

Two structurally independent keystream backends exist
(`POMPOM_BACKEND_BLAKE3`, `POMPOM_BACKEND_SHA3`) specifically so a future
weakness in one family doesn't imply anything about the other
(`WHITEPAPER.md` §3). The backend is part of a session's wire identity, same
as the key and nonce — don't silently switch it mid-session.

## 3. Primitives directly, for your own protocols

If you want pompom's hash/MAC primitives without any of its session or
keycard machinery:

- **`pompom/blake3.h`** — one-shot hash (`pompom_b3_hash`), keyed hash/PRF
  (`pompom_b3_keyed`, with a `seek` parameter for reading the output stream
  from an arbitrary offset), and key-derivation mode (`pompom_b3_derive`,
  context-string + material). One-shot only — whole input in memory.
- **`pompom/sha3.h`** — SHA3-256 one-shot/streaming, and SHAKE256
  (init/absorb/squeeze) for variable-length output. Pompom's own standalone
  implementation (no sibling dependency), structurally unrelated to BLAKE3
  (sponge-over-Keccak vs. ARX compression function) — pick this when you
  specifically want that independence, not as a drop-in BLAKE3 replacement.
- **`pompom/mac.h`** — Poly1305 (RFC 8439). A one-time MAC: a given 32-byte
  key must never authenticate two different messages — take a fresh key per
  message from your own keystream, the way `proto.h` does internally.
- **`pompom/blake3_masked.h`** — first-order boolean-masked BLAKE3
  compression, for the specific case where the chaining value is a secret
  you want power/EM side-channel hardening for in software. Narrow scope:
  covers only a single-chunk keyed hash (nonce ≤ 16 bytes), not BLAKE3's
  tree hasher; correctness-proven against the unmasked reference, **not
  independently leakage-tested**. Read its header comment in full before
  using it for anything where that distinction matters — it is not a
  general hardened-BLAKE3 drop-in.

## 4. Durable, encrypted local state

- **`pompom/wal.h`** — a write-ahead log for a `pompom_state_t`: checkpoint
  it, recover the most recent valid state after a crash, truncate once
  recovered. Small, single-purpose.
- **`pompom/chain.h`** — whole messages (up to 64 KiB) as all-or-nothing
  chunk sets between one sender and one receiver, each with their own
  encrypted, atomically-committed state file and a collapsing root key.
  Not thread-safe; one process holds a state file at a time. The chain's own
  doc comment is the full spec — read it before building on this, since the
  "all or nothing" and "collapse" semantics matter for correctness.
- **`pompom/largefile.h`** — splits an arbitrary-size buffer into an ordered
  run of chain sets and drives them one at a time, with an optional pluggable
  compression codec (pompom ships none — bring your own, e.g. LSC's).
- **`pompom/vault.h`** — a run-only dictionary of secrets: enroll a named
  entry, get back a code (safe to show) and a token (secret, single-use —
  every `score()` call mutates the entry's secret and returns a *new* token).
  Good fit for "a credential this process needs to hold and rotate on every
  use," not for "a static key I read once." `pompom_vault_derive`/
  `_derive_into` let one entry seed another (same vault or a different one)
  without the parent's value passing through caller memory as a bare buffer.
- **`pompom/vault_bind.h`** — keys a `pompom_host_t`/`pompom_chain_t` from
  one vault score, for the *creating* call only. Read its header comment
  before using it: a vault token is single-use by design, so this cannot be
  used to reconnect a second client or reopen a chain after a restart — that
  needs the raw key delivered through some other channel.
- **`pompom/cage.h`** — pure bookkeeping: a named group of (member name,
  vault code) pairs. No secrets, no new cryptographic primitive — just "which
  vault entries belong together."

## 5. The keycard family — structured, scoped access control

A set of composable primitives for "many parties, many overlapping grants of
access, from one shared secret root," built up from one core operation. Full
design in `docs/v2/KEYCARD-DATA-RATCHET.md`; here's the API surface:

- **`pompom/keycard.h`** — the core: `pompom_keycard_derive(root, directions,
  n) -> manifest`. Order-independent, membership-dependent: the same set of
  directions always derives the same manifest, a different set derives an
  unrelated one, and there is no shortcut from manifests back to directions.
  `pompom_keycard_authorize` is the same operation used as a gate: does this
  set of directions derive exactly the expected manifest? Threat model
  stance, stated in the header: a captured direction is assumed compromised;
  what's guaranteed is *isolation* — one direction's capture never reveals
  another's value, the root, or a manifest that direction isn't a member of.
  No freshness/revocation is built in — see §access_handshake/§cadence below
  if you need that.
- **`pompom/ratchet_marker.h`** — a governance-gated record that a keycard
  ratchet happened: which manifest resulted, which direction ids it now
  requires, keyed by the *prior* root so anyone who held that root can verify
  the marker without needing any direction's secret value.
- **`pompom/lineage.h`** / **`pompom/fabric.h`** — bookkeeping of which
  manifests have been derived from a root (lineage: one root per file;
  fabric: many named, independently-capped scopes in one file). Explicitly a
  "project file, not a trust anchor" — no tamper-evidence by default. Opt
  into that with `pompom_lineage_record_scored`/`pompom_fabric_record_scored`
  (a MAC keyed by a caller-held key never stored in the file) +
  `pompom_lineage_entry_verify_score`.
- **`pompom/access_token.h`** — externalizable, JWT-shaped access: binds a
  direction id to a (root, manifest) pair with an issued/expires window and
  a tag MAC'd by the direction's own value. Expiry is **not** self-enforcing
  — you compare `expires_at` to your own clock; this header has no notion of
  "now."
- **`pompom/access_handshake.h`** — a challenge/response liveness proof on
  top of a token: proves the presenter currently holds the direction's
  value, not just a copy of the token bytes. Not a session protocol, not a
  substitute for checking `expires_at`; nonce-replay avoidance is the
  verifier's own job.
- **`pompom/cadence.h`** — a distinct, narrower accessory: a SHAKE256
  signature over a measured, caller-supplied time delta, accepted only
  within a tolerance window, keyed by a direction's value. Not a hardware
  identifier, not a liveness challenge (no nonce) — read its header comment
  for exactly how it differs from `access_handshake.h` before picking one.

Typical shape: `keycard.h` to derive/gate, `access_token.h` to hand out a
portable credential for that grant, `access_handshake.h` or `cadence.h` if
passive expiry isn't enough, `lineage.h`/`fabric.h` if you need to recover
"what did we grant and to whom" later.

## 6. Beacon / chunked-transport internals

Lower-level pieces used by `chain.h`, exposed for callers building their own
transport over the same chunk-set format:

- **`pompom/setwire.h`** — the wire format for one chunk set (manifest +
  chunk packets, Merkle-verified), shared by pompom and the beacon library.
  You likely don't touch this directly unless you're implementing your own
  chunk-set transport.
- **`pompom/beacon.h`** — a receive point holding one arrival key for one
  generation; checks tags and chunk hashes, never holds the root key. Flat
  bytes in and out — no pointers — so the boundary can be a function call, a
  pipe, shared memory, or a VM channel.
- **`pompom/beacon_proc.h`** — runs a beacon as its own child process
  (`tools/pompom_beacon_runner`, linking only `libpompom_beacon.a`), for
  cases where you want an OS process boundary, not just a library one,
  between the beacon and anything that can reach a root key. POSIX only.

## 7. Lower-level / situational

- **`pompom/side.h`** — the loss-tolerant per-packet keystream and replay
  window/selective-ack scoreboard underneath the side channel. Needed only
  if you're building your own transport on the same primitives `net.h` uses
  internally.
- **`pompom/proto.h`** — the wire-level packet codec (`pompom_pkt_hello`,
  etc.) underneath `net.h`. Most integrators want `net.h`, not this.
- **`pompom/accel.h`** — runtime detection/dispatch for the padlock cascade's
  SIMD backends (NEON, AES-NI, SSE2 fallback). Internal to `pompom/padlock.h`.
- **`pompom/padlock.h`** / **`pompom/profile.h`** — a passphrase-dial lock
  primitive with optional keystroke-timing profiling. Narrow, special-purpose;
  not part of the session/crypto path above.
- **`pompom/compat.h`** — Windows/POSIX socket compatibility shims
  (`pp_socket_t`, `pp_net_init`, etc.). Pulled in by `net.h`/`dgram.h`
  already; use directly only if you're writing new platform-straddling
  networking code against pompom's sockets.

## 8. What's explicitly out of scope here

- No key exchange: every protocol above starts from a pre-shared key you
  deliver out of band. There is no Diffie-Hellman/KEM step in pompom itself.
- No forward secrecy beyond the per-packet ratchet (main channel) — a leaked
  pre-shared key compromises every session derivable from it, past and
  future, except what the ratchet has already discarded.
- `pompom_b3_hash`/keyed/derive are one-shot only (whole input in memory) —
  no streaming hash API for arbitrarily large inputs outside of `chain.h`'s
  own chunking.
- `pompom/blake3_masked.h` masks one compression call shape, not a general
  hardened keystream backend, and has not been leakage-tested.
- See `THREAT-MODEL.md` for the full, maintained list of what is and isn't
  proven about every primitive above.
