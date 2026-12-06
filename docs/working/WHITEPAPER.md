# pompom: a state-reconstruction protocol architecture

**Status:** reference design and current implementation. This paper
describes pompom's theoretical design, the threat model it defends,
and the test evidence behind each defended claim. It does not describe
how pompom was built or any particular integration's history — see
`ARCHITECTURE.md` for the full design narrative this paper summarizes,
and `THREAT-MODEL.md` for the full claim-to-test mapping.

## Abstract

pompom is a symmetric cryptographic protocol library built on one
unifying principle: no operation that touches secret state is
read-only. Every primitive — a cipher block, a chain commit, a vault
score — consumes the current state and an input, and produces an
output *and the next state*, irreversibly. A wrong attempt is not
rejected by a separate check; it is the same reconstruction function
run with the wrong input, producing an output that carries no
information distinguishing it from a correct one. This paper states
that design thesis precisely, gives the threat model it is built to
satisfy, and shows the test suite that backs each claim with a
specific, runnable check rather than narrative alone.

## 1. Design thesis

Most authentication and session primitives are built around a
read/verify step that is logically separate from a write/mutate step:
check a password, *then* update a counter; verify a MAC, *then*
advance a sequence number. That separation is where most replay and
oracle bugs live — the verify step is a side channel in waiting.

pompom inverts this: there is no separate verify step. `score()`,
`pompom_ratchet()`, and a chain's commit function are each a single
reconstruction: `state_next, output = f(state_current, input)`. A
correct input and an incorrect one both run through the same `f` and
both produce *an* output and *a* next state — the only question is
whether the output happens to be the one an independent party can
check against. An attacker holding no such independent oracle learns
nothing from the shape of the response, because there is no second
code path whose existence they could probe.

This has a direct consequence for state capture: because every
operation mutates state whether or not the input was correct, a
single scored attempt — right or wrong — consumes the credential that
produced it. There is no "try again with the same token" path, by
construction, not by a retry limiter bolted on afterward.

## 2. System overview

| layer | what it reconstructs | output |
|---|---|---|
| Cipher (`cipher.h`) | keystream block *n* from key, nonce, counter | 64 bytes of keystream |
| Ratchet (`pompom_ratchet`) | the next key from the current key + a receipt | a new key, old one discarded |
| Chain (`chain.h`) | the next commit from the prior commit + input | a new chain head |
| Vault (`vault.h`) | an entry's next value from its current token | a value + the next token |
| Beacon (`beacon.h`) | a liveness/identity signal from rolling state | a signal that only a correct holder reproduces |

Each is the same shape at a different granularity: state in, input in,
state-and-output out, no shortcut from a later point back to an
earlier one.

## 3. Keystream backend plurality

pompom ships two structurally independent keystream backends:

- **BLAKE3 keyed mode** (default) — an ARX compression function used
  as a keyed PRF, read out in 64-byte blocks per counter value.
- **SHA3/SHAKE256** — a sponge construction over Keccak-f[1600],
  selected via `pompom_stream_init_backend(..., POMPOM_BACKEND_SHA3)`.

These are not an "algorithm agility" menu exposed for per-session
negotiation; they exist so pompom is not structurally welded to one
primitive family. A future cryptanalytic result against an ARX
compression function says nothing about a sponge-over-Keccak
construction, and vice versa — the two share no internal structure.
`test/security_test.c` confirms the two backends diverge on identical
key/nonce input, which is the property this plurality is for.

## 4. The keycard data ratchet: set-membership derivation

A fourth primitive, built this cycle: `pompom_keycard_derive`
(`include/pompom/keycard.h`/`src/keycard.c`) takes a 32-byte root and
a *set* of "direction" credentials — each a public id plus a secret
value, structurally a vault token's scored value — and derives a
32-byte manifest with two properties that together make it useful as
a split-authority primitive rather than a single-key derivation:

- **Order-independent, membership-dependent.** `{Alice,Bob}` and
  `{Bob,Alice}` derive the same manifest (directions are sorted by id
  before derivation); `{Alice}`, `{Alice,Bob}`, and
  `{Alice,Bob,Carol}` derive three unrelated manifests, not
  variations of one another.
- **No shortcut between manifests.** Holding two manifests' *outputs*
  gives no path to a third — only the full set of directions' own
  credentials, supplied again, does. `test/keycard_test.c` checks
  this directly (a third manifest is neither the XOR nor a
  concatenation of the first two's outputs), alongside
  order-independence, membership-dependence, duplicate-id rejection,
  and root-sensitivity — 12/12.

A companion function, `pompom_keycard_additive`, folds a single input
into a root the ordinary one-way way (order *does* matter there,
unlike `derive`'s set) — the low-risk half of the same design, for
growing a chain's state without changing who or what can continue it.

The structural layer around this primitive — `docs/
KEYCARD-DATA-RATCHET.md`'s §7 delivery spec — is also built:

- **Governance.** `pompom_keycard_authorize` checks that a direction
  set over a *separate* governance root derives exactly an expected
  manifest — "governance is the same primitive, one level up," not a
  second access-control system.
- **Cipher-ratchet commit markers.** `pompom_ratchet_marker_t`
  (`include/pompom/ratchet_marker.h`) records a ratchet's new
  manifest, the direction-id set it now requires (ids only, never
  values), and the prior root it supersedes, tagged by that prior
  root so any holder of it can verify the marker without needing any
  direction's secret value. `pompom_ratchet_propose` composes this
  with governance: it only mints a marker once
  `pompom_keycard_authorize` succeeds, and the two share one
  non-distinguishing failure shape by design.
- **Manifest lineages.** `include/pompom/lineage.h`, a `cage.h`-shaped
  flat registry of which manifests have been derived from one root,
  each with its direction-id set and a declared shape tag, strict by
  design: a recorded entry is bookkeeping, never itself usable as a
  direction for a further derivation under the same root. Recursive
  governance — letting a derived manifest become its own direction
  and grow authority from inside the lineage — is a deliberate
  non-goal; a caller that wants that derives a fresh, separate
  governance root instead. `include/pompom/fabric.h` generalizes this
  to many roots at once: one file, many named scopes, each its own
  lineage with its own entry cap — for a caller tracking more than
  one root without one-file-per-root sprawl or a single global
  compile-time cap shared across all of them. Each entry's
  match/diverge state is a tri-state (`shape_state`:
  MATCHED/UNANCHORED/DIVERGED), not a boolean — "matches the
  lineage's reference shape" and "no reference shape recorded yet"
  are different facts. Widening this from an earlier boolean surfaced
  a real latent bug: the boolean version inferred the reference entry
  by scanning for "the first entry not marked diverged," which could
  mistake an ordinary un-anchored entry for the reference if it was
  recorded first. Fixed by tracking the designated reference entry
  explicitly (`is_reference`) instead of inferring it.
- **Access tokens.** `include/pompom/access_token.h`: externalizable,
  reissuable, MAC'd by a direction's own credential, binding a
  direction id to one (root, manifest) pair with an issued/expiry
  window. Expiry is confirmed non-self-enforcing — a token past its
  own window still verifies; the caller's own clock decides whether
  to honor it. Reissue is confirmed to be a wrapper (same binding,
  fresh window), never a re-derivation of the manifest.

Each piece has its own test (`make ratchet_marker`, `make lineage`,
`make access_token`, `make access_handshake`, `make fabric`, 15/15,
26/26, 16/16, 8/8, 44/44 respectively), wired into `make check`. Only
§8 — a speculative, separate-project application to ephemeral,
per-client web hosting — remains design-only and out of scope for
this repo.

## 5. Threat model (summary)

Full detail, including the adversary-class table and the
claim-to-test map, is in `THREAT-MODEL.md`. In brief:

**Defended, by construction:**
- A guessed or stolen token's response is indistinguishable from a
  correct attempt's.
- A superseded token reproduces nothing — state has moved past it.
- State at rest carries no plaintext entry identity.
- No later state is derivable without reconstructing every state
  before it.
- A ratchet discards the old key; the new state carries no path back.

**Not defended, and not claimed:**
- A leaked lower key (no key-exchange step inside pompom prevents
  this).
- Rollback of a state file together with its log.
- Residual data a filesystem or SSD retained after a value was
  logically "burned."
- An attacker with ambient access to the process's own memory.
- Non-repudiation — every primitive is symmetric.

## 6. Test evidence

Every defended claim in section 5 has a named, runnable test behind
it — `make check` (general correctness: cipher, chain, vault, cage,
large-file, beacon, stress, CLI) plus `make security` (the adversarial
suite written specifically to back this paper's claims):

```
=== pompom security test suite ===
  [PASS] blake3/sha3 backends diverge on identical key+nonce
  [PASS] blake3 block is not the key itself
  [PASS] sha3 block is not the key itself
  [PASS] blake3: ratchet replaces the key material
  [PASS] blake3: ratchet resets the block counter
  [PASS] blake3: post-ratchet block differs from pre-ratchet block
  [PASS] blake3: pre-ratchet block is reproducible only from the discarded key
  [PASS] sha3: ratchet replaces the key material
  [PASS] sha3: ratchet resets the block counter
  [PASS] sha3: post-ratchet block differs from pre-ratchet block
  [PASS] sha3: pre-ratchet block is reproducible only from the discarded key
  [PASS] cage create
  [PASS] cage add
  [PASS] cage file readable
  [PASS] cage file on disk contains no 64-hex-char run (no token-shaped data)
  [PASS] vault create
  [PASS] vault enrol
  [PASS] vault file readable
  [PASS] vault file on disk does not contain the enrolled name in plaintext

  19/19 passed
```

The vault's own indistinguishability and non-reproduction claims are
exercised in `test/vault_test.c` (replay returns OK but does not
reproduce the real value; a rolled-forward token's value differs from
the first; wrong lower key cannot open a vault; derive spends the
parent token exactly like a score).

## 7. Churn and overlap: an in-memory check, not a disk benchmark

Durability cost (fsync'd persistence) is already covered by `make
test`'s WAL checkpoint/recover numbers in section 8. This section
instead isolates the algorithm itself: `test/security_test.c`'s
correctness checks confirm a *single* ratchet discards its old key;
`test/churn_test.c` extends that to scale, entirely in RAM, with no
disk I/O in the loop at all — ratcheting one state 200,000 times per
backend and recording a digest of the keystream block produced right
after each ratchet. Sorting all 200,000 digests and scanning for an
adjacent duplicate directly tests the property a throughput number
alone can't show: that no state anywhere across the run — early
("beginning") or late ("end") — ever produced the same output as any
other. A hit here would mean the ratchet has a cycle short enough to
observe, which this run did not find for either backend:

```
=== pompom churn test (in-memory, no disk) ===

  200000 ratchets/backend, reference machine: $500

  [PASS] blake3    ~1,128,000 ratchets/sec   ~2,257 ratchets/sec per $500 of reference hardware
         no beginning/end-state keystream overlap in 200000 states: confirmed
  [PASS] sha3        ~243,000 ratchets/sec     ~485 ratchets/sec per $500 of reference hardware
         no beginning/end-state keystream overlap in 200000 states: confirmed
```

The "per $500 of reference hardware" figure is deliberately rough — a
single order-of-magnitude estimate scaled against a stated,
inexpensive reference machine (an 8 GB-RAM-class consumer laptop,
chosen as a *cheap*, not fastest-available, baseline), not a precise
cost model. Its purpose is to answer "is this viable on inexpensive
hardware," not to stand in for a real benchmark suite.

## 8. Performance

Measured on this implementation's reference C path (asm cores exist
per-architecture; see `POMPOM-V2.md` §1 for the current platform
matrix):

| operation | throughput |
|---|---|
| `pompom_block` (keystream, BLAKE3 backend) | ~307 MB/s |
| `pompom_crypt` (1 MB buffer) | ~364 MB/s |
| `padlock` dial | ~1.08M ops/s |
| WAL checkpoint (fsync'd, 10K entries) | ~39 µs/op |
| WAL recover | ~0.84 µs/op |

These numbers describe cost, not security margin — they are reported
so a reader can judge whether pompom's overhead fits their use case,
not as evidence for any claim in section 5.

## 9. Key-space brute-force floor

pompom's keys are 256 bits (`POMPOM_KEY_SIZE`); its keystream blocks
are 512 bits (`POMPOM_BLOCK_SIZE`). Brute-forcing a key, the only
attack surface with no known shortcut against either backend, is a
2^256 search:

| attacker | rate | time to exhaust |
|---|---|---|
| single modern GPU | ~10^10 keys/s | ~3.7 × 10^59 years |
| large ASIC farm | ~10^18 keys/s | ~3.7 × 10^51 years |
| every atom on Earth, 1 GHz each | ~10^41 ops/s | ~3.7 × 10^28 years |

For reference, the universe is ~1.4 × 10^10 years old. This is the
quantitative floor underneath every "defended by construction" claim
in section 5 — none of those claims substitute for it; they describe
what happens *within* a correctly-keyed session, not an alternative to
key secrecy.

## 10. Scope boundaries

pompom is not a general key-exchange protocol (no asymmetric
primitive lives inside it), not a policy layer over multiple vaults
(cross-vault derivation is the one primitive a caller's own
orchestration builds on), and not archival storage. See
`ARCHITECTURE.md` §6 for the full statement.

## 11. Known, accepted gaps

- Nonce/key-reuse discipline across a `(key, nonce[, backend])` triple
  is the caller's responsibility; pompom cannot detect reuse from
  inside the cipher.
- `src/store.c`'s Windows backend (vault/chain persistence) is
  mingw-w64-verified only, never MSVC — the at-rest claims in section
  5 are verified under Wine against a mingw-built binary, not against
  the toolchain cutecontainer's own Windows CI actually uses.
- Both keystream backends' security rests on public cryptanalysis of
  BLAKE3 keyed mode and SHA3/SHAKE256 continuing to hold, not on a
  proof internal to this project.
- A captured direction is assumed compromised, not detected as
  compromised — `pompom_keycard_derive` never verifies a direction's
  credential is genuine, same as `pompom_vault_score` never
  verifying a token's provenance, and this propagates to
  `pompom_ratchet_propose` and the access token layer as well. This
  is a stated design stance: what's defended is **isolation** (a
  captured direction never reveals a sibling's value or the root),
  tested directly in `keycard_test.c`; there is no freshness or
  revocation mechanism on top of it.
- Access-token expiry alone depends on the verifying side actually
  checking a timestamp. `include/pompom/access_handshake.h` now adds
  a challenge-response liveness check on top — a captured
  `(token, response)` pair cannot answer a fresh, different nonce —
  but it is one challenge-response, not a session protocol (no
  transport security, no mutual channel authentication), it still
  doesn't check `expires_at` itself, and nonce-replay avoidance is
  still the verifier's own job. Expiry and the handshake are meant to
  be used together, not as substitutes for each other.
- A lineage or fabric file is a project file, not a trust anchor: it
  still has no integrity protection beyond surviving a crash
  mid-write. `pompom_lineage_record_scored`/`pompom_fabric_record_
  scored` now add an opt-in MAC per entry, keyed by a caller-supplied
  key never written to the file — but an entry recorded via the
  original, unscored `_record` still has no tamper-evidence at all;
  scoring only protects entries a caller chose to score.
