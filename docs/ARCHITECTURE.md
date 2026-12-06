# pompom: a state-reconstruction protocol

This is the reference design for pompom: what it is, the principle that
holds its pieces together, and how it extends to systems that consume
it. It supersedes `CROSS-REPO-ARCHITECTURE.md` (folded in below) and the
narrative portions of `POMPOM-V2.md`, which remains as the build,
testing, and API-migration reference.

## 1. The design thesis

Most secure-storage designs separate two concerns: a secret is *stored*,
and a secret is *checked*. Checking is read-only with respect to the
stored value — verifying a password, decrypting a key, opening a file,
all leave the underlying secret unchanged, available for the next
read, correct or not.

pompom is built on a different premise: **no operation that touches
secret state is read-only.** Every primitive in this protocol —
checking a key, scoring a credential, applying a chunk, deriving a
child — is a reconstruction: it consumes the current state and a
caller-supplied input, and produces both an output and the *next*
state, irreversibly. There is no "the stored value," only "the value
this reconstruction produced, given what came before and what you
gave it." An attacker who can replay an old input gets an old
reconstruction, not the current one, because the state an old input
would reconstruct from no longer exists.

This single idea shows up at every layer:

- The cipher's ratchet replaces its key with a function of the old
  key, the packet count, and the receipt of what was just
  transmitted — a session's state after packet *n* cannot be
  recomputed without having correctly reconstructed every packet
  before it.
- A chain's commit replaces its root with a function of the old root,
  every chunk that arrived, and fresh randomness contributed by both
  ends — a set either reconstructs completely and atomically, or it
  reconstructs to nothing usable at all.
- A vault entry's value is never *read*; it is *reconstructed* from a
  token and the entry's current internal secret, and the act of
  reconstruction is what produces the next state the entry will
  reconstruct from. There is no path that inspects the entry without
  advancing it.

Because reconstruction is what happens on every attempt — not just
successful ones — a wrong attempt is not an error path bolted onto a
right one. It is the same mechanism, run with the wrong input, landing
on a different, indistinguishable-from-valid reconstruction instead of
the real one. This is what makes pompom's primitives resistant to
being probed: there is no separate "reject" behavior to fingerprint,
because rejection and acceptance are the same function.

## 2. System overview

pompom has four layers, each a different *shape* of state
reconstruction, sharing one cryptographic foundation (BLAKE3 keyed
hashing and Poly1305 MACs, hot paths in hand-written assembly with C
reference implementations):

| Layer | Reconstructs | From | On every attempt |
|---|---|---|---|
| Cipher / sessions | the next keystream and session key | the current key, packet count, transmitted receipt | ratchets forward, right or wrong |
| Chains | a committed message and the chain's root | the prior root, every arrived chunk, fresh randomness from both ends | advances on commit or logged failed convergence |
| Vault | a stored credential's value | the entry's internal secret and the caller's token | mutates the secret, right or wrong |
| Beacons | a verified arrival, in an isolated process | one assignment, with no access to any other beacon's or the owner's state | — |

A system built on pompom composes these layers rather than reimplementing
any of them: a session carries bytes in transit; a chain commits a
whole message to disk with crash durability; a vault stores the seeds
and credentials other primitives (including a session's or a chain's
own keying material) are reconstructed from; a beacon isolates the
one step — checking an arrival tag — that must run with the least
privilege and the least trust in its own process.

## 3. The vault, as the general-purpose reconstruction primitive

The vault is where the design thesis is most explicit, and it is the
layer other systems reach for when they need "store a secret, and make
every attempt to retrieve it indistinguishable from every other
attempt" without building that mechanism themselves.

A vault is one file: a fixed table of slots, every byte random from
the moment the file is created, so an unopened file carries no visible
structure distinguishing a used slot from an untouched one. A *name*
(e.g. "signing-seed-for-service-X") maps to a slot through a one-way
function of a 32-byte lower key — generated once, never transmitted,
never derivable from anything the vault emits — and that name. The
public identifier derived from this mapping is a short code; a code
identifies which slot a caller means, and authorizes nothing by
itself. Enrolling a name turns that slot real and returns a first
*token*, a 32-byte value that must accompany the next call against
that entry.

The vault exposes exactly two operations:

- `score(code, token) → value, next_token` — the sole way to retrieve
  anything. Scoring with the *right* token reconstructs the entry's
  real value and a new token that supersedes the one just used; the
  old token stops working at that instant. Scoring with *anything*
  wrong — a bad token, a reused token, an unknown code — reconstructs
  a value and next-token drawn from a shared trash bucket that the
  wrong attempt itself stirs: deterministic under replay (the same
  wrong input always reconstructs the same wrong-looking output) but
  never resembling a real value, and never distinguishable from one by
  its shape alone.
- reading the attempt log — available only to the vault's owner, never
  to whoever is scoring it. This is the sole place pass and fail are
  told apart. Every call, right or wrong, rewrites the entire file
  under a fresh nonce and appends a log entry identifying the calling
  process, so nothing about the file's bytes on disk reveals which
  slots are real or which attempts passed — only the owner's private
  log does.

**Derivation** extends this without breaking it: a vault entry can seed
a *derived* child entry — in the same file, or in an entirely separate
vault, possibly under a different lower key — whose secret descends
from the parent's value at the exact moment of derivation, without
that value ever passing through a caller-visible buffer on its way to
seeding the child. The child is a one-time snapshot: later activity on
the parent does not move it, and deriving spends the parent's token
exactly as a passing score would, so deriving twice from the same
parent state requires scoring the parent again first.

This makes the vault composable as a *root of trust for other
primitives' seeds*, not just a password store: anything that needs a
caller-held secret — a session key, a signing key, a symmetric seed —
can source it from `score()` instead of a bare buffer the caller must
guard for as long as they hold it. The value exists in caller memory
only for the span between the score and whatever immediately consumes
it.

## 4. Composing with a consuming system's own long-lived keys

A consuming system — anything outside pompom that holds a long-lived
signing or encryption key — can source that key's seed from a vault
entry instead of a caller-managed buffer, following one fixed pattern
regardless of what the key is for:

1. `score(vault, code, token)` reconstructs the seed.
2. The seed is copied directly into whatever keygen consumes it (a
   signature scheme's key derivation, a cipher's key schedule) and
   wiped from the intermediate buffer immediately.
3. The vault never knows or needs to know what the seed became; it
   treats this exactly as it would any other client's secret.

This pattern has one hard limit, intrinsic to the reconstruction
principle rather than an implementation gap: **because every score
mutates the entry, a second independent score of the same entry never
reproduces the first score's value.** A consuming system can therefore
use a vault to *seed* a long-lived key — score once, keep the
resulting live key material for as long as that key needs to exist —
but cannot use a vault to *recover* the same key material a second
time by scoring again, even with the correctly rotated token. Anything
that needs to reconnect to, or reopen, state keyed by an earlier score
needs that key delivered through some channel outside the vault; the
vault does not, and by design cannot, serve as that channel. This is
the same reconstruction property that makes the vault resistant to
probing, applied to its own legitimate clients: there is no
"read it again" path for anyone, attacker or owner.

A consuming system integrates with pompom only through explicit,
off-by-default composition — never an implicit dependency. It links
pompom's compiled library and gates the integration behind its own
build flag, so a build without that flag enabled is byte-for-byte
unaffected: no new dependency surface for anyone who doesn't opt in,
and no change to the consuming system's own primitives (its signature
scheme, its key-exchange code) in exchange for sourcing *seeds* for
them from a hardened primitive instead of a bare buffer.

One consequence worth stating plainly: whichever primitive sources a
key's seed from the vault — rather than a cipher, KDF, or other
building block layered on top — is a build-time choice, not a per-use
negotiated one. State reconstructed under one configuration is not
portable to a build under a different one; the fix is re-deriving from
the original input under the matching configuration, not attempting
translation between the two.

## 5. Threat model

**What this design defends against, by construction:**

- An attacker who calls `score()` with a guessed or stolen token
  learns nothing distinguishable from a correct attempt's output
  shape — only whether it happens to be the *right* indistinguishable
  output, which they cannot check without an independent oracle.
- An attacker who observes the vault file at rest, without a valid
  token, learns nothing: every slot is uniformly random, used or not.
- An attacker who learns a used token after it has been superseded
  gains nothing: the vault's state has already moved past it, and the
  only input that would reconstruct the current value is the live
  token, which they don't have.
- A session or chain's state after a given point cannot be derived
  without having correctly reconstructed every state before it —
  there is no shortcut from a later key or root back to the seed.

**What this design does not defend against, and does not claim to:**

- **A leaked lower key.** With it, and a recorded exchange, every
  state that key seeds can be reconstructed from the recording alone.
  There is no key-exchange step inside the vault or the cipher that
  would prevent this; both assume the lower key stays secret by
  whatever means its owner uses to generate and store it.
- **Rollback.** Restoring an older copy of a state file (vault, chain,
  or session WAL) together with its log is not detected from inside
  pompom. Detecting it needs a counter that lives outside whatever can
  take that snapshot — a hardware root of trust, or an independent
  server — which is out of scope for a protocol library.
- **Residual data on the storage medium.** "Burning" a value — mutating
  it via reconstruction so the old value is no longer reachable through
  any API — does not erase old copies a copy-on-write filesystem or an
  SSD's wear-leveling may still hold.
- **An attacker with ambient access to the process's own memory.**
  Masking a root value and relocating authentication tags inside a
  packet slow analysis; nothing in this design claims they substitute
  for memory isolation the attacker doesn't have.
- **Non-repudiation.** Every primitive here is symmetric: whoever can
  verify a reconstruction holds the same material needed to produce
  one. This protects transport and storage; it is not a signature
  scheme, and composing with one that is (per section 4) does not
  change that pompom's own primitives stay symmetric.

## 6. Scope boundaries

This design deliberately does not cover:

- **Being a general key-exchange protocol.** There is no asymmetric
  key agreement anywhere in pompom; a consuming system's own
  asymmetric primitives, if it has them, stay its own code in every
  configuration — pompom supplies seeds and symmetric primitives, not
  a replacement for public-key cryptography.
- **A policy layer over multiple vaults.** Cross-vault derivation
  (section 3) is the one primitive a multi-vault layout needs — a
  registry of vault kinds, rules for which vault seeds which, or
  automatic propagation of a failure signal from one vault to another
  — is orchestration a caller builds on top, not something this
  protocol takes on.
- **Long-term archival storage.** pompom protects messages and
  credentials in transit and in active use; it is not a storage
  format for data meant to remain readable indefinitely, and its
  ratcheting-forward design is in active tension with that goal by
  construction.

## 7. A graph-shaped generalization

Section 1's thesis — every operation produces output *and* next
state, no read-only path — is stated above as a property of a single
line of states. `docs/KEYCARD-DATA-RATCHET.md` applies the same
thesis to a **graph** of states instead of a line: a blob whose
transitions are keyed, order-independent over which keys have been
presented (membership, not sequence, determines the resulting node).
The core of that — `pompom_keycard_derive` (`include/pompom/
keycard.h`) — is built and tested (`test/keycard_test.c`): a root plus
a *set* of direction credentials derives a manifest where membership,
not order or count, determines the result, with no shortcut from two
manifests' outputs to a third. The structural layer around it is now
also built: cipher-ratchet commit markers tying a ratchet to a
governance-gated authorization (`include/pompom/ratchet_marker.h`,
`pompom_ratchet_propose`), lineage bookkeeping across manifests
sharing a root (`include/pompom/lineage.h`, a `cage.h`-shaped flat
registry, deliberately **strict** — a recorded manifest is never
itself usable as a direction for a further derivation; recursive
governance is an explicit non-goal, to keep one root's lineage graph
bounded and inspectable rather than open-ended), and externalizable,
reissuable access tokens (`include/pompom/access_token.h`, MAC'd by a
direction's own credential, expiry checked by the verifier's own
clock, never self-enforcing). All three are checked by their own test
(`make ratchet_marker`, `make lineage`, `make access_token`); see
`KEYCARD-DATA-RATCHET.md`'s status line for details. The one
remaining proposed consumer — ephemeral, per-client web hosting where
a "site" is a one-time-visible transition rather than a served
document (that document's §8) — stays design-only and explicitly out
of scope for this repo.
