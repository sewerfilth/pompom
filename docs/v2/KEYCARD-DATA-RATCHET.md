# The keycard data ratchet (proposed design)

**Status: §7.1–§7.4 all built. §8 (web hosting) remains explicitly
out of scope.** The full delivery spec in §7 is real code:

- §3's set-membership derivation and §2.1's additive mutation:
  `include/pompom/keycard.h`/`src/keycard.c` (`pompom_keycard_derive`,
  `pompom_keycard_additive`), governance (§7.4's core):
  `pompom_keycard_authorize` — checked by `test/keycard_test.c`
  (`make keycard`, 23/23).
- §7.1 cipher-ratchet commit markers:
  `include/pompom/ratchet_marker.h`/`src/ratchet_marker.c`
  (`pompom_ratchet_marker_make`, `_verify`, and the governance-gated
  `pompom_ratchet_propose`, tying §7.1 to §7.4) — checked by
  `test/ratchet_marker_test.c` (`make ratchet_marker`, 15/15).
- §7.2 manifest lineages: `include/pompom/lineage.h`/`src/lineage.c`,
  a `cage.h`-shaped registry — checked by `test/lineage_test.c`
  (`make lineage`, 16/16). Built as **strict lineage**: a recorded
  manifest is bookkeeping only and can never be fed back in as a
  direction for a further derivation under the same root. Recursive
  governance (a derived manifest becoming its own direction, so
  authority can grow without bound from inside the lineage itself) is
  a deliberate non-goal, kept out to keep one root's lineage a
  bounded, inspectable graph rather than an open-ended one; a caller
  that wants a derived manifest to carry authority does so explicitly
  by deriving a *new, separate* governance root over it (§7.4), never
  implicitly through lineage bookkeeping.
- §7.3 access token layer:
  `include/pompom/access_token.h`/`src/access_token.c`
  (`pompom_access_token_issue`, `_verify`, `_reissue`) — checked by
  `test/access_token_test.c` (`make access_token`, 16/16).

All four are wired into `make check`. See `WHITEPAPER.md` §4,
`THREAT-MODEL.md`, and `ARCHITECTURE.md` §7 for the claim-to-test
mapping.

Since that first pass: `lineage.h`'s match/diverge flag is now a
tri-state (`shape_state`: matched / diverged / unanchored, not a
boolean); it generalized into a scoped, multi-root **fabric**
(`include/pompom/fabric.h`/`src/fabric.c`, `make fabric`, 44/44);
both lineage and fabric gained opt-in per-entry scoring
(`pompom_lineage_record_scored`/`pompom_fabric_record_scored`); and
`access_token.h`'s passive expiry gained a liveness handshake
(`include/pompom/access_handshake.h`/`src/access_handshake.c`,
`make access_handshake`, 8/8). Two further hardening accessories,
built from the weaknesses discussion in `THREAT-MODEL.md` and the
`BLAKE3-MAPPING.md`/`SHA3-MAPPING.md` planning docs:
- `include/pompom/cadence.h`/`src/cadence.c` — a SHA3-backed cadence
  sidecar: a SHAKE256 signature over a measured, caller-supplied time
  delta, accepted only within a tolerance ("tremor") window, keyed by
  a direction's own value. Not a hardware identifier, not a liveness
  challenge — see its own header comment for the distinction from
  `access_handshake.h`. Checked by `test/cadence_test.c` (`make
  cadence`, 15/15).
- `include/pompom/blake3_masked.h`/`src/blake3_masked.c` — a
  first-order boolean-masked BLAKE3 compression primitive, pinning
  emmr-aes's masking architecture (mask the one nonlinear operation,
  let linear ops carry masks free) onto BLAKE3's mod-2³² addition the
  way emmr-aes already does for AES's S-box. Covers the single-chunk
  keyed-hash shape `src/cipher.c` actually uses; does not mask
  BLAKE3's tree hasher. A reference implementation, not yet
  leakage-tested — see its own header comment. Checked by
  `test/blake3_masked_test.c` (`make blake3_masked`, 11/11).

What is **not** built: §8's web-hosting derivative, explicitly out of
scope for this repo (see §8's own note — it's a separate project in
cutestack, not pompom's to build).

## 1. The problem this solves

`chain.h` already gives a one-way sequence of states: each commit
consumes the current state and an input, and produces the next state,
irreversibly (`ARCHITECTURE.md` §1–2). What it does not give is a way
to *change what continuing the chain requires* partway through — the
key arrangement at genesis is the key arrangement forever. Two
separate, real needs fall out of that gap:

- **Growing a chain without discarding it.** Sometimes a chain just
  needs more input folded into its future state — a new fact, a new
  participant's contribution — without changing who or what is needed
  to continue it.
- **Splitting continuation authority.** Sometimes a chain needs to
  stop being continuable by whatever single key started it, and start
  requiring something new — a quorum of parties, a different number
  of them, a different set entirely — without that being a silent,
  undetectable swap.

This document calls the first **additive mutation** and the second
**cipher-ratchet mutation**, and gives a third primitive, the
**keycard data ratchet**, as the shared mechanism underneath the
second.

## 2. Two mutation modes

### 2.1 Additive

**Built, as a primitive:** `pompom_keycard_additive` in
`include/pompom/keycard.h`/`src/keycard.c` — `next_root =
SHAKE256(label, root, input)`. What's not built is the "its own
record in the chain" half of this section: `chain.h` has no commit
type for this yet, so a caller using this today is responsible for
marking it distinctly themselves.

An additive mutation folds a new input into the chain's existing
reconstruction without changing what continuing it requires. It is
the same shape `chain.h` already has — `state' = f(state, input)` —
just exposed as an explicit operation a caller can trigger outside
the normal commit path, with its own record in the chain (so a reader
can tell "this commit was an ordinary step" from "this commit was an
additive mutation") rather than being indistinguishable from either.

Low risk, by design: nothing about who can continue the chain changes.
A single key before an additive mutation is still the single key
after it. This is the mode to build first.

### 2.2 Cipher ratchet

A cipher-ratchet mutation is a forced rekey checkpoint: at the point
it happens, the chain's *continuation requirement* changes. Before
the checkpoint, the chain continues under one key arrangement; after
it, continuing requires presenting the **directions** that
arrangement specifies — and without them, whatever state exists past
that point is not wrong-looking, it is unusable: gibberish, the same
way a `pompom_ratchet`'d cipher state's old key produces nothing
useful once discarded (`cipher.c`, `pompom_ratchet`). The difference
from `pompom_ratchet` is what's being rekeyed: that function rotates
one party's own key forward in time. A cipher-ratchet chain mutation
rotates *who or what is required* to move the chain forward at all —
it can split continuation across multiple required parties
("cores"), not just hand the same single party a new key.

This is the mode with teeth: it changes the chain's verification
model, not just its state. A verifier reading history from genesis
needs to know *where* a cipher-ratchet happened and verify two
different keyspaces across it, not one — the same way
`pompom_chain_scars` makes a chain's collapses visible rather than
silently absorbing them (`POMPOM-V2.md` §13, "Score as a scar that
traps misuse"). A cipher-ratchet mutation must be its own explicit,
logged commit type for exactly this reason: a silent key swap inside
an otherwise-ordinary-looking commit would break exactly the kind of
auditing `pompom_chain_scars` exists for.

## 3. The keycard data ratchet

**Built:** `pompom_keycard_derive` in `include/pompom/keycard.h` /
`src/keycard.c`, SHAKE256 over a label, the root, a count byte, and
each sorted direction's `(id, value)` pair. Verified against every
property stated below by `test/keycard_test.c`.

The mechanism underneath cipher-ratchet mode: a fixed **transform
root** `R` (the chain's state at the ratchet point), combined with a
**set of required directions**, derives a result deterministically —
and a *different* set of directions derives a genuinely different
result, not a variation on the same one. Supplying more directions
does not progressively unlock more of an existing result; it derives
an entirely separate one. Worked example, as given:

```
R + {Alice}
    → File A

R + {Bob}
    → File B

R + {Alice,Bob}
    → File C

R + {Alice,Bob,Carol}
    → File D
```

`{Alice,Bob}` is not "File A plus whatever Bob adds" — it is File C,
its own thing, sharing only its root with A and B. This generalizes
pompom's existing cross-vault `pompom_vault_derive_into` (one parent,
one child) to a combinatorial version: `R` plus a *set* of direction
identifiers, not a single parent token.

**Shape (proposed, not final):**

```
derive(R, directions) = KDF(R, sorted(direction_ids), label)
```

- **Order-independent, membership-dependent.** `sorted()` so
  `{Alice,Bob}` and `{Bob,Alice}` derive the same result — it is the
  *set* that defines the manifest, not the order directions were
  presented in — while `{Alice,Bob}` and `{Alice,Bob,Carol}` derive
  unrelated results, same as the worked example.
- **A "direction" is a credential, not a label.** Each of Alice, Bob,
  Carol holds something unforgeable (structurally: a vault token,
  same shape as `vault.h`'s existing tokens) that stands for their
  membership in a given set — not just their name. Deriving `R +
  {Alice}` requires Alice's actual direction-token, not the string
  "Alice". **Built as vault-compatible, not vault-dependent:**
  `pompom_keycard_direction_from_vault` takes a vault entry's `code`
  and `pompom_vault_score`'s `value` directly, never a `pompom_vault_t*`
  — `keycard.c` has no dependency on `vault.h` at all, so a direction
  can come from a vault without the derivation primitive itself ever
  needing to know what a vault is.
- **No shortcut between manifests.** Deriving File C from `{Alice,
  Bob}` must not be possible from File A, File B, or any combination
  of their *outputs* — only from `R` plus both directions' own
  credentials, independently. This is the property that makes
  "required cores" meaningful: holding File A and File B does not
  give you File C unless you also hold what makes a direction a
  direction, not just its output.

**Threat model stance, stated explicitly (built, tested):** a
direction is naturally realized as a file on disk — drag a key onto a
cage or a vault, get a direction-credential file out. That means a
captured direction is **assumed compromised by default**, even when
it goes on to derive a perfectly valid-looking manifest; this layer
does not try to tell a genuine direction from a stolen one, and never
will — that is a replay risk this design accepts, not a defect to
chase. What it *does* guarantee, and what the "no shortcut" property
above actually backs, is **isolation**: capturing one direction never
reveals a sibling direction's value, the root, or a manifest that
direction isn't a member of. Damage from one stolen direction is
contained to the manifests it alone (or combined with other
compromised directions) is a member of — it is not a master key.
`test/keycard_test.c`'s "isolation under assumed compromise" checks
confirm this directly: a captured direction derives a valid solo
manifest (the accepted risk), but that manifest contains neither the
other direction's raw value nor the root, and a forged direction
(right public id, wrong secret value) derives an unrelated manifest
rather than something close to the genuine one.

## 4. Manifests as a lineage, not a chain

Per the addition to this design: both mutation modes must encode what
their target's resulting shape should look like, and if an additive
mutation changes that shape into something else, the relationship
between the old and new shape is recorded as **separate manifests of
the same transform root**, not as one flat chain pretending the shape
never changed.

Concretely: every manifest (File A, B, C, D above; or any additive
mutation's output) carries:

- its **transform root** `R` (which transform-root file this
  descends from — shared across siblings, never implying one derives
  from another),
- its **declared target shape** (what kind of thing this manifest's
  output is expected to be — set at creation, not inferred after the
  fact), and
- for an additive mutation specifically, whether this manifest's
  shape **matches** its root's declared shape or **diverges** from
  it — a divergence is still rooted at the same `R`, just recorded
  honestly as a different shape, not silently coerced to look like a
  continuation of the original.

This makes the set of manifests rooted at one `R` a **lineage** —
a one-root, many-leaves structure, closer to `pompom_vault_derive`'s
parent→children shape (`vault.h`, "Multi-vault layouts") than to
`chain.h`'s single linear sequence. Reading a lineage means reading
`R` once and then each manifest independently; it explicitly does not
mean replaying a path through all of them as if they were sequential
states of one object.

## 5. Discardable, externalizable access (the "keycard" half)

A credential that proves membership in a direction set should not
have to be permanent to be useful. The proposal: a direction's
credential can be issued as a **time-bound, externalizable token** —
shaped like a JWT in spirit (an externally-held, inspectable,
expiring grant), not in literal format — that grants *temporary*
access to a manifest's derivation, separate from the long-lived
direction identity it was issued for.

- **Discarding is cheap and routine.** Letting a temporary token
  lapse should cost nothing and require no cleanup — the same way a
  spent vault token already costs nothing to abandon (`vault.h`'s
  trash-bucket behavior). A lapsed access token does not revoke the
  underlying direction; it only ends that particular window of
  access.
- **Externalizing means the token can leave the system that issued
  it** — handed to a holder, stored outside pompom's own files,
  presented back later — while the chain/manifest itself stays
  self-contained. This is the opposite of baking a static credential
  into the chain's own state permanently.
- **Re-export with an updated token.** Because the token is external
  to the chain, refreshing access doesn't mean mutating the chain at
  all — it means re-exporting the *same* chain/manifest under a newly
  issued token. The manifest's own derivation (§3) does not change;
  only what's handed to whoever needs temporary access to read or
  continue it does.

This needs its own threat-model pass before it is anything more than
this paragraph: what a leaked temporary token exposes (presumably:
access until expiry, not the underlying direction credential itself —
to be proven, not assumed), whether expiry is enforced by the
manifest format itself or trusted to the holder's own clock, and
whether re-export needs the chain's original root `R` present or can
happen from a manifest alone. None of that is answered here.

## 6. Open questions, not yet resolved

- Who is allowed to trigger a cipher-ratchet mutation, and what
  happens to a direction-holder who never receives their new
  direction after one happens? (Per §2.2, this must be visible —
  "gibberish, not silently wrong" — but *visible to whom*, and by
  what mechanism, is unspecified.)
- Does `derive()` in §3 need a vault-shaped backing store (one entry
  per direction, scored like any other vault token) or a new, simpler
  primitive? The credential property in §3 points toward reusing
  `vault.h` rather than inventing a second credential system.
- Does a lineage (§4) need its own manifest-of-manifests file (a
  registry of what's rooted at a given `R`), or is "share the same
  `R` value" sufficient bookkeeping on its own? `POMPOM-V2.md` §13
  already declines to build a cross-vault *policy* layer inside
  pompom ("orchestration a caller builds on top") — the same
  boundary likely applies here, but it hasn't been checked against
  this specific shape yet.
- §5's threat model, as stated above — unresolved, not deferred by
  accident.

## 7. Delivery spec: the four pieces (built)

§6 listed these as open questions; this section restated them as a
spec to build against. All four are now built — see the status block
at the top of this document for file/test pointers. The subsections
below are kept as the spec each implementation was built and reviewed
against, with notes on what, if anything, diverged from the original
proposal.

### 7.1 Cipher-ratchet commit markers — built

A cipher-ratchet mutation (§2.2) needs its own commit type, distinct
from both an ordinary commit and an additive mutation (§2.1), with at
least:

- the manifest the ratchet produced (`pompom_keycard_derive`'s
  output),
- the set of direction **ids** it required (ids only — never the
  secret `value`s, which must never appear in a log a verifier reads),
- the prior root it ratcheted from, and
- a generation/sequence number and timestamp, same shape as
  `chain.h`'s existing log entries (`pompom_chain_attempt_t`).

**Hard requirement:** a verifier replaying history from genesis must
be able to see *that* a ratchet happened, *to* which manifest, and
*which direction-id set* it required — without needing any
direction's secret value to do so, and without the marker itself
leaking one. This is the same split `vault.h` already keeps between a
public code and a secret token; a commit marker is public-code-shaped,
never token-shaped.

**Placement question, resolved:** built as a separate, chain-agnostic
marker format (`ratchet_marker.h` does not include or know about
`chain.h`) — the vault-compatible-not-vault-dependent precedent (§3)
won. A consumer embeds `pompom_ratchet_marker_t` in whatever log
format it already has; nothing here requires `chain.h` specifically.

### 7.2 Manifest lineages — built

A lineage record, per root `R`, needs at minimum:

- each descendant manifest's direction-**id** set (never values),
- its declared target shape (§4), and
- whether it matches or diverges from `R`'s own declared shape.

**Storage shape:** an append-only registry, atomic-write, no secrets
ever stored in it — the same property `cage.h` already has (a cage
holds names and public codes, never a token; a lineage registry would
hold direction ids and shape tags, never values). This is a strong
argument for building it as a sibling of `cage.h` rather than a new
shape from scratch.

**Query shape it needs to support:** given `R`, list known descendant
manifests' direction-id sets; given a direction-id set, check whether
a manifest for it is already recorded, so a caller can detect "this
exact set already has a manifest" before deriving a fresh one and
silently diverging the lineage.

**Built as above**, as `include/pompom/lineage.h`/`src/lineage.c`:
`pompom_lineage_create`/`_open`/`_record`/`_find`/`_get`, a flat
atomic-rewrite file (`cage.c`'s own temp-file-then-rename pattern).

**Tri-state, built:** `pompom_lineage_entry_t.shape_state` is
`POMPOM_LINEAGE_MATCHED`/`_UNANCHORED`/`_DIVERGED` (`+1`/`0`/`-1`),
not a boolean — "matches the recorded reference shape" and "no
reference shape has been recorded in this lineage yet" are different
facts and no longer read as the same value. Fixing this surfaced a
real, previously-latent bug in the original boolean version: the old
"find the reference shape" scan picked the *first entry with
`diverged==0`*, which could be an ordinary UNANCHORED entry recorded
before any `is_root_shape=1` entry existed — that entry could get
mistaken for the lineage's reference by a later lookup. Fixed by
tracking the designated reference entry explicitly
(`pompom_lineage_entry_t.is_reference`), never inferred from
`shape_state`; `pompom_lineage_record` now also rejects a second
`is_root_shape=1` call outright (at most one reference entry per
lineage). `WAL`-style version bump: `POMPOM_LINEAGE_VERSION`/
`POMPOM_FABRIC_VERSION` 1→2 for the on-disk layout change.
`test/lineage_test.c` (`make lineage`, 20/20) and `test/fabric_test.c`
(`make fabric`, 38/38) both cover the UNANCHORED case, that an
UNANCHORED entry is never retroactively reclassified once a reference
exists, and that a second reference entry is rejected.

**Scoped generalization, also built:** `include/pompom/fabric.h`/
`src/fabric.c` — a registry of registries. `lineage.h` is one file
per root with one global entry cap; a fabric is one file holding many
named **scopes**, each its own lineage keyed by its own root id, with
its own entry cap set at `pompom_fabric_scope_create` time rather
than a single compile-time constant shared across every root. Same
strict-lineage rule, same order-independent/membership-dependent
`find`, same duplicate-id-set rejection — `pompom_fabric_record`/
`_find`/`_get`/`_entry_count` mirror `lineage.h`'s own four functions
exactly, just scoped. `lineage.h`/`.c` are kept as-is, as the single-
scope convenience shape for a caller that only ever has one root;
`fabric.h`/`.c` are for when there's more than one. Checked by
`test/fabric_test.c` (`make fabric`, 38/38 — ports `lineage_test.c`'s
own cases onto one scope to confirm nothing regressed, plus
multi-scope isolation: independent roots, independent per-scope caps,
no cross-scope collision on an identical direction-id set).

**Scoping stance, stated explicitly:** a lineage or fabric file is a
**project file, not a trust anchor** — the recoverable basis for
whatever structure a caller has chosen to bake over one root, not a
tamper-proof ledger of what's true. It carries no integrity
protection beyond surviving a crash mid-write (the atomic
temp-file-then-rename both already have); a hand-edited or forged
entry is undetectable from inside the file format itself, and that's
deliberate scoping, not an oversight. Catching a faked entry is a
**scoring** problem — the same shape `vault.h`'s `score()` already
solves for a wrong token, by what it fails to validate, not a
file-format problem.

**Built:** `pompom_lineage_entry_t` gained a `tag` field (all-zero
unless a caller opts in). `pompom_lineage_record_scored`
(`lineage.h`/`.c`) and `pompom_fabric_record_scored`
(`fabric.h`/`.c`) are exactly `_record`, but the resulting entry's
`tag` is a MAC over its own fields, keyed by a caller-supplied
`scoring_key` that is never written to the file. `pompom_lineage_
entry_verify_score` recomputes that MAC and constant-time-compares it
— 0 if the entry is intact and was scored with this exact key, -1 for
an unscored entry, a wrong key, or a hand-edited field, same failure
shape either way. This is opt-in per entry, not required: a caller
that doesn't need tamper-evidence keeps using `_record` and nothing
changes. On-disk format bumped (`POMPOM_LINEAGE_VERSION`/
`POMPOM_FABRIC_VERSION` 2→3). `test/lineage_test.c` (`make lineage`,
26/26) and `test/fabric_test.c` (`make fabric`, 44/44) both cover: an
unscored entry fails verify with any key, a scored entry verifies
with its own key and fails with a different one, and a hand-edited
scored entry fails even against the right key.

### 7.3 Access token layer — built

A token (§5) needs at minimum:

- the direction id it grants temporary access for,
- issued-at and expires-at,
- a binding to the specific root/manifest it grants access to (so a
  token for one manifest cannot be replayed against an unrelated
  one), and
- an integrity tag (MAC'd or signed) over all of the above, so the
  token can be externalized and still be verified without needing the
  issuing system available to check a server-side record.

**Expiry is enforced by whoever checks the token at use time** — the
token's own fields declare it, nothing here makes expiry
self-enforcing past that point. A lapsed token ends that access
window only; it does not revoke the underlying direction credential
(§3), same as the design already states.

**Re-export (§5) means re-issuing the token wrapper, not
re-deriving the manifest** — `pompom_keycard_derive`'s output for a
given root and direction set does not change; only the external,
time-bound grant around it does. A re-export operation therefore
needs the original direction's value again (to prove the new token is
legitimate), not the chain's root key or anything else.

**Format:** JWT-like in spirit only, not literal JSON/JWT — a small
fixed struct (direction id, root/manifest id, issued/expiry,
integrity tag) fits pompom's existing style (`vault.h`,
`wal_entry_t`) better than a text format would.

**Built as above**, as `include/pompom/access_token.h`/
`src/access_token.c`: `pompom_access_token_issue`, `_verify`,
`_reissue`. The integrity tag is SHAKE256 keyed by the direction's
own `value`, over (direction id, root, manifest, issued_at,
expires_at) — the same credential `pompom_keycard_derive` itself
needs, so minting requires holding it and nobody else can forge one.
Expiry is confirmed non-self-enforcing by test (`make
access_token`): a token outside its own declared window still
verifies, by design — the caller compares `expires_at` to its own
clock. Reissue is confirmed to be a wrapper, not a re-derive: it
calls `pompom_access_token_issue` again over the same
(root, manifest, direction) with a fresh window, never touching
`pompom_keycard_derive`.

**Handshake, built:** a passive `expires_at` comparison only works if
the verifying side actually performs it, every time, with a correct
clock. `include/pompom/access_handshake.h`/`src/access_handshake.c`
add the missing half: `pompom_access_challenge_make` mints a fresh
random nonce (platform CSPRNG); `pompom_access_handshake_respond`
(the holder's side) proves possession of `direction->value` for a
specific token and that specific nonce via a SHAKE256 MAC;
`pompom_access_handshake_verify` (the verifier's side) checks the
token's own binding (calling `pompom_access_token_verify` first) and
then the response. A captured `(token, response)` pair from an
earlier challenge cannot answer a *different* nonce — that's the
liveness property a static timestamp field can't provide. This is
one challenge-response, not a session protocol: no transport
security, no mutual channel authentication, no forward secrecy, and
it deliberately does not check `expires_at` itself — the two are
meant to be used together, confirmed by test (`make access_handshake`,
8/8 — including "a captured response does not answer a different
challenge" and "handshake alone doesn't check expiry"). Nonce replay
(a verifier accepting the same challenge/response pair twice) is the
verifier's own bookkeeping to avoid, same shape as expiry, stated
explicitly in `access_handshake.h`'s own comment.

### 7.4 Governance around ratchets — built

Not previously scoped; added here because "who may trigger a
cipher-ratchet" (§6) cannot be answered honestly without it.

**Proposal: governance is the same primitive, one level up.** Who may
write a cipher-ratchet commit marker (7.1) is itself a keycard
derivation — a separate **governance direction set**, distinct from
the content directions the ratchet is splitting continuation across.
A ratchet commit marker is only valid if it was produced under a
successful `pompom_keycard_derive` over the governance set, checked
before the marker is written. This is recursion, not a second
access-control system bolted on: governance-over-ratchets is §3
applied to "who may ratchet" instead of "who may read."

**Partial delivery must be visible, not silently wrong (§2.2's own
requirement).** A direction-holder who never receives their
post-ratchet direction cannot derive the new manifest — correct, by
design — but must still be able to see, from the commit marker (7.1)
alone, that a ratchet happened and which direction-id set it now
requires. What they cannot do is derive the new manifest without
that direction; what they must be able to do is know the ratchet
occurred at all.

**Auditability should match `pompom_chain_scars`'s own bar.** A
ratchet should leave a scar-shaped trace — inspectable, append-only,
"a thing happened here" — not a silent split a reader could miss. The
governance direction set that authorized it, and the commit marker it
produced (7.1), together are that trace.

**Built as above:** `pompom_keycard_authorize` (in `keycard.h`/`.c`)
is exactly "derive, then compare" — the recursion the proposal
called for, not a second access-control system. `pompom_ratchet_propose`
(`ratchet_marker.h`/`.c`) composes it with marker creation: it calls
`pompom_keycard_authorize` on the governance root/set/expected
manifest first, and only on success builds the marker via
`pompom_ratchet_marker_make`. Both functions share one
non-distinguishing failure shape by design — a caller cannot tell
"malformed input" from "governance mismatch" from the return value,
confirmed by test (`make keycard`, `make ratchet_marker`).

## 8. A potential derivative: state-transform addressing for the web

Flagged here as a next-plan scope note only — not designed, not
committed to, and deliberately kept out of §§1–6 so it doesn't
contaminate the core primitive with a single speculative consumer.

The observation: a URL is a *name* for a resource — static, assigned
once, and meaningful only because a server chooses to honor it. A
manifest under this design (§3–4) is the opposite: it is *derived*,
deterministically, from a root plus a set of directions, and it is
meaningful because of how it was produced, not because something
decided to call it that. The speculative question this raises: could
a web resource be addressed the same way — a page or response
identified by `derive(R, directions)` rather than by a path a server
maintains — so that a cache entry *is* the address, not a lookup key
for one?

Concretely, what that would mean, sketched only far enough to scope
it as a later plan:

- A request supplies a root and a set of directions (whatever stands
  in for "which page, as which user, under which session state" —
  unspecified here) instead of a URL path.
- The cache key and the resource's identity become the same value —
  `derive()`'s output — so two requests that derive the same result
  are, by construction, the same resource, with no separate routing
  table deciding that they match.
- Cache invalidation becomes a lineage question (§4): a changed
  input is a different manifest sharing the prior one's root, not an
  overwrite of a slot a URL used to point at.

**Why this is a later plan, not part of this design:** it inherits
every open question in §6 (who may derive what, what a leaked
direction exposes) *and* adds web-specific ones this document has no
business answering yet — caching semantics, how a browser or client
would even supply "directions" instead of typing a URL, and whether
anything is gained over existing content-addressed-storage schemes
(which already identify content by its own hash rather than a path).
Scoping it here is only to record that the core primitive in §§1–4
was built with this kind of consumer in mind, not to start designing
it.

### 7.1 Shape this would need: a blob, and keys that move it

The consumer-facing shape this points toward is not "a page at an
address" but **a blob, plus keys that transition it** — a holder is
handed a key (a direction-credential, §3), and presenting it doesn't
*fetch* a resource, it *transitions* the blob from one manifest to
the next, the same way a vault token transitions an entry's state
(§2.1's `f(state, input) → state'` shape, generalized to a set of
keys instead of one). This is the project-editor-style API the blob
needs: not CRUD over named resources, but an interface whose only
operations are "derive the next manifest from this blob plus this
key" and "read the manifest this blob currently is" — nothing
addressed by name, only by the transform that produced it.

### 7.2 Key states as a node graph, not a path

Because `derive()` is order-independent over a *set* of directions
(§3), the states a blob can be in form a **node graph**: each node is
a manifest, each edge is a key applied, and — critically — two
different edge orderings that apply the same eventual set of keys
must resolve to the *same* node, not to two nodes that happen to look
alike. This is the same membership-not-order property §3 already
requires of `derive(R, directions)`; stating it again here as a graph
constraint rather than a KDF constraint is the point: an architecture
doc describing this needs to show the graph's resolution rule
explicitly, not leave it implied by the derivation formula alone,
because a node-graph API is what callers would actually be handed.

**This is why `ARCHITECTURE.md` needs to account for this idea, not
just this document:** the reconstruction thesis in `ARCHITECTURE.md`
§1 (every operation produces output *and* next state, no read-only
path) is exactly what makes a node-graph resolution rule sound in the
first place — a blob's node graph is that thesis applied to a graph
of states instead of a line of them. `ARCHITECTURE.md` should gain a
pointer to this document once any part of §§1–4 here is actually
built, so the general thesis and this specific graph-shaped consumer
of it stay visibly connected rather than drifting into two unrelated
documents that happen to describe the same underlying idea twice.

### 7.3 pompom-based web hosting (the sharpest version of this idea)

The most concrete version of 7.1–7.2: a "site" is not a document a
server keeps and re-serves. It is a **dedicated active state
transition, scoped to one unique client**, with the client's key
having a **falloff** (the same expiry/lapsing as §5's externalizable
access tokens). Presenting the key doesn't retrieve a page; it
transitions the blob into the one state that client's key resolves
to — a state that is, by construction, **visible exactly once**: the
transition that produced it is the same kind of irreversible
reconstruction `vault.h`'s `score()` already is (§2.1's parent
thesis), so there is no "read it again" operation independent of
"transition again," and transitioning again is a different key
event, not a replay.

Two things fall out of that for free, worth stating because they are
the actual payoff, not a side effect:

- **High-security access fits this shape naturally.** A resource
  that is only ever visible as a one-time transition, to a client
  holding a non-reusable, falling-off key, has no "steal the URL and
  reuse it" failure mode — there is no URL, and the transition that
  revealed the content cannot be re-run by anyone, including the
  original client, without a new key event.
- **The hosting structure itself hides behind separate permission
  keys.** Because a client's key only ever resolves to *their*
  transition's output, nothing about how manifests are laid out,
  rooted, or related (§4's lineage) needs to be visible to, or
  inferrable by, a client — a direction-credential proves membership
  in a derivation, not knowledge of the structure it was derived
  from. Hosting-side structure and client-facing access are already
  different permission scopes under this design; this is simply the
  web-hosting case making that split legible as a feature rather than
  an accident of the primitive.

This subsection is still scope, not design: it says what a
pompom-based hosting model would need to be true (node-graph
resolution, one-time visibility, falloff, scope-separated structure)
without specifying falloff timing, how a client's key is delivered
out of band, or what "a blob" is made of concretely. Those are the
next questions, not answered ones.

## 9. Non-goals

- This is not a replacement for `pompom_ratchet` (the stream cipher's
  own forward-secrecy ratchet) or for `chain.h`'s ordinary one-way
  commit sequence. Both stay exactly as they are; this adds a second,
  optional layer on top of chains specifically.
- This does not make pompom a general multi-party computation or
  threshold-signature system. §3's set-membership derivation is a
  KDF-shaped combinatorial primitive, not a cryptographic threshold
  scheme with its own security reduction — that distinction needs to
  survive into whatever gets built, not get blurred for convenience.
- No file format, API, or test exists yet. This document is the thing
  to review and correct before any of those are written.
