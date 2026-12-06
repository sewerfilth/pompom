# pompom — threat model

This document expands `ARCHITECTURE.md` section 5 into a structured
threat model: assets, adversary classes, and — for every defended
claim — the specific test that stands behind it. It exists so a claim
in the forthcoming whitepaper can be traced back to a concrete, running
check rather than resting on the design narrative alone.

## 1. Assets

| asset | what losing it means |
|---|---|
| A vault's lower key | every entry that vault seeds becomes reconstructable from a recorded exchange (see 3, "leaked lower key") |
| A live (unspent) token | the one input that reconstructs an entry's *next* state — the credential itself |
| A session/chain's current key | forward keystream and chain state from that point; not retroactive (ratchet, see 3) |
| A cage file | public (name, code) pairs only — not a credential by this model's own definition; see 4 |
| The keystream backend's security margin | if broken, confidentiality of everything encrypted under it going forward, bounded by how it's used (nonce/key reuse discipline) |

## 2. Adversary classes

| class | capability | out of scope? |
|---|---|---|
| Passive observer of stored state | reads a vault/chain/cage file at rest, no valid credential | in scope — defended |
| Network/transport observer | sees packets, no key material | in scope — defended |
| Credential guesser | submits guessed codes/tokens against a live vault | in scope — defended |
| Holder of a superseded token | has a token that was valid, now spent | in scope — defended |
| Holder of the current lower key | has the one secret this model does not try to protect against | explicitly out of scope — see `ARCHITECTURE.md` §5 |
| Process-memory-level attacker | can read live process memory (debugger, same-host root) | explicitly out of scope |
| Storage-medium forensics | recovers residual data a filesystem/SSD retained after "burn" | explicitly out of scope |
| Rollback attacker | restores an older state file + its log together | explicitly out of scope (needs an external counter) |

## 3. Defended claims and their evidence

| claim | mechanism | test |
|---|---|---|
| A guessed/stolen token produces output indistinguishable from a real attempt | `score()` always reports success, right or wrong | `test/vault_test.c`: "replay returns OK (indistinguishable)" |
| A superseded token does not reproduce the value it once unlocked | state has already moved past it | `test/vault_test.c`: "replay does not reproduce the real value", "the spent parent's value is not reproduced" |
| State at rest carries no plaintext entry identity | slot position and contents come entirely from keyed derivation over the lower key; no name is ever written to disk | `test/security_test.c`: "vault file on disk does not contain the enrolled name in plaintext" |
| A session/chain cannot be derived past a point without reconstructing every prior state | one-way chaining, no stored shortcut | `test/chain_test.c` |
| Wrong lower key cannot open a vault | key is load-bearing for the whole derivation, not a label | `test/vault_test.c`: "wrong lower key cannot open" |
| A ratchet discards the old key; forward state carries no path back to it | `pompom_ratchet` overwrites `st->key`, resets `st->block` | `test/security_test.c`: "ratchet replaces the key material", "pre-ratchet block is reproducible only from the discarded key" |
| The keystream backend is not a single point of failure | two structurally unrelated primitives (BLAKE3 ARX vs. SHA3/Keccak sponge) produce divergent output from identical key/nonce | `test/security_test.c`: "blake3/sha3 backends diverge on identical key+nonce" |
| A cage leaks no credential even if its file is fully read | format carries `(name, code)` records only, no token field exists in the on-disk layout | `test/security_test.c`: "cage file on disk contains no 64-hex-char run" |
| Re-enrolling a used slot, or deriving into a taken child name, is rejected rather than silently overwritten | explicit `POMPOM_VAULT_REJECTED` path | `test/vault_test.c`: "re-enrol of a used slot is rejected", "derive_into into a taken child name is rejected" |
| A keycard manifest's identity depends on *which* directions hold it, not the order they were presented in | `pompom_keycard_derive` sorts directions by id before deriving | `test/keycard_test.c`: "order-independent: {Alice,Bob} == {Bob,Alice}" |
| Adding or removing one direction derives an unrelated manifest, not a variant of the old one | the full sorted set, not a delta, is absorbed into the derivation | `test/keycard_test.c`: "membership-dependent" checks (3), "File C is not XOR(File A, File B)", "File C is not a truncated concat of A and B" |
| Two directions sharing one id are rejected, not silently merged or last-write-wins | explicit duplicate-id check before derivation | `test/keycard_test.c`: "duplicate direction id rejected" |
| An additive mutation is order-sensitive, unlike a keycard derivation | `pompom_keycard_additive` absorbs sequentially, no sorting | `test/keycard_test.c`: "additive mutation is order-sensitive (unlike derive)" |
| A captured direction derives a valid manifest alone (accepted replay) but leaks neither a sibling direction's raw value nor the root | the manifest is a SHAKE256 digest over all values, not a transform that preserves any input's bytes | `test/keycard_test.c`: "a captured direction derives a valid solo manifest (accepted replay)", "the solo manifest does not literally contain the other direction's raw value", "...does not literally contain the root" |
| A direction forged with the right public id but the wrong secret value derives an unrelated manifest, not a close variant | the digest absorbs the full value, not just the id | `test/keycard_test.c`: "a forged direction (right id, wrong value) derives a different manifest than the genuine set" |
| Governance over "who may ratchet" is the same derive-then-compare primitive, not a second access-control system | `pompom_keycard_authorize` calls `pompom_keycard_derive` then a constant-time compare | `test/keycard_test.c`: "authorize succeeds with the exact governance set", "...fails with an incomplete governance set", "...fails for an unrelated direction set" |
| A ratchet commit marker is tamper-evident and keyed by the root it supersedes, never by a direction's secret value | `pompom_ratchet_marker_verify` recomputes the tag from `prior_root` and every public field | `test/ratchet_marker_test.c`: five "tampered X breaks verify" checks, "wrong prior_root fails verify" |
| A ratchet marker can only be minted through the governance-gated path when governance fails, with no distinguishable failure mode | `pompom_ratchet_propose` returns -1 identically for malformed input and governance mismatch | `test/ratchet_marker_test.c`: "propose fails with an incomplete governance set", "propose fails for an unrelated direction set" |
| A manifest lineage never lets a recorded descendant manifest become a direction for a further derivation under the same root (no recursive governance) | `lineage.h`'s API has no function that accepts a recorded manifest as derive() input | enforced by absence of such a call in `lineage.h`'s surface, not a runtime check — see `lineage.h`'s own comment |
| An access token's integrity tag is forgeable only by someone holding the direction's own `value` | the tag is SHAKE256 keyed by `direction->value`, not by anything public | `test/access_token_test.c`: "verify fails for a different direction", "tampered tag breaks verify" |
| Access-token expiry is not self-enforcing — a token outside its own window still cryptographically verifies | `pompom_access_token_verify` never reads a clock or compares `expires_at` | `test/access_token_test.c`: "an 'expired'-looking token still verifies (caller's job to check the clock)" |
| Reissuing an access token is a wrapper over the same binding, never a re-derivation of the manifest | `pompom_access_token_reissue` calls `pompom_access_token_issue` again with the same (root, manifest, direction) | `test/access_token_test.c`: "reissue keeps the same root/manifest/direction binding" |
| A captured (token, response) pair from one challenge cannot answer a different challenge | the response MAC absorbs the challenge nonce itself, keyed by the direction's own value | `test/access_handshake_test.c`: "a captured response does not answer a different challenge" |
| Responding to a handshake for the wrong direction is refused outright, not silently miscomputed | `pompom_access_handshake_respond` checks `token->direction_id` against `direction->id` before computing anything | `test/access_handshake_test.c`: "responding with the wrong direction is refused" |
| The handshake checks the token's own binding before trusting a response, not in addition to it independently | `pompom_access_handshake_verify` calls `pompom_access_token_verify` first and fails fast if it doesn't pass | `test/access_handshake_test.c`: "genuine response against the wrong root fails" |
| An unscored lineage/fabric entry has no tamper-evidence; a scored one does, and only with its own key | `pompom_lineage_entry_verify_score` recomputes a MAC keyed by the caller's `scoring_key`, never stored in the file | `test/lineage_test.c`/`test/fabric_test.c`: "an unscored entry fails verify with any key", "a scored entry verifies with the same key", "...fails verify with the wrong key" |
| A hand-edited scored entry fails verify even against its own correct scoring key | the MAC covers every field recorded (manifest, id set, shape), so any edit changes what the recomputed tag should be | `test/lineage_test.c`/`test/fabric_test.c`: "a hand-edited scored entry fails verify even with the right key" |

## 4. What this model does not claim (unchanged from `ARCHITECTURE.md` §5)

Reproduced here for a single reference point, not re-derived:

- A leaked lower key defeats everything it seeds — there is no
  key-exchange step inside pompom that would prevent this.
- Rollback of a state file plus its log is not detected from inside
  pompom; that needs an external, tamper-evident counter.
- Residual data a copy-on-write filesystem or SSD wear-leveling
  retained after a value is "burned" is not pompom's to erase.
- An attacker with ambient access to the process's own memory is not
  defended against by masking or tag relocation; those slow analysis,
  they are not memory isolation.
- Every primitive is symmetric: this is not a signature scheme, and
  does not claim non-repudiation.

## 5. Residual risk not covered by a specific test

These are documented as known, accepted gaps rather than silently
assumed away:

- **Nonce/key-reuse discipline is the caller's responsibility.**
  `pompom_stream_init`/`_init_backend` do not and cannot detect reuse
  of a `(key, nonce)` pair across two different messages — that
  invariant lives in how a caller manages state, not in the cipher.
- **`src/store.c`'s Windows backend is mingw-w64-verified only, never
  MSVC** (see `POMPOM-V2.md` §1/13) — the at-rest claims above are
  verified under Wine against a mingw-built binary, not against the
  toolchain cutecontainer's own Windows CI actually uses.
- **BLAKE3 keyed mode and SHA3/SHAKE256's security rest on public
  cryptanalysis holding**, not on anything pompom itself proves; see
  the "Can an attacker break BLAKE3 keyed mode as a PRF/MAC?" analysis
  folded into this project's working notes for the current state of
  that literature. Nothing here is a formal security proof of either
  primitive.
- **A captured direction is assumed compromised, not detected as
  compromised.** `pompom_keycard_derive` never verifies that a
  direction's `value` is genuine — same as `pompom_vault_score` never
  verifying a token's provenance — and this propagates to
  `pompom_ratchet_propose` and `pompom_access_token_issue`/`_verify`
  as well. This is a stated design stance, not an oversight: replay
  of one stolen direction is an accepted, bounded risk. What's
  actually defended, and tested (`keycard_test.c`'s "isolation under
  assumed compromise" checks, §3 above), is **isolation** — a
  captured direction's (id, value) never reveals a sibling
  direction's value, the root, or a manifest the captured direction
  isn't a member of. There is no freshness or revocation mechanism
  here: a stolen direction that worked yesterday works today, with
  no way for this layer to tell the difference.
- **Access-token expiry alone has no liveness check behind it — now
  mitigated by a handshake, not replaced.**
  `pompom_access_token_verify` checks the tag and binding, not the
  clock (`access_token.h`'s own doc) — if the verifying side forgets
  to compare `expires_at`, or has the wrong clock, an "expired" token
  still checks out on that check alone. `include/pompom/
  access_handshake.h`/`src/access_handshake.c` add a challenge-
  response: the verifier mints a fresh random nonce, the holder
  proves live possession of the direction's own value for that
  specific nonce, and a captured `(token, response)` pair from an
  earlier session cannot answer a different one. This is real
  mitigation, not a full fix: it is one challenge-response, not a
  session protocol (no transport security, no mutual channel
  authentication), it does not check `expires_at` itself, and nonce-
  replay avoidance is still the verifier's own bookkeeping to do —
  see `access_handshake.h`'s own comment for all three caveats
  stated explicitly.
- **A lineage or fabric file is a project file, not a trust anchor —
  now with opt-in scoring, not file-format-level protection.**
  It still carries no integrity protection beyond surviving a crash
  mid-write (atomic temp-file-then-rename); a hand-edited or forged
  entry is still undetectable from inside the file format itself, by
  design. `pompom_lineage_record_scored`/`pompom_fabric_record_scored`
  add an opt-in MAC per entry, keyed by a caller-supplied
  `scoring_key` never written to the file — the same shape `vault.h`'s
  `score()` already uses for a wrong token, by what it fails to
  validate. An entry recorded via the original, unscored `_record`
  still has no tamper-evidence at all; scoring only protects entries
  a caller chose to score.
