# SHA3/SHAKE256 in pompom — current mapping (planning document, not a project)

**This document does not propose or start a project.** Same purpose
as its sibling, `BLAKE3-MAPPING.md`: a plain-terms map of what
SHA3/Keccak actually is and where pompom actually uses it, written so
a future hardening-review scoping conversation has real ground to
stand on, for someone who doesn't already know the primitive. Nothing
here is a plan to build anything.

## 1. What SHA3/SHAKE256 is, in plain terms

SHA3 is the US National Institute of Standards and Technology's 2015
hash-function standard, chosen after a multi-year open competition
(2007–2012) specifically because its underlying design, **Keccak**,
is *structurally different* from the SHA-1/SHA-2 family that came
before it — a deliberate hedge, so a future weakness found in one
family wouldn't take down the other. That "structurally different"
property is exactly why pompom uses it as its second keystream backend
alongside BLAKE3 (`WHITEPAPER.md` §3): two backends that don't share
an underlying structure are a real hedge against each other's
hypothetical weaknesses, not just two names for the same risk.

Keccak's internal structure is called a **sponge construction** —
picture a fixed-size internal "state" (1600 bits here) that data gets
*absorbed* into in chunks, mixed thoroughly by a permutation function
(`Keccak-f[1600]`) after each chunk, and then output gets *squeezed*
back out, as much or as little as needed. This is a genuinely
different shape from BLAKE3's compression-function-over-ARX design
(see the BLAKE3 mapping document's §1): no fixed output size is baked
into the structure the way BLAKE2/BLAKE3's compression function is
built around a fixed-size output.

**SHA3-256** is the standard, fixed-output-size member of this family
(32 bytes out, same as BLAKE3's default). **SHAKE256** is a sibling
construction built on the same permutation but explicitly designed as
an **XOF** — "extendable-output function": ask it for any number of
output bytes, 1 or 10,000, and it squeezes that much out of the same
sponge. pompom's own `sha3.c` implements both, but almost everything
built this project cycle uses SHAKE256 specifically, because its
variable-length output is a natural fit for deriving manifests, tags,
and keystream bytes without needing a separate expansion step.

Keccak's permutation itself (`Keccak-f[1600]`) uses table-free
bit-level operations (XOR, AND, rotation, NOT) over a 5×5×64-bit
state laid out as 25 lanes — closer in spirit to BLAKE3's ARX family
than to AES's table-lookup-heavy S-box, though the specific operations
and the 1600-bit state are unique to Keccak.

## 2. Where pompom actually uses it

Grep-verified: every file that calls into `src/sha3.c`'s public
functions (`pompom_sha3_256_init/_update/_final`,
`pompom_shake256_init/_absorb/_squeeze`):

| File | What it's used for |
|---|---|
| `src/cipher.c` | Keystream generation for the SHA3 backend (`POMPOM_BACKEND_SHA3`) — the structurally-independent second keystream primitive, mirroring `src/blake3.c`'s role for the BLAKE3 backend. |
| `src/keycard.c` | The keycard data ratchet's core: `pompom_keycard_derive` (SHAKE256 over a label, root, direction count, and each sorted direction's `(id, value)` pair) and `pompom_keycard_additive` (SHAKE256 over a label, root, and input). |
| `src/ratchet_marker.c` | The cipher-ratchet commit marker's integrity tag — SHAKE256 keyed by `prior_root`, over the marker's public fields. |
| `src/access_token.c` | The access token layer's integrity tag — SHAKE256 keyed by a direction's own `value`, over the token's binding fields. |

Unlike BLAKE3, which is spread across most of pompom's older
subsystems (chain, vault, WAL, host, protocol — see the BLAKE3
mapping document's §2), SHA3/SHAKE256's footprint here is narrow and
recent: it is almost entirely the primitive underneath this project
cycle's keycard/ratchet/access-token work, plus one of the two
keystream backends. Every one of those four call sites is a place
where SHAKE256's output is directly load-bearing as secret-derived
material (a keystream, a manifest, an integrity tag) — there is no
"just an integrity checksum" usage to deprioritize the way there is
with some of BLAKE3's call sites.

## 3. What's publicly known (and what isn't claimed here)

SHA3/Keccak has had the longest, most public, most adversarial review
of any primitive this project uses — a multi-year NIST competition
specifically designed to attract cryptanalysis attempts from the
entire academic community, followed by a decade of further public
scrutiny as a deployed standard. As of general public knowledge, no
practical attack against SHA3-256 or SHAKE256 as hash functions, MACs,
or PRFs is known. Same caveat as the BLAKE3 document: that is a
statement about the public record, not a guarantee, and not something
this project proves — `THREAT-MODEL.md` already states this.

This document does not attempt new cryptanalysis of Keccak itself.
That is a different, vastly larger undertaking than reviewing how
pompom's own `src/sha3.c` implements and uses it — which is the only
thing a review scoped from this document would actually be looking
at.

## 4. What a review would actually be reviewing

Concrete questions for a future scoping conversation, not a project
plan:

- **Implementation-level side channels in `src/sha3.c`.** Does the
  reference `Keccak-f[1600]` permutation run in constant time
  regardless of the absorbed bytes? Table-free, bit-level operations
  (§1) are naturally a smaller side-channel target than AES's S-box
  lookups, but — same caveat as the BLAKE3 document — "naturally
  smaller target" isn't "verified constant-time." A review would need
  to check the actual compiled code.
- **Where SHAKE256 output is used as secret material.** Unlike
  BLAKE3, every one of SHA3's four call sites (§2) is already
  security-load-bearing, not a mix of critical and routine uses — so
  a review here can't deprioritize any call site the way a BLAKE3
  review could deprioritize, say, WAL integrity checks. If anything,
  that argues for reviewing SHA3's usage *first*, since there's no
  "routine checksum" noise to filter out.
- **Whether pompom's own copy of the primitive matches the standard
  exactly.** `src/sha3.c` is pompom's own standalone implementation
  (ported from cutecontainer's `cc_sha3_ctx`/`cc_keccak_f1600`, kept
  dependency-free per the project's own standalone-where-appropriate
  convention — `POMPOM-V2.md` §13). A hardening review should confirm
  this port is a faithful, byte-for-byte-correct implementation of
  the NIST standard (test vectors already exist for SHA3-256 per
  `security_test.c`'s own coverage — worth confirming SHAKE256 has
  equally direct test-vector coverage, not just internal consistency
  checks against itself).
- **Masking/hardening investment, same open question as BLAKE3's
  document §4.** Keccak's bit-level operations may or may not warrant
  the same category of defense-in-depth masking emmr-aes built for
  AES's table lookups. Given SHA3's narrower but entirely
  security-critical footprint here (§2 above), this is arguably the
  higher-priority half of the two-primitive review, not the lower.

- **Cadence sidecar — a separate signature riding the same cascade,
  SHA3 sites only.** Raised in discussion, not yet scoped: not a
  change to Keccak's permutation at all, but a second, parallel
  signature computed alongside the existing SHA3 call sites (§2) —
  conceptually the same shape as `access_handshake.c`'s
  challenge/response MAC, except what's being bound is a **cadence**
  (a measurement of timing behavior, taken under a stated set of
  environmental conditions that make the measurement valid) rather
  than a random nonce. Explicitly *not* a hardware/device identifier —
  the thing being measured is the measurement's own validity window
  ("was this value produced under conditions we're willing to call
  live"), not "which machine is this." Still needs, before any build:
    - a precise definition of what's measured and how it's sampled,
    - what "valid environment" means well enough to check mechanically,
    - the tremor window's width — the same replay-surface tradeoff
      `access_handshake.h` already documents for its own tolerance
      window applies here: anything inside the window is accepted as
      live, so the window's width is the whole security argument.
  This would sit *beside* SHA3's four call sites as its own accessory
  value, not inside `src/sha3.c` itself — SHA3/SHAKE256 would be the
  MAC construction underneath it, same role it already plays in
  `access_handshake.c`, not something being hardened by it.
- **BLAKE3 hardening is a separate, distinct adjustment**, out of
  scope for this document — tracked instead as its own open question
  in `BLAKE3-MAPPING.md` §4, not folded into the cadence idea above.

None of the above is scheduled, scoped as a project, or approved to
build. This document is the input to that future scoping conversation,
not a substitute for it.
