# BLAKE3 in pompom — current mapping (planning document, not a project)

**This document does not propose or start a project.** It exists so a
hardening review of BLAKE3 as used in pompom can be scoped properly
later, by someone who can read it without already knowing BLAKE3. It
maps what BLAKE3 actually is, where pompom actually uses it, and what
a review would need to look at — nothing more. Nothing here is a plan
to build anything; see the "what a review would actually be reviewing"
section at the end for what a future scoping conversation would need
to decide.

## 1. What BLAKE3 is, in plain terms

BLAKE3 is a cryptographic hash function — published 2020, built by
extending an earlier, heavily-reviewed design (BLAKE2, itself a
finalist in the US NIST SHA-3 competition that SHA3/Keccak eventually
won). "Hash function" means: feed it any amount of data, get back a
fixed-size digest (32 bytes, by default) that's practically impossible
to reverse, and where changing even one input bit changes the output
unpredictably.

Structurally, BLAKE3's core is a **compression function** — the same
shape as ChaCha20's round function, built from only three primitive
operations repeated many times: addition, rotation, XOR (this family
is called "ARX" for that reason — no table lookups, no S-boxes, no
multiplication). This matters for why a hardening review is tractable
at all: ARX constructions are naturally far more resistant to the
classic cache-timing side-channels that plague table-lookup-based
designs like AES's S-box — which is exactly the problem emmr-aes's own
hardening work exists to solve for AES. BLAKE3 doesn't inherit that
specific problem by construction, which changes what a review would
actually need to look for (see §4).

BLAKE3 can run in three modes relevant here:
- **Plain hashing** — no key, deterministic from the input alone.
- **Keyed hashing** — a 32-byte key changes the entire output
  unpredictably; this is what makes it usable as a MAC or a PRF
  (pseudorandom function) rather than just a checksum.
- **Key derivation mode** — a fixed context string plus key material
  derives new key material, a dedicated usage BLAKE3 supports
  natively rather than needing a separate KDF construction bolted on.

## 2. Where pompom actually uses it

Grep-verified, not from memory — every file that calls into
`src/blake3.c`'s public functions (`pompom_b3_hash`, `pompom_b3_keyed`,
`pompom_b3_derive`):

| File | What it's used for |
|---|---|
| `src/cipher.c` | Keystream generation for the BLAKE3 backend (`POMPOM_BACKEND_BLAKE3`) — the core cipher primitive, keyed hashing used as a PRF to produce a stream of pseudorandom bytes. |
| `src/chain.c` | Chain state commitments — hashing a chain's prior state plus new input into the next state (the one-way "each commit consumes state, produces next state" property `ARCHITECTURE.md` describes). |
| `src/vault.c` | Vault entry scoring/mutation — part of how a vault's secret changes on every access attempt, pass or fail. |
| `src/wal.c` | Write-ahead-log integrity checks — detecting a corrupted or truncated log entry. |
| `src/host.c` | Session/handshake-adjacent hashing. |
| `src/proto.c` | Protocol-level hashing (packet/session binding). |
| `src/store.c` | `pp_caller_id` — deriving a stable identity value from the calling executable's own path, used in vault/chain file locking. |
| `src/keycard.c` | `pompom_keycard_direction_from_vault` derives a direction's public `id` from its vault `code` via `pompom_b3_derive`. (The keycard/lineage/ratchet/access-token primitives built this project cycle otherwise use SHA3/SHAKE256, not BLAKE3 — see the SHA3 mapping document for those.) |

The one place BLAKE3's *keyed* mode specifically matters as a security
primitive, not just a checksum, is `src/cipher.c`: there, it is
literally the thing standing between an attacker and the keystream.
That is the single highest-value target for a hardening review to
focus on — everywhere else, BLAKE3 is doing conventional
integrity/identity hashing, where the stakes of a hypothetical
weakness are lower and better-understood.

## 3. What's publicly known (and what isn't claimed here)

BLAKE3 has had public cryptanalysis attention since its 2020 release,
building on BLAKE2's own multi-year public review as a SHA-3
finalist. As of general public knowledge, no practical attack against
BLAKE3's keyed mode as a PRF or MAC is known. That is a statement
about the current public record, not a guarantee, and not something
this project proves or re-derives — `THREAT-MODEL.md` already states
this explicitly ("BLAKE3 keyed mode... security rest[s] on public
cryptanalysis holding, not on anything pompom itself proves").

This document does not attempt new cryptanalysis of BLAKE3 itself —
that would be a different, much larger undertaking than reviewing how
pompom *uses* it. The distinction matters: a hardening review scoped
from this document would look at pompom's own implementation and
usage (does `src/blake3.c`'s C code leak timing information a textbook
implementation wouldn't? is the keyed mode used correctly everywhere
it's load-bearing?) — not at whether BLAKE3 the published algorithm
is secure, which is a question for the wider cryptographic community,
not an in-house review.

## 4. What a review would actually be reviewing

Not a project plan — a list of concrete questions a scoping
conversation would need to answer before any work starts:

- **Implementation-level side channels.** `src/blake3.c`'s C
  reference path — does it run in constant time regardless of key or
  input bytes? ARX operations are naturally more resistant to cache-
  timing attacks than table-lookup designs (§1), but "naturally more
  resistant" is not "proven constant-time" — a review would need to
  actually check the compiled code, the same way emmr-aes's own
  hardening work checked AES's S-box lookups rather than assuming ARX-
  adjacent designs are automatically safe.
- **Where keyed-mode output is used as secret material.**
  `src/cipher.c`'s keystream is the one place a side-channel leak
  would be most damaging — any review should prioritize there first,
  not spread evenly across every BLAKE3 call site in the table above.
- **Whether a masked/hardened variant is warranted at all.** emmr-aes
  built a bitsliced, constant-time, ISW-masked AES because AES's own
  S-box lookups are a well-documented side-channel target with decades
  of published attacks. BLAKE3's ARX structure may or may not warrant
  the same category of defense-in-depth investment — that's a real
  open question a scoping pass would need to answer, not an assumed
  "yes."
- **Scope boundary with SHA3.** `src/cipher.c`'s two backends
  (BLAKE3, SHA3/SHAKE256) are structurally independent by design
  (`WHITEPAPER.md` §3) specifically so neither is a single point of
  failure. Any hardening investment should weigh whether it's worth
  doing for both backends symmetrically, or whether one backend
  already covers the other's hypothetical weakness — see the SHA3
  mapping document's own §4 for the mirror of this question.

- **Pinning emmr-aes's masking architecture onto BLAKE3's ARX core —
  a deeper dive, not yet scoped.** emmr-aes's entire design (its own
  `DESIGN.md` §1) rests on one structural fact: three of AES's four
  per-round steps are linear, so a mask (secret split into random
  shares) rides through them for free, and the *whole* difficulty
  collapses onto the one nonlinear step (SubBytes) — `rustle is the
  whole fight`. BLAKE3's ARX round has the same split: XOR and
  rotation are linear (masks ride free, same as AES's ShiftRows/
  MixColumns/AddRoundKey), while **modular addition (mod 2³²) is the
  one nonlinear operation** — carry propagation is exactly what lets
  shares recombine, the same role AES's S-box plays. So the
  *architecture* — isolate the nonlinear op, mask only that, pour
  fresh mask-refresh randomness in at each nonlinear gate — transfers
  directly.
  What does **not** port as code: AES's nonlinearity is a GF(2) AND
  gate, which is exactly what the Boyar–Peralta/ISW gadgets in
  `sbox.S` are built for. BLAKE3's nonlinearity is mod-2³² addition, a
  different algebraic object — masking it is a distinct, also-standard
  literature (Boolean-to-arithmetic mask conversion — Goubin 2001; or
  masked ripple/carry-save adders — Coron–Tchulkine and later
  higher-order extensions), not a reuse of the existing AND-gadget
  code.
  What **does** carry over close to as-is: the mask-refresh
  ("concrete") discipline itself; the leakage-test methodology
  (fixed-vs-random TVLA with an unmasked sensitivity control, a
  second-order probe, a comparative suite — `DESIGN.md` §7's harness
  design, not its AES-specific test vectors); the entropy coat-check
  pooling trick (`emmr_coatcheck.h`) — BLAKE3 has many more addition
  instances per block than AES has AND gates per round, so
  mask-refresh randomness consumption would be heavier, making the
  ~1000×-fewer-CSPRNG-calls pooling idea directly relevant rather than
  optional; and the hybrid partial-masking idea (mask only the
  boundary/exposed state, run the rest unmasked) mapped onto masking
  only the keystream-relevant adds in `src/cipher.c` rather than every
  add at every BLAKE3 call site in §2's table.
  Still needs, before any build: a concrete choice of
  arithmetic-masking scheme and its order, a cost estimate given
  BLAKE3's much higher per-block add count versus AES's per-round AND
  count, and a decision on whether this is worth doing for BLAKE3 at
  all given §4's still-open "is a masked variant warranted" question
  above — this is the deeper dive into *how*, not an answer to
  *whether*.

None of the above is scheduled, scoped as a project, or approved to
build. This document is the input to that future scoping conversation,
not a substitute for it.
