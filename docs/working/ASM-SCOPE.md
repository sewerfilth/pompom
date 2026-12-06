# ASM vs. C — current state and scoping for the hand-rolled conversion

**This document scopes a planned conversion; it does not perform one.**
Nothing here is built or changed by writing this file.

## 1. What's actually asm today

```
asm/arm/{b3_core,cascade_simd,mac_core,padlock_core,side_core}.S
asm/x86_64/{b3_core,cascade_simd,mac_core,padlock_core,side_core}.asm
asm/x86_32/{cascade_simd,padlock_core}.asm
```

Five kernels, no more. Every one of them shares the same shape:
- a **tight numeric loop** called many times per session/message (per block,
  per packet, per character), so throughput actually matters;
- a **stable C reference** (`*_ref`) that the asm is checked against, never
  the other way around — the C reference is canonical for correctness, the
  asm is canonical for speed on its arch;
- a **fixed, simple data shape** (fixed-size buffers, no allocation, no
  branching on untrusted structure) — exactly the kind of code that's
  tractable to hand-roll and keep correct over time.

| kernel | what it is | why it's asm |
|---|---|---|
| `b3_core` | BLAKE3 compression function | the keystream primitive — runs once per 64-byte block of every encrypted byte |
| `mac_core` | Poly1305 block multiply/reduce | runs once per 16-byte block of every authenticated packet |
| `padlock_core` | padlock cascade mutate (S-box + rotate) | runs once per character of every dial |
| `cascade_simd` | padlock's 8-lane SIMD dispatch | same loop, vectorized across lanes |
| `side_core` | replay-window check/commit, sack merge | runs once per packet on the loss-tolerant side channel |

Everything else in `src/*.c` is plain C, with no asm path at all. That's not
an oversight for most of it (see §3) — but it is a real, specific gap for
one primitive (§2).

## 2. The gap: SHA3/Keccak has no asm at all (built)

**Status: built.** `asm/arm/keccak.S` + `asm/x86_64/keccak.asm`; checked
against `pompom_keccak_f1600_ref` over 2,000 randomized states plus the
all-zero state (`make stress`, "[HASH] keccak-f1600 asm == C ref"). `make
check` green end to end.

Correction to the claim originally made below: there is **no**
`test/sha3_test.c` in this repo — SHA3/SHAKE256 has never had dedicated
test-vector coverage here, only the internal-consistency checks other
code paths happen to exercise. That's a real, separate gap from this
asm conversion (worth its own look — the NIST SHA3/SHAKE test vectors
are public), not something this conversion fixed.

One real bug this caught, worth keeping as a cautionary note for any
future hand-rolled asm here: the first draft of `keccak.S` packed several
instructions per line separated by `;`, following a style that reads fine
to a human. Clang's aarch64 integrated assembler treats `;` as a *comment*
start, not a statement separator — so everything after the first `;` on
each of those lines was silently dropped, no assembler error, and the
function ran a fraction of its own logic while still returning *something*
for every input. The asm-vs-C-reference test (§1's whole discipline) caught
it on the first run; nothing about reading the source would have.
`asm/x86_64/keccak.asm`'s NASM syntax has the same `;`-is-comment rule, so
it was written one instruction per line from the start — not executed on
this machine (no x86_64 runtime available here), but hand-audited
instruction-by-instruction against the now-verified aarch64 version's
identical `PI[]`/`RHO[]` constants and verified to assemble cleanly under
`elf64`, `macho64`, and `win64`.

`pompom_keccak_f1600` (`src/sha3.c`) is pompom's **second keystream
backend** (`POMPOM_BACKEND_SHA3`, `cipher.h`) — the same tier as BLAKE3's
compression function, which already has `b3_core.S`/`.asm`. But Keccak's
permutation is pure C, every platform, no asm path.

This is the clearest, most direct candidate for the planned conversion,
because it matches the existing pattern exactly rather than inventing a new
one:
- it's a hot loop (once per 136-byte absorbed block, same tier as `b3_core`'s
  once-per-64-byte-block);
- it's a fixed, simple data shape (25 × uint64 state, bit-level XOR/AND/
  rotate/NOT over a 5×5×64 lane layout — no branches on untrusted input);
- a correct C reference already exists and is already test-vector-verified
  (`test/sha3_test.c` via `make test`), so the asm has something to be
  checked against from day one, same discipline as every other kernel here.

Net effect of the gap today: a session running on `POMPOM_BACKEND_SHA3`
gets no SIMD/asm acceleration at all, while the same session on
`POMPOM_BACKEND_BLAKE3` does. The two backends are designed to be
structurally-independent-but-equal alternatives (`WHITEPAPER.md` §3) — right
now they are not equal in this one respect. **Recommended as the first
conversion target**, same shape of work as the five kernels already done
(aarch64 + x86_64, C reference kept as the always-built fallback).

## 3. A different reason to go asm: masking integrity, not speed

`blake3_masked.c`'s `masked_add32`/`masked_g` (built this session) are a
distinct case from §2. They are not a throughput bottleneck worth chasing —
the masked path is explicitly a reference/hardening implementation, not a
default keystream backend, so nobody is waiting on its instructions/sec.

The reason to eventually hand-roll this one in asm is the same reason
emmr-aes's own masked S-box is **generated asm**
(`emmr-aes/tools/gen_sbox.py` → `sbox.S`), not C: a C compiler is free to
fold, reorder, or combine operations in ways that can silently undo a
masking scheme's whole point — nothing in the C standard (or `-O2`'s
contract) promises that two share-variables computed from the same secret
stay in separate registers, aren't recombined early by a clever optimization,
or that a "fresh random XOR" doesn't get constant-folded away in some
code path. `DESIGN.md` §3's own crux — "a masked [...] can compute the
exactly correct output and still leak the key" — is a statement about
exactly this risk. Hand-written (or generated-from-a-verified-gate-list, as
emmr-aes does) asm closes that gap by fixing the instruction sequence
exactly, so there's nothing left for an optimizer to reinterpret.

So: **not** scoped the same way as §2. Converting `masked_add32` to asm is a
correctness/security project (verify the exact gate sequence, generate or
hand-write it the way `gen_sbox.py` does, re-run correctness + add a TVLA-
style leakage pass once there's real asm to test) — not a "make it faster"
project. It should be scoped and tracked separately from the SHA3 conversion
above, and only after `blake3_masked.c`'s algorithm itself has had the
leakage-testing pass it's still missing (per its own header comment) — asm'ing
an unvalidated masking scheme just makes an unvalidated scheme faster.

## 4. What should stay C — and why that's not "it was easy"

Everything else in `src/*.c` is C for a structural reason, not because asm
wasn't attempted:

- **Protocol/session state machines** (`host.c`, `client.c`, `proto.c`,
  `dgram.c`, `event.c`, `pipe.c`) — branchy, deal with untrusted wire input,
  allocate, parse variable-length structures. This is exactly the kind of
  code the existing asm kernels were deliberately *not* written for: fixed
  shape, no branching on untrusted structure, is the precondition for safe
  hand-rolling here (§1). Converting a parser to asm buys no speed (it isn't
  the bottleneck) and adds a large, ongoing correctness-maintenance cost.
- **File-backed state** (`chain.c`, `vault.c`, `wal.c`, `cage.c`, `store.c`,
  `lineage.c`, `fabric.c`, `largefile.c`, `beacon_proc.c`) — I/O-bound, not
  CPU-bound. The disk/filesystem syscall dominates; nothing here is waiting
  on instruction throughput.
- **Keycard-family glue** (`keycard.c`, `ratchet_marker.c`, `access_token.c`,
  `access_handshake.c`, `cadence.c`) — each of these makes one or a handful
  of calls into BLAKE3/SHA3 (which already have, or are scoped above to get,
  asm) and otherwise does simple struct packing/comparison. The hash call
  is the hot part and is already covered; the glue around it isn't worth
  converting on its own.
- **`profile.c`** — human-timescale (millisecond keystroke intervals), never
  going to be throughput-sensitive.

None of this is "C because nobody got around to it yet" — it's C because
converting it wouldn't move the needle on anything the existing five kernels
don't already cover, and would add asm-maintenance surface over code whose
actual risk is correctness under malformed/adversarial input, not speed.

## 4a. Beyond BLAKE3/SHA3: `pompom_ct_eq` is the real third candidate (built)

**Status: built.** `asm/arm/ct_eq.S` + `asm/x86_64/ct_eq.asm`, dispatched the
same way as `side_core`; `pompom_ct_eq_ref` kept as the always-built C
reference; checked against it over 20,000 randomized cases (`make stress`,
"[SIDE] ct_eq asm == C ref"). `make check` green end to end. x86_64 asm
verified to assemble clean under both `elf64` and `macho64` (not run on this
machine — no x86_64 execution environment here; aarch64 is the one actually
exercised by the test above).


Widening the question past the two hash primitives, one function stands out
for the same reason §3's masked adder does — not throughput, but C giving no
actual guarantee of the property the whole codebase leans on:

```c
/* beacon/setwire.c */
int pompom_ct_eq(const void *a, const void *b, size_t n) {
    const uint8_t *x = a, *y = b;
    volatile uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= x[i] ^ y[i];
    return d == 0;
}
```

This is the constant-time tag/MAC comparison used by **every** verify path
in the system: `access_token_verify`, `access_handshake_verify`,
`cadence_verify`, `lineage_entry_verify_score`, `ratchet_marker_verify`,
`keycard_authorize`, `vault_score`, `chain`'s ack/log checks, `store.c`'s
header check. Its entire job is "don't let an attacker learn *how much* of
the comparison matched via timing" — and the only thing standing between
that guarantee and a compiler deciding otherwise is the `volatile`
qualifier on `d`. `volatile` forces the write to happen and forces the loop
not to short-circuit, but it does **not** pin the instruction sequence the
way asm does: nothing stops a future compiler, a more aggressive `-O3`, or
a different target's codegen from, say, vectorizing the XOR-accumulate in a
way that still produces the right *answer* while differing in *timing shape*
in some input-dependent way `volatile` doesn't constrain. Same risk shape as
§3's masked adder ("correct output, still leaks") — just far more
load-bearing, since this one function backs nearly every security check in
the codebase rather than one optional hardening path.

Unlike §3, this one doesn't need a leakage-testing pass gating it first —
it's a simple, well-understood primitive (this is the same constant-time
compare every TLS/crypto library hand-rolls in asm, not a novel masking
scheme needing its own validation). It's a small, safe, high-value
conversion: fixed-size loop, no branching on untrusted structure, trivial to
check against the existing C as `_ref`, same discipline as every other
kernel in §1. **This belongs ahead of the SHA3 permutation in priority**,
not because it's hotter, but because it backs correctness-of-a-security-
guarantee in more places than any other single function in the codebase.

One more checked and deliberately *not* escalated: `pompom_crypt`'s
`out[i] = in[i] ^ ks[i]` XOR loop (`src/cipher.c`) is the actual
per-encrypted-byte hot path and has no asm — but a flat byte-XOR loop is
exactly the shape `-O2`/`-O3` auto-vectorize well today (unlike Poly1305's
multi-limb arithmetic or Keccak's bit-level permutation, which don't), and
there's no correctness-under-compiler-optimization risk the way `ct_eq`'s
timing property has — XOR has no "looks right but leaks" failure mode.
Worth re-checking with a disassembly if it ever shows up in a profile, but
not scoped here as a priority.

## 5. Recommended scoping order

1. **`pompom_ct_eq`, hand-written asm** (§4a) — **built.** Small, safe,
   backs more security checks than any other single function in the
   codebase; a compiler-optimization risk to the exact property ("no
   timing leak") the whole verify-path family depends on, not a speed
   concern. No leakage-testing prerequisite — a well-understood,
   not-novel primitive.
2. **SHA3/Keccak-f[1600] asm** (§2) — **built.** Closes a real
   backend-parity gap, matches the existing five-kernel pattern exactly.
   Caught one real transcription bug (the `;`-as-comment issue, §2) on
   the first test run — direct evidence the asm-vs-C-reference discipline
   this whole document leans on actually earns its keep.
3. **Masked BLAKE3 addition gadget, generated or hand-written asm** (§3) —
   not yet built; gated on a leakage-testing pass of the current C algorithm first;
   tracked as a correctness/security project, not a performance one, and
   likely following emmr-aes's generate-from-a-verified-gate-list approach
   rather than freehand asm.
4. Nothing else in `src/*.c`/`beacon/*.c` is scoped for conversion — see §4
   for why (and §4a's note on `pompom_crypt`'s XOR loop specifically).

Nothing above is built yet; this is the scope for the conversion "on the
books," to confirm before any asm is written.
