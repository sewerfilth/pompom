#ifndef POMPOM_BLAKE3_MASKED_H
#define POMPOM_BLAKE3_MASKED_H

#include <stddef.h>
#include <stdint.h>
#include "pompom/blake3.h"

/* ================================================================
 * BLAKE3, first-order boolean-masked — a hardening accessory, not a
 * change to pompom_b3_compress itself
 *
 * emmr-aes's whole masking design (its own DESIGN.md §1) rests on one
 * fact: three of AES's four per-round steps are linear, so a mask
 * (secret split into random shares) rides through them for free, and
 * the entire difficulty collapses onto the one nonlinear step
 * (SubBytes). BLAKE3's ARX round has the same split: XOR and rotation
 * are linear — masks ride through for free — while **addition mod
 * 2^32 is the one nonlinear operation**, because carry propagation is
 * exactly what lets shares recombine, the same role AES's S-box
 * plays.
 *
 * This header masks that one operation. A secret 32-bit word is
 * represented as two shares (x0, x1) with x = x0 XOR x1; XOR and
 * rotation apply to each share independently (free, same as the
 * unmasked arithmetic); addition is computed with a bit-serial
 * ripple-carry adder whose two AND gates per bit (the "ai & bi" and
 * "ci & (ai^bi)" terms of a full adder) are each a 2-share ISW gadget
 * — the identical mathematical gadget emmr-aes's sbox.S already uses
 * to mask AES's AND-gate nonlinearity, applied here to addition's
 * carry chain instead of a Boolean circuit's S-box. Fresh randomness
 * is drawn per addition call (the "concrete" in emmr-aes's
 * vocabulary) so recombination never happens twice with the same
 * randomness.
 *
 * What's masked and what isn't: only the chaining value (the
 * key-derived secret state) is carried as genuine two-share data
 * end to end. The message block, counter, block length and flag word
 * are public in every call site this project has (`src/cipher.c`'s
 * keystream use: the key is secret, the nonce and counter are not) —
 * they are represented internally as "trivially masked" (second share
 * zero) purely so every lane flows through the same masked
 * add/xor/rotate machinery uniformly; because every masked addition
 * draws fresh ISW randomness regardless of its operands' prior mask
 * quality, a public lane is properly re-randomized the moment it
 * mixes with the secret chaining value, which ARX diffusion
 * guarantees happens within the first round.
 *
 * What this is NOT: a masked tree hasher. BLAKE3's chunking/parent-
 * node tree logic in `src/blake3.c` is unmasked and untouched — this
 * header masks a single compression call. The one function below
 * that stands in for a real call site, `pompom_b3_masked_keyed_block`,
 * covers exactly the shape `src/cipher.c`'s own comment documents
 * (`pompom_b3_keyed(key, nonce, 16, 64*block, ...)`): a 16-byte-or-
 * shorter input is always a single chunk with no parent nodes, so one
 * masked compression per 64-byte output block is the whole of it.
 * Masking BLAKE3's keyed hash for arbitrary-length input (which does
 * build a tree) is out of scope here.
 *
 * This is a reference implementation, not a performance target: a
 * fresh CSPRNG draw per masked addition (not per 32-bit word written
 * once) is the honest, simple choice for a first-order correctness
 * proof, mirroring emmr-aes's own note that its masked-decrypt S-box
 * is "currently a byte-oriented C reference... not correctness" —
 * asm and amortized-entropy work (the same coat-check idea
 * emmr-aes's own `emmr_coatcheck.h` already does for AES) are future
 * work, not done here.
 *
 * As with every other masking claim in this codebase: this has not
 * been independently leakage-tested (no TVLA pass has been run
 * against it the way emmr-aes's own `leaktest`/`hotest` validate its
 * AES masking). It implements the correct *algorithm* for first-order
 * boolean masking of a mod-2^32 adder; whether pompom's own C code
 * actually achieves first-order security in practice is an open
 * question for a future review, same caveat the mapping documents
 * already state for the unmasked primitives.
 * ================================================================ */

/* The core masked primitive: cv is carried as two shares in and out
 * (cv = cv0 XOR cv1, element-wise over the 8 words); block, counter,
 * block_len and flags are the ordinary, public BLAKE3 compression
 * inputs, same meaning as pompom_b3_compress_ref's own arguments.
 * out0/out1 are the two shares of the 16-word compression output
 * (out = out0 XOR out1); the caller recombines only when it actually
 * needs the plain value (e.g. to hand bytes to a consumer outside the
 * masked domain), ideally as close to that boundary as possible. */
void pompom_b3_compress_masked(const uint32_t cv0[8], const uint32_t cv1[8],
                               const uint8_t block[64], uint64_t counter,
                               uint32_t block_len, uint32_t flags,
                               uint32_t out0[16], uint32_t out1[16]);

/* The one real call-site shape this header covers: a single-chunk
 * keyed hash (nonce of at most 16 bytes — enforced, since anything
 * longer would build a tree this header doesn't mask), producing
 * `outlen` bytes of keystream starting at output-byte offset
 * `seek` — same semantics as pompom_b3_keyed's own seek parameter,
 * restricted to this single-chunk case. `key0`/`key1` are the two
 * shares of the 32-byte secret key (key = key0 XOR key1); the
 * recombined plaintext key is never formed inside this function.
 * Returns 0 on success, -1 if nonce_len > 16 (would require tree
 * logic this header does not mask) or on a null/zero-length output
 * request. */
int pompom_b3_masked_keyed_block(const uint8_t key0[POMPOM_B3_KEY], const uint8_t key1[POMPOM_B3_KEY],
                                 const uint8_t *nonce, size_t nonce_len,
                                 uint64_t seek, uint8_t *out, size_t outlen);

#endif /* POMPOM_BLAKE3_MASKED_H */
