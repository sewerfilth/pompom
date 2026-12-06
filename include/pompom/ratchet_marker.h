#ifndef POMPOM_RATCHET_MARKER_H
#define POMPOM_RATCHET_MARKER_H

#include <stdint.h>
#include <stddef.h>

/* ================================================================
 * Cipher-ratchet commit markers — docs/KEYCARD-DATA-RATCHET.md §7.1,
 * governance-gated per §7.4.
 *
 * A marker records that a cipher-ratchet mutation happened: which
 * manifest it produced, which direction *ids* it now requires (never
 * a direction's secret value — a marker is public-code-shaped, the
 * same split vault.h keeps between a code and a token), and where in
 * the chain it happened. Its integrity tag is keyed by the *prior*
 * root, so anyone who already held that root (because they derived
 * it, or because it's a manifest they themselves hold) can verify a
 * marker claiming to supersede it — without needing any direction's
 * value to do so.
 *
 * Standalone and chain-agnostic, same precedent as keycard.c itself:
 * this header does not include chain.h or know what a chain is. A
 * consumer embeds pompom_ratchet_marker_t in whatever log format it
 * already has.
 * ================================================================ */

#define POMPOM_RATCHET_MAX_IDS 32
#define POMPOM_RATCHET_ID_LEN  16

typedef struct {
    uint8_t  manifest[32];                              /* the ratchet's new keyspace */
    uint8_t  prior_root[32];                             /* what it superseded */
    uint64_t generation;
    uint64_t timestamp;
    uint8_t  id_count;
    uint8_t  ids[POMPOM_RATCHET_MAX_IDS][POMPOM_RATCHET_ID_LEN]; /* sorted, public */
    uint8_t  tag[32];                                    /* keyed by prior_root */
} pompom_ratchet_marker_t;

/*
 * Build a marker directly — no governance check. Exists for callers
 * that have already authorized the ratchet some other way; most
 * callers want pompom_ratchet_propose below instead.
 *
 * `ids` are sorted into the marker (order of the input array does not
 * matter, same as pompom_keycard_derive's own directions). Fails
 * (-1) if n == 0, n > POMPOM_RATCHET_MAX_IDS, or two ids are equal.
 */
int pompom_ratchet_marker_make(const uint8_t prior_root[32], const uint8_t manifest[32],
                               const uint8_t ids[][POMPOM_RATCHET_ID_LEN], size_t n,
                               uint64_t generation, uint64_t timestamp,
                               pompom_ratchet_marker_t *out);

/* Recomputes the tag from prior_root and every other field, constant-
 * time compares it. 0 if the marker is intact and genuinely keyed by
 * prior_root; -1 otherwise (tampered, wrong prior_root, or malformed). */
int pompom_ratchet_marker_verify(const pompom_ratchet_marker_t *m, const uint8_t prior_root[32]);

#include "pompom/keycard.h"

/*
 * The governance-gated path (§7.4): only produces a marker if
 * `gov_directions` over `governance_root` derives exactly
 * `expected_gov_manifest` (pompom_keycard_authorize). This is the one
 * function that ties "who may ratchet" to "what the ratchet records"
 * — governance and content directions are deliberately two separate
 * sets, passed separately, never conflated into one.
 *
 * Returns 0 and writes `out` only if governance checks out AND the
 * marker itself builds (id_count/duplicate checks from `_make`
 * above). Returns -1 otherwise, with the same non-distinguishing
 * failure shape as pompom_keycard_authorize: a caller cannot tell
 * "governance failed" from "the marker was malformed" from the
 * return value alone, by design.
 */
int pompom_ratchet_propose(const uint8_t governance_root[POMPOM_KEYCARD_ROOT_LEN],
                           const pompom_keycard_direction_t *gov_directions, size_t n_gov,
                           const uint8_t expected_gov_manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                           const uint8_t prior_root[32], const uint8_t manifest[32],
                           const uint8_t ids[][POMPOM_RATCHET_ID_LEN], size_t n_ids,
                           uint64_t generation, uint64_t timestamp,
                           pompom_ratchet_marker_t *out);

#endif
