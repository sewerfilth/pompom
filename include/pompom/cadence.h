#ifndef POMPOM_CADENCE_H
#define POMPOM_CADENCE_H

#include <stdint.h>
#include "pompom/keycard.h"

/* ================================================================
 * Cadence sidecar — a separate accessory signature, not a change to
 * SHA3/SHAKE256 itself
 *
 * Same cascade as pompom's other SHA3-backed sidecars
 * (access_handshake.c's handshake MAC, ratchet_marker.c's commit
 * tag): a SHAKE256 MAC keyed by a direction's own `value`. What's
 * different here is what gets bound into the MAC: not a random
 * nonce, but a measured *cadence* — the elapsed time between two
 * caller-supplied marks — checked against an expected duration within
 * a tolerance ("tremor") window before the MAC is even considered.
 *
 * This is explicitly NOT a hardware or device identifier. Nothing
 * here reads any machine-specific value. The only thing measured is
 * a monotonic time delta the caller itself produces by calling
 * pompom_cadence_mark_now at two points of its own choosing; the only
 * thing asserted is "this delta falls inside the window we're
 * willing to call valid." Knowing *which* hardware produced a mark is
 * not the property this header cares about — the measurement, and
 * the conditions under which it's accepted, are.
 *
 * Same replay-surface caveat as access_handshake.h's tolerance
 * window: anything inside the tremor window is accepted as valid, so
 * the window's width *is* the security argument. A wide window is
 * forgiving of real jitter but also forgiving of a replayed or
 * precomputed (mark, signature) pair; a narrow window is the reverse.
 * Choosing that width is the caller's own tradeoff — this header only
 * provides the check and the binding, not a recommended width.
 *
 * What this is NOT: a liveness proof of the kind access_handshake.h
 * provides (no challenge, nothing prevents replaying a captured
 * signature within a *later* window that happens to match the same
 * expected duration — that is the verifier's own replay bookkeeping,
 * same convention as access_handshake.h's nonce-reuse caveat); not a
 * substitute for access_token.h's expires_at; not a device fingerprint
 * or hardware attestation of any kind.
 * ================================================================ */

typedef struct {
    uint64_t ms; /* monotonic tick; opaque beyond subtracting two marks */
} pompom_cadence_mark_t;

/* Fills `out` with the current monotonic tick. Call once at the start
 * of the interval being measured and once at the end; the delta
 * between the two marks is the cadence pompom_cadence_sign binds. */
void pompom_cadence_mark_now(pompom_cadence_mark_t *out);

typedef struct {
    uint64_t delta_ms; /* end->ms - start->ms, as measured by the signer */
    uint8_t  tag[32];  /* SHAKE256 MAC keyed by direction->value, over delta_ms */
} pompom_cadence_signature_t;

/* The holder's side: measures the interval between `start` and `end`
 * and signs it, keyed by `direction->value`. Returns 0 and fills
 * `out` on success, -1 if `end` is earlier than `start` (a caller
 * error, not a security check) or on a null argument. */
int pompom_cadence_sign(const pompom_keycard_direction_t *direction,
                        const pompom_cadence_mark_t *start,
                        const pompom_cadence_mark_t *end,
                        pompom_cadence_signature_t *out);

/* The verifier's side: accepts `sig` only if its measured delta_ms
 * falls within [expected_ms - tremor_ms, expected_ms + tremor_ms]
 * (saturating at 0, never underflowing) AND the MAC verifies against
 * `direction->value`. Returns 0 only if both hold; -1 otherwise, with
 * one non-distinguishing failure shape (a window miss and a bad MAC
 * are not told apart by the return value), same convention as
 * pompom_keycard_authorize. */
int pompom_cadence_verify(const pompom_keycard_direction_t *direction,
                          const pompom_cadence_signature_t *sig,
                          uint64_t expected_ms, uint64_t tremor_ms);

#endif /* POMPOM_CADENCE_H */
