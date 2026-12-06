#ifndef POMPOM_ACCESS_TOKEN_H
#define POMPOM_ACCESS_TOKEN_H

#include <stdint.h>
#include <stddef.h>
#include "pompom/keycard.h"

/* ================================================================
 * Access tokens — docs/KEYCARD-DATA-RATCHET.md §5 / §7.3
 *
 * Externalizable, discardable, JWT-shaped-in-spirit access: a fixed
 * struct binding one direction id to one (root, manifest) pair, with
 * an issued-at/expires-at window and an integrity tag. The tag is
 * MAC'd *keyed by the direction's own value* — the same credential
 * pompom_keycard_derive itself needs — so minting a token requires
 * already holding that direction's value; nobody else can forge one,
 * and nobody needs to re-derive the manifest to verify one later
 * (pompom_access_token_verify takes the manifest as a known-good
 * input, exactly like pompom_keycard_authorize's `expected_manifest`,
 * not by recomputing derive() over a direction set it doesn't have).
 *
 * Expiry is NOT self-enforcing: pompom_access_token_verify checks the
 * tag and the (root, manifest, id) binding, but a caller must itself
 * compare `expires_at` against its own clock — this header has no
 * notion of "now". That is deliberate: a verifier embedding this in
 * a larger system (NTP skew, revocation lists, clock-free offline
 * checks) owns its own time source; pompom shouldn't invent one.
 *
 * Re-export (§5: "re-export the chain with an updated JWT") is
 * pompom_access_token_reissue: it produces a new token with a new
 * window over the SAME (root, manifest, id, value), by minting fresh
 * rather than mutating the manifest or the keycard derivation in any
 * way — reissue is a wrapper operation, never a re-derive.
 *
 * Known gap, scoped but not built: "a caller must itself compare
 * expires_at against its own clock" above means a token can sit
 * unverified-as-expired indefinitely if the verifying side forgets
 * that step, or if its clock is wrong. The planned fix is a
 * handshake — the holder and the verifier confirming liveness/
 * freshness to each other at use time, not a passive timestamp
 * comparison — and it is a genuinely separate subsystem, not a
 * change to pompom_access_token_verify's signature. Not designed
 * yet; tracked as its own future piece of work.
 * ================================================================ */

typedef struct {
    uint8_t  direction_id[POMPOM_KEYCARD_ID_LEN];
    uint8_t  root[POMPOM_KEYCARD_ROOT_LEN];
    uint8_t  manifest[POMPOM_KEYCARD_MANIFEST_LEN];
    uint64_t issued_at;
    uint64_t expires_at;
    uint8_t  tag[32]; /* MAC keyed by the direction's own value */
} pompom_access_token_t;

/* Mints a token for `direction` over (root, manifest), valid from
 * `issued_at` to `expires_at` (caller-supplied epoch-shaped values;
 * this header never reads a clock). Fails (-1) if expires_at <=
 * issued_at. Requires `direction->value` — the direction's own
 * credential — exactly like pompom_keycard_derive does. */
int pompom_access_token_issue(const uint8_t root[POMPOM_KEYCARD_ROOT_LEN],
                              const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                              const pompom_keycard_direction_t *direction,
                              uint64_t issued_at, uint64_t expires_at,
                              pompom_access_token_t *out);

/* Verifies a token's tag against `direction`'s value and the claimed
 * (root, manifest) binding. Does NOT check expiry — see header
 * comment above; a caller compares expires_at against its own clock
 * itself. Returns 0 if the tag is genuine and the binding matches,
 * -1 otherwise (tampered, wrong direction, wrong root/manifest). */
int pompom_access_token_verify(const pompom_access_token_t *t,
                               const uint8_t root[POMPOM_KEYCARD_ROOT_LEN],
                               const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                               const pompom_keycard_direction_t *direction);

/* Re-export (§5): mints a fresh token over the same (root, manifest,
 * direction) with a new (issued_at, expires_at) window — a wrapper,
 * never a re-derive of the manifest itself. Equivalent to calling
 * pompom_access_token_issue again with the same binding; exposed
 * under its own name because "reissue an existing grant" and "mint a
 * brand-new one" are different caller intents even though the
 * underlying call is identical. */
int pompom_access_token_reissue(const pompom_access_token_t *prior,
                                const pompom_keycard_direction_t *direction,
                                uint64_t new_issued_at, uint64_t new_expires_at,
                                pompom_access_token_t *out);

#endif /* POMPOM_ACCESS_TOKEN_H */
