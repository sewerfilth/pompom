#ifndef POMPOM_ACCESS_HANDSHAKE_H
#define POMPOM_ACCESS_HANDSHAKE_H

#include <stdint.h>
#include "pompom/access_token.h"

/* ================================================================
 * Access-token handshake — liveness, not just a timestamp
 *
 * access_token.h's own gap, stated in its header: expiry is a passive
 * field a verifier must remember to compare against its own clock.
 * If it forgets, or its clock is wrong, a token minted long ago still
 * verifies today exactly as it did the day it was issued — nothing
 * about pompom_access_token_verify on its own can tell "presented
 * right now, genuinely" from "presented right now, replayed from a
 * recording."
 *
 * This header adds the missing half: a challenge-response proving
 * the presenter currently holds the direction's own secret `value`
 * — not merely a copy of the token bytes — at the moment of this
 * specific verification, not at mint time. The verifier mints a
 * fresh, random nonce; the holder's response is a MAC over that
 * nonce, keyed by `direction->value`, bound to the specific token
 * being presented. A captured (token, response) pair from an earlier
 * session cannot answer a *different* nonce — that's what makes this
 * liveness rather than just another static field to copy alongside
 * the token.
 *
 * What this is NOT: a full key-exchange or session protocol. It is
 * one challenge, one response, proving "whoever is presenting this
 * token right now can still produce proof of the direction's value
 * right now" — nothing about transport security, mutual channel
 * authentication, or forward secrecy is in scope here. It also does
 * not replace expiry (access_token.h's `expires_at`): a verifier
 * should still check that field — the handshake defends against "the
 * check was skipped or the clock was wrong," expiry defends against
 * "this access should have ended by now" even when checked
 * correctly. Use both.
 *
 * Nonce replay is the verifier's own responsibility, same shape as
 * expiry: pompom_access_challenge_make produces a fresh nonce every
 * call, but nothing here tracks which nonces have already been
 * answered — a verifier that accepts the same (challenge, response)
 * pair twice has reused a nonce it should have discarded after one
 * use. That bookkeeping belongs to whatever session state the
 * verifier already keeps, not to this header.
 * ================================================================ */

typedef struct {
    uint8_t nonce[32];
} pompom_access_challenge_t;

/* Fills `out` with a fresh random nonce (platform CSPRNG — BCryptGenRandom
 * on Windows, arc4random_buf on macOS/BSD, getrandom elsewhere). A fresh
 * call for every verification attempt; never reuse one. */
void pompom_access_challenge_make(pompom_access_challenge_t *out);

/* The holder's side: proves possession of `direction->value` for this
 * specific `token` and this specific `challenge`. Returns 0 and writes
 * `response` on success, -1 if `direction` doesn't match `token`'s
 * own `direction_id` (same binding pompom_access_token_verify checks
 * — a response for the wrong direction is refused rather than
 * silently computed). */
int pompom_access_handshake_respond(const pompom_access_token_t *token,
                                    const pompom_keycard_direction_t *direction,
                                    const pompom_access_challenge_t *challenge,
                                    uint8_t response[32]);

/* The verifier's side: checks that `token` itself is genuine and
 * bound to (root, manifest, direction) — the same check
 * pompom_access_token_verify performs — and that `response` is the
 * correct proof for this `challenge` over that token, keyed by
 * `direction->value`. Returns 0 only if both hold; -1 otherwise,
 * with one non-distinguishing failure shape (a bad token and a bad
 * response are not told apart by the return value), same convention
 * as pompom_keycard_authorize. Does NOT check `token->expires_at` —
 * that remains the caller's own responsibility, same as
 * pompom_access_token_verify. */
int pompom_access_handshake_verify(const pompom_access_token_t *token,
                                   const uint8_t root[POMPOM_KEYCARD_ROOT_LEN],
                                   const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                                   const pompom_keycard_direction_t *direction,
                                   const pompom_access_challenge_t *challenge,
                                   const uint8_t response[32]);

#endif /* POMPOM_ACCESS_HANDSHAKE_H */
