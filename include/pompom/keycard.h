#ifndef POMPOM_KEYCARD_H
#define POMPOM_KEYCARD_H

#include <stdint.h>
#include <stddef.h>

/* ================================================================
 * The keycard data ratchet — core mechanism
 *
 * See docs/KEYCARD-DATA-RATCHET.md for the full design and open
 * questions. This header is the part of that document which is
 * actually built: §3's set-membership derivation and §2.1's additive
 * mutation. Cipher-ratchet mutation (§2.2) is not a separate
 * function — it *is* a call to pompom_keycard_derive with a new set
 * of directions; the "forced rekey checkpoint" framing is a property
 * of how a caller uses derive(), not of keycard.h's own API. Manifest
 * lineages (§4), externalizable access tokens (§5), and the web-
 * hosting derivative (§7) are design-only; nothing here builds them.
 *
 * A "direction" is a credential, not a label: its `value` must be
 * something only its rightful holder can produce — structurally, a
 * vault token's scored value (pompom_vault_score's `value` out-param,
 * vault.h), though this header does not require a vault specifically.
 *
 * Threat model stance, stated explicitly: a captured direction is
 * assumed compromised, even when it goes on to derive valid-looking
 * manifests — pompom_keycard_derive does not and cannot verify a
 * value's provenance (same as vault.h's score() never verifying a
 * token's provenance), so replay of one stolen direction is an
 * accepted, bounded risk, not a defect to fix here. What this header
 * *does* guarantee, and what actually matters once that assumption
 * is in force, is ISOLATION: holding one direction's (id, value) pair
 * — however it was obtained — never reveals another direction's
 * value, nor the root, nor any manifest derived from a set that
 * direction isn't a member of. A single compromised direction is
 * damage contained to the manifests that direction alone (or in
 * combination with other compromised directions) is a member of;
 * it is not a key to the rest of the system. This header has no
 * freshness or non-replay guarantee of its own — a stolen (id, value)
 * pair that derives a valid manifest today derives the same valid
 * manifest next year; a caller that needs to detect or expire a
 * stolen direction needs a mechanism on top of this one.
 * ================================================================ */

#define POMPOM_KEYCARD_ROOT_LEN      32
#define POMPOM_KEYCARD_ID_LEN        16
#define POMPOM_KEYCARD_VALUE_LEN     32
#define POMPOM_KEYCARD_MANIFEST_LEN  32
#define POMPOM_KEYCARD_MAX_DIRECTIONS 32

typedef struct {
    uint8_t id[POMPOM_KEYCARD_ID_LEN];      /* public: which direction this is */
    uint8_t value[POMPOM_KEYCARD_VALUE_LEN]; /* secret: that direction's credential */
} pompom_keycard_direction_t;

/*
 * derive(root, directions) -> manifest, per docs/KEYCARD-DATA-RATCHET.md §3.
 *
 * Order-independent over `directions` (sorted internally by id) —
 * {Alice,Bob} and {Bob,Alice} derive the same manifest. Membership-
 * dependent — {Alice,Bob} and {Alice,Bob,Carol} derive unrelated
 * manifests; there is no path from one to the other except by calling
 * this again with the full new set and every direction's own value.
 * Holding two manifests' *outputs* (e.g. {Alice} and {Bob}'s) gives no
 * shortcut to a third ({Alice,Bob}'s) — only the directions' own
 * values, supplied again in full, do.
 *
 * Returns 0 and writes manifest on success. Returns -1 and leaves
 * manifest untouched on bad input: n == 0, n > POMPOM_KEYCARD_MAX_DIRECTIONS,
 * or two directions sharing one id (a set has no duplicate members).
 */
int pompom_keycard_derive(const uint8_t root[POMPOM_KEYCARD_ROOT_LEN],
                          const pompom_keycard_direction_t *directions, size_t n,
                          uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN]);

/*
 * additive(root, input) -> next_root, per docs/KEYCARD-DATA-RATCHET.md §2.1.
 *
 * Folds `input` into `root` without changing what continuing requires
 * — the same single-sequence shape as chain.h's own commits, exposed
 * here as its own function so a caller can mark this kind of mutation
 * distinctly from an ordinary commit, per §2.1's "a reader can tell
 * these apart" requirement. Unlike derive(), this is not set-based:
 * order matters, same as any other one-way chain step.
 */
void pompom_keycard_additive(const uint8_t root[POMPOM_KEYCARD_ROOT_LEN],
                             const void *input, size_t len,
                             uint8_t next_root[POMPOM_KEYCARD_ROOT_LEN]);

/*
 * Build a direction concretely from a vault score (vault.h), making
 * the "a direction is structurally a vault token" note above literal
 * rather than just a shape comparison. `code` is the vault entry's
 * own code (pompom_vault_enrol/score's `code` out/in param); `value`
 * is pompom_vault_score's `value` out-param for that same call —
 * i.e. the direction holder must have just scored their own vault
 * entry to produce this. `id` is derived from `code` (BLAKE3,
 * truncated to 16 bytes) so two different direction-holders never
 * collide on id by coincidence; `value` is copied through unchanged,
 * since it is already the credential pompom_keycard_derive needs.
 *
 * A direction credential is vault-compatible, not vault-dependent:
 * this function takes `code`/`value` directly rather than a
 * pompom_vault_t*, so keycard.c has no dependency on vault.h's type —
 * any caller that can produce a (code, value) pair this shape can
 * feed pompom_keycard_derive without pompom's vault specifically.
 */
void pompom_keycard_direction_from_vault(const char *code, const uint8_t value[32],
                                         pompom_keycard_direction_t *out);

/*
 * Governance, per docs/KEYCARD-DATA-RATCHET.md §7.4: "governance is
 * the same primitive, one level up." Who may authorize some action
 * (e.g. writing a ratchet commit marker — ratchet_marker.h) is itself
 * a keycard derivation: a separate governance root and direction set,
 * checked against an `expected_manifest` fixed at setup time. This is
 * not a second access-control system — it is pompom_keycard_derive,
 * called again, compared instead of merely produced.
 *
 * Returns 0 only if `directions` over `governance_root` derives
 * exactly `expected_manifest` (constant-time compare). Returns -1 on
 * bad input (same cases as derive) or on a mismatch — the two
 * failure cases are not distinguished, so a caller cannot use timing
 * or the return value to learn how close an attempt was.
 */
int pompom_keycard_authorize(const uint8_t governance_root[POMPOM_KEYCARD_ROOT_LEN],
                             const pompom_keycard_direction_t *directions, size_t n,
                             const uint8_t expected_manifest[POMPOM_KEYCARD_MANIFEST_LEN]);

#endif
