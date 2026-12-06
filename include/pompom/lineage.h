#ifndef POMPOM_LINEAGE_H
#define POMPOM_LINEAGE_H

#include <stdint.h>
#include <stddef.h>
#include "pompom/keycard.h"

/* ================================================================
 * Manifest lineages — docs/KEYCARD-DATA-RATCHET.md §4 / §7.2
 *
 * One transform root derives many manifests (§3: one per direction
 * set). A lineage is the record of which manifests have been derived
 * from one root, and what each one was *declared* to be for — a
 * cage.h-shaped flat file, bookkeeping only, no secrets: an entry
 * holds a manifest's public id, its direction-id set (public, same
 * as a marker's — never a direction's value), and a caller-supplied
 * shape tag (an opaque label the caller defines, e.g. "backup-v2" or
 * "shared-with-bob"). This file never holds a root or a direction
 * value; it is safe to keep alongside other non-secret bookkeeping.
 *
 * Think of a lineage file as a PROJECT FILE, not a ledger: it's the
 * recoverable basis for whatever structure a caller has chosen to
 * bake over one root — the shape of what exists, not a trustworthy
 * record of what's *true*. It carries no integrity protection of its
 * own beyond surviving a crash mid-write (the atomic temp-file-then-
 * rename, same as cage.c); anyone with filesystem access can hand-
 * edit it, add fake entries, or delete real ones, and nothing in
 * lineage.h detects that. That is a deliberate scoping choice, not an
 * oversight: catching a tampered or forged entry is a SCORING
 * problem, the same shape as vault.h's score() catching a wrong
 * token by what it fails to validate, not a lineage-file-format
 * problem to solve here. A caller that needs tamper-evidence should
 * build a scoring layer on top of a lineage, the way vault.h already
 * exists on top of a bare secret; lineage.h intentionally stays at
 * "project file," not "trust anchor."
 *
 * Strict lineage, not recursive governance: an entry recorded here
 * is data about a manifest, never itself usable as a direction. A
 * descendant manifest cannot be fed back into pompom_keycard_derive
 * as a direction's value for a *further* derivation under this same
 * root — lineage.h has no function that would let it. Recursive
 * governance (a derived manifest becoming its own direction, letting
 * authority grow without bound) is a deliberate non-goal: it keeps
 * one root's lineage a bounded, inspectable graph instead of an
 * open-ended one. A caller that wants a derived manifest to carry
 * authority does so explicitly, by deriving a *new, separate*
 * governance root over it (keycard.h's own pompom_keycard_authorize)
 * — never implicitly through lineage bookkeeping.
 *
 * "Divergent" tracking (§4's "siblings, not coerced"): when a caller
 * records a second entry for a direction-id set whose shape tag
 * differs from the root's own declared shape (the lineage's first
 * entry, conventionally the empty set), it is marked diverged rather
 * than silently treated as a variant of the first. pompom_lineage_find
 * lets a caller check whether a direction-id set was already recorded
 * before deriving a fresh manifest for it, so divergent shapes are a
 * deliberate caller choice, not an accident of calling derive() twice.
 *
 * `shape_state` is a tri-state, not a boolean: "matches the recorded
 * reference shape" and "no reference shape has been recorded in this
 * lineage yet" are different facts and must not read as the same
 * value. MATCHED means a reference shape exists and this entry's
 * shape equals it; DIVERGED means a reference shape exists and this
 * entry's differs; UNANCHORED means no reference shape (an
 * is_root_shape=1 entry) has been recorded in this lineage at all —
 * this entry cannot yet be judged to match or diverge from anything.
 * An UNANCHORED entry recorded before any reference exists does not
 * retroactively become MATCHED or DIVERGED once one is recorded
 * later; pompom_lineage_record only classifies the entry it is
 * handed, at the time it is handed it.
 *
 * SCORING (the answer to "a lineage file is a project file, not a
 * trust anchor" — this header's own earlier comment): an entry's
 * `tag` is empty (all-zero) unless a caller opts into scoring it via
 * pompom_lineage_record_scored, in which case `tag` is a MAC over the
 * entry's own fields, keyed by a caller-supplied `scoring_key` that
 * is never stored in the file. A hand-edited or forged entry cannot
 * reproduce a valid `tag` without that key, the same way vault.h's
 * score() catches a wrong token by what it fails to validate, not by
 * anything the vault file format itself enforces. Scoring is opt-in,
 * per entry, not required: a caller that doesn't need tamper-evidence
 * keeps using the original pompom_lineage_record and the `tag` field
 * simply stays zero and unchecked, exactly as before this was added.
 * ================================================================ */

#define POMPOM_LINEAGE_SHAPE_LEN   64   /* shape tag, incl. NUL */
#define POMPOM_LINEAGE_MAX_ENTRIES 256

#define POMPOM_LINEAGE_MATCHED     1  /* same shape as this lineage's reference entry */
#define POMPOM_LINEAGE_UNANCHORED  0  /* no reference shape recorded in this lineage yet */
#define POMPOM_LINEAGE_DIVERGED   (-1) /* different shape than this lineage's reference entry */

typedef struct {
    uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN];
    uint8_t id_count;
    uint8_t ids[POMPOM_KEYCARD_MAX_DIRECTIONS][POMPOM_KEYCARD_ID_LEN]; /* sorted, public */
    char    shape[POMPOM_LINEAGE_SHAPE_LEN];
    int8_t  shape_state;  /* POMPOM_LINEAGE_MATCHED / _UNANCHORED / _DIVERGED */
    uint8_t is_reference; /* 1 iff this is the lineage's designated reference entry
                            * (the one is_root_shape=1 was passed for) — tracked
                            * separately from shape_state so an UNANCHORED entry
                            * recorded before any reference exists is never
                            * mistaken for the reference itself later. */
    uint8_t tag[32];      /* all-zero unless recorded via pompom_lineage_record_scored */
} pompom_lineage_entry_t;

typedef struct pompom_lineage pompom_lineage_t;

/* Create a new, empty lineage file under `root_id` — a caller-chosen
 * label for which transform root this lineage belongs to (lineage.h
 * never stores the root itself). Fails if the file already exists.
 * NULL on failure. */
pompom_lineage_t *pompom_lineage_create(const char *path, const char *root_id);

/* Open an existing lineage file. NULL on failure (missing, corrupt). */
pompom_lineage_t *pompom_lineage_open(const char *path);

void pompom_lineage_close(pompom_lineage_t *l);

const char *pompom_lineage_root_id(const pompom_lineage_t *l);

/* Records that `manifest` was derived under this root for the given
 * (sorted-on-entry, same as keycard.h) direction-id set, declared to
 * be `shape`. `is_root_shape` marks this entry as the lineage's own
 * reference shape (conventionally its first entry, the empty-set
 * manifest) — at most one entry may carry it (set its own
 * `shape_state` to MATCHED); later entries get MATCHED or DIVERGED
 * against it, or UNANCHORED if no reference shape has been recorded
 * yet — never coerced into matching the reference. Persisted
 * immediately. Returns 0 on success, -1 if the id set is already
 * recorded, the table is full, arguments are invalid, or the write
 * failed (lineage unchanged). */
int pompom_lineage_record(pompom_lineage_t *l,
                          const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                          const uint8_t ids[][POMPOM_KEYCARD_ID_LEN], size_t n_ids,
                          const char *shape, int is_root_shape);

size_t pompom_lineage_count(const pompom_lineage_t *l);

int pompom_lineage_get(const pompom_lineage_t *l, size_t idx, pompom_lineage_entry_t *out);

/* Finds the entry whose direction-id set exactly matches `ids`
 * (order-independent, same semantics as keycard.h's derive). Returns
 * 0 and fills `out` if found, -1 if not — lets a caller check before
 * deriving a fresh manifest for a set it may have already recorded. */
int pompom_lineage_find(const pompom_lineage_t *l,
                        const uint8_t ids[][POMPOM_KEYCARD_ID_LEN], size_t n_ids,
                        pompom_lineage_entry_t *out);

/* Exactly pompom_lineage_record, but the resulting entry's `tag` is
 * set to a MAC over its own fields, keyed by `scoring_key` — never
 * stored anywhere, not even in this call's own return. Use
 * pompom_lineage_entry_verify_score later (with the same key) to
 * detect a hand-edited or forged entry. Same return/failure shape as
 * pompom_lineage_record otherwise. */
int pompom_lineage_record_scored(pompom_lineage_t *l, const uint8_t scoring_key[32],
                                 const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                                 const uint8_t ids[][POMPOM_KEYCARD_ID_LEN], size_t n_ids,
                                 const char *shape, int is_root_shape);

/* Recomputes the MAC over `e`'s own fields with `scoring_key` and
 * constant-time-compares it to `e->tag`. Returns 0 if they match
 * (the entry is intact and was scored with this exact key), -1
 * otherwise — including an entry that was never scored at all (its
 * `tag` is all-zero, which will not match a genuine MAC except by
 * negligible chance). Operates on an entry already fetched via
 * pompom_lineage_get/_find; does not touch the lineage file itself. */
int pompom_lineage_entry_verify_score(const pompom_lineage_entry_t *e, const uint8_t scoring_key[32]);

#endif /* POMPOM_LINEAGE_H */
