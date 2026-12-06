#ifndef POMPOM_FABRIC_H
#define POMPOM_FABRIC_H

#include <stdint.h>
#include <stddef.h>
#include "pompom/keycard.h"

/* ================================================================
 * Lineage fabric — a scoped generalization of lineage.h
 *
 * lineage.h is one file per root: a flat, fixed-size registry of
 * manifests derived from a single transform root. That's fine when a
 * caller only ever has one root to track, but doesn't scope well once
 * there are many — one-file-per-root sprawl, and one global compile-
 * time entry cap shared however many roots exist.
 *
 * A fabric is a registry of registries: one file, many named SCOPES,
 * each scope its own lineage keyed by its own root id, with its own
 * entry capacity set at creation rather than one global constant. A
 * caller picks a scope name that means something to it — a tenant, an
 * application, a governance domain — and everything lineage.h does
 * per-root, a fabric does per-scope.
 *
 * Same strict-lineage rule as lineage.h, unchanged: a recorded entry
 * is bookkeeping, never a direction. Recursive governance is still a
 * deliberate non-goal — nothing here, or in lineage.h, lets a
 * recorded manifest feed back into pompom_keycard_derive as a
 * direction's value. That restriction is a property of this API's
 * surface (no such function exists), not a runtime check, same as
 * lineage.h's own comment states.
 *
 * lineage.h/.c stay as they are — a single-scope convenience shape —
 * for a caller that genuinely only ever has one root. A fabric is for
 * when there's more than one.
 *
 * Same "project file, not a trust anchor" framing as lineage.h: a
 * fabric carries no integrity protection beyond surviving a crash
 * mid-write; a hand-edited or forged scope/entry is undetectable from
 * inside this file format, by design — that's a scoring-layer
 * problem, same as lineage.h's own comment states, not something
 * fabric.h tries to solve on its own.
 * ================================================================ */

#define POMPOM_FABRIC_SCOPE_NAME_LEN POMPOM_LINEAGE_SHAPE_LEN /* reuse lineage.h's len convention */
#include "pompom/lineage.h" /* pompom_lineage_entry_t, POMPOM_LINEAGE_SHAPE_LEN */

#define POMPOM_FABRIC_MAX_SCOPES 64

typedef struct pompom_fabric pompom_fabric_t;
typedef struct pompom_fabric_scope pompom_fabric_scope_t;

/* Create a new, empty fabric file. Fails if the file already exists.
 * NULL on failure. */
pompom_fabric_t *pompom_fabric_create(const char *path);

/* Open an existing fabric file. NULL on failure (missing, corrupt). */
pompom_fabric_t *pompom_fabric_open(const char *path);

void pompom_fabric_close(pompom_fabric_t *f);

size_t pompom_fabric_scope_count(const pompom_fabric_t *f);

/* Create a new scope under `scope_name`, tracking lineage for
 * `root_id` (a caller-chosen label, same convention as
 * pompom_lineage_create's own root_id — a fabric never stores the
 * root itself), with room for up to `max_entries` recorded manifests
 * (unlike lineage.h's one global POMPOM_LINEAGE_MAX_ENTRIES, each
 * scope sets its own cap, capped overall by
 * POMPOM_LINEAGE_MAX_ENTRIES per scope). Persisted immediately.
 * Returns the new scope handle (owned by `f`, valid until
 * pompom_fabric_close), or NULL if the name is taken, the fabric is
 * full, arguments are invalid, or the write failed. */
pompom_fabric_scope_t *pompom_fabric_scope_create(pompom_fabric_t *f, const char *scope_name,
                                                  const char *root_id, size_t max_entries);

/* Finds an existing scope by name. Returns the handle (owned by `f`)
 * or NULL if no scope by that name exists. */
pompom_fabric_scope_t *pompom_fabric_scope_open(pompom_fabric_t *f, const char *scope_name);

const char *pompom_fabric_scope_name(const pompom_fabric_scope_t *s);
const char *pompom_fabric_scope_root_id(const pompom_fabric_scope_t *s);

/* Everything below is exactly pompom_lineage_record/_find/_get/_count's
 * own semantics (order-independent, membership-dependent, no
 * duplicate id-set, no recursive promotion), scoped to `scope`
 * instead of operating on a whole lineage file. The scope's own
 * `max_entries` (set at pompom_fabric_scope_create) is its capacity,
 * not the fabric's. */
int pompom_fabric_record(pompom_fabric_scope_t *scope,
                         const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                         const uint8_t ids[][POMPOM_KEYCARD_ID_LEN], size_t n_ids,
                         const char *shape, int is_root_shape);

size_t pompom_fabric_entry_count(const pompom_fabric_scope_t *scope);

int pompom_fabric_get(const pompom_fabric_scope_t *scope, size_t idx, pompom_lineage_entry_t *out);

int pompom_fabric_find(const pompom_fabric_scope_t *scope,
                       const uint8_t ids[][POMPOM_KEYCARD_ID_LEN], size_t n_ids,
                       pompom_lineage_entry_t *out);

/* Exactly pompom_fabric_record, but scored — see
 * pompom_lineage_record_scored (lineage.h), which this mirrors. Use
 * pompom_lineage_entry_verify_score (lineage.h, already visible here)
 * on a fetched entry to check it later; fabric.h adds no verify
 * function of its own since entries are the same
 * pompom_lineage_entry_t type either way. */
int pompom_fabric_record_scored(pompom_fabric_scope_t *scope, const uint8_t scoring_key[32],
                                const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                                const uint8_t ids[][POMPOM_KEYCARD_ID_LEN], size_t n_ids,
                                const char *shape, int is_root_shape);

/* Persist the fabric (all scopes) to disk now. pompom_fabric_record
 * already persists on every call, same as lineage.h; this exists for
 * symmetry and for a caller that wants to force a flush after several
 * scope_create calls in a row without having recorded anything yet. */
int pompom_fabric_persist(const pompom_fabric_t *f);

#endif /* POMPOM_FABRIC_H */
