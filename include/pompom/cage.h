#ifndef POMPOM_CAGE_H
#define POMPOM_CAGE_H

#include <stdint.h>
#include <stddef.h>
#include "vault.h"

/* ================================================================
 * Cage — a named group of vault entries
 *
 * A cage is bookkeeping, not a credential: a local manifest mapping a
 * group name (e.g. "service-X-credentials") to a list of (member
 * name, code) pairs for entries that already exist in some vault. It
 * holds no secret material at all — a vault code authorizes nothing
 * by itself (vault.h), so listing codes here is no more sensitive
 * than listing filenames. A cage never stores a token: the caller's
 * own flow is still what holds and spends tokens, exactly as without
 * a cage. This is pure organization — "which entries belong together"
 * — not a new cryptographic primitive, and not a replacement for
 * `pompom_vault_derive_into`'s cross-vault seeding (section 9 of
 * POMPOM-V2.md): a cage groups entries that already exist; it doesn't
 * create or seed anything.
 *
 * One cage is one file: a magic header, the cage's own name, and a
 * flat list of members, rewritten atomically (temp file + rename) on
 * every add or remove — the same write hygiene `store.c` uses for the
 * vault and chain state files, without the encryption, since there is
 * nothing secret here to encrypt.
 * ================================================================ */

#define POMPOM_CAGE_NAME_LEN   64   /* cage name or member name, incl. NUL */
#define POMPOM_CAGE_MAX_MEMBERS 256

typedef struct {
    char name[POMPOM_CAGE_NAME_LEN];
    char code[POMPOM_VAULT_CODE];
} pompom_cage_member_t;

typedef struct pompom_cage pompom_cage_t;

/* Create a new, empty cage file under `cage_name`. Fails if the file
 * already exists. NULL on failure. */
pompom_cage_t *pompom_cage_create(const char *path, const char *cage_name);

/* Open an existing cage file. NULL on failure (missing, corrupt). */
pompom_cage_t *pompom_cage_open(const char *path);

void pompom_cage_close(pompom_cage_t *c);

const char *pompom_cage_name(const pompom_cage_t *c);

/* Add a member (name, code) to the cage and persist immediately.
 * Returns 0 on success, -1 if the name is already a member, the
 * table is full, the arguments are invalid, or the write failed (the
 * in-memory cage and the file stay as they were before the call). */
int pompom_cage_add(pompom_cage_t *c, const char *member_name,
                    const char code[POMPOM_VAULT_CODE]);

/* Remove a member by name and persist immediately. Returns 0 on
 * success, -1 if the name isn't a member or the write failed. */
int pompom_cage_remove(pompom_cage_t *c, const char *member_name);

size_t pompom_cage_count(const pompom_cage_t *c);

/* Fills `out` with the member at `idx` (0-based, insertion order).
 * Returns 0 on success, -1 if idx is out of range. */
int pompom_cage_get(const pompom_cage_t *c, size_t idx, pompom_cage_member_t *out);

/* Finds a member by name. Returns 0 and fills `out` if found, -1 if
 * not. */
int pompom_cage_find(const pompom_cage_t *c, const char *member_name,
                     pompom_cage_member_t *out);

#endif /* POMPOM_CAGE_H */
