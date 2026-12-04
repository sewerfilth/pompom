#ifndef POMPOM_VAULT_H
#define POMPOM_VAULT_H

#include <stdint.h>
#include <stddef.h>

/* ================================================================
 * Vault — a run-only dictionary of secrets
 *
 * Lower key: 32 random bytes, never shown. Upper code: XXXX-XXXX-XXXX,
 * a one-way function of the lower key and a name. A code identifies an
 * entry; it authorizes nothing.
 *
 * The dictionary is a fixed table, full of random bytes from the start.
 * A real entry sits at a position derived from the lower key and its code,
 * and is recognised only by a mark computed in the "real" namespace. Every
 * other slot is fiction, and looks the same.
 *
 * Two things can be done with an entry: score it and read the log.
 *
 *   score(code, token) -> value, next token
 *
 * With the current token, value is the entry's secured value and next is
 * the only token that will work from now on; the entry's secret has
 * mutated, so later values differ. With anything else (wrong, used, or an
 * unknown code) value and next are filled from a trash bucket that the
 * attempt itself stirs. The call reports the same result either way: a
 * copy finds out only when what it built is gibberish. Every score, right
 * or wrong, rewrites the whole file with new bytes and logs the caller.
 *
 * A failed attempt never damages a real entry. Restoring an old copy of
 * the file brings old tokens back; that needs an external counter.
 * ================================================================ */

#define POMPOM_VAULT_CODE   15      /* "XXXX-XXXX-XXXX" and its NUL */
#define POMPOM_VAULT_SLOTS  512
#define POMPOM_VAULT_LOG    64      /* newest attempts kept */

#define POMPOM_VAULT_OK        0
#define POMPOM_VAULT_REJECTED (-1)  /* bad argument, name taken or table full */
#define POMPOM_VAULT_IO       (-4)  /* storage or random source; vault unchanged */

typedef struct pompom_vault pompom_vault_t;

typedef struct {
    uint64_t seq, time;
    char     code[POMPOM_VAULT_CODE];
    uint8_t  caller[32];
    uint8_t  caller_kind;      /* 1 OS code signature, 2 executable file hash, 0 unknown */
    uint8_t  passed;
} pompom_vault_attempt_t;

/* The upper code of `name` under `lower`. */
void pompom_vault_code(const uint8_t lower[32], const void *name, size_t len,
                       char code[POMPOM_VAULT_CODE]);

/* Create (fails if the file exists) or open. NULL on failure. */
pompom_vault_t *pompom_vault_create(const char *path, const uint8_t lower[32]);
pompom_vault_t *pompom_vault_open(const char *path, const uint8_t lower[32]);
void pompom_vault_close(pompom_vault_t *v);

/* Make a real entry and hand out its first token. */
int pompom_vault_enrol(pompom_vault_t *v, const void *name, size_t len,
                       char code[POMPOM_VAULT_CODE], uint8_t token[32]);

/* Make a new entry whose secret descends from the parent's: this call reads
 * and mutates the parent exactly as a passing pompom_vault_score would (same
 * log entry), then folds the parent's now-spent value into fresh randomness
 * to seed the child. The child does not move again when the parent is later
 * scored or derived from again; it is a snapshot of that moment, not a live
 * link. REJECTED if the parent code or token is wrong, or the child name's
 * slot is already real. */
int pompom_vault_derive(pompom_vault_t *v, const char *parent_code, const uint8_t parent_token[32],
                        const void *child_name, size_t child_len,
                        char child_code[POMPOM_VAULT_CODE], uint8_t child_token[32]);

/* As pompom_vault_derive, but the parent is scored in `parent` and the child
 * is seeded into a different, already-open vault `child` — two separate
 * files, possibly under two different lower keys. Lets one vault's entry
 * (an Identity, say) seed another's (a Receipt, a Session) without the
 * parent's value ever leaving this call to pass through caller memory.
 * Same rules as pompom_vault_derive: REJECTED if the parent code or token is
 * wrong, or the child name's slot in `child` is already real. parent and
 * child may be the same vault, with the same effect as pompom_vault_derive. */
int pompom_vault_derive_into(pompom_vault_t *parent, const char *parent_code,
                             const uint8_t parent_token[32],
                             pompom_vault_t *child, const void *child_name, size_t child_len,
                             char child_code[POMPOM_VAULT_CODE], uint8_t child_token[32]);

/* OK for pass and fail alike. */
int pompom_vault_score(pompom_vault_t *v, const char *code, const uint8_t token[32],
                       uint8_t value[32], uint8_t next[32]);

/* Attempts ever made; fills up to `max` of the newest, oldest first. This is
 * the owner's view and the only place pass and fail can be told apart. */
uint64_t pompom_vault_attempts(const pompom_vault_t *v, pompom_vault_attempt_t *out, size_t max);

#endif
