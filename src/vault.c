#include "pompom/vault.h"
#include "pompom/blake3.h"
#include "pompom/setwire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char ALPHABET[] = "23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz";

void pompom_vault_code(const uint8_t lower[32], const void *name, size_t len,
                       char code[POMPOM_VAULT_CODE]) {
    uint8_t key[32], h[32];
    pompom_b3_derive("pompom 2 vault upper code", lower, 32, key, 32);
    pompom_b3_keyed(key, name, len, 0, h, sizeof(h));
    int at = 0;
    for (int i = 0; i < 12; i++) {
        unsigned r = 0;
        for (int j = 0; j < 16; j++) {
            unsigned cur = r << 8 | h[j];
            h[j] = (uint8_t)(cur / 56);
            r = cur % 56;
        }
        if (i == 4 || i == 8) code[at++] = '-';
        code[at++] = ALPHABET[r];
    }
    code[at] = 0;
    pompom_wipe(key, 32); pompom_wipe(h, 32);
}

#if !defined(__SWITCH__)
#ifdef _WIN32
#include <io.h> /* access, F_OK — real mingw-w64 CRT functions, not a shim */
#else
#include <unistd.h>
#endif
#include "prand.h"
#include "store.h"

typedef struct { uint8_t secret[32], mark[32]; } slot_t;

typedef struct {
    slot_t   slot[POMPOM_VAULT_SLOTS];
    uint8_t  used[(POMPOM_VAULT_SLOTS + 7) / 8];   /* owner's own bookkeeping only */
    uint8_t  bucket[32];
    uint64_t log_count;
    pompom_vault_attempt_t log[POMPOM_VAULT_LOG];
} table_t;

struct pompom_vault {
    table_t t;
    uint8_t lower[32], caller[32];
    int     caller_kind, lock_fd;
    char    path[1024];
};

static unsigned position(const pompom_vault_t *v, const char *code) {
    uint8_t key[32], h[2];
    pompom_b3_derive("pompom 2 vault position", v->lower, 32, key, 32);
    pompom_b3_keyed(key, code, POMPOM_VAULT_CODE - 1, 0, h, sizeof(h));
    pompom_wipe(key, 32);
    return (unsigned)(h[0] << 8 | h[1]) % POMPOM_VAULT_SLOTS;
}

static void real_mark(const pompom_vault_t *v, const char *code, unsigned pos,
                      const uint8_t secret[32], const uint8_t token[32], uint8_t mark[32]) {
    uint8_t key[32], m[POMPOM_VAULT_CODE + 2 + 64] = {0};
    pompom_b3_derive("pompom 2 vault real", v->lower, 32, key, 32);
    memcpy(m, code, POMPOM_VAULT_CODE - 1);
    m[POMPOM_VAULT_CODE] = (uint8_t)(pos >> 8); m[POMPOM_VAULT_CODE + 1] = (uint8_t)pos;
    memcpy(m + POMPOM_VAULT_CODE + 2, secret, 32);
    memcpy(m + POMPOM_VAULT_CODE + 34, token, 32);
    pompom_b3_keyed(key, m, sizeof(m), 0, mark, 32);
    pompom_wipe(key, 32); pompom_wipe(m, sizeof(m));
}

static int is_used(const table_t *t, unsigned pos) { return t->used[pos / 8] >> (pos % 8) & 1; }
static void set_used(table_t *t, unsigned pos) { t->used[pos / 8] |= (uint8_t)(1u << (pos % 8)); }

static int save(const pompom_vault_t *v, const table_t *t) {
    return pp_store_write(v->path, "PPV2", v->lower, t, sizeof(*t));
}

static pompom_vault_t *vault_new(const char *path, const uint8_t lower[32]) {
    if (!path || !lower || strlen(path) >= 1000) return NULL;
    pompom_vault_t *v = calloc(1, sizeof(*v));
    if (!v) return NULL;
    snprintf(v->path, sizeof(v->path), "%s", path);
    memcpy(v->lower, lower, 32);
    if ((v->lock_fd = pp_store_lock(path)) < 0) { free(v); return NULL; }
    v->caller_kind = pp_caller_id(v->caller);
    return v;
}

void pompom_vault_close(pompom_vault_t *v) {
    if (!v) return;
    close(v->lock_fd);
    pompom_wipe(v, sizeof(*v));
    free(v);
}

pompom_vault_t *pompom_vault_create(const char *path, const uint8_t lower[32]) {
    pompom_vault_t *v = vault_new(path, lower);
    if (v && (access(path, F_OK) == 0 ||
              pp_fill_random((uint8_t *)v->t.slot, sizeof(v->t.slot)) != 0 ||
              pp_fill_random(v->t.bucket, 32) != 0 || save(v, &v->t) != 0)) {
        pompom_vault_close(v);
        v = NULL;
    }
    return v;
}

pompom_vault_t *pompom_vault_open(const char *path, const uint8_t lower[32]) {
    pompom_vault_t *v = vault_new(path, lower);
    if (v && pp_store_read(v->path, "PPV2", v->lower, &v->t, sizeof(v->t)) != 0) {
        pompom_vault_close(v);
        v = NULL;
    }
    return v;
}

int pompom_vault_enrol(pompom_vault_t *v, const void *name, size_t len,
                       char code[POMPOM_VAULT_CODE], uint8_t token[32]) {
    if (!v || !name || !len || !code || !token) return POMPOM_VAULT_REJECTED;
    char c[POMPOM_VAULT_CODE];
    pompom_vault_code(v->lower, name, len, c);
    unsigned pos = position(v, c);
    table_t *t = malloc(sizeof(*t));
    int rc = POMPOM_VAULT_IO;
    if (!t) return rc;
    memcpy(t, &v->t, sizeof(*t));
    if (is_used(t, pos)) { rc = POMPOM_VAULT_REJECTED; goto done; }
    if (pp_fill_random(t->slot[pos].secret, 32) != 0 || pp_fill_random(token, 32) != 0)
        goto done;
    real_mark(v, c, pos, t->slot[pos].secret, token, t->slot[pos].mark);
    set_used(t, pos);
    if (save(v, t) != 0) goto done;
    memcpy(&v->t, t, sizeof(*t));
    memcpy(code, c, POMPOM_VAULT_CODE);
    rc = POMPOM_VAULT_OK;
done:
    pompom_wipe(t, sizeof(*t));
    free(t);
    return rc;
}

/* 1 if (code, token) verifies the current real slot at pos; mutates *out to
 * the entry's value and leaves the slot re-keyed under *next (same shape as
 * a passing pompom_vault_score, so a parent used by derive moves exactly as
 * it would under score). pos is set regardless. */
static int verify_and_mutate(const pompom_vault_t *v, table_t *t, const char *code,
                             const uint8_t token[32], unsigned *pos,
                             uint8_t value[32], uint8_t next[32]) {
    uint8_t want[32];
    *pos = position(v, code);
    if (!is_used(t, *pos)) return 0;
    slot_t *s = &t->slot[*pos];
    real_mark(v, code, *pos, s->secret, token, want);
    int passed = pompom_ct_eq(want, s->mark, 32);
    pompom_wipe(want, 32);
    if (!passed) return 0;
    uint8_t next_secret[32];
    pompom_b3_derive("pompom 2 vault value", s->secret, 32, value, 32);
    pompom_b3_derive("pompom 2 vault mutate", s->secret, 32, next_secret, 32);
    pompom_b3_derive("pompom 2 vault next token", next_secret, 32, next, 32);
    real_mark(v, code, *pos, next_secret, next, s->mark);
    memcpy(s->secret, next_secret, 32);
    pompom_wipe(next_secret, 32);
    return 1;
}

static void log_attempt(table_t *t, const pompom_vault_t *v, const char *code, int passed) {
    pompom_vault_attempt_t *a = &t->log[t->log_count % POMPOM_VAULT_LOG];
    memset(a, 0, sizeof(*a));
    a->seq = t->log_count++;
    a->time = (uint64_t)time(NULL);
    memcpy(a->code, code, POMPOM_VAULT_CODE);
    memcpy(a->caller, v->caller, 32);
    a->caller_kind = (uint8_t)v->caller_kind;
    a->passed = (uint8_t)passed;
}

int pompom_vault_score(pompom_vault_t *v, const char *code, const uint8_t token[32],
                       uint8_t value[32], uint8_t next[32]) {
    if (!v || !code || strlen(code) != POMPOM_VAULT_CODE - 1 || !token || !value || !next)
        return POMPOM_VAULT_REJECTED;
    table_t *t = malloc(sizeof(*t));
    int rc = POMPOM_VAULT_IO;
    if (!t) return rc;
    memcpy(t, &v->t, sizeof(*t));
    unsigned pos;
    int passed = verify_and_mutate(v, t, code, token, &pos, value, next);
    if (!passed) {
        uint8_t m[POMPOM_VAULT_CODE - 1 + 32];
        memcpy(m, code, POMPOM_VAULT_CODE - 1);
        memcpy(m + POMPOM_VAULT_CODE - 1, token, 32);
        pompom_b3_derive("pompom 2 vault stir", t->bucket, 32, t->bucket, 32);
        pompom_b3_keyed(t->bucket, m, sizeof(m), 0, t->bucket, 32);
        pompom_b3_derive("pompom 2 vault value", t->bucket, 32, value, 32);
        pompom_b3_derive("pompom 2 vault next token", t->bucket, 32, next, 32);
    }
    log_attempt(t, v, code, passed);
    if (save(v, t) != 0) { rc = POMPOM_VAULT_IO; goto done; }
    memcpy(&v->t, t, sizeof(*t));
    rc = POMPOM_VAULT_OK;
done:
    pompom_wipe(t, sizeof(*t));
    free(t);
    return rc;
}

/* Seeds a fresh real entry for child_name in *t (child's own table) from an
 * already-spent parent value; shared by pompom_vault_derive and
 * pompom_vault_derive_into. */
static int seed_child(pompom_vault_t *child, table_t *t, const uint8_t parent_value[32],
                      const void *child_name, size_t child_len,
                      char child_code[POMPOM_VAULT_CODE], uint8_t child_token[32]) {
    char cc[POMPOM_VAULT_CODE];
    pompom_vault_code(child->lower, child_name, child_len, cc);
    unsigned cpos = position(child, cc);
    if (is_used(t, cpos)) return POMPOM_VAULT_REJECTED;
    uint8_t fresh[32], secret[32];
    int rc = POMPOM_VAULT_IO;
    if (pp_fill_random(fresh, 32) != 0 || pp_fill_random(child_token, 32) != 0) goto done;
    /* the child's secret descends from the parent's just-spent value: a
     * snapshot, not a live link — later parent activity does not move it */
    pompom_b3_derive("pompom 2 vault derive", parent_value, 32, secret, 32);
    for (int i = 0; i < 32; i++) secret[i] ^= fresh[i];
    real_mark(child, cc, cpos, secret, child_token, t->slot[cpos].mark);
    memcpy(t->slot[cpos].secret, secret, 32);
    set_used(t, cpos);
    memcpy(child_code, cc, POMPOM_VAULT_CODE);
    rc = POMPOM_VAULT_OK;
done:
    pompom_wipe(fresh, 32); pompom_wipe(secret, 32);
    return rc;
}

int pompom_vault_derive(pompom_vault_t *v, const char *parent_code, const uint8_t parent_token[32],
                        const void *child_name, size_t child_len,
                        char child_code[POMPOM_VAULT_CODE], uint8_t child_token[32]) {
    if (!v || !parent_code || strlen(parent_code) != POMPOM_VAULT_CODE - 1 || !parent_token ||
        !child_name || !child_len || !child_code || !child_token)
        return POMPOM_VAULT_REJECTED;
    table_t *t = malloc(sizeof(*t));
    int rc = POMPOM_VAULT_IO;
    if (!t) return rc;
    memcpy(t, &v->t, sizeof(*t));

    unsigned ppos;
    uint8_t parent_value[32], parent_next[32];
    if (!verify_and_mutate(v, t, parent_code, parent_token, &ppos, parent_value, parent_next)) {
        rc = POMPOM_VAULT_REJECTED;
        goto done;
    }
    log_attempt(t, v, parent_code, 1);

    rc = seed_child(v, t, parent_value, child_name, child_len, child_code, child_token);
    if (rc != POMPOM_VAULT_OK) goto done;

    if (save(v, t) != 0) { rc = POMPOM_VAULT_IO; goto done; }
    memcpy(&v->t, t, sizeof(*t));
done:
    pompom_wipe(parent_value, 32); pompom_wipe(parent_next, 32);
    pompom_wipe(t, sizeof(*t));
    free(t);
    return rc;
}

int pompom_vault_derive_into(pompom_vault_t *parent, const char *parent_code,
                             const uint8_t parent_token[32],
                             pompom_vault_t *child, const void *child_name, size_t child_len,
                             char child_code[POMPOM_VAULT_CODE], uint8_t child_token[32]) {
    if (parent == child)
        return pompom_vault_derive(parent, parent_code, parent_token,
                                   child_name, child_len, child_code, child_token);
    if (!parent || !child || !parent_code || strlen(parent_code) != POMPOM_VAULT_CODE - 1 ||
        !parent_token || !child_name || !child_len || !child_code || !child_token)
        return POMPOM_VAULT_REJECTED;

    table_t *pt = malloc(sizeof(*pt));
    table_t *ct = malloc(sizeof(*ct));
    int rc = POMPOM_VAULT_IO;
    if (!pt || !ct) goto done;
    memcpy(pt, &parent->t, sizeof(*pt));
    memcpy(ct, &child->t, sizeof(*ct));

    unsigned ppos;
    uint8_t parent_value[32], parent_next[32];
    if (!verify_and_mutate(parent, pt, parent_code, parent_token, &ppos, parent_value, parent_next)) {
        rc = POMPOM_VAULT_REJECTED;
        pompom_wipe(parent_value, 32); pompom_wipe(parent_next, 32);
        goto done;
    }
    log_attempt(pt, parent, parent_code, 1);

    rc = seed_child(child, ct, parent_value, child_name, child_len, child_code, child_token);
    pompom_wipe(parent_value, 32); pompom_wipe(parent_next, 32);
    if (rc != POMPOM_VAULT_OK) goto done;

    /* commit the child first: if saving the parent then fails, the child
     * entry exists with its parent not yet marked spent, which can only be
     * retried as if derive_into were called again — never a torn parent
     * mutation with no child to show for it */
    if (save(child, ct) != 0) { rc = POMPOM_VAULT_IO; goto done; }
    if (save(parent, pt) != 0) { rc = POMPOM_VAULT_IO; goto done; }
    memcpy(&child->t, ct, sizeof(*ct));
    memcpy(&parent->t, pt, sizeof(*pt));
done:
    if (pt) { pompom_wipe(pt, sizeof(*pt)); free(pt); }
    if (ct) { pompom_wipe(ct, sizeof(*ct)); free(ct); }
    return rc;
}

uint64_t pompom_vault_attempts(const pompom_vault_t *v, pompom_vault_attempt_t *out, size_t max) {
    if (!v) return 0;
    uint64_t n = v->t.log_count, kept = n < POMPOM_VAULT_LOG ? n : POMPOM_VAULT_LOG;
    kept = kept < max ? kept : max;
    for (uint64_t i = 0; i < kept; i++) {
        uint64_t seq = n - kept + i;
        if (out) out[i] = v->t.log[seq % POMPOM_VAULT_LOG];
    }
    return n;
}

#else  /* no durable storage backend yet on this platform */
pompom_vault_t *pompom_vault_create(const char *path, const uint8_t lower[32]) {
    (void)path; (void)lower; return NULL;
}
pompom_vault_t *pompom_vault_open(const char *path, const uint8_t lower[32]) {
    (void)path; (void)lower; return NULL;
}
void pompom_vault_close(pompom_vault_t *v) { (void)v; }
int pompom_vault_enrol(pompom_vault_t *v, const void *name, size_t len,
                       char code[POMPOM_VAULT_CODE], uint8_t token[32]) {
    (void)v; (void)name; (void)len; (void)code; (void)token; return POMPOM_VAULT_IO;
}
int pompom_vault_score(pompom_vault_t *v, const char *code, const uint8_t token[32],
                       uint8_t value[32], uint8_t next[32]) {
    (void)v; (void)code; (void)token; (void)value; (void)next; return POMPOM_VAULT_IO;
}
uint64_t pompom_vault_attempts(const pompom_vault_t *v, pompom_vault_attempt_t *out, size_t max) {
    (void)v; (void)out; (void)max; return 0;
}
int pompom_vault_derive(pompom_vault_t *v, const char *parent_code, const uint8_t parent_token[32],
                        const void *child_name, size_t child_len,
                        char child_code[POMPOM_VAULT_CODE], uint8_t child_token[32]) {
    (void)v; (void)parent_code; (void)parent_token; (void)child_name; (void)child_len;
    (void)child_code; (void)child_token;
    return POMPOM_VAULT_IO;
}
int pompom_vault_derive_into(pompom_vault_t *parent, const char *parent_code,
                             const uint8_t parent_token[32],
                             pompom_vault_t *child, const void *child_name, size_t child_len,
                             char child_code[POMPOM_VAULT_CODE], uint8_t child_token[32]) {
    (void)parent; (void)parent_code; (void)parent_token; (void)child; (void)child_name;
    (void)child_len; (void)child_code; (void)child_token;
    return POMPOM_VAULT_IO;
}
#endif
