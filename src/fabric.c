#include "pompom/fabric.h"
#include "pompom/sha3.h"
#include "pompom/blake3.h"
#include "pompom/setwire.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define POMPOM_FABRIC_MAGIC "PFAB"
#define POMPOM_FABRIC_VERSION 3 /* v3: entries carry a scoring tag */
#define POMPOM_FABRIC_ROOT_ID_LEN 64

struct pompom_fabric_scope {
    char name[POMPOM_FABRIC_SCOPE_NAME_LEN];
    char root_id[POMPOM_FABRIC_ROOT_ID_LEN];
    size_t max_entries;
    size_t count;
    pompom_lineage_entry_t *entries; /* malloc'd, max_entries slots */
    pompom_fabric_t *owner; /* back-pointer, so record() can persist through it */
};

struct pompom_fabric {
    char path[1024];
    pompom_fabric_scope_t *scopes[POMPOM_FABRIC_MAX_SCOPES];
    size_t scope_count;
};

static void put_str(char *dst, size_t dstlen, const char *src) {
    memset(dst, 0, dstlen);
    if (src) {
        size_t n = strlen(src);
        if (n > dstlen - 1) n = dstlen - 1;
        memcpy(dst, src, n);
    }
}

static int cmp_id(const void *a, const void *b) {
    return memcmp(a, b, POMPOM_KEYCARD_ID_LEN);
}

static int sorted_ids(const uint8_t ids[][POMPOM_KEYCARD_ID_LEN], size_t n,
                      uint8_t out[POMPOM_KEYCARD_MAX_DIRECTIONS][POMPOM_KEYCARD_ID_LEN]) {
    if (n == 0 || n > POMPOM_KEYCARD_MAX_DIRECTIONS) return -1;
    memset(out, 0, POMPOM_KEYCARD_MAX_DIRECTIONS * POMPOM_KEYCARD_ID_LEN);
    memcpy(out, ids, n * POMPOM_KEYCARD_ID_LEN);
    qsort(out, n, POMPOM_KEYCARD_ID_LEN, cmp_id);
    for (size_t i = 1; i < n; i++) {
        if (memcmp(out[i - 1], out[i], POMPOM_KEYCARD_ID_LEN) == 0) return -1;
    }
    return 0;
}

static int ids_equal(const pompom_lineage_entry_t *e,
                     const uint8_t ids[POMPOM_KEYCARD_MAX_DIRECTIONS][POMPOM_KEYCARD_ID_LEN], size_t n) {
    if (e->id_count != n) return 0;
    return memcmp(e->ids, ids, n * POMPOM_KEYCARD_ID_LEN) == 0;
}

static void score_tag(const pompom_lineage_entry_t *e, const uint8_t scoring_key[32], uint8_t out[32]) {
    pompom_sha3_ctx ctx;
    pompom_shake256_init(&ctx);
    static const char label[] = "pompom lineage entry score";
    pompom_shake256_absorb(&ctx, (const uint8_t *)label, sizeof(label) - 1);
    pompom_shake256_absorb(&ctx, scoring_key, 32);
    pompom_shake256_absorb(&ctx, e->manifest, POMPOM_KEYCARD_MANIFEST_LEN);
    pompom_shake256_absorb(&ctx, &e->id_count, 1);
    pompom_shake256_absorb(&ctx, e->ids[0], (size_t)e->id_count * POMPOM_KEYCARD_ID_LEN);
    pompom_shake256_absorb(&ctx, (const uint8_t *)e->shape, POMPOM_LINEAGE_SHAPE_LEN);
    pompom_shake256_squeeze(&ctx, out, 32);
    pompom_wipe(&ctx, sizeof(ctx));
}

static void free_scopes(pompom_fabric_t *f) {
    for (size_t i = 0; i < f->scope_count; i++) {
        free(f->scopes[i]->entries);
        free(f->scopes[i]);
    }
}

int pompom_fabric_persist(const pompom_fabric_t *f) {
    char tmp[1100];
    snprintf(tmp, sizeof(tmp), "%s.tmp", f->path);

    FILE *file = fopen(tmp, "wb");
    if (!file) return -1;

    int ok = 1;
    ok = ok && fwrite(POMPOM_FABRIC_MAGIC, 1, 4, file) == 4;
    uint8_t version = POMPOM_FABRIC_VERSION;
    ok = ok && fwrite(&version, 1, 1, file) == 1;
    uint32_t scope_count = (uint32_t)f->scope_count;
    ok = ok && fwrite(&scope_count, sizeof(scope_count), 1, file) == 1;

    for (size_t s = 0; ok && s < f->scope_count; s++) {
        const pompom_fabric_scope_t *scope = f->scopes[s];
        ok = ok && fwrite(scope->name, 1, POMPOM_FABRIC_SCOPE_NAME_LEN, file) == POMPOM_FABRIC_SCOPE_NAME_LEN;
        ok = ok && fwrite(scope->root_id, 1, POMPOM_FABRIC_ROOT_ID_LEN, file) == POMPOM_FABRIC_ROOT_ID_LEN;
        uint32_t max_entries = (uint32_t)scope->max_entries;
        uint32_t count = (uint32_t)scope->count;
        ok = ok && fwrite(&max_entries, sizeof(max_entries), 1, file) == 1;
        ok = ok && fwrite(&count, sizeof(count), 1, file) == 1;
        for (size_t i = 0; ok && i < scope->count; i++) {
            const pompom_lineage_entry_t *e = &scope->entries[i];
            ok = ok && fwrite(e->manifest, 1, POMPOM_KEYCARD_MANIFEST_LEN, file) == POMPOM_KEYCARD_MANIFEST_LEN;
            ok = ok && fwrite(&e->id_count, 1, 1, file) == 1;
            ok = ok && fwrite(e->ids, 1, sizeof(e->ids), file) == sizeof(e->ids);
            ok = ok && fwrite(e->shape, 1, POMPOM_LINEAGE_SHAPE_LEN, file) == POMPOM_LINEAGE_SHAPE_LEN;
            int8_t shape_state = e->shape_state;
            ok = ok && fwrite(&shape_state, 1, 1, file) == 1;
            uint8_t is_reference = e->is_reference;
            ok = ok && fwrite(&is_reference, 1, 1, file) == 1;
            ok = ok && fwrite(e->tag, 1, sizeof(e->tag), file) == sizeof(e->tag);
        }
    }
    if (fclose(file) != 0) ok = 0;
    if (!ok) { remove(tmp); return -1; }

#if defined(_WIN32)
    remove(f->path);
#endif
    if (rename(tmp, f->path) != 0) { remove(tmp); return -1; }
    return 0;
}

static pompom_fabric_t *fabric_load(const char *path) {
    FILE *file = fopen(path, "rb");
    if (!file) return NULL;

    pompom_fabric_t *f = calloc(1, sizeof(*f));
    if (!f) { fclose(file); return NULL; }
    put_str(f->path, sizeof(f->path), path);

    char magic[4];
    uint8_t version;
    uint32_t scope_count;
    int ok = 1;
    ok = ok && fread(magic, 1, 4, file) == 4 && memcmp(magic, POMPOM_FABRIC_MAGIC, 4) == 0;
    ok = ok && fread(&version, 1, 1, file) == 1 && version == POMPOM_FABRIC_VERSION;
    ok = ok && fread(&scope_count, sizeof(scope_count), 1, file) == 1 && scope_count <= POMPOM_FABRIC_MAX_SCOPES;

    for (size_t s = 0; ok && s < scope_count; s++) {
        pompom_fabric_scope_t *scope = calloc(1, sizeof(*scope));
        if (!scope) { ok = 0; break; }
        uint32_t max_entries = 0, count = 0;
        ok = ok && fread(scope->name, 1, POMPOM_FABRIC_SCOPE_NAME_LEN, file) == POMPOM_FABRIC_SCOPE_NAME_LEN;
        ok = ok && fread(scope->root_id, 1, POMPOM_FABRIC_ROOT_ID_LEN, file) == POMPOM_FABRIC_ROOT_ID_LEN;
        ok = ok && fread(&max_entries, sizeof(max_entries), 1, file) == 1;
        ok = ok && fread(&count, sizeof(count), 1, file) == 1 && count <= max_entries;
        if (ok) {
            scope->max_entries = max_entries;
            scope->entries = max_entries ? calloc(max_entries, sizeof(pompom_lineage_entry_t)) : NULL;
            if (max_entries && !scope->entries) ok = 0;
        }
        for (size_t i = 0; ok && i < count; i++) {
            pompom_lineage_entry_t *e = &scope->entries[i];
            ok = ok && fread(e->manifest, 1, POMPOM_KEYCARD_MANIFEST_LEN, file) == POMPOM_KEYCARD_MANIFEST_LEN;
            ok = ok && fread(&e->id_count, 1, 1, file) == 1;
            ok = ok && fread(e->ids, 1, sizeof(e->ids), file) == sizeof(e->ids);
            ok = ok && fread(e->shape, 1, POMPOM_LINEAGE_SHAPE_LEN, file) == POMPOM_LINEAGE_SHAPE_LEN;
            int8_t shape_state = POMPOM_LINEAGE_UNANCHORED;
            ok = ok && fread(&shape_state, 1, 1, file) == 1;
            e->shape_state = shape_state;
            uint8_t is_reference = 0;
            ok = ok && fread(&is_reference, 1, 1, file) == 1;
            e->is_reference = is_reference;
            ok = ok && fread(e->tag, 1, sizeof(e->tag), file) == sizeof(e->tag);
        }
        if (!ok) { free(scope->entries); free(scope); break; }
        scope->count = count;
        scope->owner = f;
        f->scopes[s] = scope;
        f->scope_count = s + 1;
    }
    fclose(file);
    if (!ok) { free_scopes(f); free(f); return NULL; }
    return f;
}

pompom_fabric_t *pompom_fabric_create(const char *path) {
    if (!path) return NULL;
    FILE *exists = fopen(path, "rb");
    if (exists) { fclose(exists); return NULL; }

    pompom_fabric_t *f = calloc(1, sizeof(*f));
    if (!f) return NULL;
    put_str(f->path, sizeof(f->path), path);

    if (pompom_fabric_persist(f) != 0) { free(f); return NULL; }
    return f;
}

pompom_fabric_t *pompom_fabric_open(const char *path) {
    if (!path) return NULL;
    return fabric_load(path);
}

void pompom_fabric_close(pompom_fabric_t *f) {
    if (!f) return;
    free_scopes(f);
    free(f);
}

size_t pompom_fabric_scope_count(const pompom_fabric_t *f) {
    return f ? f->scope_count : 0;
}

static pompom_fabric_scope_t *find_scope(pompom_fabric_t *f, const char *name) {
    for (size_t i = 0; i < f->scope_count; i++) {
        if (strcmp(f->scopes[i]->name, name) == 0) return f->scopes[i];
    }
    return NULL;
}

pompom_fabric_scope_t *pompom_fabric_scope_create(pompom_fabric_t *f, const char *scope_name,
                                                  const char *root_id, size_t max_entries) {
    if (!f || !scope_name || !root_id || max_entries == 0) return NULL;
    if (f->scope_count >= POMPOM_FABRIC_MAX_SCOPES) return NULL;
    if (find_scope(f, scope_name)) return NULL;

    pompom_fabric_scope_t *scope = calloc(1, sizeof(*scope));
    if (!scope) return NULL;
    put_str(scope->name, sizeof(scope->name), scope_name);
    put_str(scope->root_id, sizeof(scope->root_id), root_id);
    scope->max_entries = max_entries;
    scope->entries = calloc(max_entries, sizeof(pompom_lineage_entry_t));
    if (!scope->entries) { free(scope); return NULL; }
    scope->owner = f;

    f->scopes[f->scope_count] = scope;
    f->scope_count++;
    if (pompom_fabric_persist(f) != 0) {
        f->scope_count--;
        free(scope->entries);
        free(scope);
        return NULL;
    }
    return scope;
}

pompom_fabric_scope_t *pompom_fabric_scope_open(pompom_fabric_t *f, const char *scope_name) {
    if (!f || !scope_name) return NULL;
    return find_scope(f, scope_name);
}

const char *pompom_fabric_scope_name(const pompom_fabric_scope_t *s) {
    return s ? s->name : NULL;
}

const char *pompom_fabric_scope_root_id(const pompom_fabric_scope_t *s) {
    return s ? s->root_id : NULL;
}

/* Persisted immediately through the scope's owning fabric, same as
 * pompom_lineage_record's own write-every-call behavior — a scope
 * handle keeps the back-pointer it was created/opened with purely so
 * this call can do that without the caller having to remember to
 * call pompom_fabric_persist itself. */
/* Shared build logic for pompom_fabric_record/_record_scored — see
 * lineage.c's own build_entry, which this mirrors exactly, scoped to
 * one fabric scope instead of a whole lineage file. */
static int build_entry(pompom_fabric_scope_t *scope,
                       const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                       const uint8_t ids[][POMPOM_KEYCARD_ID_LEN], size_t n_ids,
                       const char *shape, int is_root_shape,
                       pompom_lineage_entry_t *out) {
    if (!scope || !manifest || !shape) return -1;
    if (scope->count >= scope->max_entries) return -1;

    uint8_t sorted[POMPOM_KEYCARD_MAX_DIRECTIONS][POMPOM_KEYCARD_ID_LEN];
    if (sorted_ids(ids, n_ids, sorted) != 0) return -1;

    for (size_t i = 0; i < scope->count; i++) {
        if (ids_equal(&scope->entries[i], sorted, n_ids)) return -1;
    }

    const char *reference_shape = NULL;
    for (size_t i = 0; i < scope->count; i++) {
        if (scope->entries[i].is_reference) { reference_shape = scope->entries[i].shape; break; }
    }
    if (is_root_shape && reference_shape) return -1; /* only one reference entry allowed */

    memset(out, 0, sizeof(*out));
    memcpy(out->manifest, manifest, POMPOM_KEYCARD_MANIFEST_LEN);
    out->id_count = (uint8_t)n_ids;
    memcpy(out->ids, sorted, sizeof(out->ids));
    put_str(out->shape, sizeof(out->shape), shape);
    if (is_root_shape) {
        out->is_reference = 1;
        out->shape_state = POMPOM_LINEAGE_MATCHED;
    } else if (reference_shape) {
        out->shape_state = strcmp(reference_shape, shape) == 0 ? POMPOM_LINEAGE_MATCHED : POMPOM_LINEAGE_DIVERGED;
    } else {
        out->shape_state = POMPOM_LINEAGE_UNANCHORED;
    }
    return 0;
}

/* Persisted immediately through the scope's owning fabric, same as
 * pompom_lineage_record's own write-every-call behavior — a scope
 * handle keeps the back-pointer it was created/opened with purely so
 * this call can do that without the caller having to remember to
 * call pompom_fabric_persist itself. */
int pompom_fabric_record(pompom_fabric_scope_t *scope,
                         const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                         const uint8_t ids[][POMPOM_KEYCARD_ID_LEN], size_t n_ids,
                         const char *shape, int is_root_shape) {
    pompom_lineage_entry_t e;
    if (build_entry(scope, manifest, ids, n_ids, shape, is_root_shape, &e) != 0) return -1;

    scope->entries[scope->count] = e;
    scope->count++;
    if (scope->owner && pompom_fabric_persist(scope->owner) != 0) {
        scope->count--;
        return -1;
    }
    return 0;
}

int pompom_fabric_record_scored(pompom_fabric_scope_t *scope, const uint8_t scoring_key[32],
                                const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                                const uint8_t ids[][POMPOM_KEYCARD_ID_LEN], size_t n_ids,
                                const char *shape, int is_root_shape) {
    if (!scoring_key) return -1;
    pompom_lineage_entry_t e;
    if (build_entry(scope, manifest, ids, n_ids, shape, is_root_shape, &e) != 0) return -1;
    score_tag(&e, scoring_key, e.tag);

    scope->entries[scope->count] = e;
    scope->count++;
    if (scope->owner && pompom_fabric_persist(scope->owner) != 0) {
        scope->count--;
        return -1;
    }
    return 0;
}

size_t pompom_fabric_entry_count(const pompom_fabric_scope_t *scope) {
    return scope ? scope->count : 0;
}

int pompom_fabric_get(const pompom_fabric_scope_t *scope, size_t idx, pompom_lineage_entry_t *out) {
    if (!scope || !out || idx >= scope->count) return -1;
    *out = scope->entries[idx];
    return 0;
}

int pompom_fabric_find(const pompom_fabric_scope_t *scope,
                       const uint8_t ids[][POMPOM_KEYCARD_ID_LEN], size_t n_ids,
                       pompom_lineage_entry_t *out) {
    if (!scope) return -1;
    uint8_t sorted[POMPOM_KEYCARD_MAX_DIRECTIONS][POMPOM_KEYCARD_ID_LEN];
    if (sorted_ids(ids, n_ids, sorted) != 0) return -1;

    for (size_t i = 0; i < scope->count; i++) {
        if (ids_equal(&scope->entries[i], sorted, n_ids)) {
            if (out) *out = scope->entries[i];
            return 0;
        }
    }
    return -1;
}
