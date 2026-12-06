#include "pompom/lineage.h"
#include "pompom/sha3.h"
#include "pompom/blake3.h"
#include "pompom/setwire.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define POMPOM_LINEAGE_MAGIC "PLIN"
#define POMPOM_LINEAGE_VERSION 3 /* v3: entries carry a scoring tag */
#define POMPOM_LINEAGE_ROOT_ID_LEN 64

struct pompom_lineage {
    char path[1024];
    char root_id[POMPOM_LINEAGE_ROOT_ID_LEN];
    pompom_lineage_entry_t entries[POMPOM_LINEAGE_MAX_ENTRIES];
    size_t count;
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

/* Sorts `ids` into `out` (POMPOM_KEYCARD_MAX_DIRECTIONS slots, zero-
 * padded past n). Returns 0, or -1 on bad n or a duplicate id. */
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

int pompom_lineage_entry_verify_score(const pompom_lineage_entry_t *e, const uint8_t scoring_key[32]) {
    if (!e || !scoring_key) return -1;
    uint8_t want[32];
    score_tag(e, scoring_key, want);
    int ok = pompom_ct_eq(want, e->tag, 32);
    pompom_wipe(want, sizeof(want));
    return ok ? 0 : -1;
}

static int lineage_persist(const pompom_lineage_t *l) {
    char tmp[1100];
    snprintf(tmp, sizeof(tmp), "%s.tmp", l->path);

    FILE *f = fopen(tmp, "wb");
    if (!f) return -1;

    int ok = 1;
    ok = ok && fwrite(POMPOM_LINEAGE_MAGIC, 1, 4, f) == 4;
    uint8_t version = POMPOM_LINEAGE_VERSION;
    ok = ok && fwrite(&version, 1, 1, f) == 1;
    ok = ok && fwrite(l->root_id, 1, POMPOM_LINEAGE_ROOT_ID_LEN, f) == POMPOM_LINEAGE_ROOT_ID_LEN;
    uint32_t count = (uint32_t)l->count;
    ok = ok && fwrite(&count, sizeof(count), 1, f) == 1;
    for (size_t i = 0; ok && i < l->count; i++) {
        const pompom_lineage_entry_t *e = &l->entries[i];
        ok = ok && fwrite(e->manifest, 1, POMPOM_KEYCARD_MANIFEST_LEN, f) == POMPOM_KEYCARD_MANIFEST_LEN;
        ok = ok && fwrite(&e->id_count, 1, 1, f) == 1;
        ok = ok && fwrite(e->ids, 1, sizeof(e->ids), f) == sizeof(e->ids);
        ok = ok && fwrite(e->shape, 1, POMPOM_LINEAGE_SHAPE_LEN, f) == POMPOM_LINEAGE_SHAPE_LEN;
        int8_t shape_state = e->shape_state;
        ok = ok && fwrite(&shape_state, 1, 1, f) == 1;
        uint8_t is_reference = e->is_reference;
        ok = ok && fwrite(&is_reference, 1, 1, f) == 1;
        ok = ok && fwrite(e->tag, 1, sizeof(e->tag), f) == sizeof(e->tag);
    }
    if (fclose(f) != 0) ok = 0;
    if (!ok) { remove(tmp); return -1; }

#if defined(_WIN32)
    remove(l->path);
#endif
    if (rename(tmp, l->path) != 0) { remove(tmp); return -1; }
    return 0;
}

static pompom_lineage_t *lineage_load(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;

    pompom_lineage_t *l = calloc(1, sizeof(*l));
    if (!l) { fclose(f); return NULL; }
    put_str(l->path, sizeof(l->path), path);

    char magic[4];
    uint8_t version;
    uint32_t count;
    int ok = 1;
    ok = ok && fread(magic, 1, 4, f) == 4 && memcmp(magic, POMPOM_LINEAGE_MAGIC, 4) == 0;
    ok = ok && fread(&version, 1, 1, f) == 1 && version == POMPOM_LINEAGE_VERSION;
    ok = ok && fread(l->root_id, 1, POMPOM_LINEAGE_ROOT_ID_LEN, f) == POMPOM_LINEAGE_ROOT_ID_LEN;
    ok = ok && fread(&count, sizeof(count), 1, f) == 1 && count <= POMPOM_LINEAGE_MAX_ENTRIES;
    for (size_t i = 0; ok && i < count; i++) {
        pompom_lineage_entry_t *e = &l->entries[i];
        ok = ok && fread(e->manifest, 1, POMPOM_KEYCARD_MANIFEST_LEN, f) == POMPOM_KEYCARD_MANIFEST_LEN;
        ok = ok && fread(&e->id_count, 1, 1, f) == 1;
        ok = ok && fread(e->ids, 1, sizeof(e->ids), f) == sizeof(e->ids);
        ok = ok && fread(e->shape, 1, POMPOM_LINEAGE_SHAPE_LEN, f) == POMPOM_LINEAGE_SHAPE_LEN;
        int8_t shape_state = POMPOM_LINEAGE_UNANCHORED;
        ok = ok && fread(&shape_state, 1, 1, f) == 1;
        e->shape_state = shape_state;
        uint8_t is_reference = 0;
        ok = ok && fread(&is_reference, 1, 1, f) == 1;
        e->is_reference = is_reference;
        ok = ok && fread(e->tag, 1, sizeof(e->tag), f) == sizeof(e->tag);
    }
    fclose(f);
    if (!ok) { free(l); return NULL; }
    l->count = count;
    return l;
}

pompom_lineage_t *pompom_lineage_create(const char *path, const char *root_id) {
    if (!path || !root_id) return NULL;
    FILE *exists = fopen(path, "rb");
    if (exists) { fclose(exists); return NULL; }

    pompom_lineage_t *l = calloc(1, sizeof(*l));
    if (!l) return NULL;
    put_str(l->path, sizeof(l->path), path);
    put_str(l->root_id, sizeof(l->root_id), root_id);
    l->count = 0;

    if (lineage_persist(l) != 0) { free(l); return NULL; }
    return l;
}

pompom_lineage_t *pompom_lineage_open(const char *path) {
    if (!path) return NULL;
    return lineage_load(path);
}

void pompom_lineage_close(pompom_lineage_t *l) {
    free(l);
}

const char *pompom_lineage_root_id(const pompom_lineage_t *l) {
    return l ? l->root_id : NULL;
}

/* Shared build logic for pompom_lineage_record/_record_scored: fills
 * `out` with everything except `tag`, which the caller sets (or
 * leaves zero) afterward. Returns 0 on success, -1 on any of the
 * same rejection cases pompom_lineage_record documents. */
static int build_entry(pompom_lineage_t *l,
                       const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                       const uint8_t ids[][POMPOM_KEYCARD_ID_LEN], size_t n_ids,
                       const char *shape, int is_root_shape,
                       pompom_lineage_entry_t *out) {
    if (!l || !manifest || !shape) return -1;
    if (l->count >= POMPOM_LINEAGE_MAX_ENTRIES) return -1;

    uint8_t sorted[POMPOM_KEYCARD_MAX_DIRECTIONS][POMPOM_KEYCARD_ID_LEN];
    if (sorted_ids(ids, n_ids, sorted) != 0) return -1;

    for (size_t i = 0; i < l->count; i++) {
        if (ids_equal(&l->entries[i], sorted, n_ids)) return -1; /* already recorded */
    }

    /* Find the lineage's designated reference entry, if one has been
     * recorded (is_root_shape=1 was passed for it) — tracked via
     * is_reference, never inferred from shape_state, so an
     * UNANCHORED entry recorded before any reference exists is never
     * mistaken for the reference itself later. */
    const char *reference_shape = NULL;
    for (size_t i = 0; i < l->count; i++) {
        if (l->entries[i].is_reference) { reference_shape = l->entries[i].shape; break; }
    }
    if (is_root_shape && reference_shape) return -1; /* only one reference entry allowed */

    memset(out, 0, sizeof(*out));
    memcpy(out->manifest, manifest, POMPOM_KEYCARD_MANIFEST_LEN);
    out->id_count = (uint8_t)n_ids;
    memcpy(out->ids, sorted, sizeof(out->ids));
    put_str(out->shape, sizeof(out->shape), shape);
    if (is_root_shape) {
        out->is_reference = 1;
        out->shape_state = POMPOM_LINEAGE_MATCHED; /* trivially matches itself */
    } else if (reference_shape) {
        out->shape_state = strcmp(reference_shape, shape) == 0 ? POMPOM_LINEAGE_MATCHED : POMPOM_LINEAGE_DIVERGED;
    } else {
        out->shape_state = POMPOM_LINEAGE_UNANCHORED; /* no reference recorded yet */
    }
    return 0;
}

int pompom_lineage_record(pompom_lineage_t *l,
                          const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                          const uint8_t ids[][POMPOM_KEYCARD_ID_LEN], size_t n_ids,
                          const char *shape, int is_root_shape) {
    pompom_lineage_entry_t e;
    if (build_entry(l, manifest, ids, n_ids, shape, is_root_shape, &e) != 0) return -1;

    l->entries[l->count] = e;
    l->count++;
    if (lineage_persist(l) != 0) { l->count--; return -1; }
    return 0;
}

int pompom_lineage_record_scored(pompom_lineage_t *l, const uint8_t scoring_key[32],
                                 const uint8_t manifest[POMPOM_KEYCARD_MANIFEST_LEN],
                                 const uint8_t ids[][POMPOM_KEYCARD_ID_LEN], size_t n_ids,
                                 const char *shape, int is_root_shape) {
    if (!scoring_key) return -1;
    pompom_lineage_entry_t e;
    if (build_entry(l, manifest, ids, n_ids, shape, is_root_shape, &e) != 0) return -1;
    score_tag(&e, scoring_key, e.tag);

    l->entries[l->count] = e;
    l->count++;
    if (lineage_persist(l) != 0) { l->count--; return -1; }
    return 0;
}

size_t pompom_lineage_count(const pompom_lineage_t *l) {
    return l ? l->count : 0;
}

int pompom_lineage_get(const pompom_lineage_t *l, size_t idx, pompom_lineage_entry_t *out) {
    if (!l || !out || idx >= l->count) return -1;
    *out = l->entries[idx];
    return 0;
}

int pompom_lineage_find(const pompom_lineage_t *l,
                        const uint8_t ids[][POMPOM_KEYCARD_ID_LEN], size_t n_ids,
                        pompom_lineage_entry_t *out) {
    if (!l) return -1;
    uint8_t sorted[POMPOM_KEYCARD_MAX_DIRECTIONS][POMPOM_KEYCARD_ID_LEN];
    if (sorted_ids(ids, n_ids, sorted) != 0) return -1;

    for (size_t i = 0; i < l->count; i++) {
        if (ids_equal(&l->entries[i], sorted, n_ids)) {
            if (out) *out = l->entries[i];
            return 0;
        }
    }
    return -1;
}
