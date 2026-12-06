#include "pompom/cage.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define POMPOM_CAGE_MAGIC "PCAG"
#define POMPOM_CAGE_VERSION 1

struct pompom_cage {
    char path[1024];
    char name[POMPOM_CAGE_NAME_LEN];
    pompom_cage_member_t members[POMPOM_CAGE_MAX_MEMBERS];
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

/* Rewrites the whole file: temp file, then rename over the original.
 * Not encrypted — a cage holds no secret (cage.h) — but still written
 * via a temp-then-rename so a crash mid-write can't leave a half
 * written file in the real path. On POSIX this is atomic; on Windows
 * the destination is removed first if present, which loses that
 * atomicity in exchange for working at all — acceptable here since a
 * cage is bookkeeping, not the vault or chain's own durable state. */
static int cage_persist(const pompom_cage_t *c) {
    char tmp[1100];
    snprintf(tmp, sizeof(tmp), "%s.tmp", c->path);

    FILE *f = fopen(tmp, "wb");
    if (!f) return -1;

    int ok = 1;
    ok = ok && fwrite(POMPOM_CAGE_MAGIC, 1, 4, f) == 4;
    uint8_t version = POMPOM_CAGE_VERSION;
    ok = ok && fwrite(&version, 1, 1, f) == 1;
    ok = ok && fwrite(c->name, 1, POMPOM_CAGE_NAME_LEN, f) == POMPOM_CAGE_NAME_LEN;
    uint32_t count = (uint32_t)c->count;
    ok = ok && fwrite(&count, sizeof(count), 1, f) == 1;
    for (size_t i = 0; ok && i < c->count; i++) {
        ok = ok && fwrite(c->members[i].name, 1, POMPOM_CAGE_NAME_LEN, f) == POMPOM_CAGE_NAME_LEN;
        ok = ok && fwrite(c->members[i].code, 1, POMPOM_VAULT_CODE, f) == POMPOM_VAULT_CODE;
    }
    if (fclose(f) != 0) ok = 0;
    if (!ok) { remove(tmp); return -1; }

#if defined(_WIN32)
    remove(c->path);
#endif
    if (rename(tmp, c->path) != 0) { remove(tmp); return -1; }
    return 0;
}

static pompom_cage_t *cage_load(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;

    pompom_cage_t *c = calloc(1, sizeof(*c));
    if (!c) { fclose(f); return NULL; }
    put_str(c->path, sizeof(c->path), path);

    char magic[4];
    uint8_t version;
    uint32_t count;
    int ok = 1;
    ok = ok && fread(magic, 1, 4, f) == 4 && memcmp(magic, POMPOM_CAGE_MAGIC, 4) == 0;
    ok = ok && fread(&version, 1, 1, f) == 1 && version == POMPOM_CAGE_VERSION;
    ok = ok && fread(c->name, 1, POMPOM_CAGE_NAME_LEN, f) == POMPOM_CAGE_NAME_LEN;
    ok = ok && fread(&count, sizeof(count), 1, f) == 1 && count <= POMPOM_CAGE_MAX_MEMBERS;
    for (size_t i = 0; ok && i < count; i++) {
        ok = ok && fread(c->members[i].name, 1, POMPOM_CAGE_NAME_LEN, f) == POMPOM_CAGE_NAME_LEN;
        ok = ok && fread(c->members[i].code, 1, POMPOM_VAULT_CODE, f) == POMPOM_VAULT_CODE;
    }
    fclose(f);
    if (!ok) { free(c); return NULL; }
    c->count = count;
    return c;
}

pompom_cage_t *pompom_cage_create(const char *path, const char *cage_name) {
    if (!path || !cage_name) return NULL;
    FILE *exists = fopen(path, "rb");
    if (exists) { fclose(exists); return NULL; }

    pompom_cage_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    put_str(c->path, sizeof(c->path), path);
    put_str(c->name, sizeof(c->name), cage_name);
    c->count = 0;

    if (cage_persist(c) != 0) { free(c); return NULL; }
    return c;
}

pompom_cage_t *pompom_cage_open(const char *path) {
    if (!path) return NULL;
    return cage_load(path);
}

void pompom_cage_close(pompom_cage_t *c) {
    free(c);
}

const char *pompom_cage_name(const pompom_cage_t *c) {
    return c ? c->name : NULL;
}

int pompom_cage_add(pompom_cage_t *c, const char *member_name, const char code[POMPOM_VAULT_CODE]) {
    if (!c || !member_name || !code) return -1;
    if (c->count >= POMPOM_CAGE_MAX_MEMBERS) return -1;
    for (size_t i = 0; i < c->count; i++) {
        if (strcmp(c->members[i].name, member_name) == 0) return -1;
    }

    pompom_cage_member_t m;
    put_str(m.name, sizeof(m.name), member_name);
    memset(m.code, 0, sizeof(m.code));
    memcpy(m.code, code, POMPOM_VAULT_CODE - 1);

    c->members[c->count] = m;
    c->count++;
    if (cage_persist(c) != 0) { c->count--; return -1; }
    return 0;
}

int pompom_cage_remove(pompom_cage_t *c, const char *member_name) {
    if (!c || !member_name) return -1;
    size_t idx = (size_t)-1;
    for (size_t i = 0; i < c->count; i++) {
        if (strcmp(c->members[i].name, member_name) == 0) { idx = i; break; }
    }
    if (idx == (size_t)-1) return -1;

    pompom_cage_member_t saved = c->members[idx];
    for (size_t i = idx; i + 1 < c->count; i++) c->members[i] = c->members[i + 1];
    c->count--;

    if (cage_persist(c) != 0) {
        for (size_t i = c->count; i > idx; i--) c->members[i] = c->members[i - 1];
        c->members[idx] = saved;
        c->count++;
        return -1;
    }
    return 0;
}

size_t pompom_cage_count(const pompom_cage_t *c) {
    return c ? c->count : 0;
}

int pompom_cage_get(const pompom_cage_t *c, size_t idx, pompom_cage_member_t *out) {
    if (!c || !out || idx >= c->count) return -1;
    *out = c->members[idx];
    return 0;
}

int pompom_cage_find(const pompom_cage_t *c, const char *member_name, pompom_cage_member_t *out) {
    if (!c || !member_name) return -1;
    for (size_t i = 0; i < c->count; i++) {
        if (strcmp(c->members[i].name, member_name) == 0) {
            if (out) *out = c->members[i];
            return 0;
        }
    }
    return -1;
}
