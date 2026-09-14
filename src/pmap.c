#include "pmap.h"

#include <stdlib.h>

uint64_t pp_hash_bytes(const uint8_t *p, size_t n) {
    uint64_t h = 0xcbf29ce484222325ULL;             /* FNV-1a, then finalized */
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 0x100000001b3ULL; }
    return pp_hash64(h);
}

void pp_map_free(pp_map_t *m) {
    free(m->slots);
    m->slots = NULL;
    m->cap = m->count = 0;
}

static int grow(pp_map_t *m) {
    size_t ncap = m->cap ? m->cap * 2 : 16;
    pp_map_slot_t *ns = calloc(ncap, sizeof(*ns));
    if (!ns) return -1;
    for (size_t i = 0; i < m->cap; i++) {
        if (!m->slots[i].val) continue;
        size_t j = (size_t)m->slots[i].hash & (ncap - 1);
        while (ns[j].val) j = (j + 1) & (ncap - 1);
        ns[j] = m->slots[i];
    }
    free(m->slots);
    m->slots = ns;
    m->cap = ncap;
    return 0;
}

int pp_map_put(pp_map_t *m, uint64_t hash, void *val) {
    if ((m->count + 1) * 4 > m->cap * 3 && grow(m) < 0)   /* load <= 0.75 */
        return -1;
    size_t j = (size_t)hash & (m->cap - 1);
    while (m->slots[j].val) j = (j + 1) & (m->cap - 1);
    m->slots[j].hash = hash;
    m->slots[j].val = val;
    m->count++;
    return 0;
}

void *pp_map_get(const pp_map_t *m, uint64_t hash, pp_map_eq_fn eq, const void *key) {
    if (!m->cap) return NULL;
    for (size_t j = (size_t)hash & (m->cap - 1); m->slots[j].val; j = (j + 1) & (m->cap - 1)) {
        if (m->slots[j].hash == hash && (!eq || eq(m->slots[j].val, key)))
            return m->slots[j].val;
    }
    return NULL;
}

int pp_map_del(pp_map_t *m, uint64_t hash, const void *val) {
    if (!m->cap) return -1;
    size_t mask = m->cap - 1;
    size_t j = (size_t)hash & mask;
    while (m->slots[j].val && m->slots[j].val != val) j = (j + 1) & mask;
    if (!m->slots[j].val) return -1;

    /* backward-shift: pull later entries of the probe run into the hole */
    size_t hole = j;
    for (size_t k = (hole + 1) & mask; m->slots[k].val; k = (k + 1) & mask) {
        size_t home = (size_t)m->slots[k].hash & mask;
        /* move k into hole if home is not cyclically within (hole, k] */
        if (((k - home) & mask) >= ((k - hole) & mask)) {
            m->slots[hole] = m->slots[k];
            hole = k;
        }
    }
    m->slots[hole].val = NULL;
    m->slots[hole].hash = 0;
    m->count--;
    return 0;
}
