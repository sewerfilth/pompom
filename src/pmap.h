#ifndef POMPOM_PMAP_H
#define POMPOM_PMAP_H

/*
 * Internal: growable open-addressing hash index (linear probing,
 * backward-shift delete). Stores (hash, value) pairs; callers resolve
 * hash collisions with their own equality check via pp_map_find's cursor.
 * Not part of the public API.
 */

#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint64_t hash;
    void    *val;      /* NULL = empty slot */
} pp_map_slot_t;

typedef struct {
    pp_map_slot_t *slots;
    size_t         cap;    /* power of two, 0 when unallocated */
    size_t         count;
} pp_map_t;

typedef int (*pp_map_eq_fn)(const void *val, const void *key);

void  pp_map_free(pp_map_t *m);
/* Insert (duplicates allowed). Returns 0 or -1 on OOM. */
int   pp_map_put(pp_map_t *m, uint64_t hash, void *val);
/* First value with this hash for which eq(val, key) holds (eq NULL = any). */
void *pp_map_get(const pp_map_t *m, uint64_t hash, pp_map_eq_fn eq, const void *key);
/* Remove the exact (hash, val) entry. Returns 0 if found. */
int   pp_map_del(pp_map_t *m, uint64_t hash, const void *val);

/* Iterate: for (size_t i = 0; i < m->cap; i++) if (m->slots[i].val) ... */

static inline uint64_t pp_hash64(uint64_t x) {
    x ^= x >> 33; x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33; x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
}

uint64_t pp_hash_bytes(const uint8_t *p, size_t n);

#endif
