#ifndef POMPOM_SETWIRE_H
#define POMPOM_SETWIRE_H

#include <stdint.h>
#include <stddef.h>

/* ================================================================
 * Wire format of a chunk set, shared by pompom and the beacon library.
 *
 * A message becomes 1..64 chunks plus one manifest copy per beacon.
 * Chunk i belongs to beacon i % beacons.
 *
 * Body of each packet (all integers big-endian):
 *   common    kind:1 | beacon:1 | beacons:1 | zero:1 | generation:8 | set_id:16
 *   manifest  count:2 | total_len:4 | merkle_root:32 | sealed:112
 *   chunk     index:2 | len:2 | path_len:1 | path:32*path_len | data:len
 *
 * The 16-byte arrival tag, BLAKE3_keyed(beacon key, body), is not at a
 * fixed place: it is spliced into the body at an offset derived from the
 * beacon key and the packet length. That slows analysis; it is not what
 * keeps anything secret.
 * ================================================================ */

#define POMPOM_SET_MAX_CHUNKS  64
#define POMPOM_SET_CHUNK       1024
#define POMPOM_SET_MAX_MSG     (POMPOM_SET_MAX_CHUNKS * POMPOM_SET_CHUNK)
#define POMPOM_SET_MAX_BEACONS 8
#define POMPOM_SET_MAX_DEPTH   6
#define POMPOM_SET_ID          16
#define POMPOM_SET_TAG         16
#define POMPOM_SET_SEALED      112   /* set key, fresh, commitment, tag: assembler only */

#define POMPOM_SET_MANIFEST    1
#define POMPOM_SET_CHUNKPKT    2

#define POMPOM_SET_COMMON      28
#define POMPOM_SET_MANIFEST_BODY (POMPOM_SET_COMMON + 2 + 4 + 32 + POMPOM_SET_SEALED)
#define POMPOM_SET_CHUNK_HDR   (POMPOM_SET_COMMON + 5)
#define POMPOM_SET_MAX_PACKET  (POMPOM_SET_CHUNK_HDR + 32 * POMPOM_SET_MAX_DEPTH + \
                                POMPOM_SET_CHUNK + POMPOM_SET_TAG)

typedef struct {
    uint8_t  kind, beacon, beacons;
    uint64_t generation;
    uint8_t  set_id[POMPOM_SET_ID];
    /* manifest */
    uint16_t count;
    uint32_t total_len;
    uint8_t  root[32];
    uint8_t  sealed[POMPOM_SET_SEALED];
    /* chunk */
    uint16_t index, len;
    uint8_t  path_len;
    uint8_t  path[32 * POMPOM_SET_MAX_DEPTH];
    uint8_t  data[POMPOM_SET_CHUNK];
} pompom_setpkt_t;

/* Serialise and tag under `key`. Returns the packet length, or 0 if p is malformed. */
size_t pompom_setpkt_write(const pompom_setpkt_t *p, const uint8_t key[32],
                           uint8_t out[POMPOM_SET_MAX_PACKET]);

/* Check the tag under `key` and parse. 0, or -1 (nothing in *p is then meaningful). */
int pompom_setpkt_read(pompom_setpkt_t *p, const uint8_t key[32],
                       const uint8_t *pkt, size_t len);

/* Merkle tree over chunk ciphertexts, padded to a power of two. */
void pompom_set_leaf(const uint8_t set_id[POMPOM_SET_ID], uint16_t index,
                     const uint8_t *data, size_t len, uint8_t out[32]);
int  pompom_set_depth(unsigned count);
void pompom_set_node(const uint8_t a[32], const uint8_t b[32], uint8_t out[32]);
/* 1 if (index, data) with this path hashes to root in a set of `count` chunks. */
int  pompom_set_path_ok(const uint8_t set_id[POMPOM_SET_ID], unsigned count, unsigned index,
                        const uint8_t *data, size_t len,
                        const uint8_t *path, unsigned path_len, const uint8_t root[32]);

/* 1 if equal. Constant time: asm on arm64/x86_64 (asm/<arch>/ct_eq.*),
 * a fixed instruction sequence rather than relying on a `volatile`
 * accumulator to discourage the compiler from short-circuiting. */
int  pompom_ct_eq(const void *a, const void *b, size_t n);

/* C reference (always built; tests check the asm against this). */
int  pompom_ct_eq_ref(const void *a, const void *b, size_t n);

#endif
