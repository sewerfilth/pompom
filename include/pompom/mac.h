#ifndef POMPOM_MAC_H
#define POMPOM_MAC_H

#include <stdint.h>
#include <stddef.h>

/* ================================================================
 * Poly1305 one-time authenticator (RFC 8439 §2.5)
 *
 * A one-time MAC: a 32-byte key (r ‖ s) must never authenticate two
 * different messages. The protocol takes a fresh key per packet from
 * the packet's own keystream (see pompom/proto.h).
 *
 * Arithmetic is base 2^64 (h = h0 + h1·2^64 + h2·2^128). The per-packet
 * pieces — key load/clamp, block multiply/reduce, final reduce + add s,
 * and the constant-time tag compare — are asm on arm64 and x86_64
 * (asm/<arch>/mac_core.*), with C references that are always built
 * (*_ref) and used as the fallback everywhere else.
 * ================================================================ */

#define POMPOM_POLY1305_KEY 32
#define POMPOM_TAG_SIZE     16

typedef struct {
    uint64_t r[2];   /* clamped multiplier          @0,  @8        */
    uint64_t s[2];   /* final pad                   @16, @24       */
    uint64_t h[3];   /* accumulator                 @32, @40, @48  */
} pompom_poly1305_t;

void pompom_poly1305_init(pompom_poly1305_t *p, const uint8_t key[POMPOM_POLY1305_KEY]);

/* Absorb nblocks full 16-byte blocks. padbit = 1 for message blocks, 0 for a
 * final block already padded with 0x01 0x00... */
void pompom_poly1305_blocks(pompom_poly1305_t *p, const uint8_t *in,
                            size_t nblocks, uint64_t padbit);

/* Final reduction mod 2^130-5, add s, write the 16-byte tag. */
void pompom_poly1305_emit(pompom_poly1305_t *p, uint8_t tag[POMPOM_TAG_SIZE]);

/* 1 if the two 16-byte tags are equal, else 0. Constant time. */
int  pompom_tag_eq(const uint8_t a[POMPOM_TAG_SIZE], const uint8_t b[POMPOM_TAG_SIZE]);

/* Absorb a message tail of any length (full blocks + RFC-padded remainder).
 * Call at most once per MAC, last. */
void pompom_poly1305_final(pompom_poly1305_t *p, const uint8_t *msg, size_t len,
                           uint8_t tag[POMPOM_TAG_SIZE]);

/* One-shot Poly1305(key, msg). */
void pompom_poly1305(uint8_t tag[POMPOM_TAG_SIZE], const uint8_t *msg, size_t len,
                     const uint8_t key[POMPOM_POLY1305_KEY]);

/* C references (always built; tests check the asm against these). */
void pompom_poly1305_init_ref(pompom_poly1305_t *p, const uint8_t key[POMPOM_POLY1305_KEY]);
void pompom_poly1305_blocks_ref(pompom_poly1305_t *p, const uint8_t *in,
                                size_t nblocks, uint64_t padbit);
void pompom_poly1305_emit_ref(pompom_poly1305_t *p, uint8_t tag[POMPOM_TAG_SIZE]);
int  pompom_tag_eq_ref(const uint8_t a[POMPOM_TAG_SIZE], const uint8_t b[POMPOM_TAG_SIZE]);

#endif
