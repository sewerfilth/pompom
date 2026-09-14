#ifndef POMPOM_SIDE_H
#define POMPOM_SIDE_H

#include <stdint.h>
#include <stddef.h>
#include "pompom/cipher.h"

/* ================================================================
 * Side channel primitives — loss-tolerant keystreams
 *
 * The main channel is lockstep: one rolling cipher state per
 * direction, so every packet must arrive, in order. The side channel
 * instead gives every packet its own state, seeded from a key derived
 * from the session key plus the packet's sequence number. Loss,
 * reordering and duplication cost nothing; a sliding replay window
 * rejects duplicates and stale packets.
 *
 * The hot-path pieces (per-packet state init, replay window) are asm
 * on arm64 and x86_64 (asm/<arch>/side_core.*), with a C reference that is
 * always built (the *_ref functions) and used as the fallback on every
 * other target. The cipher core is not touched.
 * ================================================================ */

/* 64-packet sliding replay window. bit i of `bits` = (top - i) seen. */
typedef struct {
    uint32_t top;    /* highest sequence number committed (0 = none) */
    uint32_t _pad;
    uint64_t bits;
} pompom_replay_t;

#define POMPOM_REPLAY_WINDOW 64

/*
 * Seed a per-packet cipher state. Bit-exact with
 *   pompom_init(st, key, base ^ BE32(seq))
 * (including its 4 warm-up blocks).
 */
void pompom_side_init(pompom_state_t *st,
                      const uint8_t key[POMPOM_CIPHER_LANES],
                      const uint8_t base[4], uint32_t seq);

/* 1 if seq is fresh (not seen, not older than the window), else 0. seq 0 is never fresh. */
int  pompom_replay_check(const pompom_replay_t *w, uint32_t seq);

/* Mark seq as seen, sliding the window forward if seq is newest. */
void pompom_replay_commit(pompom_replay_t *w, uint32_t seq);

/*
 * Derive a side-channel key + nonce base from the session key.
 * One pompom block from pompom_side_init(key, nonce, label):
 * ks[0..7] → side_key, ks[8..11] → side_base.
 * `label` must be non-zero and not 0xFFFFFFFF (keeps the derivation
 * state off the main channel's c2s/s2c nonces).
 */
void pompom_side_derive(const uint8_t key[POMPOM_CIPHER_LANES],
                        const uint8_t nonce[4], uint32_t label,
                        uint8_t side_key[POMPOM_CIPHER_LANES],
                        uint8_t side_base[4]);

/*
 * Selective-ack scoreboard (sender side). The receiver echoes its replay
 * window (top + bits) back; merging it resolves each sent side seq as acked
 * or lost. Bit i in acked/lost = seq (top - i).
 */
typedef struct {
    uint32_t top;
    uint32_t _pad;
    uint64_t acked;
    uint64_t lost;
} pompom_sack_t;

/* A seq not acked by the time it is this far behind the receiver's top is lost. */
#define POMPOM_SACK_REORDER 3

/*
 * Merge a receiver report into the scoreboard. Returns -1 for a stale report
 * (rtop < top; nothing changes), else 0 and sets:
 *   *newly_acked — bits (relative to rtop) acked for the first time
 *   *newly_lost  — bits declared lost this merge (unacked, age >= REORDER)
 * A seq first declared lost and later acked shows up in newly_acked (spurious loss).
 */
int pompom_sack_merge(pompom_sack_t *s, uint32_t rtop, uint64_t rbits,
                      uint64_t *newly_acked, uint64_t *newly_lost);

/* C references (always built; tests check the asm against these). */
int  pompom_sack_merge_ref(pompom_sack_t *s, uint32_t rtop, uint64_t rbits,
                           uint64_t *newly_acked, uint64_t *newly_lost);
void pompom_side_init_ref(pompom_state_t *st,
                          const uint8_t key[POMPOM_CIPHER_LANES],
                          const uint8_t base[4], uint32_t seq);
int  pompom_replay_check_ref(const pompom_replay_t *w, uint32_t seq);
void pompom_replay_commit_ref(pompom_replay_t *w, uint32_t seq);

#endif
