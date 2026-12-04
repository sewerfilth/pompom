#ifndef POMPOM_CHAIN_H
#define POMPOM_CHAIN_H

#include <stdint.h>
#include <stddef.h>
#include "pompom/beacon.h"

/* ================================================================
 * Chain — whole messages as chunk sets, with a collapsing root key
 *
 * A chain is one direction between one sender and one receiver, each with
 * its own state file. Both start from the 32-byte pre-shared key and a
 * 16-byte chain id (public; use a different one per direction and never
 * restart a deleted chain under an old one).
 *
 *   sender                      receiver
 *   seal(message) ── packets ──► beacons ── reports ──► push, compile
 *   ack(...)      ◄── 88 bytes ─────────────────────── last_ack
 *
 * All or nothing: the key that opens a set is released only by a hash of
 * every ciphertext chunk. Every applied chunk starts a new generation of
 * the set's chain state and re-scrambles all queued chunks.
 *
 * Collapse: a set that compiles replaces the root with a function of the
 * old root, every chunk, and fresh randomness from both ends. The random
 * material is also written into a fixed ring of "scar" slots. Anything
 * that does not compile is logged and leaves the root where it was.
 *
 * The commit is atomic: root, generation, delivered message and log head
 * are one encrypted file, replaced by rename. A committed message stays
 * pending until consumed(), so a crash redelivers it under the same id.
 *
 * What this does not stop: restoring an older copy of the state file, log
 * and all. That needs a counter outside the machine's snapshots.
 *
 * Not thread-safe. One process may hold a state file open at a time.
 * ================================================================ */

typedef struct pompom_chain pompom_chain_t;

#define POMPOM_CHAIN_SENDER    1
#define POMPOM_CHAIN_RECEIVER  2
#define POMPOM_CHAIN_ID        16
#define POMPOM_CHAIN_ACK       88
#define POMPOM_CHAIN_SCARS     8

#define POMPOM_CHAIN_OK         0
#define POMPOM_CHAIN_HELD       1
#define POMPOM_CHAIN_COMPLETE   2
#define POMPOM_CHAIN_REJECTED (-1)   /* not genuine, stale or malformed */
#define POMPOM_CHAIN_BUSY     (-2)   /* unacked set / unconsumed message */
#define POMPOM_CHAIN_FAILED   (-3)   /* set did not converge; burned */
#define POMPOM_CHAIN_IO       (-4)   /* storage or random source; chain unchanged */

/* Create a new state file (fails if it exists), or open one. NULL on failure,
 * including a wrong key, a damaged file or a file held by another process. */
pompom_chain_t *pompom_chain_create(const char *path, int role, const uint8_t psk[32],
                                    const uint8_t id[POMPOM_CHAIN_ID], unsigned beacons);
pompom_chain_t *pompom_chain_open(const char *path, const uint8_t psk[32]);
void pompom_chain_close(pompom_chain_t *c);

uint64_t pompom_chain_generation(const pompom_chain_t *c);

/* ---- sender ---- */

typedef void (*pompom_chain_emit_fn)(void *ctx, unsigned beacon,
                                     const uint8_t *pkt, size_t len);

/* Seal one message (<= POMPOM_SET_MAX_MSG) and emit its packets. Durable
 * before the first packet leaves. BUSY until the previous set is acked. */
int pompom_chain_seal(pompom_chain_t *c, const void *msg, size_t len,
                      pompom_chain_emit_fn emit, void *ctx);
/* Emit the unacked set again, byte for byte. */
int pompom_chain_resend(pompom_chain_t *c, pompom_chain_emit_fn emit, void *ctx);
/* Collapse on the receiver's ack. */
int pompom_chain_ack(pompom_chain_t *c, const uint8_t *ack, size_t len);

/* ---- receiver ---- */

/* What beacon `index` needs for the current generation. */
int pompom_chain_assignment(const pompom_chain_t *c, unsigned index,
                            pompom_beacon_assignment_t *a);
/* Take one beacon report. HELD, COMPLETE or REJECTED. */
int pompom_chain_push(pompom_chain_t *c, unsigned beacon, const uint8_t *pkt, size_t len);
/* Compile a complete set and commit. OK, FAILED, BUSY, REJECTED (nothing
 * complete) or IO. */
int pompom_chain_compile(pompom_chain_t *c);
/* The committed, unconsumed message: OK, or REJECTED if none. *len is its
 * size; at most cap bytes are copied. */
int pompom_chain_message(const pompom_chain_t *c, void *buf, size_t cap, size_t *len,
                         uint8_t set_id[POMPOM_SET_ID]);
int pompom_chain_consumed(pompom_chain_t *c);
/* The ack for the last committed set (resend it whenever the sender repeats). */
int pompom_chain_last_ack(const pompom_chain_t *c, uint8_t ack[POMPOM_CHAIN_ACK]);

/* The scar ring: a value per commit, slot (generation mod POMPOM_CHAIN_SCARS),
 * derived from the new root and both ends' fresh randomness at that collapse.
 * It is a record, not a trap — nothing about reading it changes state, and it
 * says a collapse happened, not whether it was wanted. Fills up to 8, oldest
 * first; *generation (optional) is the generation each one belongs to. */
unsigned pompom_chain_scars(const pompom_chain_t *c, uint8_t out[][32], uint64_t *generation);

/* ---- attempt log (<path>.log) ---- */

typedef struct {
    uint64_t seq, time, generation;
    uint8_t  set_id[POMPOM_SET_ID];
    uint8_t  caller[32];         /* BLAKE3 of the executable that made the attempt */
    uint8_t  passed;
} pompom_chain_attempt_t;

/* Number of committed attempts, or -1 if the log does not match the state:
 * edited, reordered or cut short. Fills at most `max` of the newest. */
long pompom_chain_attempts(const pompom_chain_t *c, pompom_chain_attempt_t *out, size_t max);

#endif
