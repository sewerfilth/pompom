#ifndef POMPOM_BEACON_H
#define POMPOM_BEACON_H

#include <stdint.h>
#include <stddef.h>
#include "pompom/setwire.h"

/* ================================================================
 * Beacon — a receive point for chunk sets (libpompom_beacon.a)
 *
 * A beacon holds one arrival key for one generation. It checks tags and
 * chunk hashes, queues what is genuine and hands it on. It never holds
 * the root key and has no call that can advance or burn it.
 *
 * The assignment and the reports are flat bytes with no pointers, so the
 * boundary can be a function call, a pipe, shared memory or a VM channel.
 * The assembler rechecks everything a beacon reports.
 *
 * Not thread-safe; give each beacon to one thread.
 * ================================================================ */

typedef struct {
    uint8_t generation[8];       /* big-endian */
    uint8_t index;               /* this beacon, 0 .. count-1 */
    uint8_t count;               /* beacons in the group */
    uint8_t key[32];             /* arrival key */
} pompom_beacon_assignment_t;

typedef struct pompom_beacon pompom_beacon_t;

#define POMPOM_BEACON_REJECTED  (-1)  /* not genuine, not ours, or no room */
#define POMPOM_BEACON_HELD        0
#define POMPOM_BEACON_SLOT_FULL   1   /* every chunk assigned to us is here */

#define POMPOM_BEACON_SETS        2   /* sets held at once */

pompom_beacon_t *pompom_beacon_open(const pompom_beacon_assignment_t *a);
void pompom_beacon_close(pompom_beacon_t *b);

int  pompom_beacon_push(pompom_beacon_t *b, const uint8_t *pkt, size_t len);

/* The next verified packet not yet reported (a set's manifest comes before its
 * chunks). Returns its length, or 0 if there is none. */
size_t pompom_beacon_report(pompom_beacon_t *b, uint8_t out[POMPOM_SET_MAX_PACKET]);

/* Drop everything held for a set. */
void pompom_beacon_burn(pompom_beacon_t *b, const uint8_t set_id[POMPOM_SET_ID]);

#endif
