#ifndef POMPOM_BEACON_PROC_H
#define POMPOM_BEACON_PROC_H

#include <stdint.h>
#include <stddef.h>
#include "pompom/beacon.h"

/* ================================================================
 * Beacon process — a beacon run as its own process
 *
 * Spawns tools/pompom_beacon_runner and talks to it over a pipe in the
 * protocol that binary documents. The child process image links only
 * libpompom_beacon.a: it cannot reach a root key because the binary that
 * could reach it was never linked in, and it applies a platform sandbox
 * on top of that. The parent (the assembler) never runs the beacon's code
 * in its own address space when it goes through this API.
 *
 * This is the "hypervisor-style separation" the design asked for, built on
 * what the OS already gives a process boundary: it is not a new isolation
 * primitive, and the sandbox step in the child is best-effort and
 * platform-specific (see tools/beacon_runner.c). What is load-bearing is
 * that beacons already speak a flat-byte protocol with no pointers
 * (beacon.h); this just puts a process boundary, not just a library one,
 * at that same seam. A VM or a container boundary fits the same seam.
 *
 * POSIX only, same as chain.h.
 * ================================================================ */

typedef struct pompom_beacon_proc pompom_beacon_proc_t;

/* `runner_path`: path to the pompom_beacon_runner binary (build/<arch>/pompom_beacon_runner). */
pompom_beacon_proc_t *pompom_beacon_proc_open(const char *runner_path,
                                              const pompom_beacon_assignment_t *a);
/* Waits for the child. */
void pompom_beacon_proc_close(pompom_beacon_proc_t *p);

/* Same shape as pompom_beacon_push/report, over the pipe. -1 on a pipe or
 * child failure (treat as REJECTED: the set stays unresolved, not trusted). */
int    pompom_beacon_proc_push(pompom_beacon_proc_t *p, const uint8_t *pkt, size_t len);
size_t pompom_beacon_proc_report(pompom_beacon_proc_t *p, uint8_t out[POMPOM_SET_MAX_PACKET]);

#endif
