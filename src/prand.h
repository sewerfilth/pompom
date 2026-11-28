#ifndef POMPOM_PRAND_H
#define POMPOM_PRAND_H

/* Internal: OS randomness (defined in proto.c). Not part of the public API. */

#include <stdint.h>
#include <stddef.h>

/*
 * Fill buf from the OS random source. Returns 0 only when all len bytes were
 * filled; -1 otherwise (buf is then zeroed). Callers must stop on -1: nothing
 * may be keyed or sent from a buffer this did not fill.
 */
int pp_fill_random(uint8_t *buf, size_t len);

#endif
