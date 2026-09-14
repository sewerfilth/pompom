#ifndef POMPOM_PRAND_H
#define POMPOM_PRAND_H

/* Internal: OS randomness (defined in proto.c). Not part of the public API. */

#include <stdint.h>
#include <stddef.h>

void pp_fill_random(uint8_t *buf, size_t len);

#endif
