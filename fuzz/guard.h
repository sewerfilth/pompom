#ifndef POMPOM_FUZZ_GUARD_H
#define POMPOM_FUZZ_GUARD_H

/* The assembly is not instrumented by the sanitizers, so every buffer it reads
 * or writes ends exactly at an unmapped page: one byte too far faults. */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define GUARD_ROOM (64u << 10)

typedef struct { uint8_t *end; } guard_t;

static uint8_t *guard_at(guard_t *g, size_t n) {
    if (!g->end) {
        size_t page = (size_t)sysconf(_SC_PAGESIZE);
        uint8_t *m = mmap(NULL, GUARD_ROOM + page, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED || mprotect(m + GUARD_ROOM, page, PROT_NONE) != 0) abort();
        g->end = m + GUARD_ROOM;
    }
    if (n > GUARD_ROOM) abort();
    return g->end - n;
}

static uint8_t *guard_copy(guard_t *g, const uint8_t *p, size_t n) {
    uint8_t *q = guard_at(g, n);
    if (n) memcpy(q, p, n);
    return q;
}

/* A cursor over the fuzzer's input. */
typedef struct { const uint8_t *p; size_t n; } feed_t;

static unsigned feed_u8(feed_t *f) {
    if (!f->n) return 0;
    f->n--;
    return *f->p++;
}

static unsigned feed_u16(feed_t *f) {
    unsigned hi = feed_u8(f);
    return (hi << 8) | feed_u8(f);
}

/* Up to want bytes (fewer at the end of the input). */
static const uint8_t *feed_bytes(feed_t *f, size_t want, size_t *got) {
    const uint8_t *p = f->p;
    *got = want < f->n ? want : f->n;
    f->p += *got;
    f->n -= *got;
    return p;
}

#endif
