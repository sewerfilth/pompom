#include "pompom/mac.h"

#include <string.h>

/* asm/arm/mac_core.S and asm/x86_64/mac_core.asm hard-code these offsets. */
_Static_assert(offsetof(pompom_poly1305_t, r) == 0,  "poly1305.r offset");
_Static_assert(offsetof(pompom_poly1305_t, s) == 16, "poly1305.s offset");
_Static_assert(offsetof(pompom_poly1305_t, h) == 32, "poly1305.h offset");

/* ---- little-endian load/store, 64x64→128 multiply (portable) ---- */

static uint64_t le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static void put_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) { p[i] = (uint8_t)v; v >>= 8; }
}

/* lo + hi·2^64 = a·b */
static uint64_t mul64(uint64_t a, uint64_t b, uint64_t *hi) {
#if defined(__SIZEOF_INT128__)
    unsigned __int128 t = (unsigned __int128)a * b;
    *hi = (uint64_t)(t >> 64);
    return (uint64_t)t;
#else
    uint64_t al = (uint32_t)a, ah = a >> 32, bl = (uint32_t)b, bh = b >> 32;
    uint64_t ll = al * bl, lh = al * bh, hl = ah * bl, hh = ah * bh;
    uint64_t mid = (ll >> 32) + (uint32_t)lh + (uint32_t)hl;
    *hi = hh + (lh >> 32) + (hl >> 32) + (mid >> 32);
    return (mid << 32) | (uint32_t)ll;
#endif
}

/* ---- C references ---- */

void pompom_poly1305_init_ref(pompom_poly1305_t *p, const uint8_t key[POMPOM_POLY1305_KEY]) {
    p->r[0] = le64(key)      & 0x0FFFFFFC0FFFFFFFull;
    p->r[1] = le64(key + 8)  & 0x0FFFFFFC0FFFFFFCull;
    p->s[0] = le64(key + 16);
    p->s[1] = le64(key + 24);
    p->h[0] = p->h[1] = p->h[2] = 0;
}

void pompom_poly1305_blocks_ref(pompom_poly1305_t *p, const uint8_t *in,
                                size_t nblocks, uint64_t padbit) {
    uint64_t r0 = p->r[0], r1 = p->r[1];
    uint64_t s1 = r1 + (r1 >> 2);          /* r1·5/4, exact: r1's low 2 bits are clear */
    uint64_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2];

    while (nblocks--) {
        uint64_t m0 = le64(in), m1 = le64(in + 8), c;
        in += 16;

        /* h += m ‖ padbit */
        h0 += m0;           c = h0 < m0;
        h1 += c;            c = h1 < c;
        h1 += m1;           c += h1 < m1;
        h2 += c + padbit;

        /* h *= r  (2^130 ≡ 5, folded through s1) */
        uint64_t d0h, d0l = mul64(h0, r0, &d0h), th, tl = mul64(h1, s1, &th);
        d0l += tl; d0h += th + (d0l < tl);

        uint64_t d1h, d1l = mul64(h0, r1, &d1h);
        tl = mul64(h1, r0, &th);
        d1l += tl; d1h += th + (d1l < tl);
        tl = h2 * s1;
        d1l += tl; d1h += d1l < tl;

        uint64_t d2 = h2 * r0;

        h0 = d0l;
        d1l += d0h; d1h += d1l < d0h;
        h1 = d1l;
        h2 = d2 + d1h;

        /* partial reduction: fold bits >= 2^130 back in as ·5 */
        c = (h2 >> 2) + (h2 & ~(uint64_t)3);
        h2 &= 3;
        h0 += c;  c = h0 < c;
        h1 += c;  c = h1 < c;
        h2 += c;
    }
    p->h[0] = h0; p->h[1] = h1; p->h[2] = h2;
}

void pompom_poly1305_emit_ref(pompom_poly1305_t *p, uint8_t tag[POMPOM_TAG_SIZE]) {
    uint64_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2];

    /* g = h + 5; if g >= 2^130 then h >= p, so take g (mod 2^128) */
    uint64_t g0 = h0 + 5, c = g0 < 5;
    uint64_t g1 = h1 + c;  c = g1 < c;
    uint64_t g2 = h2 + c;
    uint64_t mask = 0 - (g2 >> 2);
    h0 = (h0 & ~mask) | (g0 & mask);
    h1 = (h1 & ~mask) | (g1 & mask);

    h0 += p->s[0];  c = h0 < p->s[0];
    h1 += p->s[1] + c;
    put_le64(tag, h0);
    put_le64(tag + 8, h1);
}

int pompom_tag_eq_ref(const uint8_t a[POMPOM_TAG_SIZE], const uint8_t b[POMPOM_TAG_SIZE]) {
    uint64_t d = (le64(a) ^ le64(b)) | (le64(a + 8) ^ le64(b + 8));
    return (int)(1 & ((d - 1) >> 63 & ~(d >> 63)));   /* d == 0, no branch */
}

/* ---- Dispatch: asm where it exists (x86_64 -- SysV, or Win64 through the entry
 * thunks of asm/x86_64/x64_abi.inc -- and arm64), else the reference ---- */

#if defined(__aarch64__) || defined(__x86_64__) || defined(_M_X64)
/* asm/arm/mac_core.S, asm/x86_64/mac_core.asm provide pompom_poly1305_init,
 * _blocks, _emit and pompom_tag_eq. */
#else
void pompom_poly1305_init(pompom_poly1305_t *p, const uint8_t key[POMPOM_POLY1305_KEY]) {
    pompom_poly1305_init_ref(p, key);
}
void pompom_poly1305_blocks(pompom_poly1305_t *p, const uint8_t *in,
                            size_t nblocks, uint64_t padbit) {
    pompom_poly1305_blocks_ref(p, in, nblocks, padbit);
}
void pompom_poly1305_emit(pompom_poly1305_t *p, uint8_t tag[POMPOM_TAG_SIZE]) {
    pompom_poly1305_emit_ref(p, tag);
}
int pompom_tag_eq(const uint8_t a[POMPOM_TAG_SIZE], const uint8_t b[POMPOM_TAG_SIZE]) {
    return pompom_tag_eq_ref(a, b);
}
#endif

/* ---- Convenience (C glue over the dispatched core) ---- */

void pompom_poly1305_final(pompom_poly1305_t *p, const uint8_t *msg, size_t len,
                           uint8_t tag[POMPOM_TAG_SIZE]) {
    size_t full = len / 16, rem = len % 16;
    if (full) pompom_poly1305_blocks(p, msg, full, 1);
    if (rem) {
        uint8_t last[16] = {0};
        memcpy(last, msg + full * 16, rem);
        last[rem] = 1;
        pompom_poly1305_blocks(p, last, 1, 0);
    }
    pompom_poly1305_emit(p, tag);
    memset(p, 0, sizeof(*p));
}

void pompom_poly1305(uint8_t tag[POMPOM_TAG_SIZE], const uint8_t *msg, size_t len,
                     const uint8_t key[POMPOM_POLY1305_KEY]) {
    pompom_poly1305_t p;
    pompom_poly1305_init(&p, key);
    pompom_poly1305_final(&p, msg, len, tag);
}
