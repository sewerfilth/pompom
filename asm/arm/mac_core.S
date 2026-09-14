/*
 * pompom Poly1305 core — ARM64 (aarch64), base 2^64
 *
 * void pompom_poly1305_init  (pompom_poly1305_t *p, const uint8_t key[32])
 * void pompom_poly1305_blocks(pompom_poly1305_t *p, const uint8_t *in,
 *                             size_t nblocks, uint64_t padbit)
 * void pompom_poly1305_emit  (pompom_poly1305_t *p, uint8_t tag[16])
 * int  pompom_tag_eq         (const uint8_t a[16], const uint8_t b[16])
 *
 * pompom_poly1305_t: r@0 (2×u64), s@16 (2×u64), h@32 (3×u64)
 * (asserted in src/mac.c). Leaf routines; x16/x17 used as scratch.
 * Bit-exact with the *_ref functions in src/mac.c.
 */

#if defined(__APPLE__)
#  define SYM(n) _##n
#else
#  define SYM(n) n
#endif

    .text
    .p2align 2

/* ---- key load + clamp ---- */
    .globl SYM(pompom_poly1305_init)
SYM(pompom_poly1305_init):
    ldp     x2, x3, [x1]
    movz    x4, #0xffff                 /* 0x0ffffffc0fffffff */
    movk    x4, #0x0fff, lsl #16
    movk    x4, #0xfffc, lsl #32
    movk    x4, #0x0fff, lsl #48
    and     x2, x2, x4
    and     x3, x3, x4
    and     x3, x3, #~3                 /* r1 & 0x0ffffffc0ffffffc */
    stp     x2, x3, [x0]
    ldp     x2, x3, [x1, #16]
    stp     x2, x3, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    str     xzr, [x0, #48]
    ret

/* ---- block multiply / partial reduce ---- */
    .globl SYM(pompom_poly1305_blocks)
SYM(pompom_poly1305_blocks):
    /* x0=p x1=in x2=nblocks x3=padbit */
    cbz     x2, .Lpb_ret
    ldp     x4, x5, [x0]                /* r0 r1 */
    ldp     x6, x7, [x0, #32]           /* h0 h1 */
    ldr     x8, [x0, #48]               /* h2 */
    add     x9, x5, x5, lsr #2          /* s1 = r1 + r1>>2 */
.Lpb_loop:
    ldp     x10, x11, [x1], #16         /* m0 m1 */
    adds    x6, x6, x10
    adcs    x7, x7, x11
    adc     x8, x8, x3                  /* h2 += carry + padbit */

    /* d0 = h0*r0 + h1*s1  → x13:x12 */
    mul     x12, x6, x4
    umulh   x13, x6, x4
    mul     x14, x7, x9
    umulh   x15, x7, x9
    adds    x12, x12, x14
    adc     x13, x13, x15

    /* d1 = h0*r1 + h1*r0 + h2*s1  → x15:x14 */
    mul     x14, x6, x5
    umulh   x15, x6, x5
    mul     x16, x7, x4
    umulh   x17, x7, x4
    adds    x14, x14, x16
    adc     x15, x15, x17
    mul     x16, x8, x9
    adds    x14, x14, x16
    adc     x15, x15, xzr

    /* d2 = h2*r0 */
    mul     x16, x8, x4

    mov     x6, x12                     /* h0 = lo(d0) */
    adds    x7, x14, x13                /* h1 = lo(d1 + hi(d0)) */
    adc     x15, x15, xzr
    add     x8, x16, x15                /* h2 = d2 + hi(d1) */

    /* c = (h2>>2)*5; h2 &= 3; h += c */
    and     x16, x8, #~3
    lsr     x17, x8, #2
    add     x16, x16, x17
    and     x8, x8, #3
    adds    x6, x6, x16
    adcs    x7, x7, xzr
    adc     x8, x8, xzr

    subs    x2, x2, #1
    b.ne    .Lpb_loop
    stp     x6, x7, [x0, #32]
    str     x8, [x0, #48]
.Lpb_ret:
    ret

/* ---- final reduce + add s ---- */
    .globl SYM(pompom_poly1305_emit)
SYM(pompom_poly1305_emit):
    /* x0=p x1=tag */
    ldp     x6, x7, [x0, #32]
    ldr     x8, [x0, #48]
    adds    x9, x6, #5                  /* g = h + 5 */
    adcs    x10, x7, xzr
    adc     x11, x8, xzr
    tst     x11, #~3                    /* g2 >> 2 != 0  ⇒  h >= p */
    csel    x6, x9, x6, ne
    csel    x7, x10, x7, ne
    ldp     x9, x10, [x0, #16]          /* s */
    adds    x6, x6, x9
    adc     x7, x7, x10
    stp     x6, x7, [x1]
    ret

/* ---- constant-time 16-byte compare ---- */
    .globl SYM(pompom_tag_eq)
SYM(pompom_tag_eq):
    ldp     x2, x3, [x0]
    ldp     x4, x5, [x1]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x2, x2, x3
    cmp     x2, #0
    cset    w0, eq
    ret

#if defined(__linux__) && defined(__ELF__)
    .section .note.GNU-stack,"",%progbits
#endif
