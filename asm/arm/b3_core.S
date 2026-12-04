/*
 * pompom BLAKE3 compression — ARM64 (aarch64)
 *
 * void pompom_b3_compress(const uint32_t cv[8], const uint8_t block[64],
 *                         uint64_t counter, uint32_t block_len, uint32_t flags,
 *                         uint32_t out[16])
 *
 * The 16 state words live in w6-w17 and w19-w22 for all seven rounds.
 * Little-endian. out may alias cv. Bit-exact with pompom_b3_compress_ref.
 */

#if defined(__APPLE__)
#  define SYM(n) _##n
#else
#  define SYM(n) n
#endif

.macro G a, b, c, d, mx, my
    ldr     w23, [x1, #\mx]
    add     \a, \a, \b
    add     \a, \a, w23
    eor     \d, \d, \a
    ror     \d, \d, #16
    add     \c, \c, \d
    eor     \b, \b, \c
    ror     \b, \b, #12
    ldr     w23, [x1, #\my]
    add     \a, \a, \b
    add     \a, \a, w23
    eor     \d, \d, \a
    ror     \d, \d, #8
    add     \c, \c, \d
    eor     \b, \b, \c
    ror     \b, \b, #7
.endm

    .text
    .p2align 4
    .globl SYM(pompom_b3_compress)
SYM(pompom_b3_compress):
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]
    str     x23, [sp, #32]
    ldp     w6, w7, [x0]
    ldp     w8, w9, [x0, #8]
    ldp     w10, w11, [x0, #16]
    ldp     w12, w13, [x0, #24]
    movz    w14, #58983
    movk    w14, #27145, lsl #16
    movz    w15, #44677
    movk    w15, #47975, lsl #16
    movz    w16, #62322
    movk    w16, #15470, lsl #16
    movz    w17, #62778
    movk    w17, #42319, lsl #16
    mov     w19, w2
    lsr     x20, x2, #32
    mov     w21, w3
    mov     w22, w4
    /* round 1 */
    G w6, w10, w14, w19, 0, 4
    G w7, w11, w15, w20, 8, 12
    G w8, w12, w16, w21, 16, 20
    G w9, w13, w17, w22, 24, 28
    G w6, w11, w16, w22, 32, 36
    G w7, w12, w17, w19, 40, 44
    G w8, w13, w14, w20, 48, 52
    G w9, w10, w15, w21, 56, 60
    /* round 2 */
    G w6, w10, w14, w19, 8, 24
    G w7, w11, w15, w20, 12, 40
    G w8, w12, w16, w21, 28, 0
    G w9, w13, w17, w22, 16, 52
    G w6, w11, w16, w22, 4, 44
    G w7, w12, w17, w19, 48, 20
    G w8, w13, w14, w20, 36, 56
    G w9, w10, w15, w21, 60, 32
    /* round 3 */
    G w6, w10, w14, w19, 12, 16
    G w7, w11, w15, w20, 40, 48
    G w8, w12, w16, w21, 52, 8
    G w9, w13, w17, w22, 28, 56
    G w6, w11, w16, w22, 24, 20
    G w7, w12, w17, w19, 36, 0
    G w8, w13, w14, w20, 44, 60
    G w9, w10, w15, w21, 32, 4
    /* round 4 */
    G w6, w10, w14, w19, 40, 28
    G w7, w11, w15, w20, 48, 36
    G w8, w12, w16, w21, 56, 12
    G w9, w13, w17, w22, 52, 60
    G w6, w11, w16, w22, 16, 0
    G w7, w12, w17, w19, 44, 8
    G w8, w13, w14, w20, 20, 32
    G w9, w10, w15, w21, 4, 24
    /* round 5 */
    G w6, w10, w14, w19, 48, 52
    G w7, w11, w15, w20, 36, 44
    G w8, w12, w16, w21, 60, 40
    G w9, w13, w17, w22, 56, 32
    G w6, w11, w16, w22, 28, 8
    G w7, w12, w17, w19, 20, 12
    G w8, w13, w14, w20, 0, 4
    G w9, w10, w15, w21, 24, 16
    /* round 6 */
    G w6, w10, w14, w19, 36, 56
    G w7, w11, w15, w20, 44, 20
    G w8, w12, w16, w21, 32, 48
    G w9, w13, w17, w22, 60, 4
    G w6, w11, w16, w22, 52, 12
    G w7, w12, w17, w19, 0, 40
    G w8, w13, w14, w20, 8, 24
    G w9, w10, w15, w21, 16, 28
    /* round 7 */
    G w6, w10, w14, w19, 44, 60
    G w7, w11, w15, w20, 20, 0
    G w8, w12, w16, w21, 4, 36
    G w9, w13, w17, w22, 32, 24
    G w6, w11, w16, w22, 56, 40
    G w7, w12, w17, w19, 8, 48
    G w8, w13, w14, w20, 12, 16
    G w9, w10, w15, w21, 28, 52
    ldr     w23, [x0, #0]
    eor     w23, w23, w14
    str     w23, [x5, #32]
    eor     w6, w6, w14
    str     w6, [x5, #0]
    ldr     w23, [x0, #4]
    eor     w23, w23, w15
    str     w23, [x5, #36]
    eor     w7, w7, w15
    str     w7, [x5, #4]
    ldr     w23, [x0, #8]
    eor     w23, w23, w16
    str     w23, [x5, #40]
    eor     w8, w8, w16
    str     w8, [x5, #8]
    ldr     w23, [x0, #12]
    eor     w23, w23, w17
    str     w23, [x5, #44]
    eor     w9, w9, w17
    str     w9, [x5, #12]
    ldr     w23, [x0, #16]
    eor     w23, w23, w19
    str     w23, [x5, #48]
    eor     w10, w10, w19
    str     w10, [x5, #16]
    ldr     w23, [x0, #20]
    eor     w23, w23, w20
    str     w23, [x5, #52]
    eor     w11, w11, w20
    str     w11, [x5, #20]
    ldr     w23, [x0, #24]
    eor     w23, w23, w21
    str     w23, [x5, #56]
    eor     w12, w12, w21
    str     w12, [x5, #24]
    ldr     w23, [x0, #28]
    eor     w23, w23, w22
    str     w23, [x5, #60]
    eor     w13, w13, w22
    str     w13, [x5, #28]
    mov     w6, wzr
    mov     w7, wzr
    mov     w8, wzr
    mov     w9, wzr
    mov     w10, wzr
    mov     w11, wzr
    mov     w12, wzr
    mov     w13, wzr
    mov     w14, wzr
    mov     w15, wzr
    mov     w16, wzr
    mov     w17, wzr
    mov     w19, wzr
    mov     w20, wzr
    mov     w21, wzr
    mov     w22, wzr
    mov     w23, wzr
    ldr     x23, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ret

#if defined(__ELF__)
.section .note.GNU-stack,"",%progbits
#endif
