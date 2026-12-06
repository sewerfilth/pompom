/*
 * pompom_keccak_f1600 — ARM64 (aarch64)
 *
 * void pompom_keccak_f1600(uint64_t st[25])
 *
 * A direct, fully-unrolled-per-round translation of src/sha3.c's own
 * weak C reference (pompom_keccak_f1600_ref): theta, rho+pi (as one
 * fused loop, same as the C), chi, iota — 24 rounds. Only the round
 * constant (iota) differs round to round, so only that step uses a
 * runtime table lookup
 theta/rho+pi/chi are compile-time-fixed
 * (Keccak's lane permutation and rotation amounts never depend on
 * round or input), so every offset and rotation amount below is
 * baked in as a literal, matching the C's PI[]/RHO[] tables with
 * nothing left to look up at runtime for those steps.
 *
 * src/sha3.c declares pompom_keccak_f1600 __attribute__((weak)) for
 * exactly this: a strong definition here overrides it at link time,
 * no dispatch code needed. pompom_keccak_f1600_ref (src/sha3.c,
 * always strong/always built) is what this is checked against.
 *
 * Leaf routine. Uses only caller-saved x0-x17 (no stack, nothing to
 * save/restore)
 x18 (the platform register) is left alone.
 */

#if defined(__APPLE__)
#  define SYM(n) _##n
#else
#  define SYM(n) n
#endif

    .text
    .p2align 3

    .globl SYM(pompom_keccak_f1600)
SYM(pompom_keccak_f1600):
    /* x0 = st (persists). x1 = round index 0..23. x2 = RC table base. */
#ifdef __APPLE__
    adrp    x2, keccak_rc@PAGE
    add     x2, x2, keccak_rc@PAGEOFF
#else
    adrp    x2, keccak_rc
    add     x2, x2, :lo12:keccak_rc
#endif
    mov     x1, #0

.Lround:
    /* ---- theta: c[x] = st[x] ^ st[x+5] ^ st[x+10] ^ st[x+15] ^ st[x+20] ---- */
    ldr     x3, [x0, #0]
    ldr     x4, [x0, #40]
    ldr     x5, [x0, #80]
    ldr     x6, [x0, #120]
    ldr     x7, [x0, #160]
    eor     x3, x3, x4
    eor     x3, x3, x5
    eor     x3, x3, x6
    eor     x3, x3, x7         /* c0 */

    ldr     x4, [x0, #8]
    ldr     x5, [x0, #48]
    ldr     x6, [x0, #88]
    ldr     x7, [x0, #128]
    ldr     x8, [x0, #168]
    eor     x4, x4, x5
    eor     x4, x4, x6
    eor     x4, x4, x7
    eor     x4, x4, x8         /* c1 */

    ldr     x5, [x0, #16]
    ldr     x6, [x0, #56]
    ldr     x7, [x0, #96]
    ldr     x8, [x0, #136]
    ldr     x9, [x0, #176]
    eor     x5, x5, x6
    eor     x5, x5, x7
    eor     x5, x5, x8
    eor     x5, x5, x9         /* c2 */

    ldr     x6, [x0, #24]
    ldr     x7, [x0, #64]
    ldr     x8, [x0, #104]
    ldr     x9, [x0, #144]
    ldr     x10, [x0, #184]
    eor     x6, x6, x7
    eor     x6, x6, x8
    eor     x6, x6, x9
    eor     x6, x6, x10        /* c3 */

    ldr     x7, [x0, #32]
    ldr     x8, [x0, #72]
    ldr     x9, [x0, #112]
    ldr     x10, [x0, #152]
    ldr     x11, [x0, #192]
    eor     x7, x7, x8
    eor     x7, x7, x9
    eor     x7, x7, x10
    eor     x7, x7, x11        /* c4 */

    /* c0..c4 now live in x3..x7. d[x] = c[(x+4)%5] ^ rotl(c[(x+1)%5],1) */
    ror     x9, x4, #63        /* rotl(c1,1) */
    eor     x8, x7, x9         /* d0 = c4 ^ rotl(c1,1) */
    ror     x9, x5, #63        /* rotl(c2,1) */
    eor     x9, x3, x9         /* d1 = c0 ^ rotl(c2,1) */
    ror     x10, x6, #63       /* rotl(c3,1) */
    eor     x10, x4, x10       /* d2 = c1 ^ rotl(c3,1) */
    ror     x11, x7, #63       /* rotl(c4,1) */
    eor     x11, x5, x11       /* d3 = c2 ^ rotl(c4,1) */
    ror     x12, x3, #63       /* rotl(c0,1) */
    eor     x12, x6, x12       /* d4 = c3 ^ rotl(c0,1) */
    /* d0..d4 now live in x8..x12 */

    /* st[y+x] ^= d[x] for every (x,y); same offsets as the theta loads above */
    ldr     x3, [x0, #0]
    eor     x3, x3, x8
    str     x3, [x0, #0]
    ldr     x3, [x0, #40]
    eor     x3, x3, x8
    str     x3, [x0, #40]
    ldr     x3, [x0, #80]
    eor     x3, x3, x8
    str     x3, [x0, #80]
    ldr     x3, [x0, #120]
    eor     x3, x3, x8
    str     x3, [x0, #120]
    ldr     x3, [x0, #160]
    eor     x3, x3, x8
    str     x3, [x0, #160]

    ldr     x3, [x0, #8]
    eor     x3, x3, x9
    str     x3, [x0, #8]
    ldr     x3, [x0, #48]
    eor     x3, x3, x9
    str     x3, [x0, #48]
    ldr     x3, [x0, #88]
    eor     x3, x3, x9
    str     x3, [x0, #88]
    ldr     x3, [x0, #128]
    eor     x3, x3, x9
    str     x3, [x0, #128]
    ldr     x3, [x0, #168]
    eor     x3, x3, x9
    str     x3, [x0, #168]

    ldr     x3, [x0, #16]
    eor     x3, x3, x10
    str     x3, [x0, #16]
    ldr     x3, [x0, #56]
    eor     x3, x3, x10
    str     x3, [x0, #56]
    ldr     x3, [x0, #96]
    eor     x3, x3, x10
    str     x3, [x0, #96]
    ldr     x3, [x0, #136]
    eor     x3, x3, x10
    str     x3, [x0, #136]
    ldr     x3, [x0, #176]
    eor     x3, x3, x10
    str     x3, [x0, #176]

    ldr     x3, [x0, #24]
    eor     x3, x3, x11
    str     x3, [x0, #24]
    ldr     x3, [x0, #64]
    eor     x3, x3, x11
    str     x3, [x0, #64]
    ldr     x3, [x0, #104]
    eor     x3, x3, x11
    str     x3, [x0, #104]
    ldr     x3, [x0, #144]
    eor     x3, x3, x11
    str     x3, [x0, #144]
    ldr     x3, [x0, #184]
    eor     x3, x3, x11
    str     x3, [x0, #184]

    ldr     x3, [x0, #32]
    eor     x3, x3, x12
    str     x3, [x0, #32]
    ldr     x3, [x0, #72]
    eor     x3, x3, x12
    str     x3, [x0, #72]
    ldr     x3, [x0, #112]
    eor     x3, x3, x12
    str     x3, [x0, #112]
    ldr     x3, [x0, #152]
    eor     x3, x3, x12
    str     x3, [x0, #152]
    ldr     x3, [x0, #192]
    eor     x3, x3, x12
    str     x3, [x0, #192]

    /* ---- rho + pi (fused, same as the C): t = st[1]; for each step,
     * tmp = st[PI[i]]
     st[PI[i]] = rotl(t, RHO[i])
     t = tmp.
     * PI[]/RHO[] are compile-time constants (never depend on round or
     * data), so every offset/rotation below is a literal. ---- */
    ldr     x13, [x0, #8]       /* t = st[1] */

    ldr     x14, [x0, #80]
    ror x15, x13, #63
    str x15, [x0, #80]
    mov x13, x14
    ldr     x14, [x0, #56]
    ror x15, x13, #61
    str x15, [x0, #56]
    mov x13, x14
    ldr     x14, [x0, #88]
    ror x15, x13, #58
    str x15, [x0, #88]
    mov x13, x14
    ldr     x14, [x0, #136]
    ror x15, x13, #54
    str x15, [x0, #136]
    mov x13, x14
    ldr     x14, [x0, #144]
    ror x15, x13, #49
    str x15, [x0, #144]
    mov x13, x14
    ldr     x14, [x0, #24]
    ror x15, x13, #43
    str x15, [x0, #24]
    mov x13, x14
    ldr     x14, [x0, #40]
    ror x15, x13, #36
    str x15, [x0, #40]
    mov x13, x14
    ldr     x14, [x0, #128]
    ror x15, x13, #28
    str x15, [x0, #128]
    mov x13, x14
    ldr     x14, [x0, #64]
    ror x15, x13, #19
    str x15, [x0, #64]
    mov x13, x14
    ldr     x14, [x0, #168]
    ror x15, x13, #9
    str x15, [x0, #168]
    mov x13, x14
    ldr     x14, [x0, #192]
    ror x15, x13, #62
    str x15, [x0, #192]
    mov x13, x14
    ldr     x14, [x0, #32]
    ror x15, x13, #50
    str x15, [x0, #32]
    mov x13, x14
    ldr     x14, [x0, #120]
    ror x15, x13, #37
    str x15, [x0, #120]
    mov x13, x14
    ldr     x14, [x0, #184]
    ror x15, x13, #23
    str x15, [x0, #184]
    mov x13, x14
    ldr     x14, [x0, #152]
    ror x15, x13, #8
    str x15, [x0, #152]
    mov x13, x14
    ldr     x14, [x0, #104]
    ror x15, x13, #56
    str x15, [x0, #104]
    mov x13, x14
    ldr     x14, [x0, #96]
    ror x15, x13, #39
    str x15, [x0, #96]
    mov x13, x14
    ldr     x14, [x0, #16]
    ror x15, x13, #21
    str x15, [x0, #16]
    mov x13, x14
    ldr     x14, [x0, #160]
    ror x15, x13, #2
    str x15, [x0, #160]
    mov x13, x14
    ldr     x14, [x0, #112]
    ror x15, x13, #46
    str x15, [x0, #112]
    mov x13, x14
    ldr     x14, [x0, #176]
    ror x15, x13, #25
    str x15, [x0, #176]
    mov x13, x14
    ldr     x14, [x0, #72]
    ror x15, x13, #3
    str x15, [x0, #72]
    mov x13, x14
    ldr     x14, [x0, #48]
    ror x15, x13, #44
    str x15, [x0, #48]
    mov x13, x14
    ldr     x14, [x0, #8]
    ror x15, x13, #20
    str x15, [x0, #8]
    mov x13, x14

    /* ---- chi: for each row y, st[y+x] = row[x] ^ (~row[(x+1)%5] & row[(x+2)%5]).
     * BIC Xd,Xn,Xm computes Xn & ~Xm, so (~row[a] & row[b]) == BIC(row[b], row[a]). ---- */
    ldr     x3, [x0, #0]
    ldr     x4, [x0, #8]
    ldr     x5, [x0, #16]
    ldr     x6, [x0, #24]
    ldr     x7, [x0, #32]
    bic     x14, x5, x4
    eor x14, x3, x14
    str x14, [x0, #0]
    bic     x14, x6, x5
    eor x14, x4, x14
    str x14, [x0, #8]
    bic     x14, x7, x6
    eor x14, x5, x14
    str x14, [x0, #16]
    bic     x14, x3, x7
    eor x14, x6, x14
    str x14, [x0, #24]
    bic     x14, x4, x3
    eor x14, x7, x14
    str x14, [x0, #32]

    ldr     x3, [x0, #40]
    ldr     x4, [x0, #48]
    ldr     x5, [x0, #56]
    ldr     x6, [x0, #64]
    ldr     x7, [x0, #72]
    bic     x14, x5, x4
    eor x14, x3, x14
    str x14, [x0, #40]
    bic     x14, x6, x5
    eor x14, x4, x14
    str x14, [x0, #48]
    bic     x14, x7, x6
    eor x14, x5, x14
    str x14, [x0, #56]
    bic     x14, x3, x7
    eor x14, x6, x14
    str x14, [x0, #64]
    bic     x14, x4, x3
    eor x14, x7, x14
    str x14, [x0, #72]

    ldr     x3, [x0, #80]
    ldr     x4, [x0, #88]
    ldr     x5, [x0, #96]
    ldr     x6, [x0, #104]
    ldr     x7, [x0, #112]
    bic     x14, x5, x4
    eor x14, x3, x14
    str x14, [x0, #80]
    bic     x14, x6, x5
    eor x14, x4, x14
    str x14, [x0, #88]
    bic     x14, x7, x6
    eor x14, x5, x14
    str x14, [x0, #96]
    bic     x14, x3, x7
    eor x14, x6, x14
    str x14, [x0, #104]
    bic     x14, x4, x3
    eor x14, x7, x14
    str x14, [x0, #112]

    ldr     x3, [x0, #120]
    ldr     x4, [x0, #128]
    ldr     x5, [x0, #136]
    ldr     x6, [x0, #144]
    ldr     x7, [x0, #152]
    bic     x14, x5, x4
    eor x14, x3, x14
    str x14, [x0, #120]
    bic     x14, x6, x5
    eor x14, x4, x14
    str x14, [x0, #128]
    bic     x14, x7, x6
    eor x14, x5, x14
    str x14, [x0, #136]
    bic     x14, x3, x7
    eor x14, x6, x14
    str x14, [x0, #144]
    bic     x14, x4, x3
    eor x14, x7, x14
    str x14, [x0, #152]

    ldr     x3, [x0, #160]
    ldr     x4, [x0, #168]
    ldr     x5, [x0, #176]
    ldr     x6, [x0, #184]
    ldr     x7, [x0, #192]
    bic     x14, x5, x4
    eor x14, x3, x14
    str x14, [x0, #160]
    bic     x14, x6, x5
    eor x14, x4, x14
    str x14, [x0, #168]
    bic     x14, x7, x6
    eor x14, x5, x14
    str x14, [x0, #176]
    bic     x14, x3, x7
    eor x14, x6, x14
    str x14, [x0, #184]
    bic     x14, x4, x3
    eor x14, x7, x14
    str x14, [x0, #192]

    /* ---- iota: st[0] ^= RC[round] (the one round-dependent step) ---- */
    ldr     x15, [x2, x1, lsl #3]
    ldr     x16, [x0, #0]
    eor     x16, x16, x15
    str     x16, [x0, #0]

    add     x1, x1, #1
    cmp     x1, #24
    b.lo    .Lround
    ret

    .p2align 3
keccak_rc:
    .quad   0x0000000000000001, 0x0000000000008082
    .quad   0x800000000000808a, 0x8000000080008000
    .quad   0x000000000000808b, 0x0000000080000001
    .quad   0x8000000080008081, 0x8000000000008009
    .quad   0x000000000000008a, 0x0000000000000088
    .quad   0x0000000080008009, 0x000000008000000a
    .quad   0x000000008000808b, 0x800000000000008b
    .quad   0x8000000000008089, 0x8000000000008003
    .quad   0x8000000000008002, 0x8000000000000080
    .quad   0x000000000000800a, 0x800000008000000a
    .quad   0x8000000080008081, 0x8000000000008080
    .quad   0x0000000080000001, 0x8000000080008008

#if defined(__linux__) && defined(__ELF__)
    .section .note.GNU-stack,"",%progbits
#endif
