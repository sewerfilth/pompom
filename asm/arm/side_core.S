/*
 * pompom side-channel primitives — ARM64 (aarch64)
 *
 * int  pompom_replay_check (const pompom_replay_t *w, uint32_t seq)
 * void pompom_replay_commit(pompom_replay_t *w, uint32_t seq)
 *   64-bit sliding replay window. Leaf routines, no stack.
 *
 * pompom_replay_t: top@0 (u32), bits@8 (u64)
 * (both asserted in src/side.c)
 */

#if defined(__APPLE__)
#  define SYM(n) _##n
#else
#  define SYM(n) n
#endif

    .text
    .p2align 2

/* ---- replay window: check ---- */
    .globl SYM(pompom_replay_check)
SYM(pompom_replay_check):
    /* x0=w w1=seq → w0 = fresh ? 1 : 0 */
    cbz     w1, .Lrc_no
    ldr     w2, [x0]                /* top */
    cmp     w1, w2
    b.hi    .Lrc_yes                /* newer than anything seen */
    sub     w3, w2, w1              /* age */
    cmp     w3, #64
    b.hs    .Lrc_no                 /* fell out of the window */
    ldr     x4, [x0, #8]
    lsr     x4, x4, x3
    mvn     w0, w4
    and     w0, w0, #1              /* 1 if bit clear */
    ret
.Lrc_yes:
    mov     w0, #1
    ret
.Lrc_no:
    mov     w0, #0
    ret

/* ---- replay window: commit ---- */
    .globl SYM(pompom_replay_commit)
SYM(pompom_replay_commit):
    /* x0=w w1=seq */
    ldr     w2, [x0]                /* top */
    ldr     x4, [x0, #8]            /* bits */
    cmp     w1, w2
    b.ls    .Lcm_old
    sub     w3, w1, w2              /* shift = seq - top (>= 1) */
    cmp     w3, #64
    b.hs    .Lcm_clear
    lsl     x4, x4, x3
    b       .Lcm_set
.Lcm_clear:
    mov     x4, #0
.Lcm_set:
    orr     x4, x4, #1
    str     w1, [x0]
    str     x4, [x0, #8]
    ret
.Lcm_old:
    sub     w3, w2, w1              /* age */
    cmp     w3, #64
    b.hs    .Lcm_ret
    mov     x5, #1
    lsl     x5, x5, x3
    orr     x4, x4, x5
    str     x4, [x0, #8]
.Lcm_ret:
    ret

/* ---- selective-ack scoreboard merge ---- */
    .globl SYM(pompom_sack_merge)
SYM(pompom_sack_merge):
    /* x0=s w1=rtop x2=rbits x3=&newly_acked x4=&newly_lost → w0 = 0 | -1 */
    ldr     w5, [x0]                /* top */
    cmp     w1, w5
    b.lo    .Lsm_stale
    ldr     x6, [x0, #8]            /* acked */
    ldr     x7, [x0, #16]           /* lost  */
    sub     w5, w1, w5              /* sh */
    cmp     w5, #64
    b.hs    .Lsm_reset
    lsl     x6, x6, x5
    lsl     x7, x7, x5
    b       .Lsm_valid
.Lsm_reset:
    mov     x6, #0
    mov     x7, #0
.Lsm_valid:
    /* valid = rtop >= 64 ? ~0 : (1 << rtop) - 1 */
    mov     x8, #-1
    cmp     w1, #64
    b.hs    .Lsm_have_valid
    mov     x9, #1
    lsl     x9, x9, x1
    sub     x8, x9, #1
.Lsm_have_valid:
    bic     x9, x2, x6              /* rbits & ~acked */
    and     x9, x9, x8              /* newly_acked */
    orr     x6, x6, x9
    orr     x10, x6, x7             /* resolved */
    bic     x10, x8, x10            /* valid & ~resolved */
    and     x10, x10, #~7           /* age >= POMPOM_SACK_REORDER (3) */
    orr     x7, x7, x10
    str     w1, [x0]
    str     x6, [x0, #8]
    str     x7, [x0, #16]
    str     x9, [x3]
    str     x10, [x4]
    mov     w0, #0
    ret
.Lsm_stale:
    mov     w0, #-1
    ret

#if defined(__linux__) && defined(__ELF__)
    .section .note.GNU-stack,"",%progbits
#endif
