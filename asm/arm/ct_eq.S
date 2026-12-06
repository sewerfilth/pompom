/*
 * pompom_ct_eq — ARM64 (aarch64)
 *
 * int pompom_ct_eq(const void *a, const void *b, size_t n)
 *   Constant-time n-byte compare. Leaf routine, no stack.
 *
 * Why this is asm and not left to the C reference (pompom_ct_eq_ref,
 * src/setwire.c): the C version's "no timing leak" property rests on
 * a `volatile` accumulator discouraging the compiler from short-
 * circuiting — not on anything the C standard actually promises about
 * the resulting instruction sequence. This body fixes that sequence:
 * one fixed-length loop over `n`, branching only on the loop counter
 * (never on the compared bytes), accumulating with OR, and a single
 * data-independent compare-and-set at the end.
 */

#if defined(__APPLE__)
#  define SYM(n) _##n
#else
#  define SYM(n) n
#endif

    .text
    .p2align 2

    .globl SYM(pompom_ct_eq)
SYM(pompom_ct_eq):
    /* x0=a x1=b x2=n → w0 = 1 if equal, else 0 */
    mov     x3, #0                  /* accumulator */
    mov     x4, #0                  /* index */
.Lce_loop:
    cmp     x4, x2
    b.hs    .Lce_done
    ldrb    w5, [x0, x4]
    ldrb    w6, [x1, x4]
    eor     w5, w5, w6
    orr     x3, x3, x5
    add     x4, x4, #1
    b       .Lce_loop
.Lce_done:
    cmp     x3, #0
    cset    w0, eq
    ret

#if defined(__linux__) && defined(__ELF__)
    .section .note.GNU-stack,"",%progbits
#endif
