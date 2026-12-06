;
; pompom_ct_eq — x86_64 (System V AMD64 ABI)
;
; int pompom_ct_eq(const void *a, const void *b, size_t n)
;   rdi = a, rsi = b, rdx = n. Constant-time n-byte compare. Leaf routine.
;
; Why this is asm and not left to the C reference (pompom_ct_eq_ref,
; src/setwire.c): the C version's "no timing leak" property rests on a
; `volatile` accumulator discouraging the compiler from short-circuiting
; -- not on anything the C standard actually promises about the
; resulting instruction sequence. This body fixes that sequence: one
; fixed-length loop over n, branching only on the loop counter (never on
; the compared bytes), accumulating with OR, and a single
; data-independent compare-and-set at the end.
;

%include "x64_abi.inc"

default rel

section .text

FUNC pompom_ct_eq
    xor     eax, eax                ; accumulator
    xor     rcx, rcx                ; index
.ce_loop:
    cmp     rcx, rdx
    jae     .ce_done
    movzx   r8d, byte [rdi+rcx]
    movzx   r9d, byte [rsi+rcx]
    xor     r8d, r9d
    or      eax, r8d
    inc     rcx
    jmp     .ce_loop
.ce_done:
    test    eax, eax
    sete    al
    movzx   eax, al
    ret
