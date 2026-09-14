;
; pompom Poly1305 core — x86_64 (System V AMD64 ABI), base 2^64
;
; void pompom_poly1305_init  (pompom_poly1305_t *p, const uint8_t key[32])
; void pompom_poly1305_blocks(pompom_poly1305_t *p, const uint8_t *in,
;                             size_t nblocks, uint64_t padbit)
; void pompom_poly1305_emit  (pompom_poly1305_t *p, uint8_t tag[16])
; int  pompom_tag_eq         (const uint8_t a[16], const uint8_t b[16])
;
; pompom_poly1305_t: r@0 (2×u64), s@16 (2×u64), h@32 (3×u64)
; (asserted in src/mac.c). Leaf routines. Bit-exact with the *_ref
; functions in src/mac.c.
;

%ifdef MACOS
  %define DECL(x) _ %+ x
%else
  %define DECL(x) x
%endif

default rel

section .text

; ---- key load + clamp ----
global DECL(pompom_poly1305_init)
DECL(pompom_poly1305_init):
    mov     rdx, 0x0ffffffc0fffffff
    mov     rax, [rsi]
    and     rax, rdx
    mov     [rdi], rax
    and     rdx, -4                     ; 0x0ffffffc0ffffffc
    mov     rax, [rsi+8]
    and     rax, rdx
    mov     [rdi+8], rax
    mov     rax, [rsi+16]
    mov     [rdi+16], rax
    mov     rax, [rsi+24]
    mov     [rdi+24], rax
    xor     eax, eax
    mov     [rdi+32], rax
    mov     [rdi+40], rax
    mov     [rdi+48], rax
    ret

; ---- block multiply / partial reduce ----
;   rdi = p, rsi = in, rdx = nblocks, rcx = padbit
global DECL(pompom_poly1305_blocks)
DECL(pompom_poly1305_blocks):
    test    rdx, rdx
    jz      .pb_none
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    push    rdi
    mov     r15, rdx                    ; count
    mov     rbp, rcx                    ; padbit
    mov     r8,  [rdi]                  ; r0
    mov     r9,  [rdi+8]                ; r1
    mov     r10, r9
    shr     r10, 2
    add     r10, r9                     ; s1 = r1 + r1>>2
    mov     r11, [rdi+32]               ; h0
    mov     r12, [rdi+40]               ; h1
    mov     r13, [rdi+48]               ; h2
.pb_loop:
    add     r11, [rsi]
    adc     r12, [rsi+8]
    adc     r13, rbp                    ; h2 += carry + padbit
    lea     rsi, [rsi+16]

    ; d0 = h0*r0 + h1*s1  → rbx:r14
    mov     rax, r11
    mul     r8
    mov     r14, rax
    mov     rbx, rdx
    mov     rax, r12
    mul     r10
    add     r14, rax
    adc     rbx, rdx

    ; d1 = h0*r1 + h1*r0 + h2*s1  → rdi:rcx
    mov     rax, r11
    mul     r9
    mov     rcx, rax
    mov     rdi, rdx
    mov     rax, r12
    mul     r8
    add     rcx, rax
    adc     rdi, rdx
    mov     rax, r13
    imul    rax, r10
    add     rcx, rax
    adc     rdi, 0

    imul    r13, r8                     ; d2 = h2*r0

    mov     r11, r14                    ; h0 = lo(d0)
    add     rcx, rbx                    ; h1 = lo(d1 + hi(d0))
    adc     rdi, 0
    mov     r12, rcx
    add     r13, rdi                    ; h2 = d2 + hi(d1)

    ; c = (h2>>2)*5; h2 &= 3; h += c
    mov     rax, r13
    and     rax, -4
    mov     rdx, r13
    shr     rdx, 2
    add     rax, rdx
    and     r13, 3
    add     r11, rax
    adc     r12, 0
    adc     r13, 0

    dec     r15
    jnz     .pb_loop

    pop     rdi
    mov     [rdi+32], r11
    mov     [rdi+40], r12
    mov     [rdi+48], r13
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
.pb_none:
    ret

; ---- final reduce + add s ----
;   rdi = p, rsi = tag
global DECL(pompom_poly1305_emit)
DECL(pompom_poly1305_emit):
    mov     r8,  [rdi+32]
    mov     r9,  [rdi+40]
    mov     rcx, [rdi+48]
    mov     rax, r8
    add     rax, 5                      ; g = h + 5
    mov     rdx, r9
    adc     rdx, 0
    adc     rcx, 0
    shr     rcx, 2
    neg     rcx                         ; mask = -(g2 >> 2)
    xor     rax, r8
    and     rax, rcx
    xor     r8, rax                     ; h0 = mask ? g0 : h0
    xor     rdx, r9
    and     rdx, rcx
    xor     r9, rdx                     ; h1 = mask ? g1 : h1
    add     r8, [rdi+16]
    adc     r9, [rdi+24]
    mov     [rsi], r8
    mov     [rsi+8], r9
    ret

; ---- constant-time 16-byte compare ----
global DECL(pompom_tag_eq)
DECL(pompom_tag_eq):
    mov     rax, [rdi]
    xor     rax, [rsi]
    mov     rdx, [rdi+8]
    xor     rdx, [rsi+8]
    or      rax, rdx
    sub     rax, 1                      ; CF = (diff == 0)
    sbb     eax, eax
    neg     eax
    ret

%ifndef MACOS
section .note.GNU-stack noalloc noexec nowrite progbits
%endif
