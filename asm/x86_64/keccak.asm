;
; pompom_keccak_f1600 -- x86_64 (System V AMD64 ABI)
;
; void pompom_keccak_f1600(uint64_t st[25])
;
; A direct translation of src/sha3.c's weak C reference
; (pompom_keccak_f1600_ref): theta, rho+pi (fused, same as the C),
; chi, iota -- 24 rounds. Only the round constant (iota) varies by
; round, so only that step is a runtime table lookup; theta/rho+pi/
; chi are compile-time-fixed (Keccak's lane permutation and rotation
; amounts never depend on round or data), so every offset/rotation
; below is a literal -- see asm/arm/keccak.S for the derivation (same
; PI[]/RHO[] tables, same reasoning, mirrored here).
;
; src/sha3.c declares pompom_keccak_f1600 __attribute__((weak)) for
; exactly this: a strong definition here overrides it at link time.
; pompom_keccak_f1600_ref (src/sha3.c, always built) is what this is
; checked against.
;

%include "x64_abi.inc"

default rel

section .text

FUNC pompom_keccak_f1600
    ; SysV callee-saved regs used below as scratch (rbx, r12-r15) --
    ; save/restore around the whole body.
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    ; rdi = st (persists). rcx = round index 0..23. rdx = RC table base.
    lea     rdx, [rel keccak_rc]
    xor     ecx, ecx

.round:
    ; ---- theta: c[x] = st[x] ^ st[x+5] ^ st[x+10] ^ st[x+15] ^ st[x+20] ----
    mov     r8,  [rdi+0]
    mov     r9,  [rdi+40]
    mov     r10, [rdi+80]
    mov     r11, [rdi+120]
    mov     r12, [rdi+160]
    xor     r8,  r9
    xor     r8,  r10
    xor     r8,  r11
    xor     r8,  r12              ; c0 -> r8

    mov     r9,  [rdi+8]
    mov     r10, [rdi+48]
    mov     r11, [rdi+88]
    mov     r12, [rdi+128]
    mov     r13, [rdi+168]
    xor     r9,  r10
    xor     r9,  r11
    xor     r9,  r12
    xor     r9,  r13              ; c1 -> r9

    mov     r10, [rdi+16]
    mov     r11, [rdi+56]
    mov     r12, [rdi+96]
    mov     r13, [rdi+136]
    mov     r14, [rdi+176]
    xor     r10, r11
    xor     r10, r12
    xor     r10, r13
    xor     r10, r14              ; c2 -> r10

    mov     r11, [rdi+24]
    mov     r12, [rdi+64]
    mov     r13, [rdi+104]
    mov     r14, [rdi+144]
    mov     r15, [rdi+184]
    xor     r11, r12
    xor     r11, r13
    xor     r11, r14
    xor     r11, r15              ; c3 -> r11

    mov     r12, [rdi+32]
    mov     r13, [rdi+72]
    mov     r14, [rdi+112]
    mov     r15, [rdi+152]
    mov     rax, [rdi+192]
    xor     r12, r13
    xor     r12, r14
    xor     r12, r15
    xor     r12, rax              ; c4 -> r12

    ; d[x] = c[(x+4)%5] ^ rotl(c[(x+1)%5],1)   (c0..c4 in r8..r12)
    mov     r14, r9
    rol     r14, 1                ; rotl(c1,1)
    xor     r14, r12              ; d0 = c4 ^ rotl(c1,1) -> r14
    mov     r15, r10
    rol     r15, 1                ; rotl(c2,1)
    xor     r15, r8               ; d1 = c0 ^ rotl(c2,1) -> r15
    mov     rax, r11
    rol     rax, 1                ; rotl(c3,1)
    xor     rax, r9               ; d2 = c1 ^ rotl(c3,1) -> rax
    mov     rbx, r12
    rol     rbx, 1                ; rotl(c4,1)
    xor     rbx, r10              ; d3 = c2 ^ rotl(c4,1) -> rbx
    mov     r13, r8
    rol     r13, 1                ; rotl(c0,1)
    xor     r13, r11              ; d4 = c3 ^ rotl(c0,1) -> r13
    ; d0=r14 d1=r15 d2=rax d3=rbx d4=r13

    ; st[y+x] ^= d[x] for every (x,y); same offsets as the theta loads above
    xor     qword [rdi+0],   r14
    xor     qword [rdi+40],  r14
    xor     qword [rdi+80],  r14
    xor     qword [rdi+120], r14
    xor     qword [rdi+160], r14

    xor     qword [rdi+8],   r15
    xor     qword [rdi+48],  r15
    xor     qword [rdi+88],  r15
    xor     qword [rdi+128], r15
    xor     qword [rdi+168], r15

    xor     qword [rdi+16],  rax
    xor     qword [rdi+56],  rax
    xor     qword [rdi+96],  rax
    xor     qword [rdi+136], rax
    xor     qword [rdi+176], rax

    xor     qword [rdi+24],  rbx
    xor     qword [rdi+64],  rbx
    xor     qword [rdi+104], rbx
    xor     qword [rdi+144], rbx
    xor     qword [rdi+184], rbx

    xor     qword [rdi+32],  r13
    xor     qword [rdi+72],  r13
    xor     qword [rdi+112], r13
    xor     qword [rdi+152], r13
    xor     qword [rdi+192], r13

    ; ---- rho + pi (fused, same as the C): t = st[1]; for each step,
    ; tmp = st[PI[i]]; st[PI[i]] = rotl(t, RHO[i]); t = tmp. ----
    mov     r8, [rdi+8]           ; t = st[1]

    mov     r9, [rdi+80]  ; tmp
    mov     r10, r8
    rol     r10, 1
    mov     [rdi+80], r10
    mov     r8, r9

    mov     r9, [rdi+56]
    mov     r10, r8
    rol     r10, 3
    mov     [rdi+56], r10
    mov     r8, r9

    mov     r9, [rdi+88]
    mov     r10, r8
    rol     r10, 6
    mov     [rdi+88], r10
    mov     r8, r9

    mov     r9, [rdi+136]
    mov     r10, r8
    rol     r10, 10
    mov     [rdi+136], r10
    mov     r8, r9

    mov     r9, [rdi+144]
    mov     r10, r8
    rol     r10, 15
    mov     [rdi+144], r10
    mov     r8, r9

    mov     r9, [rdi+24]
    mov     r10, r8
    rol     r10, 21
    mov     [rdi+24], r10
    mov     r8, r9

    mov     r9, [rdi+40]
    mov     r10, r8
    rol     r10, 28
    mov     [rdi+40], r10
    mov     r8, r9

    mov     r9, [rdi+128]
    mov     r10, r8
    rol     r10, 36
    mov     [rdi+128], r10
    mov     r8, r9

    mov     r9, [rdi+64]
    mov     r10, r8
    rol     r10, 45
    mov     [rdi+64], r10
    mov     r8, r9

    mov     r9, [rdi+168]
    mov     r10, r8
    rol     r10, 55
    mov     [rdi+168], r10
    mov     r8, r9

    mov     r9, [rdi+192]
    mov     r10, r8
    rol     r10, 2
    mov     [rdi+192], r10
    mov     r8, r9

    mov     r9, [rdi+32]
    mov     r10, r8
    rol     r10, 14
    mov     [rdi+32], r10
    mov     r8, r9

    mov     r9, [rdi+120]
    mov     r10, r8
    rol     r10, 27
    mov     [rdi+120], r10
    mov     r8, r9

    mov     r9, [rdi+184]
    mov     r10, r8
    rol     r10, 41
    mov     [rdi+184], r10
    mov     r8, r9

    mov     r9, [rdi+152]
    mov     r10, r8
    rol     r10, 56
    mov     [rdi+152], r10
    mov     r8, r9

    mov     r9, [rdi+104]
    mov     r10, r8
    rol     r10, 8
    mov     [rdi+104], r10
    mov     r8, r9

    mov     r9, [rdi+96]
    mov     r10, r8
    rol     r10, 25
    mov     [rdi+96], r10
    mov     r8, r9

    mov     r9, [rdi+16]
    mov     r10, r8
    rol     r10, 43
    mov     [rdi+16], r10
    mov     r8, r9

    mov     r9, [rdi+160]
    mov     r10, r8
    rol     r10, 62
    mov     [rdi+160], r10
    mov     r8, r9

    mov     r9, [rdi+112]
    mov     r10, r8
    rol     r10, 18
    mov     [rdi+112], r10
    mov     r8, r9

    mov     r9, [rdi+176]
    mov     r10, r8
    rol     r10, 39
    mov     [rdi+176], r10
    mov     r8, r9

    mov     r9, [rdi+72]
    mov     r10, r8
    rol     r10, 61
    mov     [rdi+72], r10
    mov     r8, r9

    mov     r9, [rdi+48]
    mov     r10, r8
    rol     r10, 20
    mov     [rdi+48], r10
    mov     r8, r9

    mov     r9, [rdi+8]
    mov     r10, r8
    rol     r10, 44
    mov     [rdi+8], r10
    mov     r8, r9

    ; ---- chi: for each row y, st[y+x] = row[x] ^ (~row[(x+1)%5] & row[(x+2)%5])
    ; NOT/AND has no single fused x86 instruction like ARM's BIC, so this
    ; uses rax as a scratch "not row[a]" before ANDing with row[b]. ----
%macro CHI_ROW 1
    mov     r8,  [rdi+%1+0]
    mov     r9,  [rdi+%1+8]
    mov     r10, [rdi+%1+16]
    mov     r11, [rdi+%1+24]
    mov     r12, [rdi+%1+32]

    mov     rax, r9
    not     rax
    and     rax, r10
    xor     rax, r8
    mov     [rdi+%1+0], rax

    mov     rax, r10
    not     rax
    and     rax, r11
    xor     rax, r9
    mov     [rdi+%1+8], rax

    mov     rax, r11
    not     rax
    and     rax, r12
    xor     rax, r10
    mov     [rdi+%1+16], rax

    mov     rax, r12
    not     rax
    and     rax, r8
    xor     rax, r11
    mov     [rdi+%1+24], rax

    mov     rax, r8
    not     rax
    and     rax, r9
    xor     rax, r12
    mov     [rdi+%1+32], rax
%endmacro

    CHI_ROW 0
    CHI_ROW 40
    CHI_ROW 80
    CHI_ROW 120
    CHI_ROW 160

    ; ---- iota: st[0] ^= RC[round] (the one round-dependent step) ----
    mov     r8, [rdx+rcx*8]
    xor     qword [rdi+0], r8

    inc     rcx
    cmp     rcx, 24
    jb      .round

    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

section .rodata
align 8
keccak_rc:
    dq 0x0000000000000001, 0x0000000000008082
    dq 0x800000000000808a, 0x8000000080008000
    dq 0x000000000000808b, 0x0000000080000001
    dq 0x8000000080008081, 0x8000000000008009
    dq 0x000000000000008a, 0x0000000000000088
    dq 0x0000000080008009, 0x000000008000000a
    dq 0x000000008000808b, 0x800000000000008b
    dq 0x8000000000008089, 0x8000000000008003
    dq 0x8000000000008002, 0x8000000000000080
    dq 0x000000000000800a, 0x800000008000000a
    dq 0x8000000080008081, 0x8000000000008080
    dq 0x0000000080000001, 0x8000000080008008
