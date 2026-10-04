;
; pompom side-channel primitives — x86_64 (System V AMD64 ABI)
;
; void pompom_side_init(pompom_state_t *st, const uint8_t key[8],
;                       const uint8_t base[4], uint32_t seq)
;   rdi = st, rsi = key, rdx = base, ecx = seq
;   Bit-exact with pompom_init(st, key, base ^ BE32(seq)): seeds front/seed
;   from the XOR of the nonce bytes, t from the big-endian nonce, lanes from
;   the key, then runs the 4 warm-up blocks through pompom_blockN (the C
;   dispatcher in cipher.c — AES-NI asm or the XMM/scalar loop) and wipes the
;   discarded keystream.
;
; int  pompom_replay_check (const pompom_replay_t *w, uint32_t seq)
; void pompom_replay_commit(pompom_replay_t *w, uint32_t seq)
;   rdi = w, esi = seq. 64-bit sliding replay window. Leaf routines.
;
; pompom_state_t:  front@0, lane@1 (8), t@12 (u32), seed@16
; pompom_replay_t: top@0 (u32), bits@8 (u64)
; (both asserted in src/side.c)
;

%include "x64_abi.inc"

default rel

extern DECL(pompom_blockN)

section .text

; ---- per-packet state init ----
FUNC pompom_side_init
    mov     eax, [rdx]
    bswap   eax                     ; base as big-endian u32
    xor     eax, ecx                ; t = BE(nonce)
    mov     [rdi+12], eax

    ; seed = n0 ^ n1 ^ n2 ^ n3 = byte-fold of t
    mov     r8d, eax
    shr     r8d, 16
    xor     r8d, eax
    mov     r9d, r8d
    shr     r9d, 8
    xor     r8d, r9d
    mov     [rdi], r8b              ; front = seed
    mov     [rdi+16], r8b           ; seed

    mov     rax, [rsi]
    mov     [rdi+1], rax            ; lane[0..7] = key

    ; 4 warm-up blocks into a stack scratch (72 keeps rsp 16-aligned at the call)
%ifdef WIN64
    ; pompom_blockN is a Win64 C function: args in rcx rdx r8, and 32 bytes
    ; of shadow space below the scratch (104 = 32 + 72 keeps the alignment).
    sub     rsp, 104
    mov     rcx, rdi
    lea     rdx, [rsp+32]
    mov     r8d, 4
    call    pompom_blockN
    pxor    xmm0, xmm0
    movdqu  [rsp+32], xmm0
    movdqu  [rsp+48], xmm0
    movdqu  [rsp+64], xmm0
    movdqu  [rsp+80], xmm0
    add     rsp, 104
    ret
%else
    sub     rsp, 72
    mov     rsi, rsp
    mov     edx, 4
%ifdef MACOS
    call    DECL(pompom_blockN)
%else
    call    pompom_blockN wrt ..plt
%endif
    pxor    xmm0, xmm0
    movdqu  [rsp],    xmm0
    movdqu  [rsp+16], xmm0
    movdqu  [rsp+32], xmm0
    movdqu  [rsp+48], xmm0
    add     rsp, 72
    ret
%endif

; ---- replay window: check ----
FUNC pompom_replay_check
    xor     eax, eax
    test    esi, esi
    jz      .rc_ret                 ; seq 0 is never fresh
    mov     edx, [rdi]              ; top
    cmp     esi, edx
    ja      .rc_yes                 ; newer than anything seen
    sub     edx, esi                ; age
    cmp     edx, 64
    jae     .rc_ret                 ; fell out of the window
    mov     rcx, [rdi+8]
    bt      rcx, rdx
    setnc   al                      ; 1 if bit clear
.rc_ret:
    ret
.rc_yes:
    mov     eax, 1
    ret

; ---- replay window: commit ----
FUNC pompom_replay_commit
    mov     edx, [rdi]              ; top
    mov     rax, [rdi+8]            ; bits
    cmp     esi, edx
    jbe     .cm_old
    mov     ecx, esi
    sub     ecx, edx                ; shift = seq - top (>= 1)
    cmp     ecx, 64
    jae     .cm_clear
    shl     rax, cl
    jmp     .cm_set
.cm_clear:
    xor     eax, eax
.cm_set:
    or      rax, 1
    mov     [rdi], esi
    mov     [rdi+8], rax
    ret
.cm_old:
    sub     edx, esi                ; age
    cmp     edx, 64
    jae     .cm_ret
    bts     rax, rdx
    mov     [rdi+8], rax
.cm_ret:
    ret

; ---- selective-ack scoreboard merge ----
; int pompom_sack_merge(pompom_sack_t *s, uint32_t rtop, uint64_t rbits,
;                       uint64_t *newly_acked, uint64_t *newly_lost)
;   rdi = s, esi = rtop, rdx = rbits, rcx = &newly_acked, r8 = &newly_lost
FUNC pompom_sack_merge
    mov     r9, rcx                 ; free cl for shifts
    mov     eax, [rdi]              ; top
    cmp     esi, eax
    jb      .sm_stale
    mov     r10, [rdi+8]            ; acked
    mov     r11, [rdi+16]           ; lost
    mov     ecx, esi
    sub     ecx, eax                ; sh
    cmp     ecx, 64
    jae     .sm_reset
    shl     r10, cl
    shl     r11, cl
    jmp     .sm_valid
.sm_reset:
    xor     r10d, r10d
    xor     r11d, r11d
.sm_valid:
    ; valid = rtop >= 64 ? ~0 : (1 << rtop) - 1
    mov     rax, -1
    cmp     esi, 64
    jae     .sm_have_valid
    mov     ecx, esi
    mov     eax, 1
    shl     rax, cl
    dec     rax
.sm_have_valid:
    mov     rcx, r10
    not     rcx
    and     rcx, rdx                ; rbits & ~acked
    and     rcx, rax                ; newly_acked
    or      r10, rcx
    mov     rdx, r10
    or      rdx, r11                ; resolved
    not     rdx
    and     rdx, rax                ; valid & ~resolved
    and     rdx, -8                 ; age >= POMPOM_SACK_REORDER (3)
    or      r11, rdx
    mov     [rdi], esi
    mov     [rdi+8], r10
    mov     [rdi+16], r11
    mov     [r9], rcx
    mov     [r8], rdx
    xor     eax, eax
    ret
.sm_stale:
    mov     eax, -1
    ret

%ifndef MACOS
section .note.GNU-stack noalloc noexec nowrite progbits
%endif
