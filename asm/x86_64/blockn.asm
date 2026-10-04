;
; pompom batched keystream generator — x86_64 (SSSE3 + AES-NI)
;
; void pompom_blockN(pompom_state_t *st, uint8_t *ks, uint32_t nblocks)
;
; System V AMD64 ABI: rdi = st, rsi = ks, edx = nblocks
;
; Generates nblocks * 16 bytes of keystream into ks, bit-exact with calling
; the C pompom_block() nblocks times. The whole cipher state (front, lane[8],
; t) is kept resident across all blocks (front in r8b, t in r9d, the 8 lanes
; in a red-zone scratch slot), and every cascade constant (scatter/gather
; masks, salts, AES zero key, S-box base) is loaded ONCE before the loop.
;
; This mirrors the arm64 asm/arm/blockn.S and reuses the exact cascade recipe
; from asm/x86_64/cascade_simd.asm: per-lane rotation is scalar (x86 has no
; per-byte variable shift), scatter/gather via SSSE3 PSHUFB, S-box via AES-NI
; AESENCLAST / AESDECLAST.
;
; pompom_state_t layout: front@0 (u8), lane@1 (8xu8), t@12 (u32).
;
; No CALL is made, so the 128-byte System V red zone below rsp is used for the
; lane scratch (LANE = [rsp-16], 8 bytes). rsp is never modified (on Win64,
; which has no red zone, the body moves rsp down 16 instead; see RZ).
;

%include "x64_abi.inc"

default rel

; ---- Constant data (16-byte aligned for SSE) ----

section .data

align 16
ppN_x_salts:
    db 0x53,0x91,0x1F,0xA6, 0x72,0xE8,0x3D,0xF4, 0,0,0,0, 0,0,0,0
align 16
ppN_y_salts:
    db 0xCA,0x3E,0x87,0xD1, 0x4E,0x59,0xB5,0x26, 0,0,0,0, 0,0,0,0
align 16
ppN_even_scatter:
    db 0,2,4,6, 0x80,0x80,0x80,0x80, 0x80,0x80,0x80,0x80, 0x80,0x80,0x80,0x80
align 16
ppN_odd_scatter:
    db 1,3,5,7, 0x80,0x80,0x80,0x80, 0x80,0x80,0x80,0x80, 0x80,0x80,0x80,0x80
align 16
ppN_aese_gather:
    db 0,13,10,7, 0x80,0x80,0x80,0x80, 0x80,0x80,0x80,0x80, 0x80,0x80,0x80,0x80
align 16
ppN_aesd_gather:
    db 0,5,10,15, 0x80,0x80,0x80,0x80, 0x80,0x80,0x80,0x80, 0x80,0x80,0x80,0x80

align 16
ppN_sbox_x:
    db 0x63,0x7c,0x77,0x7b, 0xf2,0x6b,0x6f,0xc5, 0x30,0x01,0x67,0x2b, 0xfe,0xd7,0xab,0x76
    db 0xca,0x82,0xc9,0x7d, 0xfa,0x59,0x47,0xf0, 0xad,0xd4,0xa2,0xaf, 0x9c,0xa4,0x72,0xc0
    db 0xb7,0xfd,0x93,0x26, 0x36,0x3f,0xf7,0xcc, 0x34,0xa5,0xe5,0xf1, 0x71,0xd8,0x31,0x15
    db 0x04,0xc7,0x23,0xc3, 0x18,0x96,0x05,0x9a, 0x07,0x12,0x80,0xe2, 0xeb,0x27,0xb2,0x75
    db 0x09,0x83,0x2c,0x1a, 0x1b,0x6e,0x5a,0xa0, 0x52,0x3b,0xd6,0xb3, 0x29,0xe3,0x2f,0x84
    db 0x53,0xd1,0x00,0xed, 0x20,0xfc,0xb1,0x5b, 0x6a,0xcb,0xbe,0x39, 0x4a,0x4c,0x58,0xcf
    db 0xd0,0xef,0xaa,0xfb, 0x43,0x4d,0x33,0x85, 0x45,0xf9,0x02,0x7f, 0x50,0x3c,0x9f,0xa8
    db 0x51,0xa3,0x40,0x8f, 0x92,0x9d,0x38,0xf5, 0xbc,0xb6,0xda,0x21, 0x10,0xff,0xf3,0xd2
    db 0xcd,0x0c,0x13,0xec, 0x5f,0x97,0x44,0x17, 0xc4,0xa7,0x7e,0x3d, 0x64,0x5d,0x19,0x73
    db 0x60,0x81,0x4f,0xdc, 0x22,0x2a,0x90,0x88, 0x46,0xee,0xb8,0x14, 0xde,0x5e,0x0b,0xdb
    db 0xe0,0x32,0x3a,0x0a, 0x49,0x06,0x24,0x5c, 0xc2,0xd3,0xac,0x62, 0x91,0x95,0xe4,0x79
    db 0xe7,0xc8,0x37,0x6d, 0x8d,0xd5,0x4e,0xa9, 0x6c,0x56,0xf4,0xea, 0x65,0x7a,0xae,0x08
    db 0xba,0x78,0x25,0x2e, 0x1c,0xa6,0xb4,0xc6, 0xe8,0xdd,0x74,0x1f, 0x4b,0xbd,0x8b,0x8a
    db 0x70,0x3e,0xb5,0x66, 0x48,0x03,0xf6,0x0e, 0x61,0x35,0x57,0xb9, 0x86,0xc1,0x1d,0x9e
    db 0xe1,0xf8,0x98,0x11, 0x69,0xd9,0x8e,0x94, 0x9b,0x1e,0x87,0xe9, 0xce,0x55,0x28,0xdf
    db 0x8c,0xa1,0x89,0x0d, 0xbf,0xe6,0x42,0x68, 0x41,0x99,0x2d,0x0f, 0xb0,0x54,0xbb,0x16

; ---- Text ----

section .text

; LANE scratch base. LANE[i] = [rsp+RZ+i]: the SysV red zone (rsp-16) on
; macOS/ELF. Win64 has no red zone, so there the body moves rsp down 16 on
; entry and the slot is [rsp+0] (no CALL is made either way).
%ifdef WIN64
  %define RZ 0
%else
  %define RZ -16
%endif

; One full block. Consumes r8b=front, r9d=t, LANE[]=lane; writes 16B at [rsi];
; advances rsi by 16. Clobbers rax, rcx, xmm1..xmm3.
%macro PP_BLK 0
    ; ---- cascade_x: ROL per lane {1,2,3,4,5,6,7,5} ----
    rol     byte [rsp+RZ+0], 1
    rol     byte [rsp+RZ+1], 2
    rol     byte [rsp+RZ+2], 3
    rol     byte [rsp+RZ+3], 4
    rol     byte [rsp+RZ+4], 5
    rol     byte [rsp+RZ+5], 6
    rol     byte [rsp+RZ+6], 7
    rol     byte [rsp+RZ+7], 5
    movq    xmm1, [rsp+RZ]
    pxor    xmm1, xmm12             ; ^ x_salts
    movdqa  xmm2, xmm1
    pshufb  xmm2, xmm8              ; even_scatter
    movdqa  xmm3, xmm1
    pshufb  xmm3, xmm9              ; odd_scatter
    aesenclast xmm2, xmm14         ; even: forward SubBytes
    aesdeclast xmm3, xmm14         ; odd:  inverse SubBytes
    pshufb  xmm2, xmm10             ; aese_gather
    pshufb  xmm3, xmm11             ; aesd_gather
    punpcklbw xmm2, xmm3
    movq    [rsp+RZ], xmm2

    ; ---- time-mix: lane[i] ^= rol8((t >> (i&3)) & 0xff, yrot[i]) ----
    ; yrot = {1,3,5,2,7,4,6,1}
    mov     eax, r9d
    rol     al, 1
    xor     [rsp+RZ+0], al
    mov     eax, r9d
    shr     eax, 1
    rol     al, 3
    xor     [rsp+RZ+1], al
    mov     eax, r9d
    shr     eax, 2
    rol     al, 5
    xor     [rsp+RZ+2], al
    mov     eax, r9d
    shr     eax, 3
    rol     al, 2
    xor     [rsp+RZ+3], al
    mov     eax, r9d
    rol     al, 7
    xor     [rsp+RZ+4], al
    mov     eax, r9d
    shr     eax, 1
    rol     al, 4
    xor     [rsp+RZ+5], al
    mov     eax, r9d
    shr     eax, 2
    rol     al, 6
    xor     [rsp+RZ+6], al
    mov     eax, r9d
    shr     eax, 3
    rol     al, 1
    xor     [rsp+RZ+7], al

    ; ---- cascade_y: ROR per lane {1,3,5,2,7,4,6,1}, S-boxes swapped ----
    ror     byte [rsp+RZ+0], 1
    ror     byte [rsp+RZ+1], 3
    ror     byte [rsp+RZ+2], 5
    ror     byte [rsp+RZ+3], 2
    ror     byte [rsp+RZ+4], 7
    ror     byte [rsp+RZ+5], 4
    ror     byte [rsp+RZ+6], 6
    ror     byte [rsp+RZ+7], 1
    movq    xmm1, [rsp+RZ]
    pxor    xmm1, xmm13             ; ^ y_salts
    movdqa  xmm2, xmm1
    pshufb  xmm2, xmm8              ; even_scatter
    movdqa  xmm3, xmm1
    pshufb  xmm3, xmm9              ; odd_scatter
    aesdeclast xmm2, xmm14         ; even: inverse (swapped vs X)
    aesenclast xmm3, xmm14         ; odd:  forward
    pshufb  xmm2, xmm11             ; aesd_gather (swapped)
    pshufb  xmm3, xmm10             ; aese_gather
    punpcklbw xmm2, xmm3
    movq    [rsp+RZ], xmm2

    ; ---- front = sbox_x[ rol8(front ^ lane[0], 3) ^ 0xB7 ] ----
    ; lane[0] here is post-cascade_y (pre-mix)
    mov     al, [rsp+RZ+0]
    xor     al, r8b
    rol     al, 3
    xor     al, 0xB7
    movzx   eax, al
    movzx   r8d, byte [r10+rax]     ; new front

    ; ---- mix = front ^ lane[0..7]; lane[i] ^= mix ----
    mov     al, r8b
    xor     al, [rsp+RZ+0]
    xor     al, [rsp+RZ+1]
    xor     al, [rsp+RZ+2]
    xor     al, [rsp+RZ+3]
    xor     al, [rsp+RZ+4]
    xor     al, [rsp+RZ+5]
    xor     al, [rsp+RZ+6]
    xor     al, [rsp+RZ+7]
    xor     [rsp+RZ+0], al
    xor     [rsp+RZ+1], al
    xor     [rsp+RZ+2], al
    xor     [rsp+RZ+3], al
    xor     [rsp+RZ+4], al
    xor     [rsp+RZ+5], al
    xor     [rsp+RZ+6], al
    xor     [rsp+RZ+7], al

    inc     r9d                     ; t++

    ; ---- extract keystream (post-mix lanes m0..m7, new front r8b, new t r9d) ----
    ; ks[0] = front
    mov     [rsi+0], r8b
    ; ks[1..8] = m0..m7
    mov     al, [rsp+RZ+0]
    mov     [rsi+1], al
    mov     al, [rsp+RZ+1]
    mov     [rsi+2], al
    mov     al, [rsp+RZ+2]
    mov     [rsi+3], al
    mov     al, [rsp+RZ+3]
    mov     [rsi+4], al
    mov     al, [rsp+RZ+4]
    mov     [rsi+5], al
    mov     al, [rsp+RZ+5]
    mov     [rsi+6], al
    mov     al, [rsp+RZ+6]
    mov     [rsi+7], al
    mov     al, [rsp+RZ+7]
    mov     [rsi+8], al
    ; ks[9] = m0 ^ m3 ^ (t & 0xff)
    mov     al, [rsp+RZ+0]
    xor     al, [rsp+RZ+3]
    xor     al, r9b
    mov     [rsi+9], al
    ; ks[10] = m1 ^ front ^ (t >> 8)
    mov     al, [rsp+RZ+1]
    xor     al, r8b
    mov     ecx, r9d
    shr     ecx, 8
    xor     al, cl
    mov     [rsi+10], al
    ; ks[11] = m2 ^ m6
    mov     al, [rsp+RZ+2]
    xor     al, [rsp+RZ+6]
    mov     [rsi+11], al
    ; ks[12] = m4 ^ m7
    mov     al, [rsp+RZ+4]
    xor     al, [rsp+RZ+7]
    mov     [rsi+12], al
    ; ks[13] = m5 ^ front
    mov     al, [rsp+RZ+5]
    xor     al, r8b
    mov     [rsi+13], al
    ; ks[14] = m0 ^ m7 ^ (t * 13)
    mov     al, [rsp+RZ+0]
    xor     al, [rsp+RZ+7]
    imul    ecx, r9d, 13
    xor     al, cl
    mov     [rsi+14], al
    ; ks[15] = m2 ^ m5 ^ (t * 7)
    mov     al, [rsp+RZ+2]
    xor     al, [rsp+RZ+5]
    imul    ecx, r9d, 7
    xor     al, cl
    mov     [rsi+15], al

    add     rsi, 16
%endmacro

; NOTE: this routine unconditionally uses AES-NI (AESENCLAST/AESDECLAST).
; It must only be called on CPUs where AES-NI is present — the C dispatcher
; in cipher.c (pompom_blockN) gates it behind POMPOM_ACCEL_AESNI and otherwise
; loops the single-block path (which uses the SSE2/XMM or scalar cascade).
FUNC pompom_blockN_aesni
    test    edx, edx
    jz      .ret
%ifdef WIN64
    sub     rsp, 16                 ; LANE scratch above rsp (no red zone)
%endif

    ; ---- load cascade constants once ----
    lea     r10, [rel ppN_sbox_x]
    movdqa  xmm8,  [rel ppN_even_scatter]
    movdqa  xmm9,  [rel ppN_odd_scatter]
    movdqa  xmm10, [rel ppN_aese_gather]
    movdqa  xmm11, [rel ppN_aesd_gather]
    movdqa  xmm12, [rel ppN_x_salts]
    movdqa  xmm13, [rel ppN_y_salts]
    pxor    xmm14, xmm14            ; AES zero key

    ; ---- load state once ----
    movzx   r8d, byte [rdi]         ; front
    mov     r9d, [rdi+12]           ; t
    mov     rax, [rdi+1]            ; lane[0..7] (unaligned load)
    mov     [rsp+RZ], rax           ; -> red-zone LANE scratch

.loop:
    PP_BLK
    dec     edx
    jnz     .loop

    ; ---- store state back ----
    mov     [rdi], r8b
    mov     [rdi+12], r9d
    mov     rax, [rsp+RZ]
    mov     [rdi+1], rax
%ifdef WIN64
    add     rsp, 16
%endif

.ret:
    ret
