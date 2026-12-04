; pompom BLAKE3 compression -- x86_64, SSE2 only
;
; void pompom_b3_compress(const uint32_t cv[8], const uint8_t block[64],
;                         uint64_t counter, uint32_t block_len, uint32_t flags,
;                         uint32_t out[16])
;
; rdi=cv rsi=block rdx=counter ecx=block_len r8d=flags r9=out
; xmm0-3 are the four state rows. out may alias cv.
; Bit-exact with pompom_b3_compress_ref.

%include "x64_abi.inc"

; %1..%4 message word offsets for the four lanes -> %5
%macro GATHER 5
    movd      %5,   [rsi+%1]
    movd      xmm6, [rsi+%2]
    punpckldq %5,   xmm6
    movd      xmm7, [rsi+%3]
    movd      xmm6, [rsi+%4]
    punpckldq xmm7, xmm6
    punpcklqdq %5,  xmm7
%endmacro

%macro ROTR 2
    movdqa  xmm6, %1
    psrld   %1, %2
    pslld   xmm6, 32-%2
    por     %1, xmm6
%endmacro

; one half-G across all four columns: message in xmm4, rotations %1 (d), %2 (b)
%macro HALF 2
    paddd   xmm0, xmm4
    paddd   xmm0, xmm1
    pxor    xmm3, xmm0
%if %1 == 16
    pshuflw xmm3, xmm3, 0xB1
    pshufhw xmm3, xmm3, 0xB1
%else
    ROTR    xmm3, %1
%endif
    paddd   xmm2, xmm3
    pxor    xmm1, xmm2
    ROTR    xmm1, %2
%endmacro

section .rodata
align 16
b3_iv: dd 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A

section .text
FUNC pompom_b3_compress
    movdqu  xmm0, [rdi]
    movdqu  xmm1, [rdi+16]
    movdqa  xmm2, [rel b3_iv]
    movd    xmm3, edx
    shr     rdx, 32
    movd    xmm4, edx
    punpckldq xmm3, xmm4
    movd    xmm4, ecx
    movd    xmm5, r8d
    punpckldq xmm4, xmm5
    punpcklqdq xmm3, xmm4
    ; round 1: columns
    GATHER 0, 8, 16, 24, xmm4
    HALF 16, 12
    GATHER 4, 12, 20, 28, xmm4
    HALF 8, 7
    pshufd  xmm1, xmm1, 0x39
    pshufd  xmm2, xmm2, 0x4E
    pshufd  xmm3, xmm3, 0x93
    ; diagonals
    GATHER 32, 40, 48, 56, xmm4
    HALF 16, 12
    GATHER 36, 44, 52, 60, xmm4
    HALF 8, 7
    pshufd  xmm1, xmm1, 0x93
    pshufd  xmm2, xmm2, 0x4E
    pshufd  xmm3, xmm3, 0x39
    ; round 2: columns
    GATHER 8, 12, 28, 16, xmm4
    HALF 16, 12
    GATHER 24, 40, 0, 52, xmm4
    HALF 8, 7
    pshufd  xmm1, xmm1, 0x39
    pshufd  xmm2, xmm2, 0x4E
    pshufd  xmm3, xmm3, 0x93
    ; diagonals
    GATHER 4, 48, 36, 60, xmm4
    HALF 16, 12
    GATHER 44, 20, 56, 32, xmm4
    HALF 8, 7
    pshufd  xmm1, xmm1, 0x93
    pshufd  xmm2, xmm2, 0x4E
    pshufd  xmm3, xmm3, 0x39
    ; round 3: columns
    GATHER 12, 40, 52, 28, xmm4
    HALF 16, 12
    GATHER 16, 48, 8, 56, xmm4
    HALF 8, 7
    pshufd  xmm1, xmm1, 0x39
    pshufd  xmm2, xmm2, 0x4E
    pshufd  xmm3, xmm3, 0x93
    ; diagonals
    GATHER 24, 36, 44, 32, xmm4
    HALF 16, 12
    GATHER 20, 0, 60, 4, xmm4
    HALF 8, 7
    pshufd  xmm1, xmm1, 0x93
    pshufd  xmm2, xmm2, 0x4E
    pshufd  xmm3, xmm3, 0x39
    ; round 4: columns
    GATHER 40, 48, 56, 52, xmm4
    HALF 16, 12
    GATHER 28, 36, 12, 60, xmm4
    HALF 8, 7
    pshufd  xmm1, xmm1, 0x39
    pshufd  xmm2, xmm2, 0x4E
    pshufd  xmm3, xmm3, 0x93
    ; diagonals
    GATHER 16, 44, 20, 4, xmm4
    HALF 16, 12
    GATHER 0, 8, 32, 24, xmm4
    HALF 8, 7
    pshufd  xmm1, xmm1, 0x93
    pshufd  xmm2, xmm2, 0x4E
    pshufd  xmm3, xmm3, 0x39
    ; round 5: columns
    GATHER 48, 36, 60, 56, xmm4
    HALF 16, 12
    GATHER 52, 44, 40, 32, xmm4
    HALF 8, 7
    pshufd  xmm1, xmm1, 0x39
    pshufd  xmm2, xmm2, 0x4E
    pshufd  xmm3, xmm3, 0x93
    ; diagonals
    GATHER 28, 20, 0, 24, xmm4
    HALF 16, 12
    GATHER 8, 12, 4, 16, xmm4
    HALF 8, 7
    pshufd  xmm1, xmm1, 0x93
    pshufd  xmm2, xmm2, 0x4E
    pshufd  xmm3, xmm3, 0x39
    ; round 6: columns
    GATHER 36, 44, 32, 60, xmm4
    HALF 16, 12
    GATHER 56, 20, 48, 4, xmm4
    HALF 8, 7
    pshufd  xmm1, xmm1, 0x39
    pshufd  xmm2, xmm2, 0x4E
    pshufd  xmm3, xmm3, 0x93
    ; diagonals
    GATHER 52, 0, 8, 16, xmm4
    HALF 16, 12
    GATHER 12, 40, 24, 28, xmm4
    HALF 8, 7
    pshufd  xmm1, xmm1, 0x93
    pshufd  xmm2, xmm2, 0x4E
    pshufd  xmm3, xmm3, 0x39
    ; round 7: columns
    GATHER 44, 20, 4, 32, xmm4
    HALF 16, 12
    GATHER 60, 0, 36, 24, xmm4
    HALF 8, 7
    pshufd  xmm1, xmm1, 0x39
    pshufd  xmm2, xmm2, 0x4E
    pshufd  xmm3, xmm3, 0x93
    ; diagonals
    GATHER 56, 8, 12, 28, xmm4
    HALF 16, 12
    GATHER 40, 48, 16, 52, xmm4
    HALF 8, 7
    pshufd  xmm1, xmm1, 0x93
    pshufd  xmm2, xmm2, 0x4E
    pshufd  xmm3, xmm3, 0x39
    movdqu  xmm4, [rdi]
    movdqu  xmm5, [rdi+16]
    pxor    xmm4, xmm2
    pxor    xmm5, xmm3
    pxor    xmm0, xmm2
    pxor    xmm1, xmm3
    movdqu  [r9],    xmm0
    movdqu  [r9+16], xmm1
    movdqu  [r9+32], xmm4
    movdqu  [r9+48], xmm5
    pxor    xmm0, xmm0
    pxor    xmm1, xmm1
    pxor    xmm2, xmm2
    pxor    xmm3, xmm3
    pxor    xmm4, xmm4
    pxor    xmm5, xmm5
    pxor    xmm6, xmm6
    pxor    xmm7, xmm7
    ret
