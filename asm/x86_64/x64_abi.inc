;
; x64_abi.inc -- symbol naming + calling convention for the x86_64 NASM files.
;
; Every body is written once, against System V (args rdi rsi rdx rcx r8 r9).
; `FUNC name` opens one:
;
;   MACOS   (-f macho64 -DMACOS)  the body is `_name`.
;   ELF     (-f elf64)            the body is `name`.
;   WIN64   (-f win64 -DWIN64)    `name` is a thunk that saves what Win64 makes
;                                 callee-saved and SysV does not (rdi, rsi,
;                                 xmm6-15), moves the integer arguments into
;                                 SysV registers (Win64 rcx rdx r8 r9 and stack
;                                 args 5..6) and calls the body, `name_sysv`.
;                                 Integer and pointer arguments only.
;
; DECL(name) names a symbol as the object format spells it (an extern C
; function, or a body by its public name on MACOS/ELF).
;
; Same scheme as cutestack's GAS x64_abi.h (xcess, emmr-aes, catime) and
; sillystate's ss_x64_asm.h.
;

%ifdef MACOS
  %define DECL(x) _ %+ x
%else
  %define DECL(x) x
%endif

; ELF: mark the stack non-executable (else the linker assumes it is).
%ifndef MACOS
%ifndef WIN64
section .note.GNU-stack noalloc noexec nowrite progbits
%endif
%endif

%ifdef WIN64
%macro FUNC 1
global %1
%1:
    push    rdi
    push    rsi
    sub     rsp, 184                ; args 7-8 out, xmm6-15, pad: rsp = 0 mod 16
    movdqa  [rsp+16],  xmm6
    movdqa  [rsp+32],  xmm7
    movdqa  [rsp+48],  xmm8
    movdqa  [rsp+64],  xmm9
    movdqa  [rsp+80],  xmm10
    movdqa  [rsp+96],  xmm11
    movdqa  [rsp+112], xmm12
    movdqa  [rsp+128], xmm13
    movdqa  [rsp+144], xmm14
    movdqa  [rsp+160], xmm15
    mov     rdi, rcx
    mov     rsi, rdx
    mov     rdx, r8
    mov     rcx, r9
    mov     r8,  [rsp+240]          ; the caller's arg 5: entry rsp + 40
    mov     r9,  [rsp+248]
    call    %{1}_sysv
    movdqa  xmm6,  [rsp+16]
    movdqa  xmm7,  [rsp+32]
    movdqa  xmm8,  [rsp+48]
    movdqa  xmm9,  [rsp+64]
    movdqa  xmm10, [rsp+80]
    movdqa  xmm11, [rsp+96]
    movdqa  xmm12, [rsp+112]
    movdqa  xmm13, [rsp+128]
    movdqa  xmm14, [rsp+144]
    movdqa  xmm15, [rsp+160]
    add     rsp, 184
    pop     rsi
    pop     rdi
    ret
global %{1}_sysv
%{1}_sysv:
%endmacro
%else
%macro FUNC 1
global DECL(%1)
DECL(%1):
%endmacro
%endif
