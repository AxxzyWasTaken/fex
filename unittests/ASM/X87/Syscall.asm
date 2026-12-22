%ifdef CONFIG
{
  "RegData": {
    "RAX": "0x9ec2dd2e"
  },
  "MemoryRegions": {
    "0xe0000000": "0x10000"
  }
}
%endif

; A system call ends the translated code. The x87 registers, their tags and the top of the stack have to be right before it, whatever the same
; block did with them, and be the same after it. The expected value is from an x86 CPU.

%define TMP r15 + 0x100
%define ENV r15 + 0x200
%define CW r15 + 0x300

%macro MIX 1
  rol edi, 5
  xor edi, %1
  imul edi, edi, 0x01000193
%endmacro

%macro POPMIX 0
  fstp tword [TMP]
  MIX [TMP]
  MIX [TMP + 4]
  movzx eax, word [TMP + 8]
  MIX eax
%endmacro

; Top of the stack and tags. Only whether a register is empty, because the kind of its value depends on when the tag was calculated.
%macro STATEMIX 0
  fnstenv [ENV]
  mov eax, [ENV + 4]
  and eax, 0x3800
  MIX eax
  mov eax, [ENV + 8]
  mov edx, eax
  shr edx, 1
  and eax, edx
  and eax, 0x5555
  MIX eax
%endmacro

; getpid
%macro SYSTEMCALL 0
  mov eax, 39
  syscall
%endmacro

mov r15, 0xe0000000
lea rsp, [r15 + 0x8000]
mov edi, 0x811c9dc5
mov ebp, 0
.words:
fninit
lea rax, [rel words]
movzx eax, word [rax + rbp * 2]
mov [CW], ax
fldcw [CW]
mov ebx, 3
.again:

; Pushed before and popped after.
fldpi
SYSTEMCALL
POPMIX
STATEMIX

; Results of operations, more than one value.
fld tword [rel a]
fld tword [rel b]
fmul st1, st0
fadd dword [rel c]
SYSTEMCALL
POPMIX
SYSTEMCALL
POPMIX
STATEMIX

; Popped before.
fld1
fldl2e
fldz
SYSTEMCALL
fstp st0
SYSTEMCALL
STATEMIX
fstp tword [TMP + 16]
MIX [TMP + 16]
SYSTEMCALL
POPMIX
STATEMIX

; Exchanged, freed, changed in place, and moved top.
fld tword [rel a]
fld tword [rel b]
fld dword [rel c]
fxch st2
SYSTEMCALL
fchs
ffree st1
SYSTEMCALL
STATEMIX
fincstp
fdecstp
fdecstp
fincstp
SYSTEMCALL
POPMIX
fincstp
SYSTEMCALL
STATEMIX
POPMIX
STATEMIX

; Two calls without anything between them, and a comparison before one.
fld tword [rel a]
fcom dword [rel c]
SYSTEMCALL
SYSTEMCALL
fnstsw ax
and eax, 0x4500
MIX eax
POPMIX

dec ebx
jnz .again
inc ebp
cmp ebp, (words.end - words) / 2
jne .words
mov eax, edi
hlt

align 16
a: dq 0x9e06521462cfdb8d
dw 0x3fff
align 16
b: dq 0xaaaaaaaaaaaaaaab
dw 0x3ffd
c: dd 0.7
words:
dw 0x37f, 0x27f, 0x07f
.end:
