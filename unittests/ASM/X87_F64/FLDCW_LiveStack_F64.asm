%ifdef CONFIG
{
  "Env": { "FEX_X87REDUCEDPRECISION" : "1" },
  "RegData": {
    "RAX": "0x3ff6666666666667",
    "RBX": "0x3ff6666666666666",
    "RCX": "0x400d555555555557",
    "RDX": "0xbfd51eb851eb851e",
    "RSI": "0x400d555555555556",
    "RDI": "0xfffffffdfffffffe",
    "RBP": "0xfffffffe",
    "R8": "0x3ff199999999999a",
    "R9": "0x3ff0c7ebc96a56f5",
    "R10": "0x3ff0000000000000",
    "R14": "0x27f",
    "R15": "0x3800"
  }
}
%endif

; Changes the rounding mode while values are live on the x87 stack: they must survive, and each operation must use the mode that is
; current at its place. Everything is one block. Precision control is 53 bits, so the results are the same with reduced precision.
lea rsp, [rel stack_end]
fldcw [rel cw_near]
fld qword [rel a]
fld qword [rel b]

fldcw [rel cw_up]
fld st1
fadd st0, st1
fstp qword [rel res + 8 * 0]
fld st1
fdiv st0, st1
fldcw [rel cw_down]
fld st2
fadd st0, st2
fstp qword [rel res + 8 * 1]
; The quotient was rounded up before the change.
fstp qword [rel res + 8 * 2]
fld st1
fdiv st0, st1
fxch st2
fldcw [rel cw_zero]
; Stack: a, b, a / b rounded down
fld st0
fmul st0, st2
fchs
fldcw [rel cw_up]
fstp qword [rel res + 8 * 3]
fxch st2
fldcw [rel cw_near]
fstp qword [rel res + 8 * 4]
; Stack: b, a. A cast as compilers emit it: the mode is switched only for the store.
fld qword [rel c]
fld st0
fnstcw [rel cw_saved]
fldcw [rel cw_zero]
fistp dword [rel res + 8 * 5]
fldcw [rel cw_saved]
fist dword [rel res + 8 * 5 + 4]
fldcw [rel cw_up]
fistp dword [rel res + 8 * 6]
fldcw [rel cw_saved]
; An empty register, a value from before the last change on top of the stack, and a free of a register below it.
fxch st1
fldcw [rel cw_down]
ffree st1
fst qword [rel res + 8 * 7]
fincstp
fnstsw ax
and eax, 0x3800
mov r15d, eax
fdecstp
fsqrt
fstp qword [rel res + 8 * 8]
fincstp
fldcw [rel cw_near]
fld1
fstp qword [rel res + 8 * 9]
fnstcw [rel cw_saved]
movzx r14d, word [rel cw_saved]

mov rax, [rel res + 8 * 0]
mov rbx, [rel res + 8 * 1]
mov rcx, [rel res + 8 * 2]
mov rdx, [rel res + 8 * 3]
mov rsi, [rel res + 8 * 4]
mov rdi, [rel res + 8 * 5]
mov rbp, [rel res + 8 * 6]
mov r8, [rel res + 8 * 7]
mov r9, [rel res + 8 * 8]
mov r10, [rel res + 8 * 9]
hlt

align 4096
cw_near: dw 0x27f
cw_down: dw 0x67f
cw_up: dw 0xa7f
cw_zero: dw 0xe7f
cw_saved: dw 0
align 8
a: dq 1.1
b: dq 0.3
c: dq -2.7
res: times 10 dq 0
times 64 dq 0
stack_end:
