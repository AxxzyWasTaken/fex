%ifdef CONFIG
{
  "HostFeatures": ["SSE4.1"],
  "RegData": {
    "XMM0": ["0xbfec0f84ca8097c8", "0x1111111122222222"],
    "XMM1": ["0x0000000000000000", "0x3333333344444444"],
    "XMM2": ["0x4015000000000000", "0x5555555566666666"],
    "XMM3": ["0x9999999940900000", "0x7777777788888888"],
    "XMM4": ["0x40fc000040fc0000", "0xbbbbbbbbcccccccc"],
    "XMM5": ["0xdddddddd40900000", "0xeeeeeeeeffffffff"],
    "XMM6": ["0x3ffe000000000000", "0x4023000000000000"],
    "XMM7": ["0x404d880000000000", "0xc031000000000000"],
    "XMM8": ["0x9999999941230000", "0x7777777788888888"],
    "XMM9": ["0x4025000000000000", "0x7777777788888888"],
    "XMM10": ["0x4053b00000000000", "0x4023000000000000"],
    "XMM11": ["0x400c000000000000", "0xc031000000000000"],
    "XMM12": ["0xbff0000000000000", "0x3333333344444444"],
    "XMM13": ["0x402c00003fc00000", "0x4023000000000000"],
    "XMM14": ["0x4015000040900000", "0xbbbbbbbbcccccccc"],
    "XMM15": ["0x4026800000000000", "0x4026800000000000"]
  }
}
%endif

; Chains of scalar floating-point instructions on registers whose upper bits are not zero. Every instruction keeps those bits.
; The expected values come from an x86 CPU.

lea rdx, [rel .data]
mov r8, 0xe0000000
mov rcx, 3
; A jump back to the start, so that nothing is known about the upper halves.
.again:
movaps xmm0, [rdx]
movaps xmm1, [rdx + 16]
movaps xmm2, [rdx + 32]
movaps xmm3, [rdx + 48]
movaps xmm4, [rdx + 64]
movaps xmm5, [rdx + 80]
movaps xmm6, [rdx + 96]
movaps xmm7, [rdx + 112]
xor eax, eax
jmp .chain

align 16
.chain:
; Each result only feeds the next instruction. Only the last one has to end up in the register.
mulsd xmm0, xmm1
addsd xmm0, xmm2
sqrtsd xmm0, xmm0
subsd xmm0, xmm1
divsd xmm0, xmm2
; The same for floats, with an access to memory in between, and one that reads the whole register.
mulss xmm3, xmm4
addss xmm3, xmm5
addss xmm3, [rdx + 4]
movaps xmm8, xmm3
mulss xmm3, xmm3
movaps xmm9, xmm3
subss xmm3, xmm4
minss xmm3, xmm5
maxss xmm3, xmm4
; Copies ahead of the operation, and results that are overwritten as a whole.
movaps xmm10, xmm6
mulsd xmm10, xmm7
addsd xmm10, xmm6
movaps xmm11, xmm6
mulsd xmm11, xmm11
movaps xmm12, xmm11
addsd xmm11, xmm12
addsd xmm10, xmm11
movaps xmm11, xmm7
addsd xmm12, xmm7
movaps xmm12, xmm1
subsd xmm12, xmm11
; Different element sizes in one register.
movaps xmm13, xmm6
addsd xmm13, xmm7
addss xmm13, xmm4
addsd xmm13, xmm6
movaps xmm14, xmm4
addss xmm14, xmm5
addsd xmm14, xmm6
addss xmm14, xmm5
; The upper half matters in the middle of the chain.
addsd xmm7, xmm6
unpckhpd xmm15, xmm7
addsd xmm7, xmm1
unpcklpd xmm15, xmm7
mulsd xmm7, xmm6
; Results that go to flags, to general registers and to memory.
addsd xmm6, xmm1
ucomisd xmm6, xmm7
seta al
mulsd xmm6, xmm2
cvttsd2si rbx, xmm6
subsd xmm6, xmm1
movsd [r8], xmm6
addsd xmm6, xmm2
cvtsd2ss xmm5, xmm6
addss xmm5, xmm4
cvtss2sd xmm2, xmm5
addsd xmm2, xmm6
roundsd xmm1, xmm2, 1
addsd xmm1, xmm6
movq rsi, xmm1
cmpltsd xmm1, xmm2
cmpunordss xmm4, xmm5
cmpneqss xmm4, xmm3
movss xmm4, xmm5
addss xmm4, xmm3
shufps xmm4, xmm4, 0xe0
rcpss xmm5, xmm14
movss xmm5, xmm14
movsd xmm9, xmm2
addsd xmm9, xmm9
dec rcx
jnz .again

hlt

align 32
.data:
dq 0x3ff8000000000000, 0x1111111122222222
dq 0x4004000000000000, 0x3333333344444444
dq 0x3fe0000000000000, 0x5555555566666666
dq 0x9999999940200000, 0x7777777788888888
dq 0xaaaaaaaa3fc00000, 0xbbbbbbbbcccccccc
dq 0xdddddddd40900000, 0xeeeeeeeeffffffff
dq 0x4015000000000000, 0x4023000000000000
dq 0x400c000000000000, 0xc031000000000000
