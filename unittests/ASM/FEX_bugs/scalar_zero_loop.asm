%ifdef CONFIG
{
  "HostFeatures": ["SSE4.1"],
  "RegData": {
    "XMM0": ["0x0000000041a00000", "0x0000000000000000"],
    "XMM1": ["0xc020000000000000", "0x0000000000000000"],
    "XMM2": ["0x00000000c0400000", "0x0000000000000000"],
    "XMM3": ["0x0000000041100000", "0x0000000000000000"],
    "XMM4": ["0x00000000408f1bbd", "0x0000000000000000"],
    "XMM5": ["0x401c000000000000", "0x0000000000000000"],
    "XMM6": ["0x0000000043340000", "0x5152535455565758"],
    "XMM7": ["0x40515c9380000000", "0x4142434440000000"],
    "XMM8": ["0x0000000000245100", "0x0000000000000000"],
    "XMM9": ["0x0000000000000000", "0x0000000000000000"],
    "XMM10": ["0x4142434400000000", "0x5152535455565758"],
    "XMM11": ["0x5556575841424344", "0x81c0000051525354"],
    "XMM12": ["0x0000000000000000", "0x0000000000000000"],
    "XMM13": ["0x41a0000041ac0000", "0x4108000041a00000"],
    "XMM14": ["0x4142434440e00000", "0x0000000000000000"],
    "XMM15": ["0x0000954c596af110", "0x0000000000000000"]
  }
}
%endif

; Scalar SSE instructions keep the bits of the destination above the element. These loops check them when they are zero
; before the loop, when only one way into the loop leaves them zero, and when an iteration changes them.

lea rdx, [rel .data]

; 1. Sums, minimum, maximum and conversions in registers that are clear above the element before the loop.
xorps xmm0, xmm0
xorps xmm1, xmm1
movss xmm2, [rdx + 4 * 3]
movss xmm3, [rdx + 4 * 2]
xorps xmm4, xmm4
xorpd xmm5, xmm5
xor ecx, ecx
.loop1:
movss xmm8, [rdx + rcx * 4]
addss xmm0, xmm8
cvtss2sd xmm9, xmm8
addsd xmm1, xmm9
minss xmm2, xmm8
maxss xmm3, xmm8
sqrtss xmm4, xmm0
cvtsi2sd xmm5, ecx
subsd xmm1, xmm5
inc ecx
cmp ecx, 8
jne .loop1

; 2. The branch that runs once, in the fourth iteration, fills the upper bits. They must stay from then on.
xorps xmm6, xmm6
xorps xmm7, xmm7
xor ecx, ecx
.loop2:
addss xmm6, [rdx + rcx * 4]
mulsd xmm7, [rdx + .doubles - .data]
cmp ecx, 3
jne .skip2
shufps xmm6, [rdx + .pattern - .data], 0xe4
movhps xmm7, [rdx + .pattern - .data]
.skip2:
addss xmm6, xmm0
addsd xmm7, [rdx + .doubles - .data + 8]
inc ecx
cmp ecx, 8
jne .loop2

; 3. Two ways into the middle of a loop, one with clear and one with set upper bits. Run both.
mov esi, 2
xorps xmm10, xmm10
xorps xmm11, xmm11
.outer3:
xor ecx, ecx
movaps xmm12, [rdx + .pattern - .data]
cmp esi, 1
je .middle3
movss xmm12, [rdx]
.loop3:
addss xmm12, [rdx + 4]
.middle3:
mulss xmm12, [rdx + 8]
minss xmm12, [rdx + 4 * 3]
inc ecx
cmp ecx, 4
jne .loop3
xorps xmm10, xmm12
pshufd xmm12, xmm12, 0x39
paddd xmm11, xmm12
dec esi
jnz .outer3

; 4. A function called in the loop changes the upper bits.
xorps xmm13, xmm13
xor ecx, ecx
mov rsp, 0xe0000ff0
.loop4:
addss xmm13, [rdx + rcx * 4]
cmp ecx, 5
jne .nocall4
call .fill4
.nocall4:
maxss xmm13, [rdx + 4]
inc ecx
cmp ecx, 8
jne .loop4

; 5. Clear above 64 bits, but not above 32.
movq xmm14, [rdx + .pattern - .data]
xor ecx, ecx
.loop5:
addss xmm14, [rdx + rcx * 4]
minss xmm14, [rdx + 4 * 3]
roundss xmm14, xmm14, 1
inc ecx
cmp ecx, 8
jne .loop5

; 6. Compare results. The bits above the element are clear, also for the inverted compares.
; Collect the results of every predicate, with ordered and unordered operands, in xmm15.
xorps xmm15, xmm15
xor ecx, ecx
.loop6:
%assign i 0
%rep 8
movss xmm8, [rdx + rcx * 4]
cmpss xmm8, [rdx + .compare - .data], i
paddd xmm15, xmm8
pslldq xmm8, 4
psubd xmm15, xmm8
movsd xmm8, [rdx + rcx * 8 + .doubles - .data]
cmpsd xmm8, [rdx + .doubles - .data + 8], i
paddd xmm15, xmm8
paddd xmm15, xmm15
%assign i i+1
%endrep
inc ecx
cmp ecx, 4
jne .loop6

; 7. x86 minimum and maximum return the second operand for NaN and for two zeros. Also bitwise operations on clear bits.
xorps xmm8, xmm8
pcmpeqd xmm9, xmm9
xor ecx, ecx
.loop7:
movss xmm12, [rdx + .special - .data + rcx * 4]
minss xmm12, [rdx + .special - .data + 4 + rcx * 4]
xorps xmm8, xmm12
paddd xmm8, xmm8
movss xmm12, [rdx + .special - .data + rcx * 4]
maxss xmm12, [rdx + .special - .data + 4 + rcx * 4]
andps xmm12, xmm9
addss xmm12, [rdx]
orps xmm8, xmm12
roundss xmm12, xmm12, 2
xorps xmm8, xmm12
paddd xmm8, xmm8
inc ecx
cmp ecx, 7
jne .loop7
xorps xmm9, xmm9
xorps xmm12, xmm12

hlt

.fill4:
movlhps xmm13, xmm0
shufps xmm13, xmm13, 0x28
ret

align 16
.data:
dd 1.5, 2.25, -3.0, 7.0, 0.5, -1.25, 9.0, 4.0
.pattern:
dq 0x4142434440000000, 0x5152535455565758
.doubles:
dq 1.25, 3.5, 0x7ff8000000000000, -2.0, 1.0, 2.0
.compare:
dd 2.25
.special:
dd 0x80000000, 0x00000000, 0x7fc12345, 1.0, 0x7fc00001, 0x80000000, 0x00000000, 0xffc00000, 0x7fc54321
