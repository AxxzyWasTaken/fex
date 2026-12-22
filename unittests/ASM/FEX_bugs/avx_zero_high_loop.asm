%ifdef CONFIG
{
  "HostFeatures": ["AVX"],
  "RegData": {
    "XMM0": ["0x4013000000000000", "0x0000000000000000"],
    "XMM1": ["0x408f2c0000000000", "0x0000000000000000"],
    "XMM2": ["0x3f4000003f000000", "0x400c000041100000"],
    "XMM3": ["0x400c000000000000", "0x0000000000000000"],
    "XMM4": ["0x40100000405a0000", "0x40e00000c0400000"],
    "XMM5": ["0x4026000040900000", "0x413d0000c0c00000"],
    "XMM6": ["0x4010000040400000", "0x40e00000c0400000"],
    "XMM7": ["0x0000000000000000", "0x0000000000000000"],
    "XMM8": ["0x0000000000000000", "0x0000000000000000"],
    "XMM9": ["0xc040000040000000", "0x416a000040c00000"],
    "XMM10": ["0xc183c200418c0000", "0x42f5200042340000"],
    "XMM11": ["0x0000000000000000", "0x0000000000000000"],
    "XMM12": ["0x0000000000000000", "0x0000000000000000"],
    "XMM13": ["0xc0a800003f000000", "0x40f4000041100000"],
    "XMM14": ["0x0000000000000000", "0x0000000000000000"],
    "XMM15": ["0x419a400040da0000", "0x41600000c0c00000"]
  }
}
%endif

; VEX encoded scalar and 128-bit instructions zero the upper half of the YMM register.
; These loops check it if the upper halves are zero on all, some or none of the ways to such an instruction.
; The expected values come from an x86 CPU.

lea rdx, [rel .data]

; 1. The upper halves are zero before the loop and in all of it.
vmovaps ymm0, [rdx]
vmovaps ymm1, [rdx + 32]
vmovsd xmm0, [rdx]
vmovsd xmm1, [rdx + 8]
xor ecx, ecx
.loop1:
vaddsd xmm0, xmm0, [rdx + rcx * 8]
vmulsd xmm1, xmm1, xmm0
inc ecx
cmp ecx, 4
jne .loop1

; 2. One iteration sets them in the middle of the loop, behind and ahead of the instructions that zero them.
vmovaps ymm2, [rdx]
vxorps xmm3, xmm3, xmm3
vxorps xmm4, xmm4, xmm4
vxorps xmm15, xmm15, xmm15
xor ecx, ecx
.loop2:
vaddps ymm15, ymm15, ymm3
vaddsd xmm3, xmm3, [rdx + rcx * 8]
cmp ecx, 2
jne .skip2
vinsertf128 ymm3, ymm3, [rdx + 16], 1
vmovaps ymm4, [rdx + 32]
.skip2:
vaddps ymm15, ymm15, ymm3
vaddps ymm15, ymm15, ymm4
cmp ecx, 3
je .last2
vaddss xmm4, xmm4, [rdx + 4]
.last2:
inc ecx
cmp ecx, 4
jne .loop2

; 3. Only one of two ways to a block has zeroed them.
mov esi, 2
vxorps xmm5, xmm5, xmm5
.loop3:
vmovaps ymm6, [rdx + 32]
vmovaps ymm7, [rdx]
cmp esi, 1
je .other3
vmovss xmm6, [rdx]
vmovaps xmm7, xmm6
.other3:
vaddps ymm5, ymm5, ymm6
vsubps ymm5, ymm5, ymm7
vaddss xmm6, xmm6, xmm6
vaddps ymm5, ymm5, ymm6
dec esi
jnz .loop3

; Keep the upper halves in registers that the last part doesn't use.
vextractf128 xmm7, ymm0, 1
vextractf128 xmm2, ymm1, 1
vorps xmm7, xmm7, xmm2
vextractf128 xmm2, ymm3, 1
vorps xmm7, xmm7, xmm2
vextractf128 xmm2, ymm4, 1
vorps xmm7, xmm7, xmm2
vextractf128 xmm2, ymm5, 1
vextractf128 xmm13, ymm15, 1
vextractf128 xmm14, ymm6, 1

; 4. VZEROUPPER clears all of them, and a function called in the loop sets one.
mov rsp, 0xe0000ff0
vmovaps ymm8, [rdx]
vmovaps ymm9, [rdx + 32]
vxorps xmm10, xmm10, xmm10
xor ecx, ecx
.loop4:
vaddps ymm10, ymm10, ymm8
vaddps ymm10, ymm10, ymm9
vextractf128 xmm11, ymm10, 1
vzeroupper
vaddps xmm9, xmm9, xmm11
vmovaps xmm8, xmm9
cmp ecx, 1
jne .skip4
call .fill4
.skip4:
vaddsd xmm12, xmm8, xmm9
vaddps ymm10, ymm10, ymm12
inc ecx
cmp ecx, 4
jne .loop4

vextractf128 xmm11, ymm10, 1
vextractf128 xmm12, ymm8, 1
vextractf128 xmm8, ymm9, 1
vorps xmm12, xmm12, xmm8
hlt

.fill4:
vbroadcastf128 ymm8, [rdx + 16]
ret

align 32
.data:
dq 1.25, 3.5, -2.0, 0.75
dd 1.5, 2.25, -3.0, 7.0, 0.5, -1.25, 9.0, 4.0
