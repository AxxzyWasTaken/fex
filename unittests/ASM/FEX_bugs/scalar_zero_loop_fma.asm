%ifdef CONFIG
{
  "HostFeatures": ["AVX"],
  "RegData": {
    "XMM0": ["0x0000000040340000", "0x0000000000000000", "0", "0"],
    "XMM1": ["0xbfd40e8f7baa1c3f", "0x0000000000000000", "0", "0"],
    "XMM2": ["0x000000003fb08000", "0x0000000000000000", "0", "0"],
    "XMM3": ["0x00000000c11eb800", "0x0000000000000000", "0", "0"],
    "XMM4": ["0x0000000040862000", "0x0000000000000000", "0", "0"],
    "XMM5": ["0x000000003f800000", "0x0000000000000000", "0", "0"],
    "XMM6": ["0x000000003fa00000", "0x0000000040340000", "0", "0"],
    "XMM7": ["0x3fd85f26f90fddbc", "0xbfd40e8f7baa1c3f", "0", "0"],
    "XMM8": ["0x000000003f800000", "0x0000000000000000", "0", "0"]
  }
}
%endif

; Scalar FMA keeps the bits of the destination above the element. The destinations are clear there before the loop,
; and the second loop fills them in one iteration.
lea rdx, [rel .data]
vxorps xmm0, xmm0, xmm0
vmovsd xmm1, [rdx + 32]
vmovss xmm2, [rdx]
vmovss xmm3, [rdx + 4]
xor ecx, ecx
.loop1:
vmovss xmm8, [rdx + rcx * 4]
vfmadd231ss xmm0, xmm8, [rdx + 4]
vfmsub213sd xmm1, xmm1, [rdx + 40]
vfnmadd132ss xmm2, xmm8, [rdx + 12]
vfnmsub231ss xmm3, xmm8, xmm2
vaddss xmm4, xmm0, xmm2
vminss xmm5, xmm4, xmm8
inc ecx
cmp ecx, 7
jne .loop1

vxorps xmm6, xmm6, xmm6
vxorps xmm7, xmm7, xmm7
xor ecx, ecx
.loop2:
vfmadd231ss xmm6, xmm8, [rdx + rcx * 4]
vfmadd213sd xmm7, xmm1, [rdx + 40]
cmp ecx, 2
jne .skip2
vinsertps xmm6, xmm6, xmm0, 0x20
vunpcklpd xmm7, xmm7, xmm1
.skip2:
inc ecx
cmp ecx, 7
jne .loop2
hlt

align 16
.data:
dd 1.5, 2.25, -3.0, 0.5, 0.25, -1.25, 1.0, 4.0
dq 1.25, 0.5
