%ifdef CONFIG
{
  "HostFeatures": ["AVX"],
  "RegData": {
    "XMM0": ["0x4081fe017f80ff00", "0x8897a6b5c4d3e2f1", "0x0000000000000000", "0x0000000000000000"],
    "XMM1": ["0x55aa800034c3129a", "0x0000000000000000", "0x0000000000000000", "0x0000000000000000"],
    "XMM2": ["0x55aa800034c3129a", "0x110ffeeddccbbaa9", "0x0000000000000000", "0x0000000000000000"],
    "XMM3": ["0x101f2e3d4c5b6a79", "0x0000000000000000", "0xc080ff01807f00ff", "0x55aa800034c3129a"],
    "XMM4": ["0x101f2e3d4c5b6a79", "0x0000000000000000", "0x0000000000000000", "0x0000000000000000"],
    "XMM5": ["0x33c39a127f80ff00", "0xaa5500ff33c39a12", "0x0000000000000000", "0x0000000000000000"],
    "XMM6": ["0x33c39a1233c39a12", "0xaa5500ff33c39a12", "0x0000000000000000", "0x0000000000000000"],
    "XMM7": ["0x33c39a1233c39a12", "0x33c39a1233c39a12", "0x0000000000000000", "0x0000000000000000"],
    "XMM8": ["0x101f2e3d00000000", "0x0000000000000000", "0x0000000000000000", "0x0000000000000000"],
    "XMM9": ["0x889700ff7f80ff00", "0xaa5500ff33c36a79", "0x55aa8000544300ff", "0x55aafeed34c3129a"],
    "XMM10": ["0x8897ff01807fe2f1", "0x55aa2e3d4c5b129a", "0x0000000000000000", "0x0000000000000000"],
    "XMM11": ["0x8897ff01c4d3e2f1", "0x101f2e3d4c5b129a", "0x0000000000000000", "0x0000000000000000"],
    "XMM12": ["0x889700ff7f80ff00", "0xaa5500ff33c36a79", "0x0000000000000000", "0x0000000000000000"],
    "XMM13": ["0x889700ff7f80ff00", "0xaa5500ff33c36a79", "0x55aa8000544300ff", "0x55aafeed34c3129a"],
    "XMM14": ["0x00007f80000000ff", "0xffff8897000000ff", "0x000033c300006a06", "0xffffaa55ffffff7f"],
    "XMM15": ["0x007fff80ffff0000", "0x0000000000000000", "0x0040ff81fffe0001", "0x0000000000000000"],
    "RAX": "0x0000000000000010"
  }
}
%endif

; One-instruction forms of 64-bit loads, shuffles, blends and widening, with every choice of destination.
lea r15, [rel .data]
mov rax, 16

; MOVQ clears bits 127:64 of its destination, whatever the addressing mode.
pcmpeqb xmm0, xmm0
movdqa xmm1, xmm0
movdqa xmm2, xmm0
movdqa xmm3, xmm0
movq xmm0, [rel .data]
movq xmm1, [r15 + rax * 2]
movq xmm2, [r15 + rax + 8]
mov rbx, rsp
lea rsp, [r15 + 64]
movq xmm3, [rsp - 8]
mov rsp, rbx
xor ebx, ebx
punpcklqdq xmm0, xmm1
punpcklqdq xmm2, xmm3
movdqa xmm1, xmm2
movq xmm1, xmm1
; The upper half of the YMM register goes away only with VEX.
vmovdqa ymm3, [r15]
movq xmm3, [r15 + rax * 2 + 8]
vmovdqa ymm4, [r15]
vmovq xmm4, [r15 + rax * 2 + 8]

; PSHUFD that changes one element, in place and into another register.
movdqa xmm5, [r15]
pshufd xmm5, xmm5, 0xe8
pshufd xmm6, xmm5, 0xe5
pshufd xmm6, xmm6, 0xc4
pshufd xmm7, xmm6, 0x64
vpshufd ymm8, ymm4, 0xe7
vmovdqa ymm9, [r15]
vpshufd ymm9, ymm9, 0xec

; Blends with a mask from memory: the destination is the first source, the second source, or neither.
movdqa xmm10, [r15 + 16]
movdqa xmm11, [r15 + 32]
pblendw xmm10, xmm11, 0x69
blendps xmm11, xmm10, 0x6
vmovdqa ymm12, [r15 + 32]
vpblendw ymm12, ymm9, ymm12, 0x5a
vpblendd ymm13, ymm9, ymm12, 0x96
vblendps ymm9, ymm12, ymm9, 0x69
vpblendw ymm9, ymm9, ymm9, 0x5a
vpblendd xmm12, xmm12, xmm13, 0x9

; Widening to 256 bits in place and into another register.
vmovdqu ymm14, [r15 + 16]
vpmovzxbw ymm14, xmm14
vpmovsxbd ymm14, xmm14
vpmovsxwd ymm15, xmm13
vpxor ymm14, ymm14, ymm15
vmovdqa ymm15, [r15]
vpmovzxdq ymm15, xmm15
vpmovsxbw ymm15, xmm15

hlt

align 32
.data:
db 0x00, 0xff, 0x80, 0x7f, 0x01, 0xfe, 0x81, 0x40, 0x12, 0x9a, 0xc3, 0x33, 0xff, 0x00, 0x55, 0xaa
db 0xff, 0x00, 0x7f, 0x80, 0x01, 0xff, 0x80, 0xc0, 0x9a, 0x12, 0xc3, 0x34, 0x00, 0x80, 0xaa, 0x55
db 0xf1, 0xe2, 0xd3, 0xc4, 0xb5, 0xa6, 0x97, 0x88, 0x79, 0x6a, 0x5b, 0x4c, 0x3d, 0x2e, 0x1f, 0x10
db 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f, 0x11
