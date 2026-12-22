%ifdef CONFIG
{
  "HostFeatures": ["AVX"],
  "RegData": {
    "XMM0": ["0x800101000101ffff", "0x555580ff01008888", "0x0000000000000000", "0x0000000000000000"],
    "XMM1": ["0x7fff010000fffe01", "0x54ab7f0101008778", "0x0000000000000000", "0x0000000000000000"],
    "XMM2": ["0x40010001007ffffe", "0x550000ff35008822", "0x0000000000000000", "0x0000000000000000"],
    "XMM3": ["0x000000000000fe01", "0x54ab000000008778", "0x0000000000000000", "0x0000000000000000"],
    "XMM4": ["0x7ffe010000feff00", "0x55007ffe01008800", "0x0000000000000000", "0x0000000000000000"],
    "XMM5": ["0xcad449090768f3d4", "0x135555f2ff817d01", "0x0000000000000000", "0x0000000000000000"],
    "XMM6": ["0x3081fd033fff00fe", "0x38ff007f0aab0b31", "0x0000000000000000", "0x0000000000000000"],
    "XMM7": ["0x355449090bcff3d4", "0x087e55f2fd7c7d01", "0x0000000000000000", "0x0000000000000000"],
    "XMM8": ["0x4081fe017f80ff00", "0xaa5500ff33c39a12", "0x0000000000000000", "0x0000000000000000"],
    "XMM9": ["0xc080ff01807f00ff", "0x55aa800034c3129a", "0x0000000000000000", "0x0000000000000000"],
    "XMM10": ["0x40f1c9f601360d2b", "0x03b5a572fd018001", "0x0000000000000000", "0x0000000000000000"],
    "XMM11": ["0x2f0000027fff8000", "0xe4e08000db9bfca8", "0x0000000000000000", "0x0000000000000000"],
    "XMM12": ["0x129ac333ff0000aa", "0x0000807f00000000", "0x0000000000000000", "0x0000000000000000"],
    "XMM13": ["0xff000000550000ff", "0x00ffff008000007f", "0x0000000000000000", "0x0000000000000000"],
    "XMM14": ["0x0000000080000000", "0x00aa0000cc3c65ed", "0x007f00000080ff00", "0xaa000000cb000000"],
    "XMM15": ["0x00000000ff800000", "0x5456000001d48000", "0xc08000003f808080", "0xac54000064b50000"],
    "RAX": "0x0000000000000410",
    "RBX": "0x00000000000034dc",
    "RCX": "0x0000000000009666",
    "RDX": "0x000000000000b662",
    "RSI": "0x0000000000006999",
    "RDI": "0x0000000096666999",
    "R8": "0x0000000088464f0a",
    "R9": "0x0000000084c7060c"
  }
}
%endif

; Idioms of SSE2 code that one ARM64 instruction replaces, next to code that only looks like them.
; No memory access follows a temporary before the next write to it, so that its store can go away,
; except where a comment says that the temporary stays visible.
lea r15, [rel .data]
movdqa xmm8, [r15 + 16 * 0]
movdqa xmm9, [r15 + 16 * 1]

; |a - b| for unsigned bytes, both temporaries are overwritten.
movdqa xmm0, xmm8
movdqa xmm1, xmm9
movdqa xmm2, xmm0
psubusb xmm0, xmm1
psubusb xmm1, xmm2
por xmm0, xmm1

; |a - b| for unsigned words. One difference stays visible in xmm3.
movdqa xmm1, xmm9
movdqa xmm3, xmm8
psubusw xmm1, xmm8
psubusw xmm3, xmm9
por xmm1, xmm3

; b changes between the two subtractions, so this is no absolute difference.
movdqa xmm2, xmm8
movdqa xmm4, xmm9
psubusb xmm2, xmm4
paddb xmm4, xmm4
psubusb xmm4, xmm8
por xmm2, xmm4

; Element sizes differ.
movdqa xmm4, xmm8
movdqa xmm5, xmm9
psubusb xmm4, xmm9
psubusw xmm5, xmm8
pxor xmm4, xmm5

; Signed 16 to 32-bit multiply.
movdqa xmm5, xmm8
movdqa xmm6, xmm8
pmullw xmm5, xmm9
pmulhw xmm6, xmm9
movdqa xmm7, xmm5
punpcklwd xmm5, xmm6
punpckhwd xmm7, xmm6
pxor xmm5, xmm7

; Unsigned, with the operands of the second multiply exchanged. xmm6 stays visible.
movdqa xmm7, xmm8
movdqa xmm6, xmm9
pmullw xmm7, xmm9
pmulhuw xmm6, xmm8
movdqa xmm10, xmm7
punpcklwd xmm7, xmm6
punpckhwd xmm10, xmm6
pxor xmm7, xmm10

; The halves in the wrong order, and halves of different products.
movdqa xmm10, xmm8
movdqa xmm11, xmm8
pmullw xmm10, xmm9
pmulhw xmm11, xmm9
movdqa xmm12, xmm11
punpcklwd xmm11, xmm10
pmulhw xmm12, xmm12
punpckhwd xmm10, xmm12
pxor xmm10, xmm11
pxor xmm12, xmm12

; PMADDUBSW at the limits: 255 * -128 twice, 255 * 127 twice, and mixed signs.
movdqa xmm11, [r15 + 16 * 2]
pmaddubsw xmm11, [r15 + 16 * 3]
movdqa xmm13, xmm8
pmaddubsw xmm13, xmm9
pxor xmm11, xmm13

; Several PSHUFB in one block. Bits 4 to 6 of an index don't count, and bit 7 clears the byte.
movdqa xmm12, xmm8
pshufb xmm12, [r15 + 16 * 4]
pshufb xmm12, [r15 + 16 * 5]
movdqa xmm13, xmm9
pshufb xmm13, xmm8

; Compare results need no sign extension for PMOVMSKB.
movdqa xmm14, xmm8
pcmpeqb xmm14, xmm9
pmovmskb eax, xmm14
movdqa xmm15, xmm8
pcmpgtw xmm15, xmm9
por xmm15, xmm14
pmaxub xmm15, xmm14
pmovmskb ebx, xmm15

; xmm14 no longer holds a compare result.
movdqa xmm14, xmm8
pmovmskb ecx, xmm14
paddb xmm15, xmm8
pmovmskb edx, xmm15
; Logic on a compare result and other data is no mask.
pcmpeqb xmm15, xmm15
pxor xmm15, xmm8
pmovmskb esi, xmm15

; The upper half of ymm15 is the old value of xmm14, which holds a compare result by the time of VPMOVMSKB.
vmovdqa xmm14, [r15 + 16 * 0]
vinserti128 ymm15, ymm15, xmm14, 1
vpcmpeqb xmm14, xmm14, xmm14
vpmovmskb edi, ymm15

; Four compares joined in both halves, as in memchr.
vmovdqa ymm14, [r15 + 32 * 0]
vpcmpeqb ymm15, ymm14, [r15 + 32 * 1]
vpcmpgtb ymm14, ymm14, [r15 + 32 * 2]
vpor ymm15, ymm15, ymm14
vpmovmskb r8d, ymm15
vpsubusb ymm14, ymm15, [r15 + 32 * 0]
vpsubusb ymm15, ymm14, ymm15
vpor ymm14, ymm14, ymm15
vpmaddubsw ymm15, ymm14, [r15 + 32 * 1]
vpmovmskb r9d, ymm15

hlt

align 32
.data:
db 0x00, 0xff, 0x80, 0x7f, 0x01, 0xfe, 0x81, 0x40, 0x12, 0x9a, 0xc3, 0x33, 0xff, 0x00, 0x55, 0xaa
db 0xff, 0x00, 0x7f, 0x80, 0x01, 0xff, 0x80, 0xc0, 0x9a, 0x12, 0xc3, 0x34, 0x00, 0x80, 0xaa, 0x55
db 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0xff, 0x80, 0x80, 0x01, 0x02, 0xfe, 0xfd, 0x7f, 0x81
db 0x80, 0x80, 0x7f, 0x7f, 0x7f, 0x80, 0x80, 0x80, 0xff, 0xff, 0x80, 0x7f, 0x80, 0x81, 0x7e, 0x82
db 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0x03, 0x12, 0x21, 0x70
db 0x70, 0x81, 0x02, 0x13, 0x24, 0x35, 0x46, 0x57, 0x68, 0x79, 0x0a, 0x1b, 0x2c, 0x3d, 0xce, 0x0f
