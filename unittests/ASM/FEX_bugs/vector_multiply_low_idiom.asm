%ifdef CONFIG
{
  "HostFeatures": ["AVX"],
  "RegData": {
    "XMM0": ["0xffffffc9001a000f", "0xfffffffef6543211", "0x0000000000000000", "0x0000000000000000"],
    "XMM1": ["0xffffffc9001a000f", "0xfffffffef6543211", "0x0000000000000000", "0x0000000000000000"],
    "XMM2": ["0xfffffffbfffffffb", "0x8000000180000001", "0x0000000000000000", "0x0000000000000000"],
    "XMM3": ["0xfffffffeffffffc9", "0x7ffffffffffffffe", "0x0000000000000000", "0x0000000000000000"],
    "XMM4": ["0x0000001900060009", "0x0000000100000001", "0x0000000000000000", "0x0000000000000000"],
    "XMM5": ["0xffffff92001a000f", "0xfffffffcf6543211", "0x0000000000000000", "0x0000000000000000"],
    "XMM6": ["0x001a000fffffffc9", "0xf6543211fffffffe", "0x0000000000000000", "0x0000000000000000"],
    "XMM7": ["0xffffffc900000007", "0xfffffffe44d5e6f6", "0x0000000000000000", "0x0000000000000000"],
    "XMM8": ["0xfffffffb00010003", "0x800000017fffffff", "0x0000000000000000", "0x0000000000000000"],
    "XMM9": ["0x00000000fffffffb", "0x0000000080000001", "0x000000000000000b", "0x00000000fffffffe"],
    "XMM10": ["0xffdcffe7001a000f", "0x09abcdeff6543211", "0x0000000000000000", "0x0000000000000000"],
    "XMM11": ["0xffffffe2001a000f", "0xfffffffff6543211", "0x0000000000000000", "0x0000000000000000"],
    "XMM12": ["0xffffffc9001a000f", "0xfffffffef6543211", "0x0000000000000000", "0x0000000000000000"],
    "XMM13": ["0xfa4fa5558d140365", "0x7fffffff00000002", "0xb8f2061f7ff8fffb", "0x0000000489abcdef"],
    "XMM14": ["0xfa4fa5508d150368", "0x0000000080000001", "0xb8f2062a80000000", "0x0000000213579bde"],
    "XMM15": ["0xfffffffb00010003", "0x800000017fffffff", "0x0000000b00070005", "0xfffffffe89abcdef"]
  }
}
%endif

; SSE2 multiplies 32-bit elements with two PMULUDQ, two shuffles and PUNPCKLDQ. One MUL returns the same value.
lea r15, [rel .data]
movdqa xmm8, [r15 + 16 * 0]
movdqa xmm9, [r15 + 16 * 1]

; GCC's form. All temporaries are overwritten.
movdqa xmm0, xmm8
movdqa xmm1, xmm9
movdqa xmm2, xmm0
pmuludq xmm0, xmm1
psrlq xmm2, 32
psrlq xmm1, 32
pmuludq xmm2, xmm1
pshufd xmm0, xmm0, 8
pshufd xmm2, xmm2, 8
punpckldq xmm0, xmm2

; LLVM's form. xmm2 and xmm3 stay visible.
movdqa xmm1, xmm8
pshufd xmm2, xmm1, 0xf5
pmuludq xmm1, xmm9
pshufd xmm1, xmm1, 0xe8
pshufd xmm3, xmm9, 0xf5
pmuludq xmm3, xmm2
pshufd xmm3, xmm3, 0xe8
punpckldq xmm1, xmm3

; The same with both sources equal.
movdqa xmm4, xmm8
pshufd xmm5, xmm4, 0xf5
pmuludq xmm4, xmm4
pmuludq xmm5, xmm5
pshufd xmm4, xmm4, 0x88
pshufd xmm5, xmm5, 0xd8
punpckldq xmm4, xmm5

; The products change places, so this swaps elements.
movdqa xmm5, xmm8
movdqa xmm6, xmm8
psrlq xmm6, 32
pmuludq xmm5, xmm9
movdqa xmm7, xmm9
psrlq xmm7, 32
pmuludq xmm6, xmm7
pshufd xmm5, xmm5, 0xe8
pshufd xmm6, xmm6, 0xe8
punpckldq xmm6, xmm5

; One shift by 31.
movdqa xmm5, xmm8
movdqa xmm7, xmm8
movdqa xmm10, xmm9
psrlq xmm7, 31
psrlq xmm10, 32
pmuludq xmm5, xmm9
pmuludq xmm7, xmm10
pshufd xmm5, xmm5, 8
pshufd xmm7, xmm7, 8
punpckldq xmm5, xmm7

; The high halves of one product.
movdqa xmm7, xmm8
movdqa xmm10, xmm8
movdqa xmm11, xmm9
psrlq xmm10, 32
psrlq xmm11, 32
pmuludq xmm7, xmm9
pmuludq xmm10, xmm11
pshufd xmm7, xmm7, 0x0d
pshufd xmm10, xmm10, 8
punpckldq xmm7, xmm10

; The odd elements of only one source.
movdqa xmm10, xmm8
movdqa xmm11, xmm8
psrlq xmm11, 32
pmuludq xmm10, xmm9
pmuludq xmm11, xmm9
pshufd xmm10, xmm10, 0xe8
pshufd xmm11, xmm11, 0xe8
punpckldq xmm10, xmm11

; A source changes between the products.
movdqa xmm11, xmm8
movdqa xmm12, xmm8
movdqa xmm13, xmm9
pmuludq xmm11, xmm13
paddd xmm13, xmm8
psrlq xmm12, 32
psrlq xmm13, 32
pmuludq xmm12, xmm13
pshufd xmm11, xmm11, 0xe8
pshufd xmm12, xmm12, 0xe8
punpckldq xmm11, xmm12

; A load can fault, so the temporaries before it stay visible.
movdqa xmm12, xmm8
movdqa xmm13, xmm8
movdqa xmm14, xmm9
pmuludq xmm12, xmm14
psrlq xmm13, 32
psrlq xmm14, 32
pmuludq xmm13, xmm14
pshufd xmm12, xmm12, 0xe8
movdqa xmm14, [r15]
pshufd xmm13, xmm13, 0xe8
punpckldq xmm12, xmm13

; VEX, both halves.
vmovdqa ymm14, [r15 + 16 * 2]
vmovdqa ymm15, [r15 + 16 * 0]
vpsrlq ymm13, ymm14, 32
vpsrlq ymm9, ymm15, 32
vpmuludq ymm14, ymm14, ymm15
vpmuludq ymm13, ymm13, ymm9
vpshufd ymm14, ymm14, 0xe8
vpshufd ymm13, ymm13, 0xe8
vpunpckldq ymm14, ymm14, ymm13
vpsubd ymm13, ymm14, ymm15

hlt

align 32
.data:
dd 0x00010003, 0xfffffffb, 0x7fffffff, 0x80000001
dd 0x00070005, 0x0000000b, 0x89abcdef, 0xfffffffe
dd 0x12345678, 0x9abcdef0, 0xffffffff, 0x00000000
dd 0x80000000, 0xcafebabe, 0x00000002, 0x7fffffff
