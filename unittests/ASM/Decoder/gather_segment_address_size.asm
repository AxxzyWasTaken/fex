%ifdef CONFIG
{
  "RegData": {
    "XMM2": ["0x4444444411111111", "0x3333333322222222", "0x0", "0x0"],
    "XMM3": ["0x4444444411111111", "0x3333333322222222", "0x1111111144444444", "0x2222222233333333"],
    "XMM4": ["0x4444444411111111", "0x3333333322222222", "0x0", "0x0"],
    "XMM5": ["0x4444444411111111", "0x2222222233333333", "0x2222222233333333", "0x2222222233333333"],
    "XMM6": ["0x4444444411111111", "0x0", "0x0", "0x0"],
    "XMM7": ["0x4444444411111111", "0x3333333322222222", "0x0", "0x0"],
    "XMM8": ["0x4444444411111111", "0x2222222233333333", "0x0", "0x0"],
    "XMM9": ["0x4444444411111111", "0x2222222233333333", "0x4444444411111111", "0x2222222233333333"],
    "XMM10": ["0x4444444411111111", "0x3333333322222222", "0x0", "0x0"],
    "XMM11": ["0x4444444411111111", "0x0", "0x0", "0x0"],
    "XMM13": ["0x4444444411111111", "0x3333333322222222", "0x0", "0x0"]
  },
  "MemoryRegions": {
    "0x10000000": "0x2000",
    "0x90000000": "0x2000",
    "0x110000000": "0x2000",
    "0x190000000": "0x2000"
  },
  "HostFeatures": ["AVX", "FSGSBASE"]
}
%endif

; With the address size prefix, each offset of a gather is truncated to 32 bits, and the segment base is added after that.
; FEX truncated the sum with the segment base.
; Both bases are above 4GB. The offsets are 0x1000 to 0x100c after the truncation, and once more 0x80000000 above that. The regions below
; 4GB only have zeros. That is where the truncated sums point to.
rdfsbase r14
rdgsbase r15
mov rax, 0x110000000
wrfsbase rax
mov rax, 0x10fff0000
wrgsbase rax

; The same dwords twice: 0x11111111, 0x44444444, 0x33333333, 0x22222222
mov rcx, 0x4444444411111111
mov rdx, 0x2222222233333333
mov rax, 0x110001000
mov [rax], rcx
mov [rax + 8], rdx
mov rax, 0x190001000
mov [rax], rcx
mov [rax + 8], rdx

; The upper half of the base isn't a part of the address.
mov rbx, 0x7777777700000000
jmp .test
.test:

%macro ones 0
vpcmpeqd ymm15, ymm15, ymm15
%endmacro

; Indexes 0, 1, 3 and 2, that are negative or carry into bit 32. The upper half of ymm1 has them in another order.
; 32-bit indexes, 32-bit elements
vmovdqu ymm1, [rel .index32]
ones
vpgatherdd xmm2, [fs:ebx + xmm1 * 4 + 0x1010], xmm15
ones
vpgatherdd ymm3, [fs:ebx + ymm1 * 4 + 0x1010], ymm15
; No base register
ones
a32 vpgatherdd xmm4, [fs:xmm1 * 4 + 0x1010], xmm15

; 32-bit indexes, 64-bit elements
vmovdqu xmm1, [rel .index32_qword]
ones
vpgatherdq ymm5, [fs:ebx + xmm1 * 8 + 0x1008], ymm15

; 64-bit indexes, 32-bit elements
vmovdqu ymm1, [rel .index64]
ones
vpgatherqd xmm6, [fs:ebx + xmm1 * 4 + 0x1000], xmm15
ones
vpgatherqd xmm7, [fs:ebx + ymm1 * 4 + 0x1000], xmm15

; 64-bit indexes, 64-bit elements
vmovdqu ymm1, [rel .index64_qword]
ones
vpgatherqq xmm8, [fs:ebx + xmm1 * 8 + 0x1000], xmm15
ones
vpgatherqq ymm9, [fs:ebx + ymm1 * 8 + 0x1000], ymm15

; An offset with bit 31 set, which isn't a sign: 0x80001000 to 0x8000100c
mov ebx, 0x80001000
vmovdqu xmm1, [rel .index_plain]
ones
vpgatherdd xmm10, [fs:ebx + xmm1 * 4], xmm15
vmovdqu ymm1, [rel .index_plain64]
ones
vpgatherqd xmm11, [fs:ebx + xmm1 * 4], xmm15

; GS with a base that isn't aligned like the offsets, scale 1
mov ebx, 0xfffffff0
vmovdqu xmm1, [rel .index_bytes]
ones
vpgatherdd xmm13, [gs:ebx + xmm1], xmm15

wrfsbase r14
wrgsbase r15
hlt

align 32
.index32:
dd -4, -3, -1, -2
dd 0x40000000 - 3, 0x3ffffffc, 0x3ffffffe, 0x7fffffff
.index32_qword:
dd -1, 0, 0, 0
.index64:
dq 0, 0x1234567840000001, 0x40000003, 0xffffffffc0000002
.index64_qword:
dq 0, 1, 0x0fffffff20000000, 0x20000001
.index_plain:
dd 0, 1, 3, 2
.index_plain64:
dq 0, 1, 3, 2
.index_bytes:
dd 0x11010, 0x11014, 0x1101c, 0x11018
