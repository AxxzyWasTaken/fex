%ifdef CONFIG
{
  "HostFeatures": ["AVX"],
  "RegData": {
    "XMM0": ["0x0607050504030001", "0x140f130d120b1109", "0x0000000000000000", "0x0000000000000000"],
    "XMM1": ["0xb008a00690048002", "0xf010e00ed00cc00a", "0x0000000000000000", "0x0000000000000000"],
    "XMM2": ["0xe00ea006130d0505", "0xf010b008140f0607", "0x0000000000000000", "0x0000000000000000"],
    "XMM3": ["0x140f120b06070403", "0xf010d00cb0089004", "0x0000000000000000", "0x0000000000000000"],
    "XMM4": ["0x0607050504030001", "0x0607050504030001", "0x0000000000000000", "0x0000000000000000"],
    "XMM5": ["0xb008a00690048002", "0xb008a00690048002", "0x0000000000000000", "0x0000000000000000"],
    "XMM6": ["0x0403050506070001", "0x120b130d140f1109", "0x0000000000000000", "0x0000000000000000"],
    "XMM7": ["0xffffffffffffffff", "0xffffffffffffffff", "0x0000000000000000", "0x0000000000000000"],
    "XMM8": ["0x9004040380020001", "0xb0080607a0060505", "0x0000000000000000", "0x0000000000000000"],
    "XMM9": ["0xd00c120bc00a1109", "0xf010140fe00e130d", "0x0000000000000000", "0x0000000000000000"],
    "XMM10": ["0x0505060700010403", "0x130d140f1109120b", "0x0000000000000000", "0x0000000000000000"],
    "XMM11": ["0x120b140f04030607", "0xd00cf0109004b008", "0x0000000000000000", "0x0000000000000000"],
    "XMM12": ["0x0607050504030001", "0x1a161812120b1109", "0x0000000000000000", "0x0000000000000000"],
    "XMM13": ["0x120b110904030001", "0x140f130d06070505", "0x0000000000000000", "0x0000000000000000"],
    "XMM14": ["0x0607050504030001", "0x140f130d120b1109", "0x0000000000000000", "0x0000000000000000"],
    "XMM15": ["0xe00ea006130d0505", "0xf010b008140f0607", "0x0000000000000000", "0x0000000000000000"]
  }
}
%endif

; Without SSSE3, compilers narrow 32-bit elements to 16 bits with three rounds of PUNPCKLWD and PUNPCKHWD.
; One UZP1 or UZP2 returns the same value.
lea r15, [rel .data]
movdqa xmm8, [r15 + 16 * 0]
movdqa xmm9, [r15 + 16 * 1]

; Low halves. All temporaries are overwritten.
movdqa xmm0, xmm8
movdqa xmm1, xmm9
movdqa xmm2, xmm0
punpcklwd xmm0, xmm1
punpckhwd xmm2, xmm1
movdqa xmm1, xmm0
punpcklwd xmm0, xmm2
punpckhwd xmm1, xmm2
punpcklwd xmm0, xmm1

; High halves. The temporaries xmm2 and xmm3 stay visible.
movdqa xmm1, xmm8
movdqa xmm2, xmm1
punpcklwd xmm1, xmm9
punpckhwd xmm2, xmm9
movdqa xmm3, xmm1
punpcklwd xmm1, xmm2
punpckhwd xmm3, xmm2
punpckhwd xmm1, xmm3

; Both halves from the same temporaries, one source twice.
movdqa xmm4, xmm8
movdqa xmm5, xmm8
punpcklwd xmm4, xmm4
punpckhwd xmm5, xmm5
movdqa xmm6, xmm4
punpcklwd xmm4, xmm5
punpckhwd xmm6, xmm5
movdqa xmm5, xmm4
punpcklwd xmm4, xmm6
punpckhwd xmm5, xmm6

; The last round has its sources exchanged, so this is no narrowing.
movdqa xmm6, xmm8
movdqa xmm7, xmm8
punpcklwd xmm6, xmm9
punpckhwd xmm7, xmm9
movdqa xmm10, xmm6
punpcklwd xmm6, xmm7
punpckhwd xmm10, xmm7
punpcklwd xmm10, xmm6

; The second round has its sources exchanged in one half.
movdqa xmm6, xmm8
movdqa xmm7, xmm8
punpcklwd xmm6, xmm9
punpckhwd xmm7, xmm9
movdqa xmm11, xmm7
punpckhwd xmm11, xmm6
punpcklwd xmm6, xmm7
punpcklwd xmm6, xmm11

; A source changes between the two halves of the first round.
movdqa xmm12, xmm8
movdqa xmm7, xmm8
movdqa xmm13, xmm9
punpcklwd xmm12, xmm13
paddw xmm13, xmm8
punpckhwd xmm7, xmm13
movdqa xmm13, xmm12
punpcklwd xmm12, xmm7
punpckhwd xmm13, xmm7
punpcklwd xmm12, xmm13

; One round of another element size.
movdqa xmm13, xmm8
movdqa xmm14, xmm8
punpcklwd xmm13, xmm9
punpckhwd xmm14, xmm9
movdqa xmm15, xmm13
punpckldq xmm13, xmm14
punpckhdq xmm15, xmm14
punpcklwd xmm13, xmm15

; The VEX form keeps its sources and clears the upper halves.
vpunpcklwd xmm14, xmm8, xmm9
vpunpckhwd xmm15, xmm8, xmm9
vpunpckhwd xmm7, xmm14, xmm15
vpunpcklwd xmm14, xmm14, xmm15
vpunpcklwd xmm14, xmm14, xmm7
vpcmpeqd xmm7, xmm7, xmm7

hlt

align 32
.data:
dw 0x0001, 0x8002, 0x0403, 0x9004, 0x0505, 0xa006, 0x0607, 0xb008
dw 0x1109, 0xc00a, 0x120b, 0xd00c, 0x130d, 0xe00e, 0x140f, 0xf010
