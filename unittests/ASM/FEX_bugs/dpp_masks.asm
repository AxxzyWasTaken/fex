%ifdef CONFIG
{
  "HostFeatures": ["AVX"],
  "RegData": {
    "R8":  "0x628f793cf7fe864b",
    "R9":  "0x50ea9ab5bb76e590",
    "R10": "0x2c40084ea1818056",
    "R11": "0x53e8808f62480151",
    "XMM8":  ["0x0000000042740000", "0x0000000000000000", "0x123456789abcdef0", "0x0fedcba987654321"],
    "XMM9":  ["0x0000000043120000", "0x0000000000000000", "0x123456789abcdef0", "0x0fedcba987654321"],
    "XMM10": ["0x0000000042740000", "0x0000000000000000", "0x0000000000000000", "0x0000000000000000"],
    "XMM11": ["0x404e800000000000", "0x0000000000000000", "0x0000000000000000", "0x0000000000000000"],
    "XMM12": ["0x0000000000000000", "0x0000000000000000", "0x0102030405060708", "0x8877665544332211"],
    "XMM13": ["0x0000000000000000", "0x0000000000000000", "0x0102030405060708", "0x8877665544332211"]
  }
}
%endif

; Verify all DPPS/DPPD/VDPPS/VDPPD source & destination masks, IEEE-754 -0.0
; reduction rules, masked-off NaN/Inf isolation, VEX upper-128-bit zeroing,
; and SSE upper-128-bit lane preservation.

%macro FOLD_XMM 2
  ; Fold full 128-bit %2 into 64-bit accumulator %1
  movq rax, %2
  rol %1, 7
  xor %1, rax
  psrldq %2, 8
  movq rax, %2
  rol %1, 7
  xor %1, rax
%endmacro

%macro FOLD_YMM 2
  ; Fold full 256-bit %2 into 64-bit accumulator %1 (clobbers xmm7)
  vextractf128 xmm7, %2, 0
  FOLD_XMM %1, xmm7
  vextractf128 xmm7, %2, 1
  FOLD_XMM %1, xmm7
%endmacro

%macro TEST_DPPS_MASK 1
  movaps xmm0, [rel .ps_a]
  movaps xmm1, [rel .ps_b]
  dpps xmm0, xmm1, %1
  FOLD_XMM r8, xmm0
%endmacro

%macro TEST_DPPD_MASK 1
  movapd xmm0, [rel .pd_a]
  movapd xmm1, [rel .pd_b]
  dppd xmm0, xmm1, %1
  FOLD_XMM r9, xmm0
%endmacro

xor r8, r8
xor r9, r9
xor r10, r10
xor r11, r11

; 1. All 15 non-zero DPPS SrcMasks with DstMask = 0x1, plus mixed DstMasks
;    where ZeroVec stays live past SrcMask masking.
TEST_DPPS_MASK 0x11
TEST_DPPS_MASK 0x21
TEST_DPPS_MASK 0x31
TEST_DPPS_MASK 0x41
TEST_DPPS_MASK 0x51
TEST_DPPS_MASK 0x61
TEST_DPPS_MASK 0x71
TEST_DPPS_MASK 0x81
TEST_DPPS_MASK 0x91
TEST_DPPS_MASK 0xa1
TEST_DPPS_MASK 0xb1
TEST_DPPS_MASK 0xc1
TEST_DPPS_MASK 0xd1
TEST_DPPS_MASK 0xe1
TEST_DPPS_MASK 0xf1
TEST_DPPS_MASK 0x33
TEST_DPPS_MASK 0x57
TEST_DPPS_MASK 0x6f
TEST_DPPS_MASK 0x77
TEST_DPPS_MASK 0x7f
TEST_DPPS_MASK 0x9f
TEST_DPPS_MASK 0xa2
TEST_DPPS_MASK 0xc4
TEST_DPPS_MASK 0x48
TEST_DPPS_MASK 0x82
TEST_DPPS_MASK 0x0f
TEST_DPPS_MASK 0xf0

; 2. All DPPD SrcMask x DstMask combinations.
TEST_DPPD_MASK 0x11
TEST_DPPD_MASK 0x12
TEST_DPPD_MASK 0x13
TEST_DPPD_MASK 0x21
TEST_DPPD_MASK 0x22
TEST_DPPD_MASK 0x23
TEST_DPPD_MASK 0x31
TEST_DPPD_MASK 0x32
TEST_DPPD_MASK 0x33
TEST_DPPD_MASK 0x03
TEST_DPPD_MASK 0x30

; 3. IEEE-754 -0.0 handling:
;    Partial masks add +0.0 from masked-off lanes -> result must be +0.0 (not -0.0).
;    Full masks with all -0.0 products -> result must remain -0.0.
%macro TEST_DPPS_NEGZERO 1
  movaps xmm0, [rel .ps_negzero]
  movaps xmm1, [rel .ps_ones]
  dpps xmm0, xmm1, %1
  FOLD_XMM r10, xmm0
%endmacro

TEST_DPPS_NEGZERO 0x11
TEST_DPPS_NEGZERO 0x21
TEST_DPPS_NEGZERO 0x31
TEST_DPPS_NEGZERO 0x41
TEST_DPPS_NEGZERO 0x51
TEST_DPPS_NEGZERO 0x61
TEST_DPPS_NEGZERO 0x71
TEST_DPPS_NEGZERO 0x81
TEST_DPPS_NEGZERO 0x91
TEST_DPPS_NEGZERO 0xa1
TEST_DPPS_NEGZERO 0xb1
TEST_DPPS_NEGZERO 0xc1
TEST_DPPS_NEGZERO 0xd1
TEST_DPPS_NEGZERO 0xe1

; DPPD -0.0: partial masks 0x11 and 0x21 add +0.0 from the masked-off lane -> +0.0.
movapd xmm0, [rel .pd_negzero]
movapd xmm1, [rel .pd_ones]
dppd xmm0, xmm1, 0x11
FOLD_XMM r10, xmm0

movapd xmm0, [rel .pd_negzero]
movapd xmm1, [rel .pd_ones]
dppd xmm0, xmm1, 0x21
FOLD_XMM r10, xmm0

; 4. Masked-off NaN / Inf isolation: masked-off NaN/Inf must NOT contaminate result.
movaps xmm0, [rel .ps_nan_hi]
movaps xmm1, [rel .ps_nan_mul]
dpps xmm0, xmm1, 0x31
FOLD_XMM r10, xmm0

movaps xmm0, [rel .ps_nan_l3]
movaps xmm1, [rel .ps_nan_mul]
dpps xmm0, xmm1, 0x71
FOLD_XMM r10, xmm0

movaps xmm0, [rel .ps_nan_lo]
movaps xmm1, [rel .ps_nan_mul]
dpps xmm0, xmm1, 0xc1
FOLD_XMM r10, xmm0

movaps xmm0, [rel .ps_nan_l123]
movaps xmm1, [rel .ps_nan_mul]
dpps xmm0, xmm1, 0x11
FOLD_XMM r10, xmm0

movapd xmm0, [rel .pd_nan_hi]
movapd xmm1, [rel .pd_nan_mul]
dppd xmm0, xmm1, 0x11
FOLD_XMM r10, xmm0

movapd xmm0, [rel .pd_nan_lo]
movapd xmm1, [rel .pd_nan_mul]
dppd xmm0, xmm1, 0x21
FOLD_XMM r10, xmm0

; 5. VEX vdpps/vdppd upper-128-bit zeroing & SSE dpps/dppd upper-128-bit preservation.
vmovaps ymm1, [rel .ps_a_256]
vmovaps ymm2, [rel .ps_b_256]

vmovaps ymm0, [rel .dirty_256]
vdpps xmm0, xmm1, xmm2, 0x31
FOLD_YMM r11, ymm0

vmovaps ymm0, [rel .dirty_256]
vdpps xmm0, xmm1, xmm2, 0x71
FOLD_YMM r11, ymm0

vmovaps ymm0, [rel .dirty_256]
vdpps xmm0, xmm1, xmm2, 0xf1
FOLD_YMM r11, ymm0

vmovapd ymm3, [rel .pd_a_256]
vmovapd ymm4, [rel .pd_b_256]

vmovapd ymm0, [rel .dirty_256]
vdppd xmm0, xmm3, xmm4, 0x11
FOLD_YMM r11, ymm0

vmovapd ymm0, [rel .dirty_256]
vdppd xmm0, xmm3, xmm4, 0x21
FOLD_YMM r11, ymm0

vmovapd ymm0, [rel .dirty_256]
vdppd xmm0, xmm3, xmm4, 0x31
FOLD_YMM r11, ymm0

; Keep representative raw 256-bit registers directly in XMM8..XMM13 for RegData inspection:
; XMM8:  SSE dpps 0x31 (2D) -> lane 0 = 61.0, lanes 1..3 = 0, upper 128 preserved
vmovaps ymm8, [rel .dirty_256]
movaps xmm5, [rel .ps_a]
movaps xmm6, [rel .ps_b]
vmovaps ymm8, [rel .ps_a_dirty_hi]
dpps xmm8, xmm6, 0x31

; XMM9:  SSE dpps 0x71 (3D) -> lane 0 = 146.0, lanes 1..3 = 0, upper 128 preserved
vmovaps ymm9, [rel .ps_a_dirty_hi]
dpps xmm9, xmm6, 0x71

; XMM10: VEX vdpps 0x31 (2D) -> lane 0 = 61.0, lanes 1..3 = 0, upper 128 ZEROED
vmovaps ymm10, [rel .dirty_256]
vdpps xmm10, xmm5, xmm6, 0x31

; XMM11: VEX vdppd 0x31 -> lane 0 = 61.0 (f64), lane 1 = 0, upper 128 ZEROED
vmovapd ymm11, [rel .dirty_256]
movapd xmm5, [rel .pd_a]
movapd xmm6, [rel .pd_b]
vdppd xmm11, xmm5, xmm6, 0x31

; XMM12: dpps 0x31 on [-0.0, -0.0, 5.0, 7.0] * [1, 1, 1, 1] -> MUST be +0.0
vmovaps ymm12, [rel .ps_negzero_dirty_hi]
movaps xmm6, [rel .ps_ones]
dpps xmm12, xmm6, 0x31

; XMM13: dppd 0x11 on [-0.0, -0.0] * [1.0, 1.0] -> MUST be +0.0, upper 128 preserved
vmovapd ymm13, [rel .pd_negzero_dirty_hi]
movapd xmm6, [rel .pd_ones]
dppd xmm13, xmm6, 0x11

hlt

align 32
.ps_a:
dd 2.0, 3.0, 5.0, 7.0
.ps_b:
dd 11.0, 13.0, 17.0, 19.0
.pd_a:
dq 2.0, 3.0
.pd_b:
dq 11.0, 13.0

.ps_negzero:
dd 0x80000000, 0x80000000, 0x80000000, 0x80000000
.ps_ones:
dd 1.0, 1.0, 1.0, 1.0
.pd_negzero:
dq 0x8000000000000000, 0x8000000000000000
.pd_ones:
dq 1.0, 1.0

.ps_nan_hi:
dd 2.0, 3.0, 0x7fc01234, 0x7f800000
.ps_nan_l3:
dd 2.0, 3.0, 5.0, 0x7fc05678
.ps_nan_lo:
dd 0x7fc01234, 0x7f800000, 5.0, 7.0
.ps_nan_l123:
dd 2.0, 0x7fc01234, 0x7f800000, 0xff800000
.ps_nan_mul:
dd 11.0, 13.0, 17.0, 19.0

.pd_nan_hi:
dq 2.0, 0x7ff8000000001234
.pd_nan_lo:
dq 0x7ff0000000000000, 3.0
.pd_nan_mul:
dq 11.0, 13.0

align 32
.dirty_256:
dq 0xdeadbeefcafebabe, 0x1122334455667788, 0xa5a5a5a55a5a5a5a, 0xfedcba9876543210
.ps_a_256:
dd 2.0, 3.0, 5.0, 7.0, 23.0, 29.0, 31.0, 37.0
.ps_b_256:
dd 11.0, 13.0, 17.0, 19.0, 41.0, 43.0, 47.0, 53.0
.pd_a_256:
dq 2.0, 3.0, 5.0, 7.0
.pd_b_256:
dq 11.0, 13.0, 17.0, 19.0
.ps_a_dirty_hi:
dd 2.0, 3.0, 5.0, 7.0
dq 0x123456789abcdef0, 0x0fedcba987654321
.ps_negzero_dirty_hi:
dd 0x80000000, 0x80000000, 0x80000000, 0x80000000
dq 0x0102030405060708, 0x8877665544332211
.pd_negzero_dirty_hi:
dq 0x8000000000000000, 0x8000000000000000
dq 0x0102030405060708, 0x8877665544332211
