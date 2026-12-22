%ifdef CONFIG
{
  "RegData": {
    "RAX": "0x0"
  }
}
%endif

; Verify AdvSIMD 128-bit zero-compare folding (VCMPEQZ/VCMPGTZ/VCMPLTZ),
; AllOnes->VNot / VNot(VNot) / VAnd(VNot)->VAndn / VOr(VNot)->VOrn /
; VBSL(VNot)->swapped VBSL folds, SSE4.2 negative-polarity string ops,
; and 80-bit x87 FXAM classification across all classes.

xor r15, r15

%macro CHECK_XMM0 2
  pcmpeqb xmm7, xmm0
  movdqa xmm7, [rel %1]
  pcmpeqb xmm7, xmm0
  pmovmskb eax, xmm7
  cmp eax, 0xffff
  je %%ok
  or r15, %2
%%ok:
%endmacro

%macro CHECK_XMM_EQ 3
  movdqa xmm7, [rel %2]
  pcmpeqb xmm7, %1
  pmovmskb eax, xmm7
  cmp eax, 0xffff
  je %%ok
  or r15, %3
%%ok:
%endmacro

; 1. Zero-compare pcmpeqb (killed zero -> cmeq #0)
movdqa xmm0, [rel vec_bytes]
movdqa xmm2, [rel vec_a]
pxor xmm1, xmm1
pcmpeqb xmm0, xmm1
movdqa xmm1, xmm2
CHECK_XMM0 exp_eqb_z, (1 << 0)

; 2. Zero-compare pcmpeqw (zero overwritten in-place -> cmeq #0)
movdqa xmm1, [rel vec_words]
pxor xmm0, xmm0
pcmpeqw xmm0, xmm1
CHECK_XMM0 exp_eqw_z, (1 << 1)

; 3. Zero-compare pcmpeqd (killed zero -> cmeq #0)
movdqa xmm0, [rel vec_dwords]
movdqa xmm2, [rel vec_a]
pxor xmm1, xmm1
pcmpeqd xmm0, xmm1
movdqa xmm1, xmm2
CHECK_XMM0 exp_eqd_z, (1 << 2)

; 4. Zero-compare pcmpeqq (killed zero -> cmeq #0)
movdqa xmm0, [rel vec_qwords]
movdqa xmm2, [rel vec_a]
pxor xmm1, xmm1
pcmpeqq xmm0, xmm1
movdqa xmm1, xmm2
CHECK_XMM0 exp_eqq_z, (1 << 3)

; 5. Zero-compare pcmpgtb A > 0 (killed zero -> cmgt #0)
movdqa xmm0, [rel vec_bytes]
movdqa xmm2, [rel vec_a]
pxor xmm1, xmm1
pcmpgtb xmm0, xmm1
movdqa xmm1, xmm2
CHECK_XMM0 exp_gtb_z, (1 << 4)

; 6. Zero-compare pcmpgtw 0 > A (zero overwritten in-place -> cmlt #0)
movdqa xmm1, [rel vec_words]
pxor xmm0, xmm0
pcmpgtw xmm0, xmm1
CHECK_XMM0 exp_ltw_z, (1 << 5)

; 7. Zero-compare pcmpgtd A > 0 and 0 > A
movdqa xmm0, [rel vec_dwords]
movdqa xmm2, [rel vec_a]
pxor xmm1, xmm1
pcmpgtd xmm0, xmm1
movdqa xmm1, xmm2
CHECK_XMM0 exp_gtd_z, (1 << 6)

movdqa xmm1, [rel vec_dwords]
pxor xmm0, xmm0
pcmpgtd xmm0, xmm1
CHECK_XMM0 exp_ltd_z, (1 << 7)

; 8. Zero-compare pcmpgtq A > 0 and 0 > A
movdqa xmm0, [rel vec_qwords]
movdqa xmm2, [rel vec_a]
pxor xmm1, xmm1
pcmpgtq xmm0, xmm1
movdqa xmm1, xmm2
CHECK_XMM0 exp_gtq_z, (1 << 8)

movdqa xmm1, [rel vec_qwords]
pxor xmm0, xmm0
pcmpgtq xmm0, xmm1
CHECK_XMM0 exp_ltq_z, (1 << 9)

; 9. Zero-compare live-out zero preservation
movdqa xmm0, [rel vec_dwords]
pxor xmm1, xmm1
pcmpeqd xmm0, xmm1
CHECK_XMM0 exp_eqd_z, (1 << 10)
CHECK_XMM_EQ xmm1, vec_zero, (1 << 11)

; 10. AVX 128-bit zero-compare (vpxor + vpcmpeqd / vpcmpgtd)
vmovdqa xmm2, [rel vec_dwords]
vmovdqa xmm3, [rel vec_a]
vpxor xmm1, xmm1, xmm1
vpcmpeqd xmm0, xmm2, xmm1
vmovdqa xmm1, xmm3
CHECK_XMM0 exp_eqd_z, (1 << 12)

vmovdqa xmm2, [rel vec_dwords]
vpxor xmm1, xmm1, xmm1
vpcmpgtd xmm0, xmm1, xmm2
CHECK_XMM0 exp_ltd_z, (1 << 13)
CHECK_XMM_EQ xmm1, vec_zero, (1 << 14)

; 11. AllOnes xor -> VNot (mvn) with killed mask
movdqa xmm0, [rel vec_a]
movdqa xmm2, [rel vec_b]
pcmpeqd xmm1, xmm1
pxor xmm0, xmm1
movdqa xmm1, xmm2
CHECK_XMM0 exp_not_a, (1 << 15)

; 12. AllOnes from zeroed reg (pxor + pcmpeqd + pxor -> mvn)
movdqa xmm0, [rel vec_a]
movdqa xmm2, [rel vec_b]
pxor xmm1, xmm1
pcmpeqd xmm1, xmm1
pxor xmm0, xmm1
movdqa xmm1, xmm2
CHECK_XMM0 exp_not_a, (1 << 16)

; 13. Self-xor edge case: pcmpeqd xmm0, xmm0; pxor xmm0, xmm0 -> zero
movdqa xmm0, [rel vec_a]
pcmpeqd xmm0, xmm0
pxor xmm0, xmm0
CHECK_XMM0 vec_zero, (1 << 17)

; 14. AllOnes xor + por -> VOrn (orn)
movdqa xmm0, [rel vec_a]
movdqa xmm2, [rel vec_b]
movdqa xmm3, [rel vec_c]
pcmpeqd xmm1, xmm1
pxor xmm1, xmm0
por xmm2, xmm1
movdqa xmm1, xmm3
movdqa xmm0, xmm2
CHECK_XMM0 exp_orn_ba, (1 << 18)

; 15. AllOnes xor + pand -> VAndn (bic)
movdqa xmm0, [rel vec_a]
movdqa xmm2, [rel vec_b]
movdqa xmm3, [rel vec_c]
pcmpeqd xmm1, xmm1
pxor xmm1, xmm0
pand xmm2, xmm1
movdqa xmm1, xmm3
movdqa xmm0, xmm2
CHECK_XMM0 exp_bic_ba, (1 << 19)

; 16. Double VNot elision
movdqa xmm0, [rel vec_a]
movdqa xmm2, [rel vec_b]
pcmpeqd xmm1, xmm1
pxor xmm0, xmm1
pcmpeqd xmm3, xmm3
pxor xmm0, xmm3
movdqa xmm1, xmm2
movdqa xmm3, xmm2
CHECK_XMM0 vec_a, (1 << 20)

; 17. VBSL with inverted mask -> swapped VBSL (no mvn)
movdqa xmm0, [rel vec_a]
movdqa xmm1, [rel vec_b]
movdqa xmm2, [rel vec_m]
movdqa xmm4, [rel vec_c]
pcmpeqd xmm3, xmm3
pxor xmm3, xmm2
pxor xmm0, xmm1
pand xmm0, xmm3
pxor xmm0, xmm1
movdqa xmm3, xmm4
CHECK_XMM0 exp_bsl_inv, (1 << 21)

; 18. AllOnes live-out mask preservation
movdqa xmm0, [rel vec_a]
pcmpeqd xmm1, xmm1
pxor xmm0, xmm1
CHECK_XMM0 exp_not_a, (1 << 22)
CHECK_XMM_EQ xmm1, vec_allones, (1 << 23)

; 19. SSE4.2 negative-polarity pcmpestri / pcmpistrm (triggers VNot fold)
; Equal-each + negative polarity (0x18) on "hello" vs "hxllo": mismatch at index 1
movdqa xmm0, [rel str_hello]
movdqa xmm1, [rel str_hxllo]
mov eax, 5
mov edx, 5
pcmpestri xmm0, xmm1, 0x18
cmp ecx, 1
je .sse42_1_ok
or r15, (1 << 24)
.sse42_1_ok:

; Equal-each + masked negative polarity (0x38) on "hello" vs "hello":
; valid bytes 0..4 negated to 0, invalid bytes 5..15 stay 1 -> first set bit is 5
movdqa xmm0, [rel str_hello]
movdqa xmm1, [rel str_hello]
mov eax, 5
mov edx, 5
pcmpestri xmm0, xmm1, 0x38
cmp ecx, 5
je .sse42_2_ok
or r15, (1 << 25)
.sse42_2_ok:

; pcmpistrm byte mask + negative polarity (0x58): "hello\0" vs "hxllo\0"
; Equal-each matches bytes 0,2,3,4,5..15 (only byte 1 differs); negative polarity flips -> byte 1 = 0xFF
movdqa xmm1, [rel str_hello]
movdqa xmm2, [rel str_hxllo]
pcmpistrm xmm1, xmm2, 0x58
CHECK_XMM0 exp_pcmpistrm_neg, (1 << 26)

; 20. 80-bit x87 FXAM across all classes (C3, C2, C1, C0 = mask 0x4700)
fninit
fxam
fwait
fnstsw ax
and eax, 0x4700
cmp eax, 0x4100 ; Empty (+sign=0): C3=1, C2=0, C1=0, C0=1
je .fxam_empty_ok
or r15, (1 << 27)
.fxam_empty_ok:

%macro CHECK_FXAM80 3
  fld tword [rel %1]
  fxam
  fwait
  fnstsw ax
  and eax, 0x4700
  cmp eax, %2
  je %%ok
  mov r14, %3
  or r15, r14
%%ok:
  fstp st0
%endmacro

CHECK_FXAM80 f80_pos_zero,       0x4000, (1 << 28) ; +0: C3=1
CHECK_FXAM80 f80_neg_zero,       0x4200, (1 << 29) ; -0: C3=1, C1=1
CHECK_FXAM80 f80_pos_norm,       0x0400, (1 << 30) ; +Normal: C2=1
CHECK_FXAM80 f80_neg_norm,       0x0600, (1 << 31) ; -Normal: C2=1, C1=1
CHECK_FXAM80 f80_pos_denorm,     0x4400, (1 << 32) ; +Denormal: C3=1, C2=1
CHECK_FXAM80 f80_neg_denorm,     0x4600, (1 << 33) ; -Denormal: C3=1, C2=1, C1=1
CHECK_FXAM80 f80_pseudo_denorm,  0x4400, (1 << 34) ; +Pseudo-denormal: C3=1, C2=1
CHECK_FXAM80 f80_pos_inf,        0x0500, (1 << 35) ; +Inf: C2=1, C0=1
CHECK_FXAM80 f80_neg_inf,        0x0700, (1 << 36) ; -Inf: C2=1, C1=1, C0=1
CHECK_FXAM80 f80_pos_qnan,       0x0100, (1 << 37) ; +QNaN: C0=1
CHECK_FXAM80 f80_neg_snan,       0x0300, (1 << 38) ; -SNaN: C1=1, C0=1
CHECK_FXAM80 f80_unnormal,       0x0000, (1 << 39) ; +Unnormal (unsupported): 0
CHECK_FXAM80 f80_neg_pseudo_inf, 0x0200, (1 << 40) ; -Pseudo-inf (unsupported): C1=1
CHECK_FXAM80 f80_pseudo_nan,     0x0000, (1 << 41) ; +Pseudo-NaN (unsupported): 0
CHECK_FXAM80 f80_pseudo_zero,    0x0000, (1 << 42) ; +Pseudo-zero (unsupported): 0

mov rax, r15
hlt

align 16
vec_zero:    dq 0, 0
vec_allones: dq 0xffffffffffffffff, 0xffffffffffffffff
vec_a:       dq 0x0123456789abcdef, 0xfedcba9876543210
vec_b:       dq 0xa5a5a5a55a5a5a5a, 0x3c3c3c3cc3c3c3c3
vec_c:       dq 0x13579bdf2468ace0, 0x86420eca97531fdb
vec_m:       dq 0xf0f0f0f00f0f0f0f, 0xff00ff0000ff00ff

; Edge-case integer vectors:
vec_bytes:   db 0, 1, -1, 127, -128, 0, 42, -42, 0, 0, 1, -1, 0x7f, 0x80, 2, -2
exp_eqb_z:   db 0xff, 0, 0, 0, 0, 0xff, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0
exp_gtb_z:   db 0, 0xff, 0, 0xff, 0, 0, 0xff, 0, 0, 0, 0xff, 0, 0xff, 0, 0xff, 0

vec_words:   dw 0, 1, -1, 0x7fff, 0x8000, 0, 1234, -1234
exp_eqw_z:   dw 0xffff, 0, 0, 0, 0, 0xffff, 0, 0
exp_ltw_z:   dw 0, 0, 0xffff, 0, 0xffff, 0, 0, 0xffff

vec_dwords:  dd 0, 1, -1, 0x80000000
exp_eqd_z:   dd 0xffffffff, 0, 0, 0
exp_gtd_z:   dd 0, 0xffffffff, 0, 0
exp_ltd_z:   dd 0, 0, 0xffffffff, 0xffffffff

vec_qwords:  dq 0, -1
exp_eqq_z:   dq 0xffffffffffffffff, 0
exp_gtq_z:   dq 0, 0
exp_ltq_z:   dq 0, 0xffffffffffffffff

exp_not_a:
  dq (~0x0123456789abcdef)
  dq (~0xfedcba9876543210)

exp_orn_ba:
  dq (0xa5a5a5a55a5a5a5a | ~0x0123456789abcdef)
  dq (0x3c3c3c3cc3c3c3c3 | ~0xfedcba9876543210)

exp_bic_ba:
  dq (0xa5a5a5a55a5a5a5a & ~0x0123456789abcdef)
  dq (0x3c3c3c3cc3c3c3c3 & ~0xfedcba9876543210)

exp_bsl_inv:
  dq ((0x0123456789abcdef & ~0xf0f0f0f00f0f0f0f) | (0xa5a5a5a55a5a5a5a & 0xf0f0f0f00f0f0f0f))
  dq ((0xfedcba9876543210 & ~0xff00ff0000ff00ff) | (0x3c3c3c3cc3c3c3c3 & 0xff00ff0000ff00ff))

str_hello:   db "hello", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
str_hxllo:   db "hxllo", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
exp_pcmpistrm_neg: db 0x00, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00

f80_pos_zero:       dq 0
                    dw 0x0000
f80_neg_zero:       dq 0
                    dw 0x8000
f80_pos_norm:       dq (1 << 63)
                    dw 0x3fff
f80_neg_norm:       dq (1 << 63)
                    dw 0xbfff
f80_pos_denorm:     dq 1
                    dw 0x0000
f80_neg_denorm:     dq 1
                    dw 0x8000
f80_pseudo_denorm:  dq (1 << 63) | 1
                    dw 0x0000
f80_pos_inf:        dq (1 << 63)
                    dw 0x7fff
f80_neg_inf:        dq (1 << 63)
                    dw 0xffff
f80_pos_qnan:       dq (3 << 62)
                    dw 0x7fff
f80_neg_snan:       dq (1 << 63) | 1
                    dw 0xffff
f80_unnormal:       dq (1 << 62)
                    dw 0x3fff
f80_neg_pseudo_inf: dq 0
                    dw 0xffff
f80_pseudo_nan:     dq (1 << 62)
                    dw 0x7fff
f80_pseudo_zero:    dq 0
                    dw 0x3fff
