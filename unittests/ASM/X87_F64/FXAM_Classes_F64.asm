%ifdef CONFIG
{
  "RegData": {
    "RAX": "0x0"
  },
  "Env": { "FEX_X87REDUCEDPRECISION" : "1" }
}
%endif

; Verify 64-bit reduced-precision x87 FXAM classification across all representable
; IEEE-754 double classes (empty, +/-0, +/-normal, +/-subnormal, +/-inf, +/-NaN).

xor r15, r15

fninit
fxam
fwait
fnstsw ax
and eax, 0x4700
cmp eax, 0x4100 ; Empty (+sign=0): C3=1, C2=0, C1=0, C0=1
je .empty_ok
or r15, (1 << 0)
.empty_ok:

%macro CHECK_FXAM64 3
  fld qword [rel %1]
  fxam
  fwait
  fnstsw ax
  and eax, 0x4700
  cmp eax, %2
  je %%ok
  or r15, %3
%%ok:
  fstp st0
%endmacro

CHECK_FXAM64 f64_pos_zero,    0x4000, (1 << 1)  ; +0.0: C3=1
CHECK_FXAM64 f64_neg_zero,    0x4200, (1 << 2)  ; -0.0: C3=1, C1=1
CHECK_FXAM64 f64_pos_one,     0x0400, (1 << 3)  ; +1.0: C2=1
CHECK_FXAM64 f64_neg_one,     0x0600, (1 << 4)  ; -1.0: C2=1, C1=1
CHECK_FXAM64 f64_pos_subnorm, 0x0400, (1 << 5)  ; +subnormal (treated as normal in f64 mode): C2=1
CHECK_FXAM64 f64_neg_subnorm, 0x0600, (1 << 6)  ; -subnormal (treated as normal in f64 mode): C2=1, C1=1
CHECK_FXAM64 f64_pos_max,     0x0400, (1 << 7)  ; +DBL_MAX: C2=1
CHECK_FXAM64 f64_pos_inf,     0x0500, (1 << 8)  ; +Inf: C2=1, C0=1
CHECK_FXAM64 f64_neg_inf,     0x0700, (1 << 9)  ; -Inf: C2=1, C1=1, C0=1
CHECK_FXAM64 f64_pos_qnan,    0x0100, (1 << 10) ; +QNaN: C0=1
CHECK_FXAM64 f64_neg_qnan,    0x0300, (1 << 11) ; -QNaN: C1=1, C0=1
CHECK_FXAM64 f64_pos_snan,    0x0100, (1 << 12) ; +SNaN: C0=1
CHECK_FXAM64 f64_neg_snan,    0x0300, (1 << 13) ; -SNaN: C1=1, C0=1

mov rax, r15
hlt

align 8
f64_pos_zero:    dq 0x0000000000000000
f64_neg_zero:    dq 0x8000000000000000
f64_pos_one:     dq 0x3ff0000000000000
f64_neg_one:     dq 0xbff0000000000000
f64_pos_subnorm: dq 0x0000000000000001
f64_neg_subnorm: dq 0x8000000000000001
f64_pos_max:     dq 0x7fefffffffffffff
f64_pos_inf:     dq 0x7ff0000000000000
f64_neg_inf:     dq 0xfff0000000000000
f64_pos_qnan:    dq 0x7ff8000000000000
f64_neg_qnan:    dq 0xfff8000000000000
f64_pos_snan:    dq 0x7ff0000000000001
f64_neg_snan:    dq 0xfff0000000000001
