%ifdef CONFIG
{
  "HostFeatures": ["AVX"],
  "RegData": {
    "RAX": "0xFFFF"
  }
}
%endif

lea rdx, [rel .data]

; Every defined bit reads back as written, though only the rounding mode and
; FTZ bit change how FEX computes,
; so load junk into all the bits and check if we set the mode
;
; Result should be all 16 bits set, including the rounding
; mode bits (bits 13 and 14), the FTZ bit (bit 15) and the sticky flags (bits 0-5).
;
; Essentially just a small test to ensure we are indeed setting and saving
; the bits that we do emulate.

vldmxcsr [rdx]
vstmxcsr [rdx]
mov rax, [rdx]

hlt

align 4
.data:
dq 0x000000000000FFFF
