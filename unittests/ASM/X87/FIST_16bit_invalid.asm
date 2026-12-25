%ifdef CONFIG
{
  "RegData": {
    "RAX": "0x24",
    "RBX": "0x8000"
  }
}
%endif

; Test 16-bit FIST, FISTP, and FISTTP Invalid Operation (IE) flag at int16 boundaries:
; bit 0: -32768.0 with fistp  (RN) -> -32768, IE=0
; bit 1: -32768.5 with fistp  (RN) -> -32768, IE=0
; bit 2:  32767.5 with fistp  (RN) -> -32768, IE=1
; bit 3: -32768.0 with fisttp      -> -32768, IE=0
; bit 4: -32768.75 with fisttp     -> -32768, IE=0
; bit 5:  32767.5 with fist   (RN) -> -32768, IE=1
; Expected IE bitmask in RAX = (1<<2) | (1<<5) = 0x24.

mov rdx, 0xe0000000
xor r8d, r8d

; bit 0: -32768.0 fistp
fninit
fld qword [rel .neg32768]
fistp word [rdx]
fnstsw ax
and eax, 1
or r8d, eax

; bit 1: -32768.5 fistp
fninit
fld qword [rel .neg32768_5]
fistp word [rdx]
fnstsw ax
and eax, 1
shl eax, 1
or r8d, eax

; bit 2: 32767.5 fistp
fninit
fld qword [rel .pos32767_5]
fistp word [rdx]
fnstsw ax
and eax, 1
shl eax, 2
or r8d, eax

; bit 3: -32768.0 fisttp
fninit
fld qword [rel .neg32768]
fisttp word [rdx]
fnstsw ax
and eax, 1
shl eax, 3
or r8d, eax

; bit 4: -32768.75 fisttp
fninit
fld qword [rel .neg32768_75]
fisttp word [rdx]
fnstsw ax
and eax, 1
shl eax, 4
or r8d, eax

; bit 5: 32767.5 fist (also check indefinite result 0x8000 in RBX)
fninit
fld qword [rel .pos32767_5]
fist word [rdx]
fnstsw ax
fstp st0
and eax, 1
shl eax, 5
or r8d, eax

mov eax, r8d
movzx rbx, word [rdx]

hlt

align 16384
.neg32768:    dq -32768.0
.neg32768_5:  dq -32768.5
.neg32768_75: dq -32768.75
.pos32767_5:  dq 32767.5
