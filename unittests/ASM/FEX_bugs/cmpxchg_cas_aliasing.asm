%ifdef CONFIG
{
  "RegData": {
    "R8":  "0xdeadbeef11223344",
    "R9":  "0x55667788",
    "R10": "0xc2",
    "R11": "0xd21c",
    "R12": "0xbdb3bc10e262e068",
    "R13": "0x9d0c7d1129e95802",
    "R14": "0xbb4adb27f37c52ad",
    "R15": "0xb34d30fc1e205a13"
  }
}
%endif

; Verify memory CMPXCHG (8/16/32/64-bit) across register aliasing combinations
; ([rax], rAX; [rcx], rAX; [rax], rCX; [rcx], rCX; [rcx], rBX; high-byte bh)
; with dirty upper bits in both RAX and the desired source register, checking
; 32-bit RAX upper-half preservation on match vs zero-extension on mismatch,
; 8/16-bit RAX upper-bit preservation, memory updates, and status flags.

%macro RECORD 1
  pushfq
  pop rdx
  and rdx, 0x8d5
  rol r13, 7
  xor r13, rdx
  rol r15, 7
  xor r15, rax
  mov rsi, [%1]
  rol r14, 7
  xor r14, rsi
  rol r12, 5
  xor r12, rax
  xor r12, rdx
  xor r12, rsi
%endmacro

mov rsp, 0xe0001000
mov rbp, 0xe0000000
xor r12, r12
xor r13, r13
xor r14, r14
xor r15, r15

; ============================================================================
; 1. 32-bit [rcx], ebx with dirty upper bits (match preserves RAX[63:32],
;    mismatch zeroes RAX[63:32])
; ============================================================================
mov dword [rbp + 0x00], 0x11223344
mov dword [rbp + 0x04], 0xaaaaaaaa
lea rcx, [rbp + 0x00]
mov rax, 0xdeadbeef11223344
mov rbx, 0xcafebabe55667788
cmpxchg [rcx], ebx
mov r8, rax
RECORD rbp + 0x00

; Mismatch on same slot (memory is now 0x55667788, RAX has dirty upper bits)
mov rax, 0xfeedface00000001
mov rbx, 0x1234567899aabbcc
cmpxchg [rcx], ebx
mov r9, rax
RECORD rbp + 0x00

; LOCK prefix 32-bit match + mismatch
mov rax, 0xbadc0ffe55667788
mov rbx, 0x0102030476543210
lock cmpxchg [rcx], ebx
RECORD rbp + 0x00
mov rax, 0xbadc0ffe80000000
lock cmpxchg [rcx], ebx
RECORD rbp + 0x00

; ============================================================================
; 2. 32-bit aliasing: [rax], eax (MemSrc == Expected == Desired)
; ============================================================================
lea rdi, [rbp + 0x08]
mov dword [rdi], 0xe0000008
mov rax, rdi
cmpxchg [rax], eax
RECORD rdi

lea rdi, [rbp + 0x0c]
mov dword [rdi], 0x12345678
mov rax, rdi
cmpxchg [rax], eax
RECORD rdi

; ============================================================================
; 3. 32-bit aliasing: [rcx], eax (Expected == Desired != MemSrc)
; ============================================================================
lea rcx, [rbp + 0x10]
mov dword [rcx], 0xaabbccdd
mov rax, 0xfeedfaceaabbccdd
cmpxchg [rcx], eax
RECORD rcx

mov rax, 0xfeedface01020304
cmpxchg [rcx], eax
RECORD rcx

; ============================================================================
; 4. 32-bit aliasing: [rax], ecx (Expected == MemSrc != Desired)
; ============================================================================
lea rdi, [rbp + 0x14]
mov dword [rdi], 0xe0000014
mov rax, rdi
mov rcx, 0xcafebabe99887766
cmpxchg [rax], ecx
RECORD rdi

lea rdi, [rbp + 0x18]
mov dword [rdi], 0x22334455
mov rax, rdi
mov rcx, 0xcafebabe66778899
cmpxchg [rax], ecx
RECORD rdi

; ============================================================================
; 5. 32-bit aliasing: [rcx], ecx (MemSrc == Desired != Expected)
; ============================================================================
lea rcx, [rbp + 0x1c]
mov dword [rcx], 0x33445566
mov rax, 0x1111222233445566
cmpxchg [rcx], ecx
RECORD rcx

lea rcx, [rbp + 0x20]
mov dword [rcx], 0x778899aa
mov rax, 0x1111222200000000
cmpxchg [rcx], ecx
RECORD rcx

; ============================================================================
; 6. 8-bit: [rcx], bl / [rcx], bh / [rax], cl / [rcx], cl / [rax], al
; ============================================================================
lea rcx, [rbp + 0x28]
mov rax, 0x8877665544332211
mov [rcx], rax
mov rax, 0xaabbccddeeff9911
mov rbx, 0x11223344556677fe
cmpxchg [rcx], bl
RECORD rcx

; Mismatch with dirty upper bits, exercises AF/PF/CF/SF/OF
mov rax, 0x123456789abcdef0
mov rbx, 0xffffffffffffff55
cmpxchg [rcx], bl
RECORD rcx

; High-byte desired register (bh) with dirty upper bits
mov rax, 0xdeadbeef001122fe
mov rbx, 0xa5a5a5a5ffff3c00
cmpxchg [rcx], bh
RECORD rcx
mov r10, rax

mov rax, 0xdeadbeef00112210
mov rbx, 0x5a5a5a5a00009a00
cmpxchg [rcx], bh
RECORD rcx
xor r10, rax

; 8-bit aliasing: [rax], cl / [rcx], cl / [rax], al
lea rdi, [rbp + 0x30]
mov rax, 0x0102030405060730
mov [rdi], rax
mov rax, rdi
mov rcx, 0xdeadbeefcafeba77
cmpxchg [rax], cl
RECORD rdi

lea rcx, [rbp + 0x38]
mov rax, 0x01020304050607aa
mov [rcx], rax
mov rax, 0x11223344556677aa
cmpxchg [rcx], cl
RECORD rcx

lea rdi, [rbp + 0x40]
mov rax, 0x0102030405060740
mov [rdi], rax
mov rax, rdi
cmpxchg [rax], al
RECORD rdi

; ============================================================================
; 7. 16-bit: [rcx], bx / [rax], cx / [rcx], cx / [rax], ax / [rcx], ax
; ============================================================================
lea rcx, [rbp + 0x48]
mov rax, 0x8877665544332211
mov [rcx], rax
mov rax, 0xfeedface12342211
mov rbx, 0xdeadbeefcafef00d
cmpxchg [rcx], bx
RECORD rcx
mov r11, rax

mov rax, 0xfeedface12348000
mov rbx, 0xdeadbeefcafe0001
cmpxchg [rcx], bx
RECORD rcx
xor r11, rax

lea rdi, [rbp + 0x50]
mov rax, 0x1122334455660050
mov [rdi], rax
mov rax, rdi
mov rcx, 0xdeadbeefcafe4321
cmpxchg [rax], cx
RECORD rdi

lea rcx, [rbp + 0x58]
mov rax, 0x112233445566abcd
mov [rcx], rax
mov rax, 0xdeadbeefcafeabcd
cmpxchg [rcx], cx
RECORD rcx

lea rdi, [rbp + 0x60]
mov rax, 0x1122334455660060
mov [rdi], rax
mov rax, rdi
cmpxchg [rax], ax
RECORD rdi

lea rcx, [rbp + 0x68]
mov rax, 0x1122334455667788
mov [rcx], rax
mov rax, 0xdeadbeefcafe7788
cmpxchg [rcx], ax
RECORD rcx

; ============================================================================
; 8. 64-bit: [rcx], rbx / [rax], rcx / [rcx], rcx / [rax], rax
; ============================================================================
lea rcx, [rbp + 0x70]
mov rax, 0x0123456789abcdef
mov [rcx], rax
mov rbx, 0xfedcba9876543210
cmpxchg [rcx], rbx
RECORD rcx

mov rax, 0x8000000000000001
cmpxchg [rcx], rbx
RECORD rcx

lea rdi, [rbp + 0x78]
mov [rdi], rdi
mov rax, rdi
mov rcx, 0x13579bdf2468ace0
cmpxchg [rax], rcx
RECORD rdi

lea rcx, [rbp + 0x80]
mov rax, 0x2468ace013579bdf
mov [rcx], rax
cmpxchg [rcx], rcx
RECORD rcx

lea rdi, [rbp + 0x88]
mov [rdi], rdi
mov rax, rdi
cmpxchg [rax], rax
RECORD rdi

lea rdi, [rbp + 0x90]
mov rax, 0x55555555aaaaaaaa
mov [rdi], rax
mov rax, rdi
cmpxchg [rax], rax
RECORD rdi

hlt
