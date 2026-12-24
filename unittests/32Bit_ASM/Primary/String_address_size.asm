%ifdef CONFIG
{
  "RegData": {
    "RAX": "0x46454443",
    "RBX": "0x4443",
    "RCX": "0x5a590000",
    "RDX": "0x0",
    "XMM0": ["0x5678020412340002", "0x000000009abcdef0"],
    "XMM1": ["0x5678000012340002", "0x000000589abcdef0"],
    "XMM2": ["0x567800001234ffff", "0x112263629abcdef0"],
    "XMM3": ["0x5678010412340104", "0x000046009abcdef0"],
    "XMM4": ["0x5678000012340000", "0x000097009abcdef0"],
    "XMM5": ["0x5678000012340000", "0x000046599abcdef0"],
    "XMM6": ["0x5678020612340104", "0x000000009abcdef0"]
  },
  "MemoryRegions": {
    "0x10000000": "0x11000",
    "0x20000000": "0x11000"
  },
  "Mode": "32BIT"
}
%endif

; With the address size prefix, string instructions use SI and DI in 32-bit code. Their upper halves aren't a part of the address, and they
; keep their value. FEX raised an invalid instruction. For repeated ones, see String_address_size_rep.asm.

%define SOURCE 0x10000000
%define DEST 0x20000000
%define RESULT 0xe0000000

%macro segment_base 2
; Entry, base, limit, and a 32-bit data segment with a limit in pages
mov ebx, RESULT + 0x1000
mov dword [ebx], -1
mov dword [ebx + 4], %2
mov dword [ebx + 8], 0xfffff
mov dword [ebx + 12], 0x51
mov eax, 243 ; set_thread_area
int 0x80
mov eax, [ebx]
lea eax, [eax * 8 + 3]
mov %1, ax
%endmacro

%macro save 1
mov [RESULT + %1 * 16], esi
mov [RESULT + %1 * 16 + 4], edi
mov [RESULT + %1 * 16 + 8], ecx
mov [RESULT + %1 * 16 + 12], eax
%endmacro

; 16-bit addresses can't get to memory without a base, because Linux doesn't map the first 64KB.
segment_base fs, SOURCE
segment_base es, DEST

mov dword [SOURCE + 0xfffc], 0x44434241
mov dword [SOURCE + 0x10000], 0x48474645
mov dword [SOURCE], 0x64636261
mov dword [SOURCE + 0x100], 0x44434241
mov dword [DEST + 0x100], 0x44434241
mov ecx, 0x9abcdef0
cld

jmp .test
.test:

; Starts below 64KB and ends above it. The address only wraps for the next element.
mov esi, 0x1234fffe
mov edi, 0x56780200
mov eax, 0
a16 fs movsd
save 0

mov edi, 0x5678ffff
mov eax, 0x58
a16 stosb
save 1

mov esi, 0x12340001
mov eax, 0x11223344
std
a16 fs lodsw
cld
save 2

; Equal, then below
mov esi, 0x12340100
mov edi, 0x56780100
mov eax, 0
a16 fs cmpsd
lahf
save 3
mov byte [DEST + 0xffff], 0x42
mov esi, 0x1234ffff
mov edi, 0x5678ffff
mov byte [SOURCE + 0xffff], 0x41
a16 fs cmpsb
lahf
save 4

mov edi, 0x5678fffe
mov word [DEST + 0xfffe], 0x5a59
mov eax, 0x5a59
a16 scasw
lahf
save 5

; The default segment of the source is DS.
mov esi, 0x12340102
mov edi, 0x56780204
mov ebx, ds
mov eax, fs
mov ds, ax
a16 movsw
mov ds, bx
mov eax, 0
save 6

movups xmm0, [RESULT]
movups xmm1, [RESULT + 0x10]
movups xmm2, [RESULT + 0x20]
movups xmm3, [RESULT + 0x30]
movups xmm4, [RESULT + 0x40]
movups xmm5, [RESULT + 0x50]
movups xmm6, [RESULT + 0x60]
mov eax, [DEST + 0x200]
mov ebx, [DEST + 0x204]
mov ecx, [DEST + 0xfffc]
mov edx, [DEST + 0x10000]
mov esi, 0
mov edi, 0
hlt
