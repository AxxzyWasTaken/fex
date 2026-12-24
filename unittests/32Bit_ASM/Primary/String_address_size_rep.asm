%ifdef CONFIG
{
  "RegData": {
    "RAX": "0x46454443",
    "RBX": "0x0",
    "RCX": "0x0",
    "RDX": "0x48474645",
    "RBP": "0x44430000",
    "XMM0": ["0x5678020412340002", "0x000000009abc0000"],
    "XMM1": ["0x5678fffc1234fffc", "0x000000009abc0000"],
    "XMM2": ["0x567800041234fffc", "0x555657589abc0000"],
    "XMM3": ["0x5678030012340000", "0x555657589abc0000"],
    "XMM4": ["0x5678040412340002", "0x555606589abc0002"],
    "XMM5": ["0x5678000212340002", "0x000046439abc0005"],
    "XMM6": ["0x5678000212340001", "0x000000459abc0000"],
    "XMM7": ["0x4242414155565758", "0x0000000000000000"]
  },
  "MemoryRegions": {
    "0x10000000": "0x11000",
    "0x20000000": "0x11000"
  },
  "Mode": "32BIT"
}
%endif

; Like String_address_size.asm for repeated instructions. They count with CX, and keep the upper half of ECX.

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

; What is at 64KB is only read or written if an address doesn't wrap.
mov dword [SOURCE + 0xfffc], 0x44434241
mov dword [SOURCE + 0x10000], 0x7a7a7a7a
mov dword [SOURCE], 0x48474645
cld

jmp .test
.test:

mov esi, 0x1234fffe
mov edi, 0x56780200
mov ecx, 0x9abc0004
mov eax, 0
a16 fs rep movsb
save 0

; Backwards. The destination wraps as well.
mov esi, 0x12340002
mov edi, 0x56780002
mov ecx, 0x9abc0003
std
a16 fs rep movsw
cld
save 1
mov edx, [DEST]
mov ebp, [DEST + 0xfffc]

mov edi, 0x5678fff8
mov ecx, 0x9abc0003
mov eax, 0x55565758
a16 rep stosd
save 2

; Without a count, nothing happens.
mov esi, 0x12340000
mov edi, 0x56780300
mov ecx, 0x9abc0000
a16 fs rep movsd
a16 rep stosd
a16 fs rep lodsd
a16 fs repe cmpsd
a16 repne scasd
save 3

; The fourth of six bytes differs.
mov dword [DEST + 0x400], 0x41454443
mov esi, 0x1234fffe
mov edi, 0x56780400
mov ecx, 0x9abc0006
a16 fs repe cmpsb
lahf
save 4

; Finds the third word.
mov dword [DEST + 0xfffc], 0x42424141
mov dword [DEST], 0x44444343
mov edi, 0x5678fffc
mov ecx, 0x9abc0008
mov eax, 0x4343
a16 repne scasw
lahf
save 5

mov esi, 0x1234fffc
mov ecx, 0x9abc0005
mov eax, 0
a16 fs rep lodsb
save 6

movups xmm0, [RESULT]
movups xmm1, [RESULT + 0x10]
movups xmm2, [RESULT + 0x20]
movups xmm3, [RESULT + 0x30]
movups xmm4, [RESULT + 0x40]
movups xmm5, [RESULT + 0x50]
movups xmm6, [RESULT + 0x60]
movups xmm7, [DEST + 0xfff8]
mov eax, [DEST + 0x200]
mov ebx, [DEST + 0x10000]
mov ecx, [DEST + 0x300]
mov esi, 0
mov edi, 0
hlt
