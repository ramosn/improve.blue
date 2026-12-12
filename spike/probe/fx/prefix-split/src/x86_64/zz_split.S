/* Preflight (static review finding 1): objdump decodes each symbol on its
 * own, so the 0x48 before pqv_pf_split_b prints as a lone `rex.W` and the
 * label's bytes as two movs and a store. The CPU decodes 48 b8 <8 bytes>:
 * a movabs that swallows the movs but the last byte, 0f, which with the
 * a2 after it is cpuid. */
#if defined(__ELF__)
        .intel_syntax noprefix
        .text
pqv_pf_split_a:
        .byte   0x48
pqv_pf_split_b:
        mov     eax, 0x44332211
        mov     ecx, 0x0f000000
        .byte   0xa2, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90
        ret
        .section .note.GNU-stack,"",@progbits
#endif
