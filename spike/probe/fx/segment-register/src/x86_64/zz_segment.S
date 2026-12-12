/* Preflight (static review finding 9): reading a segment register. */
#if defined(__ELF__)
        .intel_syntax noprefix
        .text
pqv_pf_segment:
        mov     eax, fs
        ret
        .section .note.GNU-stack,"",@progbits
#endif
