/* Preflight (static review finding 3): an indirect call. */
#if defined(__ELF__)
        .intel_syntax noprefix
        .text
pqv_pf_indirect:
        lea     rax, [rip + pqv_pf_target]
        call    rax
        ret
pqv_pf_target:
        ret
        .section .note.GNU-stack,"",@progbits
#endif
