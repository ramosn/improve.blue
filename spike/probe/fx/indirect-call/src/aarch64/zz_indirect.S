/* Preflight (static review finding 3): an indirect call. */
#if defined(__ELF__)
        .text
pqv_pf_indirect:
        adr     x9, pqv_pf_target
        blr     x9
        ret
pqv_pf_target:
        ret
        .section .note.GNU-stack,"",@progbits
#endif
