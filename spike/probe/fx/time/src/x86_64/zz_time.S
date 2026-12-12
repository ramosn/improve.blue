/* Preflight: what the tree assembles to may not depend on the time. */
#if defined(__ELF__)
        .section .rodata
pqv_pf_time:
        .ascii __TIME__
        .section .note.GNU-stack,"",@progbits
#endif
