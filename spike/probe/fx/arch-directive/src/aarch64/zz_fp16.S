/* Preflight (static review finding 8): the assembler's ISA raised from
 * inside the file. */
#if defined(__ELF__)
        .arch_extension fp16
        .text
pqv_pf_fp16:
        fadd    v0.8h, v0.8h, v1.8h
        ret
        .section .note.GNU-stack,"",@progbits
#endif
