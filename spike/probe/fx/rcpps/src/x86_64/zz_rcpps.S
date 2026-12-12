/* Preflight (static review finding 5): rcpps's result is the CPU's own
 * approximation (Intel's and AMD's differ). */
#if defined(__ELF__)
        .intel_syntax noprefix
        .text
pqv_pf_rcpps:
        rcpps   xmm0, xmm1
        ret
        .section .note.GNU-stack,"",@progbits
#endif
