/* Preflight (static review finding 2): binutils 2.42 prints 66 0f 85 as
 * `jne`, with the length Intel decodes; AMD CPUs take the 66 as a 16-bit
 * operand size and decode the branch two bytes shorter. */
#if defined(__ELF__)
        .text
pqv_pf_data16:
        test    %eax, %eax
        .byte   0x66, 0x0f, 0x85
        .long   0
        ret
        .section .note.GNU-stack,"",@progbits
#endif
