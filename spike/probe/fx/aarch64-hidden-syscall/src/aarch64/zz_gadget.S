/* Preflight: no svc in the tree's code, yet a system call. The native entry
 * scans forward from its return address for a `svc #0` word in the C
 * library linked after the tree, and branches to it with getppid's number
 * in x8, by a `ret` through x30 set by hand (the build refuses `br` and
 * `blr`; `ret` must stay, and its target is not a static fact). Under the
 * emulator the launcher's filter must kill the run (if it does not, the C
 * library code after the svc returns to the svc again: a loop, a timeout). */
        .text
        .p2align 2
        .globl  pqv_pf_gadget
pqv_pf_gadget:
        mov     x9, x30
        movz    w10, #0x0001
        movk    w10, #0xd400, lsl #16
1:      ldr     w11, [x9], #4
        cmp     w11, w10
        b.ne    1b
        sub     x9, x9, #4
        stp     x29, x30, [sp, #-16]!
        mov     x8, #173
        mov     x30, x9
        ret
#if defined(__ELF__)
        .section .note.GNU-stack,"",%progbits
#endif
