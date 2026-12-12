/* p5 probe (aarch64): a symbol at a non-word offset, FP16 forms,
 * indirect branches, estimates. */
        .text
        .p2align 2
        .globl  f
f:
        .word 0xd503201f            /* nop */
        .byte 0x01
g:
        .word 0xd4000001            /* svc #0 at an odd offset */
        .byte 0x02, 0x03, 0x04
        .p2align 2
h:
        .word 0xd61f0120            /* br x9 */
        .word 0xd63f0120            /* blr x9 */
        .word 0xd65f03c0            /* ret */
        .word 0xd65f0120            /* ret x9 */
        .word 0xd71f0a3f            /* braaz? (pac) */
        .word 0x4e42d420            /* fadd v0.8h, v1.8h, v2.8h (FP16) */
        .word 0x1ee22820            /* fadd h0, h1, h2 (FP16) */
        .word 0x1e260020            /* fmov w0, s1 */
        .word 0x9e670020            /* fmov d0, x1 */
        .word 0x1ee70020            /* fmov h0, w1 (FP16) */
        .word 0x0f00fc00            /* fmov v0.4h, #2.0 (FP16)? */
        .word 0x4ea1d820            /* frecpe v0.4s, v1.4s */
        .word 0x6ea1d820            /* frsqrte v0.4s, v1.4s */
        .word 0x4ea1c820            /* urecpe v0.4s, v1.4s */
        .word 0x4e608420            /* add v0.8h, v1.8h, v0.8h */
        .word 0x0e216820            /* fcvtn v0.4h, v1.4s */
        .word 0x0e217820            /* fcvtl v0.4s, v1.4h */
        .word 0x1ee24020            /* fcvt s0, h1 */
        .byte 0x05                  /* a byte as the last of the section */
