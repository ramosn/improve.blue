/* p5 probe: what GNU objdump prints where a symbol cuts an x86 instruction,
 * and for branch prefixes, far and indirect forms, segment/control/debug
 * registers, APX and rcpps. Every line is raw bytes so the assembler
 * cannot "fix" anything. */
        .text
        .globl  f
f:
        nop
        .byte 0x48                       /* rex.W, then a symbol */
g:
        .byte 0xb8, 0x11, 0x22, 0x33, 0x44  /* mov eax, 0x44332211 */
        .byte 0xb9, 0x00, 0x00, 0x00, 0x0f  /* mov ecx, 0x0f000000 */
        .byte 0x05, 0x44, 0x33, 0x22, 0x11  /* add eax, imm32 */
        .byte 0xc3
h:
        .byte 0xb8, 0x11                 /* mov eax, imm32 cut by symbol i */
i:
        .byte 0x22, 0x33, 0x44
        .byte 0xc3
j:
        .byte 0x66                       /* data16, then a symbol */
k:
        .byte 0x0f, 0x85, 0x10, 0x00, 0x00, 0x00
        .byte 0xc3
l:
        .byte 0x66, 0x0f, 0x85, 0x10, 0x00, 0x90, 0x90  /* 66 jne */
        .byte 0x66, 0xe8, 0x00, 0x00, 0x00, 0x00        /* 66 call */
        .byte 0x66, 0xe9, 0x00, 0x00, 0x00, 0x00        /* 66 jmp */
        .byte 0x66, 0xc3                                /* 66 ret */
        .byte 0x66, 0xc2, 0x08, 0x00                    /* 66 ret imm16 */
        .byte 0x67, 0xe8, 0x00, 0x00, 0x00, 0x00        /* 67 call */
        .byte 0x67, 0x74, 0x00                          /* 67 je */
        .byte 0x66, 0xeb, 0x00                          /* 66 jmp short */
        .byte 0x48, 0xe8, 0x00, 0x00, 0x00, 0x00        /* rex.W call */
        .byte 0x66, 0x48, 0xe8, 0x00, 0x00, 0x00, 0x00  /* 66 rex.W call */
        .byte 0x48, 0x66, 0xe8, 0x00, 0x00, 0x00, 0x00  /* rex.W 66 call */
        .byte 0xf3, 0xc3                                /* repz ret */
        .byte 0xf2, 0xe8, 0x00, 0x00, 0x00, 0x00        /* bnd call */
        .byte 0x3e, 0xe8, 0x00, 0x00, 0x00, 0x00        /* ds call */
        .byte 0x2e, 0x74, 0x00                          /* cs je */
        .byte 0x3e, 0x74, 0x00                          /* ds je */
        .byte 0x40, 0xc3                                /* rex ret */
        .byte 0xc2, 0x08, 0x00                          /* ret 8 */
        .byte 0xff, 0x2c, 0x25, 0x00, 0x00, 0x00, 0x00  /* jmp far [abs] */
        .byte 0xff, 0x1c, 0x25, 0x00, 0x00, 0x00, 0x00  /* call far [abs] */
        .byte 0x48, 0xff, 0x2c, 0x25, 0x00, 0x00, 0x00, 0x00  /* rex.W jmp far */
        .byte 0xff, 0x2d, 0x00, 0x00, 0x00, 0x00        /* jmp far [rip] */
        .byte 0xff, 0xe0                                /* jmp rax */
        .byte 0xff, 0xd0                                /* call rax */
        .byte 0x41, 0xff, 0xe3                          /* jmp r11 */
        .byte 0xff, 0x25, 0x00, 0x00, 0x00, 0x00        /* jmp [rip] */
        .byte 0xff, 0x15, 0x00, 0x00, 0x00, 0x00        /* call [rip] */
        .byte 0xff, 0x24, 0xc5, 0x00, 0x00, 0x00, 0x00  /* jmp [rax*8] */
        .byte 0x3e, 0xff, 0xe0                          /* notrack jmp rax */
        .byte 0xca, 0x00, 0x00                          /* retf imm */
        .byte 0xcb                                      /* retf */
        .byte 0x48, 0xcb                                /* rex.W retf */
        .byte 0xea, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00  /* jmp far ptr16:32 (invalid in 64) */
        .byte 0x9a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00  /* call far ptr (invalid) */
        .byte 0xe2, 0x00                                /* loop */
        .byte 0xe3, 0x00                                /* jrcxz */
        .byte 0x67, 0xe3, 0x00                          /* jecxz */
        .byte 0x8c, 0xe0                                /* mov eax, fs */
        .byte 0x8e, 0xe0                                /* mov fs, eax */
        .byte 0x8e, 0xd0                                /* mov ss, eax */
        .byte 0x8c, 0xc8                                /* mov eax, cs */
        .byte 0x48, 0x8c, 0xd8                          /* mov rax, ds */
        .byte 0x8c, 0x00                                /* mov [rax], es */
        .byte 0x0f, 0xa0                                /* push fs */
        .byte 0x0f, 0xa9                                /* pop gs */
        .byte 0x0f, 0x20, 0xc0                          /* mov rax, cr0 */
        .byte 0x0f, 0x22, 0xc0                          /* mov cr0, rax */
        .byte 0x44, 0x0f, 0x20, 0xc0                    /* mov rax, cr8 */
        .byte 0x0f, 0x21, 0xf8                          /* mov rax, dr7 */
        .byte 0x0f, 0x23, 0xf8                          /* mov dr7, rax */
        .byte 0xd5, 0x18, 0x89, 0xc0                    /* APX: mov r16, rax */
        .byte 0xd5, 0x10, 0x01, 0xc0                    /* APX: add r16d, eax */
        .byte 0xd5, 0x00, 0x90                          /* APX rex2 nop? */
        .byte 0x0f, 0x53, 0xc1                          /* rcpps */
        .byte 0xf3, 0x0f, 0x53, 0xc1                    /* rcpss */
        .byte 0x0f, 0x52, 0xc1                          /* rsqrtps */
        .byte 0xc5, 0xf8, 0x53, 0xc1                    /* vrcpps */
        .byte 0x48, 0xa1, 0, 0, 0, 0, 0, 0, 0, 0        /* movabs rax, moffs */
        .byte 0x67, 0xa1, 0, 0, 0, 0                    /* addr32 mov eax, moffs32 */
        .byte 0x8b, 0x04, 0x25, 0, 0, 0, 0              /* mov eax, [abs] (ds:) */
        .byte 0x48, 0xa5                                /* movs qword */
        .byte 0xf3, 0x48, 0xab                          /* rep stos */
        .byte 0x26, 0x8b, 0x00                          /* es mov */
        .byte 0x0f, 0x0b                                /* ud2 */
        .byte 0x48                                      /* a prefix as the last byte */
