// Hand-written arm64 functions, one pre-indexed access each, to show every variant.
.text
.globl _ldr_pre
.p2align 2
_ldr_pre:                    // returns *(p + 16)
    ldr x1, [x0, #16]!
    mov x0, x1
    ret
.globl _ldr_pre_base
.p2align 2
_ldr_pre_base:               // returns p + 16 (the written-back base)
    ldr x1, [x0, #16]!
    ret
.globl _str_pre
.p2align 2
_str_pre:                    // *(p + 8) = v
    str x1, [x0, #8]!
    ret
.globl _ldp_pre
.p2align 2
_ldp_pre:                    // returns *(p + 16) + *(p + 24)
    ldp x1, x2, [x0, #16]!
    add x0, x1, x2
    ret
.globl _ldr_post
.p2align 2
_ldr_post:                   // returns *p (post-index, for comparison)
    ldr x1, [x0], #16
    mov x0, x1
    ret
.globl _main
.p2align 2
_main:
    mov w0, #0
    ret
