# Synthetic reproducer: x86_64 calls and tail calls through the GOT, in a binary linked for
# macOS 10.13 so that the GOT is bound with LC_DYLD_INFO_ONLY opcodes, not chained fixups.
.text
.globl _tail_free
.p2align 4
_tail_free:                      # free(p), as a tail call through the GOT
    pushq %rbp
    movq %rsp, %rbp
    popq %rbp
    jmpq *_free@GOTPCREL(%rip)
.globl _strlen_plus_one
.p2align 4
_strlen_plus_one:                # strlen(s) + 1, called through the GOT
    pushq %rbp
    movq %rsp, %rbp
    callq *_strlen@GOTPCREL(%rip)
    incq %rax
    popq %rbp
    retq
.globl _main
.p2align 4
_main:
    xorl %eax, %eax
    retq
