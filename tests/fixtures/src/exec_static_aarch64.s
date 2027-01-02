// Fixture G3 "exec-static": ELF estatico minusculo (sem libc) para execve.
// Escreve "exec ok\n" em stdout e sai com exit_group(39).
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -c \
//         exec_static_aarch64.s -o exec_static.o
//   ld.lld -m aarch64elf -static exec_static.o -o exec_static_aarch64.elf

    .text
    .globl _start
_start:
    mov x8, #64
    adr x1, .Lmsg
    mov x2, #8
    mov x0, #1
    svc #0
    mov x8, #94
    mov x0, #39
    svc #0

.Lmsg:
    .ascii "exec ok\n"
