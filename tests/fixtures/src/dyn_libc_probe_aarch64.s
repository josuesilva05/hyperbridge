// Fixture G3: executável PIE dinâmico que USA a libc real via PLT.
//   p = malloc(128)
//   memset(p, 'A', 16)
//   write(1, p, 16)          // saída esperada: "AAAAAAAAAAAAAAAA"
//   free(p)
//   __errno()                // lê TLS (tpidr_el0) via libc
//   exit(9)                  // libc exit (destrutores/atexit)
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -c dyn_libc_probe_aarch64.s -o dyn_libc_probe.o
//   ld.lld -m aarch64elf -pie --dynamic-linker=/system/bin/linker64 \
//       --no-as-needed -L<sysroot>/system/lib64 -lc dyn_libc_probe.o -o dyn_libc_probe_aarch64.elf
.text
.global _start
.type _start, %function
_start:
    stp x29, x30, [sp, #-0x20]!
    mov x29, sp
    str x19, [sp, #0x10]

    mov w0, #128
    bl malloc
    cbz x0, fail
    mov x19, x0

    mov x0, x19
    mov w1, #0x41          // 'A'
    mov w2, #16
    bl memset

    mov w0, #1
    mov x1, x19
    mov w2, #16
    bl write

    mov x0, x19
    bl free

    bl __errno
    cbz x0, fail

    mov w0, #9
    bl exit
fail:
    mov w0, #99
    bl exit
.size _start, .-_start
