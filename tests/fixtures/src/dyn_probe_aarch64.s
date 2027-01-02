// Fixture G3: executável PIE dinâmico mínimo (PT_INTERP=/system/bin/linker64,
// DT_NEEDED=libc.so) cuja _start só usa `svc` direto: exit(7).
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -c dyn_probe_aarch64.s -o dyn_probe.o
//   ld.lld -m aarch64elf -pie --dynamic-linker=/system/bin/linker64 \
//       --no-as-needed -L<sysroot>/system/lib64 -lc dyn_probe.o -o dyn_probe_aarch64.elf
// Carregado em runtime pelo teste g3_linker_probe (bias 0x1000_0000) junto
// com o linker64 real do sysroot AOSP API 30.
.text
.global _start
.type _start, %function
_start:
    mov x8, #93        // __NR_exit
    mov x0, #7
    svc #0
    b .                // inalcançável
.size _start, .-_start
