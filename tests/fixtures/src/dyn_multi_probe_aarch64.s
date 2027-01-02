// Fixture G3: executável PIE dinâmico com vários DT_NEEDED (libm, libdl,
// liblog, libc) que exercita:
//   - libm via PLT: sin(0.0) == 0.0
//   - libdl via PLT: dlopen("libz.so", RTLD_NOW) + dlsym("zlibVersion")
//   - chamada indireta (blr) ao símbolo resolvido em runtime
//   - write(1, versão_zlib, strlen(versão_zlib))
//   - exit(11) em sucesso (98/97/96 em falhas de sin/dlopen/dlsym)
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -c dyn_multi_probe_aarch64.s -o dyn_multi_probe.o
//   ld.lld -m aarch64elf -pie --dynamic-linker=/system/bin/linker64 \
//       --no-as-needed -L<sysroot>/system/lib64 -lc -lm -ldl -llog \
//       dyn_multi_probe.o -o dyn_multi_probe_aarch64.elf
.text
.global _start
.type _start, %function
_start:
    stp x29, x30, [sp, #-0x30]!
    mov x29, sp
    stp x19, x20, [sp, #0x10]

    // --- libm: sin(0.0) == 0.0 ---
    fmov d0, xzr
    bl sin
    fcvtzs w8, d0
    cbnz w8, fail_sin

    // --- libdl: dlopen("libz.so", RTLD_NOW=2) ---
    adrp x0, path_libz
    add x0, x0, :lo12:path_libz
    mov w1, #2
    bl dlopen
    cbz x0, fail_dlopen
    mov x19, x0

    // sym = dlsym(handle, "zlibVersion")
    mov x0, x19
    adrp x1, sym_zlib_version
    add x1, x1, :lo12:sym_zlib_version
    bl dlsym
    cbz x0, fail_dlsym
    blr x0                  // zlibVersion() -> const char* em x0
    cbz x0, fail_dlsym
    mov x20, x0

    // write(1, versão, strlen(versão))
    mov x0, x20
    bl strlen
    mov x2, x0
    mov w0, #1
    mov x1, x20
    bl write

    mov x0, x19
    bl dlclose

    mov w0, #11
    bl exit

fail_sin:
    mov w0, #98
    bl exit
fail_dlopen:
    mov w0, #97
    bl exit
fail_dlsym:
    mov w0, #96
    bl exit
.size _start, .-_start

.section .rodata
path_libz:
    .asciz "libz.so"
sym_zlib_version:
    .asciz "zlibVersion"
