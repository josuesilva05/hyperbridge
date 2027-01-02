// Fixture G3 "crt": construtor do executável (.init_array chamado pelo
// linker antes do _start), atexit/destructor via __cxa_finalize do exit da
// libc e stdio (printf com flush no exit).
// Nota: `__attribute__((destructor))` (.fini_array do exe) só é registrado
// se o crt0 chamar __libc_init(..., &structors); aqui usamos atexit().
// Saída esperada: "I\n" (construtor), "M:42\n" (printf) e "D\n" (atexit);
// exit(15).
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c crt_probe_aarch64.c -o crt_probe.o
//   ld.lld -m aarch64elf -pie --dynamic-linker=/system/bin/linker64 \
//         --no-as-needed -L<sysroot>/system/lib64 -lc crt_probe.o \
//         -o crt_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern int printf(const char* fmt, ...);
extern int __cxa_atexit(void (*fn)(void*), void* arg, void* dso);
extern void exit(int code) __attribute__((noreturn));

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

__attribute__((constructor)) static void on_init(void) {
    out("I\n");
}

static void on_fini(void* arg) {
    (void)arg;
    out("D\n");
}

void _start(void) {
    // atexit() do bionic é inline em __cxa_atexit(fn, NULL, &__dso_handle).
    if (__cxa_atexit(on_fini, 0, 0) != 0) exit(60);
    int n = printf("M:%d\n", 42);
    if (n != 5) exit(61);
    exit(15);
}
