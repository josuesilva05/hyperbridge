// Fixture G3 "signal": instala handler de SIGUSR1 via signal() do bionic
// (rt_sigaction), levanta o sinal com raise() (tgkill) e verifica que o
// handler rodou e o fluxo voltou (rt_sigreturn pelo __restore_rt da libc).
// Saída esperada: "sig ok\n"; exit(17). Falhas: 81/82/83.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c signal_probe_aarch64.c -o signal_probe.o
//   ld.lld -m aarch64elf -pie --dynamic-linker=/system/bin/linker64 \
//         --no-as-needed -L<sysroot>/system/lib64 -lc signal_probe.o \
//         -o signal_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern void exit(int code) __attribute__((noreturn));
typedef void (*sighandler_t)(int);
extern sighandler_t signal(int sig, sighandler_t handler);
extern int raise(int sig);

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static volatile int g_got = 0;

static void on_sig(int sig) {
    g_got = sig;
}

void _start(void) {
    // SIGUSR1 = 10 no Linux arm64.
    sighandler_t old = signal(10, on_sig);
    if (old == (sighandler_t)-1) exit(81);
    if (raise(10) != 0) exit(82);
    if (g_got != 10) exit(83);
    out("sig ok\n");
    exit(17);
}
