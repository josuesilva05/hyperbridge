// Fixture G1/G2: binário AArch64 freestanding (sem libc) que fala direto
// com o kernel via `svc #0`. Compilado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -c hello_aarch64.c -o hello_aarch64.o
//   ld.lld -m aarch64elf -static -e _start hello_aarch64.o -o hello_aarch64.elf
// Esperado ao rodar: escreve "hello aarch64\n" em stdout e sai com 42.

static long sys(long n, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}

static unsigned long slen(const char *s) {
    unsigned long n = 0;
    while (s[n]) n++;
    return n;
}

static const char msg[] = "hello aarch64\n";
static unsigned long data[8] = {1, 2, 3, 4, 5, 6, 7, 8};

void _start(void) {
    long n = (long)slen(msg);
    sys(64 /* write */, 1, (long)msg, n);
    unsigned long sum = 0;
    for (int i = 0; i < 8; i++) sum += data[i]; // 36 -> codigo de saida
    sys(93 /* exit */, (long)(sum + 6), 0, 0);
    for (;;) {
    }
}
