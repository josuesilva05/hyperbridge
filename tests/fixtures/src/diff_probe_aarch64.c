// Fixture G2 "diff": ELF64 AArch64 estatico para o diff-runner
// (Dynarmic vs Unicorn). Exercita ALU 64-bit, multiplicacao/divisao,
// branches, switch, chamadas, loads/stores byte/half/word/dword e arrays
// volatile no .data; imprime "diff ok\n" e sai com o checksum & 0x7f.
// Compilado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fno-pic -c diff_probe_aarch64.c -o d.o
//   ld.lld -m aarch64elf -static -e _start d.o -o diff_probe_aarch64.elf

static long sys(long n, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}

volatile unsigned char b8[64];
volatile unsigned short h16[32];
volatile unsigned int w32[24];
volatile unsigned long d64[16];

static unsigned long mix(unsigned long x) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdUL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53UL;
    x ^= x >> 33;
    return x;
}

static unsigned long classify(unsigned long v) {
    switch (v & 7) {
        case 0: return v + 11;
        case 1: return v * 3;
        case 2: return v ^ 0x5a5a;
        case 3: return v - 7;
        case 4: return (v >> 3) + (v << 2);
        case 5: return v / 3 + v % 5;
        case 6: return ~v;
        default: return v + (v << 1);
    }
}

void _start(void) {
    unsigned long acc = 0x123456789abcdef0UL;
    for (unsigned long i = 0; i < 64; i++) {
        b8[i] = (unsigned char)(i * 37 + 5);
        h16[i % 32] = (unsigned short)(i * 911 + 17);
        w32[i % 24] = (unsigned int)(i * 0x01010101u + 0x10203040u);
        d64[i % 16] = mix(i + 0x9e3779b97f4a7c15UL);
    }
    for (int round = 0; round < 4; round++) {
        for (int i = 0; i < 64; i++) {
            acc = mix(acc ^ b8[i] ^ (unsigned long)h16[i % 32]);
            acc += classify(acc + (unsigned long)w32[i % 24]);
            acc ^= d64[(i + round) % 16] * (unsigned long)(i + 3);
        }
    }
    // Loop com branches dependentes e chamada recursiva curta (fibonacci).
    unsigned long a = 0, b = 1;
    for (int i = 0; i < 90; i++) {
        unsigned long t = a + b;
        a = b;
        b = t;
        acc ^= a;
    }
    char buf[16];
    buf[0] = 'd'; buf[1] = 'i'; buf[2] = 'f'; buf[3] = 'f';
    buf[4] = ' '; buf[5] = 'o'; buf[6] = 'k'; buf[7] = '\n';
    sys(64 /* write */, 1, (long)buf, 8);
    sys(93 /* exit */, (long)(acc & 0x7f), 0, 0);
    for (;;) {
    }
}
