// Fixture G1/G2: memória de dados RW + pilha. AArch64 freestanding.
// Compilado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -c mem_aarch64.c -o mem_aarch64.o
//   ld.lld -m aarch64elf -static -e _start mem_aarch64.o -o mem_aarch64.elf
// Esperado (SP inicializado p/ 0x3FFF0F00, página 0x3FFF0000 mapeada RW;
// abaixo de 1 GiB, que é o espaço coberto pela page table do executor):
//   - escreve "ok\n" em stdout (buffer na pilha)
//   - soma 2 * (1+..+16) = 272 e sai com 272 & 0x7F = 16

static long sys(long n, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}

// volatile impede o compilador de dobrar tudo em constantes: força
// ldr/str reais no segmento .data (página RW da page table).
volatile unsigned long arr[16] = {1, 2, 3, 4, 5, 6, 7, 8,
                                  9, 10, 11, 12, 13, 14, 15, 16};

void _start(void) {
    unsigned long sum = 0;
    for (int i = 0; i < 16; i++) {
        unsigned long v = arr[i];
        arr[i] = v * 2;
        sum += arr[i];
    }
    char buf[4];
    buf[0] = 'o';
    buf[1] = 'k';
    buf[2] = '\n';
    buf[3] = 0;
    sys(64 /* write */, 1, (long)buf, 3);
    sys(93 /* exit */, (long)(sum & 0x7f), 0, 0);
    for (;;) {
    }
}
