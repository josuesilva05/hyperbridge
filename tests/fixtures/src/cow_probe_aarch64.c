// Fixture G3 "cow": fork com COW fino por página (Arc + resolução no fault de
// escrita). Duas páginas anônimas RW: filho escreve via JIT (store direto) e
// via kernel (getcwd -> write_bytes) sem afetar o pai; pai escreve depois e o
// segundo filho vê as escritas do pai, mas o que ele muda não vaza de volta.
// Saida esperada: "cow ok\n"; exit(51). Falhas: 591..598.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c cow_probe_aarch64.c -o cow_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc cow_probe.o -o cow_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern void* mmap(void* addr, unsigned long len, int prot, int flags, int fd, long off);
extern int fork(void);
extern void exit(int code) __attribute__((noreturn));

#define SYS_getcwd 17
#define SYS_wait4 260
#define SYS_exit_group 94
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 2
#define MAP_ANONYMOUS 0x20

static long sc(long n, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ __volatile__("svc #0"
                         : "+r"(x0)
                         : "r"(x1), "r"(x2), "r"(x3), "r"(x8)
                         : "memory");
    return x0;
}

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int wait_code(long pid) {
    int st = 0;
    long w = sc(SYS_wait4, pid, (long)&st, 0, 0);
    if (w != pid) return -1000;
    if ((st & 0x7f) != 0) return -(st & 0x7f);
    return (st >> 8) & 0xff;
}

void _start(void) {
    int* p = (int*)mmap(0, 8192, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)p > (unsigned long)-4096) exit(591);
    p[0] = 0x11111111;
    p[1] = 0x12121212;
    p[2] = 0x00000000; // será preenchido por getcwd no filho (cópia COW)
    p[1024] = 0x21212121;

    long pid = fork();
    if (pid == 0) {
        p[0] = 0x55555555; // store JIT -> fault COW -> cópia privada
        if (p[0] != 0x55555555) sc(SYS_exit_group, 592, 0, 0, 0);
        long r = sc(SYS_getcwd, (long)&p[2], 64, 0, 0);
        if (r <= 0) sc(SYS_exit_group, 593, 0, 0, 0);
        if (((char*)&p[2])[0] != '/' || ((char*)&p[2])[1] != 0)
            sc(SYS_exit_group, 594, 0, 0, 0);
        p[1024] = 0x66666666; // segunda página via JIT
        if (p[1024] != 0x66666666) sc(SYS_exit_group, 595, 0, 0, 0);
        sc(SYS_exit_group, 5, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(591);
    int wc = wait_code(pid);
    if (wc != 5) exit(592);
    // Pai não viu nenhuma escrita do filho em nenhuma das páginas.
    if (p[0] != 0x11111111 || p[1] != 0x12121212 || p[2] != 0) exit(593);
    if (p[1024] != 0x21212121) exit(594);

    // Pai escreve nas duas páginas e cria outro filho.
    p[0] = 0x22222222;
    p[1024] = 0x77777777;
    pid = fork();
    if (pid == 0) {
        if (p[0] != 0x22222222 || p[1024] != 0x77777777)
            sc(SYS_exit_group, 596, 0, 0, 0);
        p[0] = 0x33333333;
        p[1] = 0x34343434;
        if (sc(SYS_getcwd, (long)&p[2], 64, 0, 0) <= 0)
            sc(SYS_exit_group, 597, 0, 0, 0);
        sc(SYS_exit_group, 6, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(595);
    wc = wait_code(pid);
    if (wc != 6) exit(596);
    if (p[0] != 0x22222222 || p[1] != 0x12121212 || p[2] != 0) exit(597);
    if (p[1024] != 0x77777777) exit(598);

    out("cow ok\n");
    exit(51);
}
