// Fixture G3 "segv": faults de memória sincronos (SIGSEGV) via MemoryAbort
// do Dynarmic + entrega precisa (si_code/si_addr) pelo kernel.
//   1) escrita em NULL (default) -> filho morto por SIGSEGV (wait4 signal 11).
//   2) escrita em pagina somente-leitura (mprotect) -> SIGSEGV default (11).
//   3) handler SA_SIGINFO: leitura em NULL -> si_code=SEGV_MAPERR(1), si_addr=0
//      -> handler confere e sai 77.
//   4) leitura em pagina mprotect(PROT_NONE) -> SEGV_ACCERR(2), si_addr=p+0x10.
//   5) escrita em pagina PROT_READ -> SEGV_ACCERR(2), si_addr=p+0x30.
//   6) leitura em endereco nao mapeado 0x50000000 -> SEGV_MAPERR(1).
// Saida esperada: "segv ok\n"; exit(47). Falhas: 481..489.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c segv_probe_aarch64.c -o segv_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc segv_probe.o -o segv_probe_aarch64.elf

struct ksigaction {
    int sa_flags;
    int pad;
    void (*sa_handler)(int);
    unsigned long sa_mask;
    void (*sa_restorer)(void);
};

extern long write(int fd, const void* buf, unsigned long count);
extern int fork(void);
extern long syscall(long number, ...);
extern int sigaction(int sig, const struct ksigaction* act, struct ksigaction* old);
extern void* signal(int sig, void* handler);
extern void _exit(int code) __attribute__((noreturn));
extern void exit(int code) __attribute__((noreturn));

#define SYS_mmap 222
#define SYS_mprotect 226
#define SYS_wait4 260
#define SYS_exit_group 94

#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 2
#define MAP_ANONYMOUS 0x20

#define SIGSEGV 11
#define SA_SIGINFO 4
#define SEGV_MAPERR 1
#define SEGV_ACCERR 2

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static volatile int g_expect_code = 0;
static volatile unsigned long g_expect_addr = 0;

static void on_segv(int sig, void* info, void* uctx) {
    (void)uctx;
    unsigned char* i = (unsigned char*)info;
    int s = (int)(i[0] | (i[1] << 8) | (i[2] << 16) | (i[3] << 24));
    int code = (int)(i[8] | (i[9] << 8) | (i[10] << 16) | (i[11] << 24));
    unsigned long addr = 0;
    for (int k = 0; k < 8; k++) addr |= ((unsigned long)i[16 + k]) << (8 * k);
    int ok = (sig == SIGSEGV && s == SIGSEGV && code == g_expect_code &&
              addr == g_expect_addr);
    syscall(SYS_exit_group, ok ? 77 : 88);
    for (;;) {
    }
}

static unsigned long ld64b(const unsigned char* p) {
    unsigned long v = 0;
    for (int i = 0; i < 8; i++) v |= ((unsigned long)p[i]) << (8 * i);
    return v;
}

static void st64b(unsigned char* p, unsigned long v) {
    for (int i = 0; i < 8; i++) p[i] = (unsigned char)(v >> (8 * i));
}

static int ld32b(const unsigned char* p) {
    return (int)(p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24));
}

static volatile int g_fetch_code = 0;
static volatile unsigned long g_fetch_si = 0;
static volatile unsigned long g_fetch_fa = 0;

// Handler de busca de instrucao: valida siginfo/fault_address e redireciona
// uc_mcontext.pc para on_recover (que decide 77/88).
static void on_recover(void) {
    int ok = (g_expect_code != 0 && g_fetch_code == g_expect_code &&
              g_fetch_si == g_expect_addr && g_fetch_fa == g_expect_addr);
    syscall(SYS_exit_group, ok ? 77 : 88);
    for (;;) {
    }
}

static void on_segv_fetch(int sig, void* info, void* uctx) {
    (void)sig;
    unsigned char* i = (unsigned char*)info;
    unsigned char* uc = (unsigned char*)uctx;
    unsigned char* mc = uc + 176;
    g_fetch_code = ld32b(i + 8);
    g_fetch_si = ld64b(i + 16);
    g_fetch_fa = ld64b(mc + 0);
    st64b(mc + 264, (unsigned long)on_recover);
}

static int install_fetch_handler(void) {
    struct ksigaction act;
    for (unsigned long i = 0; i < sizeof(act); i++) ((char*)&act)[i] = 0;
    act.sa_flags = SA_SIGINFO;
    act.sa_handler = (void (*)(int))on_segv_fetch;
    return sigaction(SIGSEGV, &act, 0);
}

static int install_handler(void) {
    struct ksigaction act;
    for (unsigned long i = 0; i < sizeof(act); i++) ((char*)&act)[i] = 0;
    act.sa_flags = SA_SIGINFO;
    act.sa_handler = (void (*)(int))on_segv;
    return sigaction(SIGSEGV, &act, 0);
}

static unsigned long map_anon(int prot) {
    return (unsigned long)syscall(SYS_mmap, 0, 4096, prot | PROT_READ,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

static volatile int g_st = 0;

static void expect_exit(int code) {
    long w = syscall(SYS_wait4, -1, &g_st, 0, 0);
    if (w <= 0) exit(481);
    if ((g_st & 0x7f) != 0 || ((g_st >> 8) & 0xff) != code) exit(482);
}

static void expect_signal(int sig) {
    long w = syscall(SYS_wait4, -1, &g_st, 0, 0);
    if (w <= 0) exit(483);
    if ((g_st & 0x7f) != sig) exit(484);
}

void _start(void) {
    long pid;

    // 1) escrita em NULL -> default mata por SIGSEGV.
    pid = fork();
    if (pid == 0) {
        signal(SIGSEGV, (void*)0); /* SIG_DFL (o linker64 instala handler) */
        *(volatile int*)0 = 1;
        _exit(91);
    }
    if (pid < 0) exit(485);
    expect_signal(SIGSEGV);

    // 2) escrita em pagina somente-leitura -> SIGSEGV default.
    pid = fork();
    if (pid == 0) {
        signal(SIGSEGV, (void*)0); /* SIG_DFL */
        unsigned long p = map_anon(PROT_WRITE);
        if (p > (unsigned long)-4096) _exit(92);
        if (syscall(SYS_mprotect, p, 4096, PROT_READ) != 0) _exit(92);
        *(volatile char*)(p + 0x20) = 7;
        _exit(92);
    }
    if (pid < 0) exit(486);
    expect_signal(SIGSEGV);

    // 3) handler SA_SIGINFO: leitura em NULL -> MAPERR, si_addr=0.
    pid = fork();
    if (pid == 0) {
        if (install_handler() != 0) _exit(93);
        g_expect_code = SEGV_MAPERR;
        g_expect_addr = 0;
        volatile int v = *(volatile int*)0;
        (void)v;
        _exit(93);
    }
    if (pid < 0) exit(487);
    expect_exit(77);

    // 4) leitura em pagina PROT_NONE -> ACCERR, si_addr = p+0x10.
    pid = fork();
    if (pid == 0) {
        if (install_handler() != 0) _exit(94);
        unsigned long p = map_anon(PROT_WRITE);
        if (p > (unsigned long)-4096) _exit(94);
        if (syscall(SYS_mprotect, p, 4096, PROT_NONE) != 0) _exit(94);
        g_expect_code = SEGV_ACCERR;
        g_expect_addr = p + 0x10;
        volatile char v = *(volatile char*)(p + 0x10);
        (void)v;
        _exit(94);
    }
    if (pid < 0) exit(488);
    expect_exit(77);

    // 5) escrita em pagina PROT_READ -> ACCERR, si_addr = p+0x30.
    pid = fork();
    if (pid == 0) {
        if (install_handler() != 0) _exit(95);
        unsigned long p = map_anon(PROT_WRITE);
        if (p > (unsigned long)-4096) _exit(95);
        if (syscall(SYS_mprotect, p, 4096, PROT_READ) != 0) _exit(95);
        g_expect_code = SEGV_ACCERR;
        g_expect_addr = p + 0x30;
        *(volatile char*)(p + 0x30) = 5;
        _exit(95);
    }
    if (pid < 0) exit(489);
    expect_exit(77);

    // 6) leitura em 0x50000000 (nao mapeado, fora de reservas) -> MAPERR.
    pid = fork();
    if (pid == 0) {
        if (install_handler() != 0) _exit(96);
        g_expect_code = SEGV_MAPERR;
        g_expect_addr = 0x50000000UL;
        volatile int v = *(volatile int*)0x50000000UL;
        (void)v;
        _exit(96);
    }
    if (pid < 0) exit(489);
    expect_exit(77);

    // 7) busca de instrucao em NULL (SIG_DFL) -> filho morto por SIGSEGV.
    pid = fork();
    if (pid == 0) {
        signal(SIGSEGV, (void*)0);
        void (*volatile fn)(void) = (void (*)(void))0;
        fn();
        _exit(97);
    }
    if (pid < 0) exit(489);
    expect_signal(SIGSEGV);

    // 8) busca em 0x50000000 (nao mapeado) -> handler redireciona o pc.
    pid = fork();
    if (pid == 0) {
        if (install_fetch_handler() != 0) _exit(98);
        g_expect_code = SEGV_MAPERR;
        g_expect_addr = 0x50000000UL;
        void (*volatile fn)(void) = (void (*)(void))0x50000000UL;
        fn();
        _exit(98);
    }
    if (pid < 0) exit(489);
    expect_exit(77);

    // 9) busca em pagina PROT_NONE -> ACCERR, handler redireciona o pc.
    pid = fork();
    if (pid == 0) {
        if (install_fetch_handler() != 0) _exit(99);
        unsigned long p = map_anon(PROT_WRITE);
        if (p > (unsigned long)-4096) _exit(99);
        if (syscall(SYS_mprotect, p, 4096, PROT_NONE) != 0) _exit(99);
        g_expect_code = SEGV_ACCERR;
        g_expect_addr = p;
        void (*volatile fn)(void) = (void (*)(void))p;
        fn();
        _exit(99);
    }
    if (pid < 0) exit(489);
    expect_exit(77);

    // 10) busca em pagina mapeada RW sem X (NX) -> ACCERR, handler redireciona.
    pid = fork();
    if (pid == 0) {
        if (install_fetch_handler() != 0) _exit(100);
        unsigned long p = map_anon(PROT_READ | PROT_WRITE);
        if (p > (unsigned long)-4096) _exit(100);
        // Instrucao "ret" (0xD65F03C0) em little-endian.
        unsigned char* code = (unsigned char*)p;
        code[0] = 0xC0;
        code[1] = 0x03;
        code[2] = 0x5F;
        code[3] = 0xD6;
        g_expect_code = SEGV_ACCERR;
        g_expect_addr = p;
        void (*volatile fn)(void) = (void (*)(void))p;
        fn();
        _exit(100);
    }
    if (pid < 0) exit(489);
    expect_exit(77);

    out("segv ok\n");
    exit(47);
}
