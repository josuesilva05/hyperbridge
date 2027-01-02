// Fixture G3 "splice-block": splice bloqueante entre threads.
//   1) Fonte pipe vazia com escritor aberto: splice sem NONBLOCK bloqueia;
//      write de 5 bytes acorda com 4 (len) e deixa 1 no pipe.
//   2) Escrita parcial (3 bytes para len=8) acorda com 3.
//   3) off_out explicito: ponteiro do guest atualizado apos o wake.
//   4) EOF: fechar a escrita acorda o splice com 0.
//   5) Destino pipe cheio: splice bloqueia ate um read liberar espaco e
//      entao escreve o que couber (3 bytes) com off_in explicito.
// Saida esperada: "splice-block ok\n"; exit(65). Falhas: 681..695.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c splice_block_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc p.o -o splice_block_probe_aarch64.elf

extern long read(int fd, void* buf, unsigned long count);
extern long write(int fd, const void* buf, unsigned long count);
extern int pipe2(int fds[2], int flags);
extern int close(int fd);
extern int pthread_create(void* thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);
extern int sched_yield(void);
extern void exit(int code) __attribute__((noreturn));

#define SYS_pread64 67
#define SYS_pwrite64 68
#define SYS_splice 76
#define SYS_memfd_create 279

#define PIPE_CAP 65536

static long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ __volatile__("svc #0"
                         : "+r"(x0)
                         : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                         : "memory");
    return x0;
}

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int eq(const char* a, const char* b, int n) {
    for (int i = 0; i < n; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}

static volatile int g_stage = 0;
static volatile long g_rv = -999;
static long g_fd_in = -1;
static long g_fd_out = -1;
static long g_len = 0;
static long g_flags = 0;
static unsigned long* g_off_in = 0;
static unsigned long* g_off_out = 0;

static void* splice_worker(void* arg) {
    (void)arg;
    g_stage = 1;
    g_rv = sc6(SYS_splice, g_fd_in, (long)g_off_in, g_fd_out, (long)g_off_out, g_len, g_flags);
    g_stage = 2;
    return 0;
}

static unsigned long start_splice(long fd_in, unsigned long* off_in, long fd_out,
                                  unsigned long* off_out, long len, long flags, int fail) {
    g_fd_in = fd_in;
    g_fd_out = fd_out;
    g_len = len;
    g_flags = flags;
    g_off_in = off_in;
    g_off_out = off_out;
    g_rv = -999;
    g_stage = 0;
    unsigned long th = 0;
    if (pthread_create(&th, 0, splice_worker, 0) != 0) exit(fail);
    while (g_stage < 1) sched_yield();
    // Deixa o worker chegar ao splice e bloquear no kernel.
    for (int i = 0; i < 8; i++) sched_yield();
    return th;
}

static void join_splice(unsigned long th, int fail) {
    if (pthread_join((void*)th, 0) != 0) exit(fail);
    if (g_stage != 2) exit(fail);
}

static char g_fill[PIPE_CAP];
static char g_drain[PIPE_CAP];

void _start(void) {
    int p[2];
    if (pipe2(p, 0) != 0) exit(681);
    long mfd = sc6(SYS_memfd_create, (long)"blk", 0, 0, 0, 0, 0);
    if (mfd < 3) exit(681);
    char buf[16];

    // 1) Fonte vazia: bloqueia ate write de 5 bytes; splice pega 4.
    unsigned long th = start_splice(p[0], 0, mfd, 0, 4, 0, 682);
    if (write(p[1], "hello", 5) != 5) exit(682);
    join_splice(th, 682);
    if (g_rv != 4) exit(682);
    if (sc6(SYS_pread64, mfd, (long)buf, 4, 0, 0, 0) != 4 || !eq(buf, "hell", 4)) exit(682);
    if (read(p[0], buf, sizeof(buf)) != 1 || buf[0] != 'o') exit(683);

    // 2) Escrita parcial: 3 bytes acordam splice de len 8 com 3.
    th = start_splice(p[0], 0, mfd, 0, 8, 0, 684);
    if (write(p[1], "abc", 3) != 3) exit(684);
    join_splice(th, 684);
    if (g_rv != 3) exit(684);
    if (sc6(SYS_pread64, mfd, (long)buf, 3, 4, 0, 0) != 3 || !eq(buf, "abc", 3)) exit(685);

    // 3) off_out explicito: offset atualizado apos o wake.
    unsigned long off_out = 10;
    th = start_splice(p[0], 0, mfd, &off_out, 4, 0, 686);
    if (write(p[1], "XY", 2) != 2) exit(686);
    join_splice(th, 686);
    if (g_rv != 2) exit(686);
    if (off_out != 12) exit(687);
    if (sc6(SYS_pread64, mfd, (long)buf, 2, 10, 0, 0) != 2 || !eq(buf, "XY", 2)) exit(687);

    // 4) EOF: fechar a escrita acorda com 0.
    th = start_splice(p[0], 0, mfd, 0, 4, 0, 688);
    if (close(p[1]) != 0) exit(688);
    join_splice(th, 688);
    if (g_rv != 0) exit(688);
    close(p[0]);

    // 5) Destino pipe cheio: bloqueia ate read liberar espaco.
    int d[2];
    if (pipe2(d, 0) != 0) exit(689);
    if (write(d[1], g_fill, PIPE_CAP) != PIPE_CAP) exit(689);
    if (sc6(SYS_pwrite64, mfd, (long)"PQRST", 5, 0, 0, 0) != 5) exit(689);
    unsigned long off_in = 0;
    th = start_splice(mfd, &off_in, d[1], 0, 5, 0, 690);
    // Libera 3 bytes no pipe de destino; o splice pendente escreve 3.
    if (read(d[0], g_drain, 3) != 3) exit(690);
    join_splice(th, 690);
    if (g_rv != 3) exit(691);
    if (off_in != 3) exit(691);
    // O pipe mantem 65533 bytes antigos + os 3 novos ("PQR") no fim.
    if (read(d[0], g_drain, PIPE_CAP - 3) != PIPE_CAP - 3) exit(692);
    if (read(d[0], buf, 3) != 3 || !eq(buf, "PQR", 3)) exit(692);
    close(d[0]);
    close(d[1]);
    close(mfd);

    out("splice-block ok\n");
    exit(65);
}
