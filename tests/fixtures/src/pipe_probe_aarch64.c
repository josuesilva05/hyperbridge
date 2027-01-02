// Fixture G3 "pipe": pipe2 com bloqueio real entre threads.
//   1) pipe2 basico: write/read 5 bytes.
//   2) O_NONBLOCK: read vazio -> -1 EAGAIN; fcntl(F_GETFL) mostra O_NONBLOCK.
//   3) Leitura bloqueante: worker le do pipe vazio (bloqueia no kernel) e e
//      acordado com os dados quando main escreve.
//   4) Escrita grande bloqueante: worker drena 100000 bytes (cap do pipe
//      65536); main escreve 100000 de uma vez -> bloqueia e retoma quando o
//      leitor consome; confere padrao byte a byte.
//   5) EOF: fecha a ponta de escrita -> read devolve 0.
//   6) EPIPE: escreve com a ponta de leitura fechada -> -1 EPIPE
//      (com SIGPIPE ignorado; o default encerraria o processo).
// Saida esperada: "pipe ok\n"; exit(25). Falhas: 161..169.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c pipe_probe_aarch64.c -o pipe_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc pipe_probe.o -o pipe_probe_aarch64.elf

extern long read(int fd, void* buf, unsigned long count);
extern long write(int fd, const void* buf, unsigned long count);
extern int pipe2(int fds[2], int flags);
extern int close(int fd);
extern int* __errno(void);
extern int fcntl(int fd, int cmd, ...);
extern int pthread_create(void* thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);
extern int sched_yield(void);
extern void exit(int code) __attribute__((noreturn));

#define O_NONBLOCK 0x800
#define EAGAIN 11
#define EPIPE 32
#define F_GETFL 3

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int mem_eq(const void* a, const void* b, unsigned long n) {
    const unsigned char* x = (const unsigned char*)a;
    const unsigned char* y = (const unsigned char*)b;
    for (unsigned long i = 0; i < n; i++) {
        if (x[i] != y[i]) return 0;
    }
    return 1;
}

static int g_rfd = -1;
static volatile int g_stage = 0;
static char g_rbuf[16];
static long g_rret = -999;

static void* blocking_reader(void* arg) {
    (void)arg;
    g_stage = 1;
    g_rret = read(g_rfd, g_rbuf, sizeof(g_rbuf));
    g_stage = 2;
    return 0;
}

#define BIG 100000
static unsigned char g_big[BIG];
static volatile long g_big_got = 0;
static volatile int g_big_bad = 0;
static volatile int g_big_started = 0;

static void* big_reader(void* arg) {
    (void)arg;
    g_big_started = 1;
    unsigned char tmp[4096];
    long got = 0;
    while (got < BIG) {
        long n = read(g_rfd, tmp, sizeof(tmp));
        if (n <= 0) {
            g_big_bad = 1;
            break;
        }
        for (long i = 0; i < n; i++) {
            unsigned char expect = (unsigned char)((got + i) & 0xff);
            if (tmp[i] != expect) {
                g_big_bad = 2;
                break;
            }
        }
        got += n;
    }
    g_big_got = got;
    return 0;
}

void _start(void) {
    // 1) Basico.
    int fds[2] = {-1, -1};
    if (pipe2(fds, 0) != 0) exit(161);
    if (write(fds[1], "hello", 5) != 5) exit(162);
    char buf[32];
    if (read(fds[0], buf, sizeof(buf)) != 5) exit(162);
    if (!mem_eq(buf, "hello", 5)) exit(163);
    close(fds[0]);
    close(fds[1]);

    // 2) Nao-bloqueante: read vazio -> EAGAIN; F_GETFL reflete O_NONBLOCK.
    if (pipe2(fds, O_NONBLOCK) != 0) exit(161);
    if (fcntl(fds[0], F_GETFL) < 0) exit(164);
    if ((fcntl(fds[0], F_GETFL) & O_NONBLOCK) == 0) exit(164);
    *__errno() = 0;
    long r = read(fds[0], buf, sizeof(buf));
    if (r != -1) exit(165);
    if (*__errno() != EAGAIN) exit(165);
    // Escrita pequena ainda funciona e o read pega os dados.
    if (write(fds[1], "nb", 2) != 2) exit(165);
    if (read(fds[0], buf, sizeof(buf)) != 2 || !mem_eq(buf, "nb", 2)) exit(165);
    close(fds[0]);
    close(fds[1]);

    // 3) Leitura bloqueante entre threads.
    if (pipe2(fds, 0) != 0) exit(161);
    g_rfd = fds[0];
    unsigned long th = 0;
    if (pthread_create(&th, 0, blocking_reader, 0) != 0) exit(166);
    while (g_stage < 1) sched_yield();
    // Deixa o worker chegar no read (bloqueia se o pipe ainda estiver vazio).
    for (int i = 0; i < 6; i++) sched_yield();
    if (write(fds[1], "world", 5) != 5) exit(166);
    if (pthread_join((void*)th, 0) != 0) exit(166);
    if (g_rret != 5) exit(166);
    if (!mem_eq(g_rbuf, "world", 5)) exit(167);
    close(fds[0]);
    close(fds[1]);

    // 4) Escrita grande bloqueante: 100000 > capacidade do pipe (65536).
    for (long i = 0; i < BIG; i++) g_big[i] = (unsigned char)(i & 0xff);
    if (pipe2(fds, 0) != 0) exit(161);
    g_rfd = fds[0];
    th = 0;
    if (pthread_create(&th, 0, big_reader, 0) != 0) exit(167);
    while (!g_big_started) sched_yield();
    long w = write(fds[1], g_big, BIG);
    if (w != BIG) exit(168);
    if (pthread_join((void*)th, 0) != 0) exit(168);
    if (g_big_bad != 0) exit(168);
    if (g_big_got != BIG) exit(168);

    // 5) EOF depois de fechar a ponta de escrita.
    close(fds[1]);
    r = read(fds[0], buf, sizeof(buf));
    if (r != 0) exit(169);
    close(fds[0]);

    // 6) EPIPE: escrever sem leitor (SIGPIPE ignorado p/ nao morrer).
    typedef void (*sighandler_t)(int);
    extern sighandler_t signal(int sig, sighandler_t handler);
    signal(13, (sighandler_t)1);
    if (pipe2(fds, 0) != 0) exit(161);
    close(fds[0]);
    *__errno() = 0;
    r = write(fds[1], "x", 1);
    if (r != -1) exit(169);
    if (*__errno() != EPIPE) exit(169);
    close(fds[1]);

    out("pipe ok\n");
    exit(25);
}
