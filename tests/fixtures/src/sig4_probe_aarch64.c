// Fixture G3 "sig4": SIGPIPE real + disposicoes SIG_DFL terminais.
//   1) Handler de SIGPIPE: write em pipe sem leitor -> handler roda e o
//      write devolve -1 EPIPE (via rt_sigreturn).
//   2) SIGPIPE em SIG_IGN: write -> -1 EPIPE sem handler.
//   3) Filho fork-like faz kill(self, SIGTERM) com SIG_DFL: morre pelo sinal;
//      pai coleta WIFSIGNALED/status==15 no wait4.
//   4) Worker bloqueado em read(pipe): main faz tkill(worker, SIGTERM) com
//      SIG_DFL -> worker termina pelo sinal (pump entrega), pthread_join
//      retorna e a main segue.
//   5) Main restaura SIGPIPE p/ SIG_DFL e escreve em pipe sem leitor:
//      o processo morre por SIGPIPE (exit 128+13=141).
// Saida esperada: "p1\np2\np3\np4\n"; exit(141). Falhas: 341..346.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c sig4_probe_aarch64.c -o sig4_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc sig4_probe.o -o sig4_probe_aarch64.elf

struct ksigaction {
    int sa_flags;
    int pad;
    void (*sa_handler)(int);
    unsigned long sa_mask;
    void (*sa_restorer)(void);
};

extern long read(int fd, void* buf, unsigned long count);
extern long write(int fd, const void* buf, unsigned long count);
extern int pipe2(int fds[2], int flags);
extern int close(int fd);
extern int* __errno(void);
extern int getpid(void);
extern long syscall(long number, ...);
extern int kill(int pid, int sig);
extern int sched_yield(void);
extern int pthread_create(void* thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);
extern int sigaction(int sig, const struct ksigaction* act, struct ksigaction* old);
extern void exit(int code) __attribute__((noreturn));

#define SYS_clone 220
#define SYS_exit 93
#define SYS_gettid 178
#define SYS_tkill 130
#define SYS_wait4 260
#define SIGCHLD 17
#define CLONE_CHILD_SETTID 0x01000000
#define CLONE_CHILD_CLEARTID 0x00200000
#define SIGTERM 15
#define SIGPIPE 13
#define EPIPE 32

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int install(int sig, void (*fn)(int)) {
    struct ksigaction act;
    for (unsigned long i = 0; i < sizeof(act); i++) ((char*)&act)[i] = 0;
    act.sa_handler = fn;
    return sigaction(sig, &act, 0);
}

static volatile int g_pipe_hits = 0;

static void on_pipe(int sig) {
    if (sig == SIGPIPE) g_pipe_hits++;
}

static volatile long g_w_tid = 0;
static volatile int g_w_ready = 0;

static void* blocked_worker(void* arg) {
    int rfd = (int)(long)arg;
    g_w_tid = syscall(SYS_gettid);
    g_w_ready = 1;
    char c = 0;
    read(rfd, &c, 1);
    return 0;
}

static volatile int g_status = 0;

void _start(void) {
    // 1) SIGPIPE com handler: handler roda, write devolve -EPIPE.
    if (install(SIGPIPE, on_pipe) != 0) exit(341);
    int p[2] = {-1, -1};
    if (pipe2(p, 0) != 0) exit(341);
    close(p[0]);
    *__errno() = 0;
    long rc = write(p[1], "x", 1);
    if (rc != -1) exit(342);
    if (*__errno() != EPIPE) exit(342);
    if (g_pipe_hits != 1) exit(342);
    close(p[1]);
    out("p1\n");

    // 2) SIGPIPE ignorado: write devolve -EPIPE sem handler.
    if (install(SIGPIPE, (void (*)(int))1) != 0) exit(343);
    if (pipe2(p, 0) != 0) exit(343);
    close(p[0]);
    *__errno() = 0;
    rc = write(p[1], "x", 1);
    if (rc != -1 || *__errno() != EPIPE) exit(343);
    if (g_pipe_hits != 1) exit(343);
    close(p[1]);
    out("p2\n");

    // 3) Filho morre por SIGTERM (DFL): wait4 coleta status sinalizado.
    {
        static volatile int child_tid = 0;
        unsigned long flags = SIGCHLD | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
        long pid = syscall(SYS_clone, flags, 0, 0, 0, &child_tid);
        if (pid == 0) {
            kill(syscall(172), SIGTERM); /* getpid cru: clone raw nao atualiza o cache da libc */
            syscall(SYS_exit, 90);
            exit(91);
        }
        if (pid < 0) exit(344);
        long w = syscall(SYS_wait4, pid, &g_status, 0, 0);
        if (w != pid) exit(344);
        if ((g_status & 0x7f) != SIGTERM) exit(344);
        if ((g_status >> 8) != 0) exit(344);
    }
    out("p3\n");

    // 4) Worker bloqueado em read morre por tkill SIGTERM (DFL cross-thread).
    if (pipe2(p, 0) != 0) exit(345);
    unsigned long th = 0;
    if (pthread_create(&th, 0, blocked_worker, (void*)(long)p[0]) != 0) exit(345);
    while (!g_w_ready) sched_yield();
    for (int i = 0; i < 10; i++) sched_yield();
    if (syscall(SYS_tkill, g_w_tid, SIGTERM) != 0) exit(345);
    if (pthread_join((void*)th, 0) != 0) exit(346);
    close(p[0]);
    close(p[1]);
    out("p4\n");

    // 5) SIGPIPE default (fatal) na main: o processo morre por SIGPIPE.
    if (install(SIGPIPE, (void (*)(int))0) != 0) exit(346);
    if (pipe2(p, 0) != 0) exit(346);
    close(p[0]);
    write(p[1], "boom", 4);
    exit(347); // nao deve chegar aqui
}
