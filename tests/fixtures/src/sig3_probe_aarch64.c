// Fixture G3 "sig3": entrega de sinal para OUTRA thread.
//   1) Worker bloqueia em read(pipe); main faz tkill(worker_tid, SIGUSR2):
//      a thread e acordada, o handler roda NELA (gettid do handler == tid do
//      worker) e o read retoma com 0.
//   2) Worker bloqueia SIGUSR1 e dorme em read; main faz tkill(SIGUSR1):
//      nada roda ainda (pendente); o worker acorda, desbloqueia SIGUSR1 e o
//      pendente e entregue na hora (handler na thread do worker).
// Saida esperada: "sig3 ok\n"; exit(34). Falhas: 261..266.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c sig3_probe_aarch64.c -o sig3_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc sig3_probe.o -o sig3_probe_aarch64.elf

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
extern int sched_yield(void);
extern int pthread_create(void* thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);
extern long syscall(long number, ...);
extern int sigaction(int sig, const struct ksigaction* act, struct ksigaction* old);
extern int sigprocmask(int how, const unsigned long* set, unsigned long* old);
extern void exit(int code) __attribute__((noreturn));

#define SYS_gettid 178
#define SYS_tkill 130
#define SIGUSR1 10
#define SIGUSR2 12
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static volatile int g_hcount = 0;
static volatile int g_hsig = 0;
static volatile long g_htid = 0;

static void on_sig(int sig) {
    g_hsig = sig;
    g_htid = syscall(SYS_gettid);
    g_hcount++;
}

static int install(int sig, void (*fn)(int)) {
    struct ksigaction act;
    for (unsigned long i = 0; i < sizeof(act); i++) ((char*)&act)[i] = 0;
    act.sa_handler = fn;
    return sigaction(sig, &act, 0);
}

// Fase 1: worker dorme em read; sinal entrega direto.
static volatile long g_w1_tid = 0;
static volatile int g_w1_ready = 0;
static volatile long g_w1_ret = -99;
static volatile int g_w1_done = 0;

static void* worker1(void* arg) {
    int rfd = (int)(long)arg;
    g_w1_tid = syscall(SYS_gettid);
    g_w1_ready = 1;
    char c = 0;
    g_w1_ret = read(rfd, &c, 1);
    g_w1_done = 1;
    return 0;
}

// Fase 2: worker bloqueia SIGUSR1 antes de dormir; pendente entregue no
// desbloqueio.
static volatile long g_w2_tid = 0;
static volatile int g_w2_ready = 0;
static volatile int g_w2_seen_before = -1;
static volatile int g_w2_unblocked = 0;

static void* worker2(void* arg) {
    int rfd = (int)(long)arg;
    unsigned long set = 1UL << (SIGUSR1 - 1);
    if (sigprocmask(SIG_BLOCK, &set, 0) != 0) exit(264);
    g_w2_tid = syscall(SYS_gettid);
    g_w2_ready = 1;
    char c = 0;
    read(rfd, &c, 1);
    // Antes de desbloquear, o handler ainda nao pode ter rodado.
    g_w2_seen_before = g_hcount;
    if (sigprocmask(SIG_UNBLOCK, &set, 0) != 0) exit(265);
    g_w2_unblocked = 1;
    return 0;
}

void _start(void) {
    if (install(SIGUSR2, on_sig) != 0) exit(261);
    if (install(SIGUSR1, on_sig) != 0) exit(261);

    // Fase 1.
    int p[2] = {-1, -1};
    if (pipe2(p, 0) != 0) exit(261);
    unsigned long th = 0;
    if (pthread_create(&th, 0, worker1, (void*)(long)p[0]) != 0) exit(261);
    while (!g_w1_ready) sched_yield();
    for (int i = 0; i < 10; i++) sched_yield();
    if (syscall(SYS_tkill, g_w1_tid, SIGUSR2) != 0) exit(262);
    if (pthread_join((void*)th, 0) != 0) exit(262);
    if (!g_w1_done) exit(262);
    if (g_hcount != 1) exit(263);
    if (g_hsig != SIGUSR2) exit(263);
    if (g_htid != g_w1_tid) exit(263); // handler rodou na thread do worker
    if (g_w1_ret != 0) exit(263);      // read retomou com 0

    // Fase 2.
    int p2[2] = {-1, -1};
    if (pipe2(p2, 0) != 0) exit(264);
    unsigned long th2 = 0;
    if (pthread_create(&th2, 0, worker2, (void*)(long)p2[0]) != 0) exit(264);
    while (!g_w2_ready) sched_yield();
    for (int i = 0; i < 10; i++) sched_yield();
    if (syscall(SYS_tkill, g_w2_tid, SIGUSR1) != 0) exit(264);
    if (pthread_join((void*)th2, 0) != 0) exit(265);
    if (g_w2_seen_before != 1) exit(265); // ainda bloqueado: nao entregou
    if (g_hcount != 2) exit(266);         // desbloqueou: entregou
    if (g_hsig != SIGUSR1) exit(266);
    if (g_htid != g_w2_tid) exit(266);
    if (!g_w2_unblocked) exit(266);

    out("sig3 ok\n");
    exit(34);
}
