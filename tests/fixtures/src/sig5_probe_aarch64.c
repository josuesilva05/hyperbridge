// Fixture G3 "sig5": siginfo completo (SA_SIGINFO) por origem de entrega.
//   1) kill(self, SIGUSR1) com handler SA_SIGINFO: si_signo=10,
//      si_code=SI_USER(0), si_pid=getpid().
//   2) tkill(self, SIGUSR2) com handler SA_SIGINFO: si_code=SI_TKILL(-6).
//   3) SIGPIPE de write sem leitor: handler SA_SIGINFO ve
//      si_code=SI_KERNEL(0x80), si_errno=EPIPE(32); write retorna -EPIPE.
//   4) sigqueue(self, SIGUSR1, 42) com handler SA_SIGINFO (sem sigwait):
//      si_code=SI_QUEUE(-1), si_value.sival_int=42.
//   5) Worker bloqueia SIGUSR1; main faz tkill(worker, SIGUSR1); worker
//      desbloqueia e o handler (SA_SIGINFO) roda nele com si_code=SI_TKILL
//      e si_pid=getpid() da main.
// Saida esperada: "siginfo ok\n"; exit(40). Falhas: 351..357.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c sig5_probe_aarch64.c -o sig5_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc sig5_probe.o -o sig5_probe_aarch64.elf

struct ksigaction {
    int sa_flags;
    int pad;
    void (*sa_handler)(int);
    unsigned long sa_mask;
    void (*sa_restorer)(void);
};
union sigval {
    int sival_int;
    void* sival_ptr;
};

extern long write(int fd, const void* buf, unsigned long count);
extern long read(int fd, void* buf, unsigned long count);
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
extern int sigprocmask(int how, const unsigned long* set, unsigned long* old);
extern int sigqueue(int pid, int sig, union sigval value);
extern void exit(int code) __attribute__((noreturn));

#define SYS_gettid 178
#define SYS_tkill 130
#define SIGUSR1 10
#define SIGUSR2 12
#define SIGPIPE 13
#define SA_SIGINFO 0x00000004
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define SI_USER 0
#define SI_QUEUE (-1)
#define SI_TKILL (-6)
#define SI_KERNEL 0x80
#define EPIPE 32

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int si_signo(const unsigned char* i) { return (int)(i[0] | (i[1] << 8) | (i[2] << 16) | (i[3] << 24)); }
static int si_errno(const unsigned char* i) { return (int)(i[4] | (i[5] << 8) | (i[6] << 16) | (i[7] << 24)); }
static int si_code(const unsigned char* i) { return (int)(i[8] | (i[9] << 8) | (i[10] << 16) | (i[11] << 24)); }
static int si_pid(const unsigned char* i) { return (int)(i[16] | (i[17] << 8) | (i[18] << 16) | (i[19] << 24)); }
static int si_value(const unsigned char* i) { return (int)(i[24] | (i[25] << 8) | (i[26] << 16) | (i[27] << 24)); }

static volatile int g_signo = -1;
static volatile int g_code = 999;
static volatile int g_errno = -1;
static volatile int g_pid = -1;
static volatile int g_value = -1;
static volatile int g_hits = 0;

static void on_info(int sig, void* info, void* ctx) {
    (void)ctx;
    const unsigned char* i = (const unsigned char*)info;
    g_signo = si_signo(i);
    g_code = si_code(i);
    g_errno = si_errno(i);
    g_pid = si_pid(i);
    g_value = si_value(i);
    g_hits++;
    (void)sig;
}

static int install_info(int sig) {
    struct ksigaction act;
    for (unsigned long i = 0; i < sizeof(act); i++) ((char*)&act)[i] = 0;
    act.sa_flags = SA_SIGINFO;
    act.sa_handler = (void (*)(int))on_info;
    return sigaction(sig, &act, 0);
}

static volatile long g_w_tid = 0;
static volatile int g_w_ready = 0;
static volatile int g_w_before = -1;
static volatile int g_w_done = 0;

static int g_gate[2] = {-1, -1};

static void* worker(void* arg) {
    (void)arg;
    unsigned long set = 1UL << (SIGUSR1 - 1);
    if (sigprocmask(SIG_BLOCK, &set, 0) != 0) exit(356);
    g_w_tid = syscall(SYS_gettid);
    g_w_ready = 1;
    char c = 0;
    read(g_gate[0], &c, 1);
    g_w_before = g_hits;
    if (sigprocmask(SIG_UNBLOCK, &set, 0) != 0) exit(356);
    g_w_done = 1;
    return 0;
}

void _start(void) {
    int mpid = getpid();

    // 1) kill(self, SIGUSR1): SI_USER, si_pid = pid.
    if (install_info(SIGUSR1) != 0) exit(351);
    if (kill(mpid, SIGUSR1) != 0) exit(351);
    if (g_hits != 1) exit(351);
    if (g_signo != SIGUSR1 || g_code != SI_USER || g_pid != mpid) exit(351);

    // 2) tkill(self, SIGUSR2): SI_TKILL.
    if (install_info(SIGUSR2) != 0) exit(352);
    long mtid = syscall(SYS_gettid);
    if (syscall(SYS_tkill, mtid, SIGUSR2) != 0) exit(352);
    if (g_hits != 2) exit(352);
    if (g_signo != SIGUSR2 || g_code != SI_TKILL || g_pid != mpid) exit(352);

    // 3) SIGPIPE de write: SI_KERNEL + si_errno=EPIPE; write -> -EPIPE.
    if (install_info(SIGPIPE) != 0) exit(353);
    int p[2] = {-1, -1};
    if (pipe2(p, 0) != 0) exit(353);
    close(p[0]);
    *__errno() = 0;
    long rc = write(p[1], "x", 1);
    if (rc != -1 || *__errno() != EPIPE) exit(353);
    if (g_hits != 3) exit(353);
    if (g_signo != SIGPIPE || g_code != SI_KERNEL || g_errno != EPIPE) exit(353);
    close(p[1]);

    // 4) sigqueue(self, SIGUSR1, 42) com handler SA_SIGINFO.
    union sigval v;
    v.sival_int = 42;
    if (sigqueue(mpid, SIGUSR1, v) != 0) exit(354);
    if (g_hits != 4) exit(354);
    if (g_signo != SIGUSR1 || g_code != SI_QUEUE) exit(354);
    if (g_value != 42) exit(354);
    if (g_pid != mpid) exit(354);

    // 5) tkill cross-thread pendente -> SA_SIGINFO no desbloqueio (SI_TKILL).
    if (pipe2(g_gate, 0) != 0) exit(355);
    unsigned long th = 0;
    if (pthread_create(&th, 0, worker, 0) != 0) exit(355);
    while (!g_w_ready) sched_yield();
    for (int i = 0; i < 10; i++) sched_yield();
    if (syscall(SYS_tkill, g_w_tid, SIGUSR1) != 0) exit(355);
    if (write(g_gate[1], "r", 1) != 1) exit(355);
    if (pthread_join((void*)th, 0) != 0) exit(355);
    if (!g_w_done) exit(356);
    if (g_w_before != 4) exit(356); // bloqueado: handler nao rodou antes
    if (g_hits != 5) exit(371);
    if (g_signo != SIGUSR1) exit(372);
    if (g_code != SI_TKILL) exit(373);
    if (g_pid != mpid) exit(374);

    out("siginfo ok\n");
    exit(40);
}
