// Fixture G3 "sigwait": espera sincrona de sinais.
//   1) sigtimedwait com timeout (25 ms) sem sinal -> -1 EAGAIN (tempo real).
//   2) sigtimedwait bloqueante acordado por worker que faz tkill(SIGUSR1):
//      devolve SIGUSR1, info.si_signo, handler NAO roda (sinal bloqueado).
//   3) sigwait(&set, &sig) acordado por tkill(SIGUSR2).
//   4) sigsuspend(&vazio) com SIGUSR2 bloqueado antes: worker envia
//      SIGUSR2; handler roda e a mascara antiga e restaurada.
//   5) sigqueue(getpid, SIGUSR1, {42}) + sigwaitinfo: si_code == SI_QUEUE e
//      si_value == 42; sigtimedwait com timespec zero consome pendente.
// Saida esperada: "sigwait ok\n"; exit(35). Falhas: 271..278.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c sigwait_probe_aarch64.c -o sigwait_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc sigwait_probe.o -o sigwait_probe_aarch64.elf

struct ksigaction {
    int sa_flags;
    int pad;
    void (*sa_handler)(int);
    unsigned long sa_mask;
    void (*sa_restorer)(void);
};
struct timespec {
    long tv_sec;
    long tv_nsec;
};
union sigval {
    int sival_int;
    void* sival_ptr;
};

extern long write(int fd, const void* buf, unsigned long count);
extern int* __errno(void);
extern int getpid(void);
extern long syscall(long number, ...);
extern int clock_gettime(int clockid, struct timespec* ts);
extern int sched_yield(void);
extern int pthread_create(void* thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);
extern int sigaction(int sig, const struct ksigaction* act, struct ksigaction* old);
extern int sigprocmask(int how, const unsigned long* set, unsigned long* old);
extern int sigtimedwait(const unsigned long* set, void* info, const struct timespec* timeout);
extern int sigwaitinfo(const unsigned long* set, void* info);
extern int sigwait(const unsigned long* set, int* sig);
extern int sigsuspend(const unsigned long* set);
extern int sigqueue(int pid, int sig, union sigval value);
extern void exit(int code) __attribute__((noreturn));

#define SYS_gettid 178
#define SYS_tkill 130
#define SIGUSR1 10
#define SIGUSR2 12
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define CLOCK_MONOTONIC 1
#define EAGAIN 11
#define SI_QUEUE (-1)

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static void zero(void* p, unsigned long n) {
    unsigned char* b = (unsigned char*)p;
    for (unsigned long i = 0; i < n; i++) b[i] = 0;
}

static int install(int sig, void (*fn)(int)) {
    struct ksigaction act;
    zero(&act, sizeof(act));
    act.sa_handler = fn;
    return sigaction(sig, &act, 0);
}

static volatile int g_h1 = 0;
static volatile int g_h2 = 0;

static void on_sig(int sig) {
    if (sig == SIGUSR1) g_h1++;
    if (sig == SIGUSR2) g_h2++;
}

static long main_tid = 0;
static int g_sig_to_send = 0;

static void* sender(void* arg) {
    (void)arg;
    for (int i = 0; i < 20; i++) sched_yield();
    syscall(SYS_tkill, main_tid, g_sig_to_send);
    return 0;
}

static long ts_ns(const struct timespec* t) {
    return t->tv_sec * 1000000000L + t->tv_nsec;
}

static int si_signo(const unsigned char* info) { return (int)(info[0] | (info[1] << 8) | (info[2] << 16) | (info[3] << 24)); }
static int si_code(const unsigned char* info) { return (int)(info[8] | (info[9] << 8) | (info[10] << 16) | (info[11] << 24)); }
static int si_value_int(const unsigned char* info) { return (int)(info[24] | (info[25] << 8) | (info[26] << 16) | (info[27] << 24)); }

void _start(void) {
    main_tid = syscall(SYS_gettid);
    if (install(SIGUSR1, on_sig) != 0) exit(271);
    if (install(SIGUSR2, on_sig) != 0) exit(271);
    unsigned long set1 = 1UL << (SIGUSR1 - 1);
    unsigned long set2 = 1UL << (SIGUSR2 - 1);

    // 1) Timeout de 25 ms sem sinal -> EAGAIN.
    unsigned char info[128];
    zero(info, sizeof(info));
    struct timespec tmo;
    tmo.tv_sec = 0;
    tmo.tv_nsec = 25 * 1000000L;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    *__errno() = 0;
    int rc = sigtimedwait(&set2, info, &tmo);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    if (rc != -1) exit(272);
    if (*__errno() != EAGAIN) exit(272);
    if (ts_ns(&t1) - ts_ns(&t0) < 20 * 1000000L) exit(272);

    // Bloqueia SIGUSR1/SIGUSR2 antes de esperar (padrao do sigwait).
    unsigned long both = set1 | set2;
    if (sigprocmask(SIG_BLOCK, &both, 0) != 0) exit(273);

    // 2) sigtimedwait bloqueante acordado por tkill do worker.
    g_sig_to_send = SIGUSR1;
    unsigned long th = 0;
    if (pthread_create(&th, 0, sender, 0) != 0) exit(273);
    zero(info, sizeof(info));
    rc = sigtimedwait(&set1, info, 0);
    if (rc != SIGUSR1) exit(273);
    if (si_signo(info) != SIGUSR1) exit(273);
    if (g_h1 != 0) exit(273);
    if (pthread_join((void*)th, 0) != 0) exit(273);

    // 3) sigwait acordado por tkill(SIGUSR2).
    g_sig_to_send = SIGUSR2;
    th = 0;
    if (pthread_create(&th, 0, sender, 0) != 0) exit(274);
    int got = 0;
    rc = sigwait(&set2, &got);
    if (rc != 0) exit(274);
    if (got != SIGUSR2) exit(274);
    if (g_h2 != 0) exit(274);
    if (pthread_join((void*)th, 0) != 0) exit(274);

    // 4) sigsuspend com mascara vazia: SIGUSR2 (bloqueado na mascara antiga)
    //    chega pelo worker, handler roda na hora e a mascara antiga volta.
    g_sig_to_send = SIGUSR2;
    th = 0;
    if (pthread_create(&th, 0, sender, 0) != 0) exit(275);
    unsigned long empty = 0;
    sigsuspend(&empty);
    if (g_h2 != 1) exit(275);
    unsigned long cur = 0;
    if (sigprocmask(SIG_BLOCK, 0, &cur) != 0) exit(275);
    if ((cur & set2) == 0) exit(275); // mascara antiga restaurada
    if (pthread_join((void*)th, 0) != 0) exit(275);

    // 5) sigqueue + sigwaitinfo: SI_QUEUE e si_value.
    union sigval v;
    v.sival_int = 42;
    if (sigqueue(getpid(), SIGUSR1, v) != 0) exit(276);
    zero(info, sizeof(info));
    rc = sigwaitinfo(&set1, info);
    if (rc != SIGUSR1) exit(276);
    if (si_signo(info) != SIGUSR1) exit(276);
    if (si_code(info) != SI_QUEUE) exit(276);
    if (si_value_int(info) != 42) exit(276);
    if (g_h1 != 0) exit(276);
    // Pendente ja existente + sigtimedwait com timespec zero: consome na hora.
    v.sival_int = 7;
    if (sigqueue(getpid(), SIGUSR1, v) != 0) exit(277);
    struct timespec zero_ts;
    zero_ts.tv_sec = 0;
    zero_ts.tv_nsec = 0;
    zero(info, sizeof(info));
    rc = sigtimedwait(&set1, info, &zero_ts);
    if (rc != SIGUSR1) exit(277);
    if (si_code(info) != SI_QUEUE || si_value_int(info) != 7) exit(277);

    // 6) SIGKILL no set de sigtimedwait -> EINVAL.
    unsigned long kill_set = 1UL << (9 - 1);
    *__errno() = 0;
    rc = sigtimedwait(&kill_set, info, &zero_ts);
    if (rc != -1) exit(278);
    if (*__errno() != 22) exit(278); // EINVAL

    out("sigwait ok\n");
    exit(35);
}
