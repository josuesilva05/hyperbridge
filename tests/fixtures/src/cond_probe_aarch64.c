// Fixture G3 "cond": pthread_cond_wait/signal/broadcast com workers reais.
//   Fase 1: 1 waiter dorme em cond_wait; main sinaliza (signal) -> waiter
//           re-adquire o mutex, ve a flag e termina.
//   Fase 2: 2 waiters; main usa broadcast -> ambos terminam.
// Saida esperada: "cond ok\n"; exit(20). Falhas: 111..118.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c cond_probe_aarch64.c -o cond_probe.o
//   ld.lld -m aarch64elf -pie --dynamic-linker=/system/bin/linker64 \
//         --no-as-needed -L<sysroot>/system/lib64 -lc cond_probe.o \
//         -o cond_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern void exit(int code) __attribute__((noreturn));
extern int pthread_create(void* thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);
extern int sched_yield(void);

typedef struct {
    long d[8];
} pthread_mutex_t;
typedef struct {
    long d[16];
} pthread_cond_t;

extern int pthread_mutex_init(pthread_mutex_t* m, const void* attr);
extern int pthread_mutex_lock(pthread_mutex_t* m);
extern int pthread_mutex_unlock(pthread_mutex_t* m);
extern int pthread_cond_init(pthread_cond_t* c, const void* attr);
extern int pthread_cond_wait(pthread_cond_t* c, pthread_mutex_t* m);
extern int pthread_cond_signal(pthread_cond_t* c);
extern int pthread_cond_broadcast(pthread_cond_t* c);
extern int pthread_cond_destroy(pthread_cond_t* c);

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static pthread_mutex_t g_m;
static pthread_cond_t g_c;
static volatile int g_flag = 0;
static volatile int g_done = 0;

static void* waiter(void* arg) {
    (void)arg;
    pthread_mutex_lock(&g_m);
    while (!g_flag) {
        // Libera o mutex e dorme no futex do condvar; ao acordar re-adquire.
        pthread_cond_wait(&g_c, &g_m);
    }
    g_done = g_done + 1;
    pthread_mutex_unlock(&g_m);
    return 0;
}

void _start(void) {
    if (pthread_mutex_init(&g_m, 0) != 0) exit(111);
    if (pthread_cond_init(&g_c, 0) != 0) exit(112);

    // Fase 1: signal com 1 waiter.
    unsigned long t1 = 0;
    if (pthread_create(&t1, 0, waiter, 0) != 0) exit(113);
    // Deixa o waiter bloquear no futex do condvar antes do signal.
    for (int i = 0; i < 8; i++) sched_yield();
    pthread_mutex_lock(&g_m);
    g_flag = 1;
    pthread_cond_signal(&g_c);
    pthread_mutex_unlock(&g_m);
    if (pthread_join((void*)t1, 0) != 0) exit(114);
    if (g_done != 1) exit(115);

    // Fase 2: broadcast com 2 waiters.
    g_flag = 0;
    g_done = 0;
    unsigned long t2 = 0;
    unsigned long t3 = 0;
    if (pthread_create(&t2, 0, waiter, 0) != 0) exit(116);
    if (pthread_create(&t3, 0, waiter, 0) != 0) exit(116);
    for (int i = 0; i < 8; i++) sched_yield();
    pthread_mutex_lock(&g_m);
    g_flag = 1;
    pthread_cond_broadcast(&g_c);
    pthread_mutex_unlock(&g_m);
    if (pthread_join((void*)t2, 0) != 0) exit(117);
    if (pthread_join((void*)t3, 0) != 0) exit(117);
    if (g_done != 2) exit(118);

    pthread_cond_destroy(&g_c);
    out("cond ok\n");
    exit(20);
}
