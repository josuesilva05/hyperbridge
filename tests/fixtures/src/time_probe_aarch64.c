// Fixture G3 "time": relogio e timeouts.
//   1) clock_gettime(MONOTONIC) avanca com nanosleep (relogio virtual);
//      clock_gettime(REALTIME)/gettimeofday tem a epoca >= 2023.
//   2) pthread_cond_timedwait expira com ETIMEDOUT (110) usando deadline
//      absoluto CLOCK_MONOTONIC (condattr_setclock) — futex WAIT_BITSET
//      absoluto + timer do pump.
//   3) pthread_cond_timedwait com deadline CLOCK_REALTIME (default) expira.
//   4) pthread_cond_timedwait com deadline longo e acordado por signal de
//      outra thread (retorna 0; waiter re-adquire o mutex).
// Saida esperada: "time ok\n"; exit(23). Falhas: 141..149.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c time_probe_aarch64.c -o time_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc time_probe.o -o time_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern void exit(int code) __attribute__((noreturn));
extern int pthread_create(void* thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);
extern int sched_yield(void);

struct timespec {
    long tv_sec;
    long tv_nsec;
};
struct timeval {
    long tv_sec;
    long tv_usec;
};

#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#define ETIMEDOUT 110

extern int clock_gettime(int clockid, struct timespec* ts);
extern int nanosleep(const struct timespec* req, struct timespec* rem);
extern int gettimeofday(struct timeval* tv, void* tz);

typedef struct {
    long d[8];
} pthread_mutex_t;
typedef struct {
    long d[16];
} pthread_cond_t;
typedef struct {
    long d[4];
} pthread_condattr_t;

extern int pthread_mutex_init(pthread_mutex_t* m, const void* attr);
extern int pthread_mutex_lock(pthread_mutex_t* m);
extern int pthread_mutex_unlock(pthread_mutex_t* m);
extern int pthread_condattr_init(pthread_condattr_t* a);
extern int pthread_condattr_setclock(pthread_condattr_t* a, int clock);
extern int pthread_condattr_destroy(pthread_condattr_t* a);
extern int pthread_cond_init(pthread_cond_t* c, const pthread_condattr_t* attr);
extern int pthread_cond_wait(pthread_cond_t* c, pthread_mutex_t* m);
extern int pthread_cond_timedwait(pthread_cond_t* c, pthread_mutex_t* m, const struct timespec* abstime);
extern int pthread_cond_signal(pthread_cond_t* c);

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static long ts_ns(const struct timespec* t) {
    return t->tv_sec * 1000000000L + t->tv_nsec;
}

static void add_ms(struct timespec* t, long ms) {
    t->tv_nsec += ms * 1000000L;
    while (t->tv_nsec >= 1000000000L) {
        t->tv_nsec -= 1000000000L;
        t->tv_sec += 1;
    }
}

static pthread_mutex_t g_m;
static pthread_cond_t g_c_long;
static volatile int g_flag = 0;
static volatile int g_waiting = 0;
static volatile int g_wake_rc = -999;

static void* waiter(void* arg) {
    (void)arg;
    pthread_mutex_lock(&g_m);
    while (!g_flag) {
        struct timespec dl;
        clock_gettime(CLOCK_MONOTONIC, &dl);
        add_ms(&dl, 5000); // deadline longo: sera acordado por signal
        g_waiting = 1;
        g_wake_rc = pthread_cond_timedwait(&g_c_long, &g_m, &dl);
    }
    pthread_mutex_unlock(&g_m);
    return 0;
}

void _start(void) {
    struct timespec t0, t1;
    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) exit(141);

    // 1) nanosleep (virtual) avanca o relogio monotônico em 50 ms.
    struct timespec req;
    req.tv_sec = 0;
    req.tv_nsec = 50 * 1000000L;
    if (nanosleep(&req, 0) != 0) exit(141);
    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) exit(141);
    long d = ts_ns(&t1) - ts_ns(&t0);
    if (d < 50 * 1000000L) exit(142);

    // Relogio real: epoca >= 1.7e9 s (2023).
    struct timespec rt;
    if (clock_gettime(CLOCK_REALTIME, &rt) != 0) exit(142);
    if (rt.tv_sec < 1700000000L) exit(143);
    struct timeval tv;
    if (gettimeofday(&tv, 0) != 0) exit(143);
    if (tv.tv_sec < 1700000000L) exit(143);

    if (pthread_mutex_init(&g_m, 0) != 0) exit(144);

    // 2) cond com clock MONOTONICO explicito: timedwait expira (ETIMEDOUT).
    pthread_condattr_t attr;
    pthread_cond_t c_mono;
    if (pthread_condattr_init(&attr) != 0) exit(144);
    if (pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) != 0) exit(144);
    if (pthread_cond_init(&c_mono, &attr) != 0) exit(144);
    pthread_condattr_destroy(&attr);

    pthread_mutex_lock(&g_m);
    struct timespec dl;
    clock_gettime(CLOCK_MONOTONIC, &dl);
    add_ms(&dl, 30);
    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) exit(145);
    int rc = pthread_cond_timedwait(&c_mono, &g_m, &dl);
    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) exit(145);
    pthread_mutex_unlock(&g_m);
    if (rc != ETIMEDOUT) exit(146);
    // O pump dormiu de verdade ate o deadline (tempo real >= ~25 ms).
    if (ts_ns(&t1) - ts_ns(&t0) < 25 * 1000000L) exit(147);

    // 3) cond default (CLOCK_REALTIME): deadline absoluto em tempo real.
    pthread_cond_t c_rt;
    if (pthread_cond_init(&c_rt, 0) != 0) exit(145);
    pthread_mutex_lock(&g_m);
    clock_gettime(CLOCK_REALTIME, &dl);
    add_ms(&dl, 20);
    rc = pthread_cond_timedwait(&c_rt, &g_m, &dl);
    pthread_mutex_unlock(&g_m);
    if (rc != ETIMEDOUT) exit(148);

    // 4) cond MONOTONICO com deadline longo acordado por signal.
    pthread_condattr_t attr2;
    if (pthread_condattr_init(&attr2) != 0) exit(148);
    if (pthread_condattr_setclock(&attr2, CLOCK_MONOTONIC) != 0) exit(148);
    if (pthread_cond_init(&g_c_long, &attr2) != 0) exit(148);
    pthread_condattr_destroy(&attr2);

    unsigned long t = 0;
    if (pthread_create(&t, 0, waiter, 0) != 0) exit(149);
    // Espera o waiter estar bloqueado no cond (g_waiting setado com o mutex
    // preso, imediatamente antes do timedwait liberar o mutex).
    while (!g_waiting) sched_yield();
    pthread_mutex_lock(&g_m);
    g_flag = 1;
    pthread_cond_signal(&g_c_long);
    pthread_mutex_unlock(&g_m);
    if (pthread_join((void*)t, 0) != 0) exit(149);
    if (g_wake_rc != 0) exit(149);

    out("time ok\n");
    exit(23);
}
