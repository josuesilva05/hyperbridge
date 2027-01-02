// Fixture G3 "mutex": contenção real de pthread_mutex entre 2 threads.
// Cada worker faz 50x { lock; counter++; sched_yield(); unlock; } — o yield
// com o lock preso força o outro worker a esperar no futex do mutex e o
// unlock a acordá-lo (FUTEX_WAIT_BITSET / FUTEX_WAKE do bionic).
// Saída esperada: "mutex ok\n"; exit(18) (91..96 = falhas).
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c mutex_probe_aarch64.c -o mutex_probe.o
//   ld.lld -m aarch64elf -pie --dynamic-linker=/system/bin/linker64 \
//         --no-as-needed -L<sysroot>/system/lib64 -lc mutex_probe.o \
//         -o mutex_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern void exit(int code) __attribute__((noreturn));
extern int pthread_create(void* thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);
extern int sched_yield(void);

typedef struct {
    long d[8];
} pthread_mutex_t;

extern int pthread_mutex_init(pthread_mutex_t* m, const void* attr);
extern int pthread_mutex_destroy(pthread_mutex_t* m);
extern int pthread_mutex_lock(pthread_mutex_t* m);
extern int pthread_mutex_unlock(pthread_mutex_t* m);

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static pthread_mutex_t g_m;
static long g_counter = 0;

static void* worker(void* arg) {
    (void)arg;
    for (int i = 0; i < 50; i++) {
        pthread_mutex_lock(&g_m);
        g_counter = g_counter + 1;
        sched_yield(); // cede a vez com o lock preso -> contenção no futex
        pthread_mutex_unlock(&g_m);
    }
    return 0;
}

void _start(void) {
    if (pthread_mutex_init(&g_m, 0) != 0) exit(91);
    unsigned long t1 = 0;
    unsigned long t2 = 0;
    if (pthread_create(&t1, 0, worker, 0) != 0) exit(92);
    if (pthread_create(&t2, 0, worker, 0) != 0) exit(93);
    if (pthread_join((void*)t1, 0) != 0) exit(94);
    if (pthread_join((void*)t2, 0) != 0) exit(95);
    if (g_counter != 100) exit(96);
    pthread_mutex_destroy(&g_m);
    out("mutex ok\n");
    exit(18);
}
