// Fixture G3 "pi": futex PI (FUTEX_LOCK_PI/UNLOCK_PI/TRYLOCK_PI) + robust
// lists + pthread_mutex PRIO_INHERIT.
//   1) pthread_mutex com PTHREAD_PRIO_INHERIT: worker trava, main trava
//      (bloqueia no kernel), worker destrava -> main prossegue.
//   2) Raw futex: TRYLOCK_PI livre -> 0; de novo -> EDEADLK; UNLOCK_PI -> 0.
//      Worker trava LOCK_PI: TRYLOCK_PI da main -> EAGAIN; LOCK_PI com
//      timeout absoluto (20 ms) -> ETIMEDOUT; worker destrava, palavra zera.
//   3) Morte do dono: worker registra robust list (set_robust_list), trava a
//      palavra PI e sai com _exit(93). Main faz LOCK_PI na mesma palavra ->
//      -1 EOWNERDEAD e a palavra passa a ser da main; UNLOCK_PI -> 0.
// Saida esperada: "pi ok\n"; exit(37). Falhas: 291..298.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c pi_probe_aarch64.c -o pi_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc pi_probe.o -o pi_probe_aarch64.elf

struct timespec {
    long tv_sec;
    long tv_nsec;
};
typedef struct {
    long d[8];
} pthread_mutex_t;
typedef struct {
    long d[8];
} pthread_mutexattr_t;

extern long write(int fd, const void* buf, unsigned long count);
extern long read(int fd, void* buf, unsigned long count);
extern int pipe2(int fds[2], int flags);
extern int* __errno(void);
extern int sched_yield(void);
extern int pthread_create(void* thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);
extern long syscall(long number, ...);
extern unsigned long pthread_self(void);
extern int clock_gettime(int clockid, struct timespec* ts);
extern void exit(int code) __attribute__((noreturn));

extern int pthread_mutexattr_init(pthread_mutexattr_t* attr);
extern int pthread_mutexattr_setprotocol(pthread_mutexattr_t* attr, int protocol);
extern int pthread_mutexattr_destroy(pthread_mutexattr_t* attr);
extern int pthread_mutex_init(pthread_mutex_t* m, const pthread_mutexattr_t* attr);
extern int pthread_mutex_lock(pthread_mutex_t* m);
extern int pthread_mutex_unlock(pthread_mutex_t* m);

#define SYS_futex 98
#define SYS_set_robust_list 99
#define SYS_exit 93
#define SYS_gettid 178
#define FUTEX_LOCK_PI_PRIVATE (6 | 128)
#define FUTEX_UNLOCK_PI_PRIVATE (7 | 128)
#define FUTEX_TRYLOCK_PI_PRIVATE (8 | 128)
#define PTHREAD_PRIO_INHERIT 1
#define CLOCK_MONOTONIC 1
#define EAGAIN 11
#define EDEADLK 35
#define ETIMEDOUT 110
#define EOWNERDEAD 130

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static long tid_now(void) {
    return syscall(SYS_gettid);
}

static long futex_raw(volatile int* addr, int op, int val, void* timeout) {
    return syscall(SYS_futex, (void*)addr, op, val, timeout, (void*)0, 0);
}

// ---------- Fase 1: pthread PI ----------
static pthread_mutex_t g_m;
static volatile int g_locked = 0;
static volatile int g_unlock = 0;

static void* pi_worker(void* arg) {
    (void)arg;
    if (pthread_mutex_lock(&g_m) != 0) exit(292);
    g_locked = 1;
    for (int i = 0; i < 200 && !g_unlock; i++) sched_yield();
    if (pthread_mutex_unlock(&g_m) != 0) exit(292);
    return 0;
}

// ---------- Fase 2: raw PI ----------
static volatile int g_word;
static volatile int g_wlocked = 0;
static volatile long g_wtid = 0;
static int g_rel[2] = {-1, -1};

static void* raw_worker(void* arg) {
    (void)arg;
    g_wtid = tid_now();
    if (futex_raw((volatile int*)&g_word, FUTEX_LOCK_PI_PRIVATE, 0, 0) != 0) exit(294);
    g_wlocked = 1;
    char c = 0;
    if (read(g_rel[0], &c, 1) != 1) exit(295);
    if (futex_raw((volatile int*)&g_word, FUTEX_UNLOCK_PI_PRIVATE, 0, 0) != 0) exit(295);
    return 0;
}

// ---------- Fase 3: robust death ----------
struct robust_entry {
    struct robust_entry* next;
    volatile int word;
    int pad;
};
struct robust_head {
    struct robust_entry* next;
    long futex_offset;
    struct robust_entry* pending;
};

static struct robust_head g_head;
static struct robust_entry g_entry;
static volatile int g_rready = 0;

static void* doomed_worker(void* arg) {
    (void)arg;
    g_head.next = &g_entry;
    g_head.futex_offset = 8;
    g_head.pending = 0;
    g_entry.next = (struct robust_entry*)&g_head;
    g_entry.word = 0;
    if (syscall(SYS_set_robust_list, &g_head, 24, 0, 0, 0, 0) != 0) exit(297);
    if (futex_raw(&g_entry.word, FUTEX_LOCK_PI_PRIVATE, 0, 0) != 0) exit(297);
    g_rready = 1;
    syscall(SYS_exit, 0);
    return 0;
}

void _start(void) {
    // 1) pthread PI.
    pthread_mutexattr_t attr;
    if (pthread_mutexattr_init(&attr) != 0) exit(291);
    if (pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT) != 0) exit(291);
    if (pthread_mutex_init(&g_m, &attr) != 0) exit(291);
    pthread_mutexattr_destroy(&attr);
    unsigned long th = 0;
    if (pthread_create(&th, 0, pi_worker, 0) != 0) exit(291);
    while (!g_locked) sched_yield();
    g_unlock = 1;
    // A main trava em seguida (ou o worker ja destravou): ambos os casos
    // devem passar; quem trava primeiro, o outro destrava.
    if (pthread_mutex_lock(&g_m) != 0) exit(301);
    if (pthread_mutex_unlock(&g_m) != 0) exit(302);
    if (pthread_join((void*)th, 0) != 0) exit(303);

    // Dorme em pthread com worker segurando (contencao real no LOCK_PI).
    g_locked = 0;
    g_unlock = 0;
    th = 0;
    if (pthread_create(&th, 0, pi_worker, 0) != 0) exit(304);
    while (!g_locked) sched_yield();
    for (int i = 0; i < 6; i++) sched_yield();
    g_unlock = 1;
    if (pthread_mutex_lock(&g_m) != 0) exit(306);
    if (pthread_mutex_unlock(&g_m) != 0) exit(307);
    if (pthread_join((void*)th, 0) != 0) exit(308);

    // 2) Raw PI.
    long mytid = tid_now();
    *__errno() = 0;
    if (futex_raw((volatile int*)&g_word, FUTEX_TRYLOCK_PI_PRIVATE, 0, 0) != 0) exit(293);
    if (g_word != (int)mytid) exit(293);
    *__errno() = 0;
    if (futex_raw((volatile int*)&g_word, FUTEX_TRYLOCK_PI_PRIVATE, 0, 0) != -1) exit(293);
    if (*__errno() != EDEADLK) exit(293);
    if (futex_raw((volatile int*)&g_word, FUTEX_UNLOCK_PI_PRIVATE, 0, 0) != 0) exit(293);
    if (g_word != 0) exit(293);

    if (pipe2(g_rel, 0) != 0) exit(294);
    th = 0;
    if (pthread_create(&th, 0, raw_worker, 0) != 0) exit(294);
    while (!g_wlocked) sched_yield();
    if (g_word != (int)g_wtid) exit(294);
    *__errno() = 0;
    if (futex_raw((volatile int*)&g_word, FUTEX_TRYLOCK_PI_PRIVATE, 0, 0) != -1) exit(294);
    if (*__errno() != EAGAIN) exit(294);
    // LOCK_PI com timeout absoluto MONOTONIC de 20 ms -> ETIMEDOUT.
    struct timespec dl;
    clock_gettime(CLOCK_MONOTONIC, &dl);
    dl.tv_nsec += 20 * 1000000L;
    if (dl.tv_nsec >= 1000000000L) {
        dl.tv_nsec -= 1000000000L;
        dl.tv_sec++;
    }
    *__errno() = 0;
    if (futex_raw((volatile int*)&g_word, FUTEX_LOCK_PI_PRIVATE, 0, &dl) != -1) exit(295);
    if (*__errno() != ETIMEDOUT) exit(295);
    if (write(g_rel[1], "r", 1) != 1) exit(295);
    if (pthread_join((void*)th, 0) != 0) exit(295);
    if (g_word != 0) exit(295);

    // 3) Dono morre: LOCK_PI seguinte -> EOWNERDEAD e a palavra e da main.
    th = 0;
    if (pthread_create(&th, 0, doomed_worker, 0) != 0) exit(296);
    while (!g_rready) sched_yield();
    if (pthread_join((void*)th, 0) != 0) exit(297);
    *__errno() = 0;
    long rc = futex_raw(&g_entry.word, FUTEX_LOCK_PI_PRIVATE, 0, 0);
    if (rc != -1) exit(297);
    if (*__errno() != EOWNERDEAD) exit(297);
    if ((g_entry.word & 0x3fffffff) != (int)mytid) exit(298);
    if (futex_raw(&g_entry.word, FUTEX_UNLOCK_PI_PRIVATE, 0, 0) != 0) exit(298);
    if (g_entry.word != 0) exit(298);

    out("pi ok\n");
    exit(37);
}
