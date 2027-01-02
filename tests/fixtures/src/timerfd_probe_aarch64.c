// Fixture G3 "timerfd": timerfd_create/settime/gettime (syscalls 85/86/87)
// com clock MONOTONIC/REALTIME, one-shot e periodico, contador de expiracoes,
// leitura bloqueante, poll/epoll readiness, TFD_TIMER_ABSTIME, old_value,
// disarm e validacoes.
// Saida esperada: "timerfd ok\n"; exit(60). Falhas: 621..649.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c timerfd_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc p.o -o timerfd_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern void exit(int code) __attribute__((noreturn));
extern int clock_gettime(int clockid, void* ts);
extern int nanosleep(const void* req, void* rem);
extern int poll(void* fds, unsigned long nfds, int timeout);

struct timespec {
    long tv_sec;
    long tv_nsec;
};
struct itimerspec {
    struct timespec it_interval;
    struct timespec it_value;
};
struct pollfd {
    int fd;
    short events;
    short revents;
};

#define SYS_timerfd_create 85
#define SYS_timerfd_settime 86
#define SYS_timerfd_gettime 87
#define SYS_close 57
#define SYS_epoll_create1 20
#define SYS_epoll_ctl 21
#define SYS_epoll_pwait 22
#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#define TFD_NONBLOCK 0x800
#define TFD_CLOEXEC 0x80000
#define TFD_TIMER_ABSTIME 1
#define POLLIN 1
#define EPOLLIN 1
#define EPOLL_CTL_ADD 1
#define EAGAIN 11
#define EINVAL 22

struct epoll_event {
    unsigned int events;
    unsigned int pad;
    unsigned long data;
};

static long sc5(long n, long a0, long a1, long a2, long a3, long a4) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    __asm__ __volatile__("svc #0"
                         : "+r"(x0)
                         : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
                         : "memory");
    return x0;
}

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

static void set_it(struct itimerspec* it, long interval_ms, long value_ms) {
    it->it_interval.tv_sec = interval_ms / 1000;
    it->it_interval.tv_nsec = (interval_ms % 1000) * 1000000L;
    it->it_value.tv_sec = value_ms / 1000;
    it->it_value.tv_nsec = (value_ms % 1000) * 1000000L;
}

static unsigned long read_u64(long fd) {
    unsigned char b[8];
    long r = sc5(63, fd, (long)b, 8, 0, 0);
    if (r != 8) return 0xFFFFFFFFFFFFFFFFUL;
    unsigned long v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | b[i];
    return v;
}

void _start(void) {
    struct itimerspec it, old;

    // 1) Validacoes.
    if (sc5(SYS_timerfd_create, 99, 0, 0, 0, 0) != -EINVAL) exit(621);
    if (sc5(SYS_timerfd_create, CLOCK_MONOTONIC, 0x12345, 0, 0, 0) != -EINVAL)
        exit(621);
    long fd = sc5(SYS_timerfd_create, CLOCK_MONOTONIC,
                  TFD_NONBLOCK | TFD_CLOEXEC, 0, 0, 0);
    if (fd < 0) exit(622);
    set_it(&it, 0, 10);
    if (sc5(SYS_timerfd_settime, fd, 0x80, (long)&it, (long)&old, 0) != -EINVAL)
        exit(622);

    // 2) One-shot 30 ms nao bloqueante: EAGAIN antes, gettime remaining > 0,
    //    old_value ao rearmar, poll acorda no deadline e read devolve 1;
    //    leitura seguinte e EAGAIN (contador zerado).
    set_it(&it, 0, 30);
    if (sc5(SYS_timerfd_settime, fd, 0, (long)&it, (long)&old, 0) != 0)
        exit(623);
    if (old.it_value.tv_sec != 0 || old.it_value.tv_nsec != 0) exit(623);
    if (read_u64(fd) != 0xFFFFFFFFFFFFFFFFUL) exit(624); // EAGAIN
    struct itimerspec cur;
    if (sc5(SYS_timerfd_gettime, fd, (long)&cur, 0, 0, 0) != 0) exit(624);
    long rem = ts_ns(&cur.it_value);
    if (rem <= 0 || rem > 30 * 1000000L) exit(625);
    if (cur.it_interval.tv_sec != 0 || cur.it_interval.tv_nsec != 0) exit(625);
    set_it(&it, 0, 100);
    if (sc5(SYS_timerfd_settime, fd, 0, (long)&it, (long)&old, 0) != 0)
        exit(626);
    long orem = ts_ns(&old.it_value);
    if (orem <= 0 || orem > 100 * 1000000L) exit(626);
    // Rearma 30 ms a partir de agora (old acima pode ter comido o anterior).
    set_it(&it, 0, 30);
    if (sc5(SYS_timerfd_settime, fd, 0, (long)&it, 0, 0) != 0) exit(627);
    struct pollfd pfd;
    pfd.fd = (int)fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, 5) != 0) exit(627);
    pfd.revents = 0;
    if (poll(&pfd, 1, 200) != 1 || (pfd.revents & POLLIN) == 0) exit(628);
    if (read_u64(fd) != 1) exit(629);
    if (read_u64(fd) != 0xFFFFFFFFFFFFFFFFUL) exit(629);
    pfd.revents = 0;
    if (poll(&pfd, 1, 5) != 0) exit(630);

    // 3) Periodico 10 ms: nanosleep virtual de 35 ms acumula >= 3 expiracoes;
    //    read devolve o contador e o zera.
    set_it(&it, 10, 10);
    if (sc5(SYS_timerfd_settime, fd, 0, (long)&it, 0, 0) != 0) exit(631);
    struct timespec req;
    req.tv_sec = 0;
    req.tv_nsec = 35 * 1000000L;
    if (nanosleep(&req, 0) != 0) exit(632);
    unsigned long ticks = read_u64(fd);
    if (ticks < 3 || ticks > 5) exit(633);
    if (read_u64(fd) != 0xFFFFFFFFFFFFFFFFUL) exit(633);

    // 4) TFD_TIMER_ABSTIME monotonic +20 ms: poll e read == 1.
    struct timespec dl;
    if (clock_gettime(CLOCK_MONOTONIC, &dl) != 0) exit(634);
    add_ms(&dl, 20);
    it.it_interval.tv_sec = 0;
    it.it_interval.tv_nsec = 0;
    it.it_value = dl;
    if (sc5(SYS_timerfd_settime, fd, TFD_TIMER_ABSTIME, (long)&it, 0, 0) != 0)
        exit(634);
    pfd.revents = 0;
    if (poll(&pfd, 1, 200) != 1) exit(635);
    if (read_u64(fd) != 1) exit(635);

    // 5) TFD_TIMER_ABSTIME com CLOCK_REALTIME +20 ms.
    long rt = sc5(SYS_timerfd_create, CLOCK_REALTIME, TFD_NONBLOCK, 0, 0, 0);
    if (rt < 0) exit(636);
    if (clock_gettime(CLOCK_REALTIME, &dl) != 0) exit(636);
    add_ms(&dl, 20);
    it.it_value = dl;
    if (sc5(SYS_timerfd_settime, rt, TFD_TIMER_ABSTIME, (long)&it, 0, 0) != 0)
        exit(637);
    pfd.fd = (int)rt;
    pfd.revents = 0;
    if (poll(&pfd, 1, 200) != 1) exit(637);
    if (read_u64(rt) != 1) exit(638);
    if (sc5(SYS_close, rt, 0, 0, 0, 0) != 0) exit(638);

    // 6) Leitura bloqueante one-shot 15 ms (acorda no deadline real).
    long fd2 = sc5(SYS_timerfd_create, CLOCK_MONOTONIC, TFD_CLOEXEC, 0, 0, 0);
    if (fd2 < 0) exit(639);
    set_it(&it, 0, 15);
    if (sc5(SYS_timerfd_settime, fd2, 0, (long)&it, 0, 0) != 0) exit(639);
    struct timespec t0, t1;
    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) exit(640);
    if (read_u64(fd2) != 1) exit(640);
    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0) exit(641);
    if (ts_ns(&t1) - ts_ns(&t0) < 10 * 1000000L) exit(641);

    // 7) epoll readiness sobre timerfd.
    long ep = sc5(SYS_epoll_create1, 0, 0, 0, 0, 0);
    if (ep < 0) exit(642);
    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.pad = 0;
    ev.data = 0x1234;
    if (sc5(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, fd, (long)&ev, 0) != 0)
        exit(642);
    set_it(&it, 0, 20);
    if (sc5(SYS_timerfd_settime, fd, 0, (long)&it, 0, 0) != 0) exit(643);
    struct epoll_event outev;
    // epoll_pwait tem 6 args (sigset/sigsetsize); usa a variadica do bionic.
    extern long syscall(long number, ...);
    long n = syscall(SYS_epoll_pwait, ep, &outev, 1, 200, 0, 8);
    if (n != 1 || (outev.events & EPOLLIN) == 0 || outev.data != 0x1234)
        exit(643);
    if (read_u64(fd) != 1) exit(644);

    // 8) Disarm: settime valor 0; gettime remaining 0; poll 0.
    set_it(&it, 0, 0);
    if (sc5(SYS_timerfd_settime, fd, 0, (long)&it, 0, 0) != 0) exit(645);
    if (sc5(SYS_timerfd_gettime, fd, (long)&cur, 0, 0, 0) != 0) exit(645);
    if (ts_ns(&cur.it_value) != 0) exit(645);
    pfd.fd = (int)fd;
    pfd.revents = 0;
    if (poll(&pfd, 1, 5) != 0) exit(646);
    if (sc5(63, fd, (long)&cur, 4, 0, 0) != -EINVAL) exit(646);

    if (sc5(SYS_close, ep, 0, 0, 0, 0) != 0) exit(647);
    if (sc5(SYS_close, fd, 0, 0, 0, 0) != 0) exit(647);
    if (sc5(SYS_close, fd2, 0, 0, 0, 0) != 0) exit(647);

    out("timerfd ok\n");
    exit(60);
}
