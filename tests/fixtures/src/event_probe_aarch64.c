// Fixture G3 "event": eventfd + poll/ppoll.
//   1) eventfd: write(5) -> poll(POLLIN) pronto -> read devolve 5 -> poll 0.
//   2) eventfd2(O_NONBLOCK): read vazio -> -1 EAGAIN.
//   3) EFD_SEMAPHORE: write(3) -> tres reads devolvem 1, depois EAGAIN.
//   4) ppoll com timeout (30 ms) em pipe vazio -> 0 apos ~30 ms reais.
//   5) ppoll bloqueante acordado por worker que escreve no pipe (POLLIN).
//   6) Leitura bloqueante de eventfd acordada por write de outra thread.
//   7) ppoll com pipe + eventfd prontos -> 2 fds com revents.
//   8) Fim de escrita do pipe -> POLLHUP; fd invalido -> POLLNVAL.
// Saida esperada: "ev ok\n"; exit(26). Falhas: 171..179.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c event_probe_aarch64.c -o event_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc event_probe.o -o event_probe_aarch64.elf

struct timespec {
    long tv_sec;
    long tv_nsec;
};
struct pollfd {
    int fd;
    short events;
    short revents;
};

extern long read(int fd, void* buf, unsigned long count);
extern long write(int fd, const void* buf, unsigned long count);
extern int pipe2(int fds[2], int flags);
extern int close(int fd);
extern int eventfd(unsigned int initval, int flags);
extern int* __errno(void);
extern int pthread_create(void* thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);
extern int sched_yield(void);
extern int clock_gettime(int clockid, struct timespec* ts);
extern void exit(int code) __attribute__((noreturn));
extern int poll(struct pollfd* fds, unsigned long nfds, int timeout_ms);
extern int ppoll(struct pollfd* fds, unsigned long nfds, const struct timespec* tmo, const void* sigmask);

#define POLLIN 0x1
#define POLLHUP 0x10
#define POLLNVAL 0x20
#define EAGAIN 11
#define EFD_SEMAPHORE 1
#define EFD_NONBLOCK 0x800
#define CLOCK_MONOTONIC 1

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static long efd_write(int fd, unsigned long long v) {
    return write(fd, &v, 8);
}

static long efd_read(int fd, unsigned long long* v) {
    return read(fd, v, 8);
}

static long ts_ns(const struct timespec* t) {
    return t->tv_sec * 1000000000L + t->tv_nsec;
}

static volatile int g_stage = 0;
static int g_wfd = -1;

static void* pipe_writer(void* arg) {
    (void)arg;
    g_stage = 1;
    for (int i = 0; i < 50; i++) sched_yield();
    write(g_wfd, "P", 1);
    return 0;
}

static int g_efd = -1;
static volatile int g_estage = 0;
static unsigned long long g_eval = 0;
static long g_eret = -99;

static void* efd_reader(void* arg) {
    (void)arg;
    g_estage = 1;
    g_eret = efd_read(g_efd, &g_eval);
    return 0;
}

void _start(void) {
    // 1) eventfd basico + poll.
    int efd = eventfd(0, 0);
    if (efd < 0) exit(171);
    struct pollfd p;
    p.fd = efd;
    p.events = POLLIN;
    p.revents = -1;
    if (poll(&p, 1, 0) != 0) exit(172);
    if (p.revents != 0) exit(172);
    if (efd_write(efd, 5) != 8) exit(172);
    p.revents = 0;
    if (poll(&p, 1, 0) != 1) exit(172);
    if ((p.revents & POLLIN) == 0) exit(172);
    unsigned long long v = 0;
    if (efd_read(efd, &v) != 8 || v != 5) exit(173);
    p.revents = 0;
    if (poll(&p, 1, 0) != 0) exit(173);
    close(efd);

    // 2) Nao-bloqueante: read vazio -> EAGAIN.
    efd = eventfd(0, EFD_NONBLOCK);
    if (efd < 0) exit(171);
    *__errno() = 0;
    if (efd_read(efd, &v) != -1) exit(174);
    if (*__errno() != EAGAIN) exit(174);
    close(efd);

    // 3) Semaphore: cada read consome 1.
    efd = eventfd(0, EFD_SEMAPHORE | EFD_NONBLOCK);
    if (efd < 0) exit(171);
    if (efd_write(efd, 3) != 8) exit(175);
    for (int i = 0; i < 3; i++) {
        v = 0;
        if (efd_read(efd, &v) != 8 || v != 1) exit(175);
    }
    *__errno() = 0;
    if (efd_read(efd, &v) != -1 || *__errno() != EAGAIN) exit(175);
    close(efd);

    // 4) ppoll com timeout em pipe vazio: 0 apos ~30 ms reais.
    int fds[2] = {-1, -1};
    if (pipe2(fds, 0) != 0) exit(176);
    struct pollfd pp;
    pp.fd = fds[0];
    pp.events = POLLIN;
    pp.revents = -1;
    struct timespec tmo = {0, 30 * 1000000L};
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int rc = ppoll(&pp, 1, &tmo, 0);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    if (rc != 0) exit(176);
    if (pp.revents != 0) exit(176);
    if (ts_ns(&t1) - ts_ns(&t0) < 25 * 1000000L) exit(176);

    // 5) ppoll bloqueante acordado por outro thread ao escrever no pipe.
    g_wfd = fds[1];
    unsigned long th = 0;
    if (pthread_create(&th, 0, pipe_writer, 0) != 0) exit(177);
    while (g_stage < 1) sched_yield();
    pp.revents = 0;
    struct timespec long_tmo = {2, 0};
    rc = ppoll(&pp, 1, &long_tmo, 0);
    if (rc != 1) exit(177);
    if ((pp.revents & POLLIN) == 0) exit(177);
    char c = 0;
    if (read(fds[0], &c, 1) != 1 || c != 'P') exit(177);
    if (pthread_join((void*)th, 0) != 0) exit(177);

    // 6) Leitura bloqueante de eventfd acordada por write de outra thread.
    g_efd = eventfd(0, 0);
    if (g_efd < 0) exit(171);
    unsigned long th2 = 0;
    if (pthread_create(&th2, 0, efd_reader, 0) != 0) exit(177);
    while (g_estage < 1) sched_yield();
    for (int i = 0; i < 6; i++) sched_yield();
    if (efd_write(g_efd, 9) != 8) exit(178);
    if (pthread_join((void*)th2, 0) != 0) exit(178);
    if (g_eret != 8 || g_eval != 9) exit(178);

    // 7) ppoll com pipe + eventfd prontos: 2 fds.
    if (write(fds[1], "Q", 1) != 1) exit(178);
    if (efd_write(g_efd, 1) != 8) exit(178);
    struct pollfd two[2];
    two[0].fd = fds[0];
    two[0].events = POLLIN;
    two[0].revents = 0;
    two[1].fd = g_efd;
    two[1].events = POLLIN;
    two[1].revents = 0;
    if (ppoll(two, 2, &long_tmo, 0) != 2) exit(178);
    if ((two[0].revents & POLLIN) == 0 || (two[1].revents & POLLIN) == 0) exit(178);
    if (read(fds[0], &c, 1) != 1 || c != 'Q') exit(178);
    if (efd_read(g_efd, &v) != 8 || v != 1) exit(178);
    close(g_efd);

    // 8) POLLHUP (fim de escrita) e POLLNVAL (fd invalido).
    close(fds[1]);
    pp.revents = 0;
    if (poll(&pp, 1, 100) != 1) exit(179);
    if ((pp.revents & POLLHUP) == 0) exit(179);
    close(fds[0]);
    struct pollfd bad;
    bad.fd = 999;
    bad.events = POLLIN;
    bad.revents = 0;
    if (poll(&bad, 1, 0) != 1) exit(179);
    if ((bad.revents & POLLNVAL) == 0) exit(179);

    out("ev ok\n");
    exit(26);
}
