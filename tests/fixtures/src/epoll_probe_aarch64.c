// Fixture G3 "epoll": epoll_create1 / epoll_ctl (ADD/DEL/MOD) / epoll_wait
// sobre pipe e eventfd (modelo de readiness do kernel).
//   1) ADD pipe_r(EPOLLIN, data 0x1111) e eventfd(EPOLLIN, data 0x2222).
//   2) pipe/eventfd prontos individualmente -> data/events corretos.
//   3) ambos prontos -> 2 eventos.
//   4) MOD/ADD/DEL: pipe_w com EPOLLOUT (pronto imediato); DEL remove.
//   5) timeout de 30 ms -> 0 (tempo real >= 25 ms).
//   6) epoll_wait(-1) bloqueante acordado por worker que escreve no pipe.
//   7) EPOLLHUP ao fechar a ponta de escrita do pipe.
//   8) Erros: ADD duplicado -> EEXIST; fd fechado -> EBADF; DEL/MOD de fd
//      aberto nao registrado -> ENOENT.
// Estrutura arm64: struct epoll_event { uint32_t events; [4 pad]; uint64_t data; }.
// Saida esperada: "epoll ok\n"; exit(27). Falhas: 181..189.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c epoll_probe_aarch64.c -o epoll_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc epoll_probe.o -o epoll_probe_aarch64.elf

struct timespec {
    long tv_sec;
    long tv_nsec;
};
struct epoll_event {
    unsigned int events;
    unsigned int pad;
    unsigned long long data;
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

extern int epoll_create1(int flags);
extern int epoll_ctl(int epfd, int op, int fd, struct epoll_event* ev);
extern int epoll_wait(int epfd, struct epoll_event* events, int maxevents, int timeout);

#define EPOLLIN 0x1
#define EPOLLOUT 0x4
#define EPOLLHUP 0x10
#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_DEL 2
#define EPOLL_CTL_MOD 3
#define EEXIST 17
#define ENOENT 2
#define EBADF 9
#define CLOCK_MONOTONIC 1

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static long efd_write(int fd, unsigned long long v) {
    return write(fd, &v, 8);
}

static long ts_ns(const struct timespec* t) {
    return t->tv_sec * 1000000000L + t->tv_nsec;
}

static volatile int g_stage = 0;
static int g_wfd = -1;

static void* pipe_writer(void* arg) {
    (void)arg;
    g_stage = 1;
    for (int i = 0; i < 40; i++) sched_yield();
    write(g_wfd, "W", 1);
    return 0;
}

void _start(void) {
    int epfd = epoll_create1(0);
    if (epfd < 0) exit(181);
    int fds[2] = {-1, -1};
    if (pipe2(fds, 0) != 0) exit(181);
    int efd = eventfd(0, 0);
    if (efd < 0) exit(181);

    struct epoll_event ev;
    ev.pad = 0;
    ev.events = EPOLLIN;
    ev.data = 0x1111;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, fds[0], &ev) != 0) exit(182);
    ev.events = EPOLLIN;
    ev.data = 0x2222;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, efd, &ev) != 0) exit(182);

    struct epoll_event evs[4];
    // Nada pronto ainda.
    if (epoll_wait(epfd, evs, 4, 0) != 0) exit(182);

    // Pipe pronto.
    if (write(fds[1], "E", 1) != 1) exit(183);
    int n = epoll_wait(epfd, evs, 4, 100);
    if (n != 1) exit(183);
    if ((evs[0].events & EPOLLIN) == 0 || evs[0].data != 0x1111) exit(183);
    char c = 0;
    if (read(fds[0], &c, 1) != 1 || c != 'E') exit(183);

    // eventfd pronto.
    if (efd_write(efd, 5) != 8) exit(184);
    n = epoll_wait(epfd, evs, 4, 100);
    if (n != 1) exit(184);
    if ((evs[0].events & EPOLLIN) == 0 || evs[0].data != 0x2222) exit(184);
    unsigned long long uv = 0;
    if (read(efd, &uv, 8) != 8 || uv != 5) exit(184);

    // Ambos prontos -> 2 eventos (ordem nao garantida).
    if (write(fds[1], "F", 1) != 1) exit(185);
    if (efd_write(efd, 6) != 8) exit(185);
    n = epoll_wait(epfd, evs, 4, 100);
    if (n != 2) exit(185);
    int got1 = 0, got2 = 0;
    for (int i = 0; i < 2; i++) {
        if (evs[i].data == 0x1111 && (evs[i].events & EPOLLIN)) got1 = 1;
        if (evs[i].data == 0x2222 && (evs[i].events & EPOLLIN)) got2 = 1;
    }
    if (!got1 || !got2) exit(185);
    if (read(fds[0], &c, 1) != 1 || c != 'F') exit(185);
    if (read(efd, &uv, 8) != 8 || uv != 6) exit(185);

    // MOD? Testamos ADD/DEL com a ponta de escrita do pipe (EPOLLOUT pronto).
    ev.events = EPOLLOUT;
    ev.data = 0x3333;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, fds[1], &ev) != 0) exit(186);
    n = epoll_wait(epfd, evs, 4, 0);
    if (n != 1) exit(186);
    if ((evs[0].events & EPOLLOUT) == 0 || evs[0].data != 0x3333) exit(186);
    // MOD no mesmo fd: muda o data; continua pronto.
    ev.data = 0x3334;
    if (epoll_ctl(epfd, EPOLL_CTL_MOD, fds[1], &ev) != 0) exit(186);
    n = epoll_wait(epfd, evs, 4, 0);
    if (n != 1 || evs[0].data != 0x3334) exit(186);
    if (epoll_ctl(epfd, EPOLL_CTL_DEL, fds[1], 0) != 0) exit(186);
    if (epoll_wait(epfd, evs, 4, 0) != 0) exit(186);

    // Timeout de 30 ms sem nada pronto.
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    n = epoll_wait(epfd, evs, 4, 30);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    if (n != 0) exit(187);
    if (ts_ns(&t1) - ts_ns(&t0) < 25 * 1000000L) exit(187);

    // epoll_wait(-1) bloqueante acordado por outro thread.
    g_wfd = fds[1];
    unsigned long th = 0;
    if (pthread_create(&th, 0, pipe_writer, 0) != 0) exit(188);
    while (g_stage < 1) sched_yield();
    n = epoll_wait(epfd, evs, 4, -1);
    if (n != 1) exit(188);
    if (evs[0].data != 0x1111 || (evs[0].events & EPOLLIN) == 0) exit(188);
    if (read(fds[0], &c, 1) != 1 || c != 'W') exit(188);
    if (pthread_join((void*)th, 0) != 0) exit(188);

    // EPOLLHUP ao fechar a escrita do pipe.
    close(fds[1]);
    n = epoll_wait(epfd, evs, 4, 100);
    if (n != 1) exit(189);
    if ((evs[0].events & EPOLLHUP) == 0 || evs[0].data != 0x1111) exit(189);

    // Erros de epoll_ctl: ADD duplicado -> EEXIST; fd fechado -> EBADF;
    // DEL/MOD de fd aberto nao registrado -> ENOENT.
    ev.events = EPOLLIN;
    ev.data = 1;
    *__errno() = 0;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, efd, &ev) != -1) exit(189);
    if (*__errno() != EEXIST) exit(189);
    *__errno() = 0;
    if (epoll_ctl(epfd, EPOLL_CTL_DEL, fds[1], 0) != -1) exit(189);
    if (*__errno() != EBADF) exit(189);
    int fds2[2] = {-1, -1};
    if (pipe2(fds2, 0) != 0) exit(189);
    *__errno() = 0;
    if (epoll_ctl(epfd, EPOLL_CTL_DEL, fds2[0], 0) != -1) exit(189);
    if (*__errno() != ENOENT) exit(189);
    *__errno() = 0;
    if (epoll_ctl(epfd, EPOLL_CTL_MOD, fds2[0], &ev) != -1) exit(189);
    if (*__errno() != ENOENT) exit(189);

    out("epoll ok\n");
    exit(27);
}
