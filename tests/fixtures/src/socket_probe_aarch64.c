// Fixture G3 "socket": socketpair AF_UNIX (SOCK_STREAM e SOCK_DGRAM) sobre o
// modelo de canais do pipe (bloqueio + readiness de poll/epoll).
//   1) STREAM: write/read bidirecionais; getsockopt(SO_TYPE=1).
//   2) shutdown(SHUT_WR) -> EOF no par; write apos shutdown -> EPIPE.
//   3) close do par -> write no outro -> EPIPE.
//   4) recvfrom bloqueante acordado por sendto de outra thread.
//   5) poll e epoll veem o socket (POLLIN/EPOLLIN + data).
//   6) DGRAM: mensagens preservam fronteiras (send 3/6 -> recv 3/6),
//      truncamento descarta o resto do datagrama, SO_TYPE=2.
//   7) SOCK_NONBLOCK: recv vazio -> EAGAIN.
// Saida esperada: "sock ok\n"; exit(29). Falhas: 201..209.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c socket_probe_aarch64.c -o socket_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc socket_probe.o \
//         -o socket_probe_aarch64.elf

struct pollfd {
    int fd;
    short events;
    short revents;
};
struct epoll_event {
    unsigned int events;
    unsigned int pad;
    unsigned long long data;
};

extern long read(int fd, void* buf, unsigned long count);
extern long write(int fd, const void* buf, unsigned long count);
extern int close(int fd);
extern int* __errno(void);
extern int sched_yield(void);
extern int pthread_create(void* thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);
extern void exit(int code) __attribute__((noreturn));
extern int socketpair(int domain, int type, int protocol, int sv[2]);
extern long sendto(int fd, const void* buf, unsigned long len, int flags, const void* addr, unsigned int alen);
extern long recvfrom(int fd, void* buf, unsigned long len, int flags, void* addr, unsigned int* alen);
extern int getsockopt(int fd, int level, int optname, void* optval, unsigned int* optlen);
extern int shutdown(int fd, int how);
extern int poll(struct pollfd* fds, unsigned long nfds, int timeout_ms);
extern int epoll_create1(int flags);
extern int epoll_ctl(int epfd, int op, int fd, struct epoll_event* ev);
extern int epoll_wait(int epfd, struct epoll_event* events, int maxevents, int timeout);

#define AF_UNIX 1
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOCK_NONBLOCK 0x800
#define SOL_SOCKET 1
#define SO_TYPE 3
#define POLLIN 0x1
#define EPOLLIN 0x1
#define EPOLL_CTL_ADD 1
#define SHUT_RD 0
#define SHUT_WR 1
#define EAGAIN 11
#define EPIPE 32

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int mem_eq(const void* a, const void* b, unsigned long n) {
    const unsigned char* x = (const unsigned char*)a;
    const unsigned char* y = (const unsigned char*)b;
    for (unsigned long i = 0; i < n; i++) {
        if (x[i] != y[i]) return 0;
    }
    return 1;
}

static volatile int g_stage = 0;
static int g_rfd = -1;
static long g_rret = -99;
static char g_rbuf[32];

static void* blocking_recv(void* arg) {
    (void)arg;
    g_stage = 1;
    g_rret = recvfrom(g_rfd, g_rbuf, sizeof(g_rbuf), 0, 0, 0);
    return 0;
}

void _start(void) {
    // SIGPIPE ignorado: as fases 2/3 esperam -1 EPIPE sem morrer.
    typedef void (*sighandler_t)(int);
    extern sighandler_t signal(int sig, sighandler_t handler);
    signal(13, (sighandler_t)1);
    int sv[2] = {-1, -1};
    char buf[32];

    // 1) STREAM bidirecional + SO_TYPE.
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) exit(201);
    if (write(sv[0], "ping", 4) != 4) exit(202);
    if (read(sv[1], buf, sizeof(buf)) != 4 || !mem_eq(buf, "ping", 4)) exit(202);
    if (write(sv[1], "pong", 4) != 4) exit(202);
    if (read(sv[0], buf, sizeof(buf)) != 4 || !mem_eq(buf, "pong", 4)) exit(202);
    int stype = 0;
    unsigned int slen = sizeof(stype);
    if (getsockopt(sv[0], SOL_SOCKET, SO_TYPE, &stype, &slen) != 0) exit(203);
    if (stype != SOCK_STREAM || slen != 4) exit(203);

    // 2) shutdown(SHUT_WR) -> EOF no par; write depois -> EPIPE.
    if (shutdown(sv[0], SHUT_WR) != 0) exit(203);
    if (read(sv[1], buf, sizeof(buf)) != 0) exit(204);
    *__errno() = 0;
    if (write(sv[0], "x", 1) != -1) exit(204);
    if (*__errno() != EPIPE) exit(204);
    // O outro lado continua podendo escrever para nos.
    if (write(sv[1], "ok", 2) != 2) exit(204);
    if (read(sv[0], buf, sizeof(buf)) != 2 || !mem_eq(buf, "ok", 2)) exit(204);

    // 3) close do par -> write no outro -> EPIPE.
    close(sv[1]);
    *__errno() = 0;
    if (write(sv[0], "y", 1) != -1) exit(205);
    if (*__errno() != EPIPE) exit(205);
    close(sv[0]);

    // 4) recvfrom bloqueante entre threads + 5) poll/epoll.
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) exit(201);
    g_rfd = sv[1];
    unsigned long th = 0;
    if (pthread_create(&th, 0, blocking_recv, 0) != 0) exit(205);
    while (g_stage < 1) sched_yield();
    for (int i = 0; i < 6; i++) sched_yield();
    if (sendto(sv[0], "hi", 2, 0, 0, 0) != 2) exit(206);
    if (pthread_join((void*)th, 0) != 0) exit(206);
    if (g_rret != 2 || !mem_eq(g_rbuf, "hi", 2)) exit(206);

    struct pollfd p;
    p.fd = sv[1];
    p.events = POLLIN;
    p.revents = 0;
    if (poll(&p, 1, 0) != 0) exit(206);
    int epfd = epoll_create1(0);
    if (epfd < 0) exit(207);
    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.pad = 0;
    ev.data = 0x77;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, sv[1], &ev) != 0) exit(207);
    if (write(sv[0], "Z", 1) != 1) exit(207);
    if (poll(&p, 1, 0) != 1 || (p.revents & POLLIN) == 0) exit(207);
    struct epoll_event outev;
    if (epoll_wait(epfd, &outev, 1, 100) != 1) exit(207);
    if ((outev.events & EPOLLIN) == 0 || outev.data != 0x77) exit(207);
    if (read(sv[1], buf, sizeof(buf)) != 1 || buf[0] != 'Z') exit(207);
    close(epfd);
    close(sv[0]);
    close(sv[1]);

    // 6) DGRAM: fronteiras de mensagem + truncamento descarta o resto.
    int dg[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, dg) != 0) exit(208);
    if (sendto(dg[0], "one", 3, 0, 0, 0) != 3) exit(208);
    if (sendto(dg[0], "second", 6, 0, 0, 0) != 6) exit(208);
    if (recvfrom(dg[1], buf, sizeof(buf), 0, 0, 0) != 3 || !mem_eq(buf, "one", 3)) exit(208);
    if (recvfrom(dg[1], buf, sizeof(buf), 0, 0, 0) != 6 || !mem_eq(buf, "second", 6)) exit(208);
    if (sendto(dg[0], "abcdef", 6, 0, 0, 0) != 6) exit(208);
    if (recvfrom(dg[1], buf, 3, 0, 0, 0) != 3 || !mem_eq(buf, "abc", 3)) exit(208);
    if (sendto(dg[0], "xy", 2, 0, 0, 0) != 2) exit(208);
    if (recvfrom(dg[1], buf, sizeof(buf), 0, 0, 0) != 2 || !mem_eq(buf, "xy", 2)) exit(208);
    stype = 0;
    slen = sizeof(stype);
    if (getsockopt(dg[0], SOL_SOCKET, SO_TYPE, &stype, &slen) != 0 || stype != SOCK_DGRAM) exit(208);
    close(dg[0]);
    close(dg[1]);

    // 7) SOCK_NONBLOCK: recv vazio -> EAGAIN; send/recv funciona.
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) != 0) exit(209);
    *__errno() = 0;
    if (recvfrom(sv[1], buf, sizeof(buf), 0, 0, 0) != -1) exit(209);
    if (*__errno() != EAGAIN) exit(209);
    if (sendto(sv[0], "nb", 2, 0, 0, 0) != 2) exit(209);
    if (recvfrom(sv[1], buf, sizeof(buf), 0, 0, 0) != 2 || !mem_eq(buf, "nb", 2)) exit(209);
    close(sv[0]);
    close(sv[1]);

    out("sock ok\n");
    exit(29);
}
