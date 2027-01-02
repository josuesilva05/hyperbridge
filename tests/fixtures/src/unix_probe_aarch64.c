// Fixture G3 "unix": AF_UNIX por caminho + abstrato.
//   1) STREAM pathname: socket/bind/listen, accept bloqueante acordado por
//      worker que faz socket+connect+write; troca "hello" -> "ok";
//      getsockname/getpeername; bind duplicado -> EADDRINUSE;
//      accept4(O_NONBLOCK) sem conexao -> EAGAIN.
//   2) Backlog: client conecta sem accept pendente; poll(listener) ve POLLIN;
//      accept4(O_NONBLOCK) entrega a conexao; dados fluem.
//   3) DGRAM por caminho: bind + sendto(addr) -> recvfrom no destino;
//      connect(dgram) + sendto(sem addr) -> recvfrom; erros ENOENT/EINVAL.
//   4) Namespace abstrato (sun_path[0]=0): bind/listen/connect/accept.
// Saida esperada: "unix ok\n"; exit(30). Falhas: 211..219.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c unix_probe_aarch64.c -o unix_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc unix_probe.o -o unix_probe_aarch64.elf

struct sockaddr_un {
    unsigned short sun_family;
    char sun_path[108];
};
struct pollfd {
    int fd;
    short events;
    short revents;
};

extern long read(int fd, void* buf, unsigned long count);
extern long write(int fd, const void* buf, unsigned long count);
extern int close(int fd);
extern int* __errno(void);
extern int sched_yield(void);
extern int pthread_create(void* thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);
extern void exit(int code) __attribute__((noreturn));
extern int socket(int domain, int type, int protocol);
extern int bind(int fd, const struct sockaddr_un* addr, unsigned int addrlen);
extern int listen(int fd, int backlog);
extern int accept(int fd, struct sockaddr_un* addr, unsigned int* addrlen);
extern int accept4(int fd, struct sockaddr_un* addr, unsigned int* addrlen, int flags);
extern int connect(int fd, const struct sockaddr_un* addr, unsigned int addrlen);
extern int getsockname(int fd, struct sockaddr_un* addr, unsigned int* addrlen);
extern int getpeername(int fd, struct sockaddr_un* addr, unsigned int* addrlen);
extern long sendto(int fd, const void* buf, unsigned long len, int flags, const struct sockaddr_un* addr, unsigned int alen);
extern long recvfrom(int fd, void* buf, unsigned long len, int flags, struct sockaddr_un* addr, unsigned int* alen);
extern int poll(struct pollfd* fds, unsigned long nfds, int timeout_ms);

#define AF_UNIX 1
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOCK_NONBLOCK 0x800
#define POLLIN 0x1
#define EAGAIN 11
#define ENOENT 2
#define EINVAL 22
#define EADDRINUSE 98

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

static int str_eq(const char* a, const char* b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static void set_path(struct sockaddr_un* sa, const char* path) {
    unsigned i = 0;
    sa->sun_family = AF_UNIX;
    for (; path[i] && i < 107; i++) sa->sun_path[i] = path[i];
    for (; i < 108; i++) sa->sun_path[i] = 0;
}

static unsigned path_len(const char* path) {
    unsigned n = 0;
    while (path[n]) n++;
    return 2 + n + 1;
}

static volatile int g_done = 0;

static void* stream_client(void* arg) {
    const char* path = (const char*)arg;
    int cli = socket(AF_UNIX, SOCK_STREAM, 0);
    if (cli < 0) exit(212);
    struct sockaddr_un sa;
    set_path(&sa, path);
    if (connect(cli, &sa, path_len(path)) != 0) exit(212);
    if (write(cli, "hello", 5) != 5) exit(213);
    char buf[8];
    if (read(cli, buf, sizeof(buf)) != 2 || !mem_eq(buf, "ok", 2)) exit(214);
    close(cli);
    g_done = 1;
    return 0;
}

void _start(void) {
    // 1) STREAM pathname com accept bloqueante.
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) exit(211);
    struct sockaddr_un sa;
    set_path(&sa, "/dev/socket/hb_test");
    if (bind(srv, &sa, path_len("/dev/socket/hb_test")) != 0) exit(211);
    // getsockname devolve o caminho vinculado.
    struct sockaddr_un got;
    unsigned gotlen = sizeof(got);
    if (getsockname(srv, &got, &gotlen) != 0) exit(211);
    if (got.sun_family != AF_UNIX || !str_eq(got.sun_path, "/dev/socket/hb_test")) exit(211);
    // bind duplicado -> EADDRINUSE.
    int dup = socket(AF_UNIX, SOCK_STREAM, 0);
    if (dup < 0) exit(211);
    *__errno() = 0;
    if (bind(dup, &sa, path_len("/dev/socket/hb_test")) != -1) exit(212);
    if (*__errno() != EADDRINUSE) exit(212);
    close(dup);
    if (listen(srv, 4) != 0) exit(212);
    // accept nao-bloqueante sem conexoes -> EAGAIN.
    *__errno() = 0;
    if (accept4(srv, 0, 0, SOCK_NONBLOCK) != -1) exit(212);
    if (*__errno() != EAGAIN) exit(212);

    unsigned long th = 0;
    if (pthread_create(&th, 0, stream_client, (void*)"/dev/socket/hb_test") != 0) exit(213);
    struct sockaddr_un peer;
    unsigned peerlen = sizeof(peer);
    int cfd = accept(srv, &peer, &peerlen);
    if (cfd < 0) exit(213);
    struct sockaddr_un pn;
    unsigned pnlen = sizeof(pn);
    if (getpeername(cfd, &pn, &pnlen) != 0) exit(213);
    char buf[16];
    if (read(cfd, buf, sizeof(buf)) != 5 || !mem_eq(buf, "hello", 5)) exit(214);
    if (write(cfd, "ok", 2) != 2) exit(214);
    if (pthread_join((void*)th, 0) != 0 || !g_done) exit(214);
    close(cfd);
    close(srv);

    // 2) Backlog + poll(listener) + accept4 nao-bloqueante.
    int srv2 = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv2 < 0) exit(215);
    set_path(&sa, "/tmp/hb_listen");
    if (bind(srv2, &sa, path_len("/tmp/hb_listen")) != 0) exit(215);
    if (listen(srv2, 2) != 0) exit(215);
    struct pollfd p;
    p.fd = srv2;
    p.events = POLLIN;
    p.revents = 0;
    if (poll(&p, 1, 0) != 0) exit(215);
    int cli2 = socket(AF_UNIX, SOCK_STREAM, 0);
    if (cli2 < 0) exit(215);
    set_path(&sa, "/tmp/hb_listen");
    if (connect(cli2, &sa, path_len("/tmp/hb_listen")) != 0) exit(215);
    p.revents = 0;
    if (poll(&p, 1, 0) != 1 || (p.revents & POLLIN) == 0) exit(216);
    int cfd2 = accept4(srv2, 0, 0, SOCK_NONBLOCK);
    if (cfd2 < 0) exit(216);
    if (write(cli2, "queued", 6) != 6) exit(216);
    if (read(cfd2, buf, sizeof(buf)) != 6 || !mem_eq(buf, "queued", 6)) exit(216);
    *__errno() = 0;
    if (accept4(srv2, 0, 0, SOCK_NONBLOCK) != -1) exit(216);
    if (*__errno() != EAGAIN) exit(216);
    close(cfd2);
    close(cli2);
    close(srv2);

    // 3) DGRAM por caminho: bind + sendto(com addr) + connect/sendto(sem addr).
    int d1 = socket(AF_UNIX, SOCK_DGRAM, 0);
    int d2 = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (d1 < 0 || d2 < 0) exit(217);
    set_path(&sa, "/dev/socket/hb_dg");
    if (bind(d1, &sa, path_len("/dev/socket/hb_dg")) != 0) exit(217);
    gotlen = sizeof(got);
    if (getsockname(d1, &got, &gotlen) != 0 || !str_eq(got.sun_path, "/dev/socket/hb_dg")) exit(217);
    if (sendto(d2, "ping", 4, 0, &sa, path_len("/dev/socket/hb_dg")) != 4) exit(217);
    if (recvfrom(d1, buf, sizeof(buf), 0, 0, 0) != 4 || !mem_eq(buf, "ping", 4)) exit(217);
    if (connect(d2, &sa, path_len("/dev/socket/hb_dg")) != 0) exit(218);
    if (sendto(d2, "via", 3, 0, 0, 0) != 3) exit(218);
    if (recvfrom(d1, buf, sizeof(buf), 0, 0, 0) != 3 || !mem_eq(buf, "via", 3)) exit(218);
    // Erros: listen em dgram -> EINVAL; connect/sendto para caminho inexistente -> ENOENT.
    *__errno() = 0;
    if (listen(d1, 1) != -1 || *__errno() != EINVAL) exit(218);
    struct sockaddr_un no;
    set_path(&no, "/no/such/socket");
    *__errno() = 0;
    if (connect(d2, &no, path_len("/no/such/socket")) != -1 || *__errno() != ENOENT) exit(218);
    *__errno() = 0;
    if (sendto(d2, "x", 1, 0, &no, path_len("/no/such/socket")) != -1 || *__errno() != ENOENT) exit(218);
    // Socket nao vinculado: getsockname devolve so a familia (len 2).
    int d3 = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (d3 < 0) exit(218);
    gotlen = sizeof(got);
    if (getsockname(d3, &got, &gotlen) != 0) exit(218);
    if (gotlen != 2 || got.sun_family != AF_UNIX) exit(218);
    close(d3);
    close(d2);
    close(d1);

    // 4) Namespace abstrato: sun_path[0] = 0 seguido do nome.
    int asrv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (asrv < 0) exit(219);
    struct sockaddr_un abs;
    for (unsigned i = 0; i < sizeof(abs); i++) ((char*)&abs)[i] = 0;
    abs.sun_family = AF_UNIX;
    abs.sun_path[0] = 0;
    abs.sun_path[1] = 'h';
    abs.sun_path[2] = 'b';
    abs.sun_path[3] = '_';
    abs.sun_path[4] = 'a';
    abs.sun_path[5] = 'b';
    abs.sun_path[6] = 's';
    unsigned abslen = 2 + 1 + 6;
    if (bind(asrv, &abs, abslen) != 0) exit(219);
    if (listen(asrv, 1) != 0) exit(219);
    int acli = socket(AF_UNIX, SOCK_STREAM, 0);
    if (acli < 0) exit(219);
    if (connect(acli, &abs, abslen) != 0) exit(219);
    int acfd = accept(asrv, 0, 0);
    if (acfd < 0) exit(219);
    if (write(acli, "ab", 2) != 2) exit(219);
    if (read(acfd, buf, sizeof(buf)) != 2 || !mem_eq(buf, "ab", 2)) exit(219);
    close(acfd);
    close(acli);
    close(asrv);

    out("unix ok\n");
    exit(30);
}
