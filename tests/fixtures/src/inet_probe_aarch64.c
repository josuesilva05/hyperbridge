// Fixture G3 "inet": AF_INET loopback em memoria.
//   1) TCP: socket/bind(127.0.0.1:0)/listen; getsockname (porta > 0);
//      cliente connect() -> accept() -> troca de dados nos dois sentidos.
//   2) UDP: bind(127.0.0.1:0) + getsockname; sendto com endereco; recvfrom
//      devolve o endereco do remetente; connect+sendto sem endereco.
//   3) Erros: bind duplicado -> EADDRINUSE; connect sem listener ->
//      ECONNREFUSED; bind em IP nao-local -> EADDRNOTAVAIL;
//      socket(AF_INET6) -> EAFNOSUPPORT.
// Saida esperada: "inet ok\n"; exit(38). Falhas: 301..307, 331..334.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c inet_probe_aarch64.c -o inet_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc inet_probe.o -o inet_probe_aarch64.elf

struct sockaddr_in {
    unsigned short sin_family;
    unsigned short sin_port;
    unsigned int sin_addr;
    unsigned char sin_zero[8];
};

extern long read(int fd, void* buf, unsigned long count);
extern long write(int fd, const void* buf, unsigned long count);
extern int close(int fd);
extern int* __errno(void);
extern void exit(int code) __attribute__((noreturn));
extern int socket(int domain, int type, int protocol);
extern int bind(int fd, const struct sockaddr_in* addr, unsigned int addrlen);
extern int listen(int fd, int backlog);
extern int accept(int fd, struct sockaddr_in* addr, unsigned int* addrlen);
extern int connect(int fd, const struct sockaddr_in* addr, unsigned int addrlen);
extern int getsockname(int fd, struct sockaddr_in* addr, unsigned int* addrlen);
extern int getpeername(int fd, struct sockaddr_in* addr, unsigned int* addrlen);
extern long sendto(int fd, const void* buf, unsigned long len, int flags, const struct sockaddr_in* addr, unsigned int alen);
extern long recvfrom(int fd, void* buf, unsigned long len, int flags, struct sockaddr_in* addr, unsigned int* alen);

#define AF_INET 2
#define AF_INET6 10
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define EADDRINUSE 98
#define EADDRNOTAVAIL 99
#define ECONNREFUSED 111
#define EAFNOSUPPORT 97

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

static void set_addr(struct sockaddr_in* sa, unsigned int ip_host, unsigned short port_host) {
    for (unsigned long i = 0; i < sizeof(*sa); i++) ((unsigned char*)sa)[i] = 0;
    sa->sin_family = AF_INET;
    sa->sin_port = (unsigned short)((port_host >> 8) | (port_host << 8));
    sa->sin_addr = (ip_host >> 24) | ((ip_host >> 8) & 0xff00) | ((ip_host << 8) & 0xff0000) |
                   ((ip_host << 24) & 0xff000000u);
}

static unsigned short get_port(const struct sockaddr_in* sa) {
    return (unsigned short)((sa->sin_port >> 8) | (sa->sin_port << 8));
}

static unsigned int get_ip(const struct sockaddr_in* sa) {
    return (sa->sin_addr >> 24) | ((sa->sin_addr >> 8) & 0xff00) | ((sa->sin_addr << 8) & 0xff0000) |
           ((sa->sin_addr << 24) & 0xff000000u);
}

#define LOOPBACK 0x7F000001u

void _start(void) {
    // 1) TCP loopback.
    int srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (srv < 0) exit(301);
    struct sockaddr_in sa;
    set_addr(&sa, LOOPBACK, 0);
    if (bind(srv, &sa, sizeof(sa)) != 0) exit(301);
    if (listen(srv, 4) != 0) exit(301);
    struct sockaddr_in bound;
    unsigned int blen = sizeof(bound);
    if (getsockname(srv, &bound, &blen) != 0) exit(301);
    if (bound.sin_family != AF_INET || get_ip(&bound) != LOOPBACK) exit(301);
    unsigned short sport = get_port(&bound);
    if (sport == 0) exit(301);

    int cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (cli < 0) exit(302);
    set_addr(&sa, LOOPBACK, sport);
    if (connect(cli, &sa, sizeof(sa)) != 0) exit(302);
    struct sockaddr_in peer;
    unsigned int plen = sizeof(peer);
    if (getpeername(cli, &peer, &plen) != 0) exit(302);
    if (get_port(&peer) != sport || get_ip(&peer) != LOOPBACK) exit(302);

    struct sockaddr_in caddr;
    unsigned int clen = sizeof(caddr);
    int acc = accept(srv, &caddr, &clen);
    if (acc < 0) exit(302);
    if (caddr.sin_family != AF_INET || get_ip(&caddr) != LOOPBACK) exit(302);
    if (get_port(&caddr) == 0 || get_port(&caddr) == sport) exit(302);

    if (write(cli, "hello", 5) != 5) exit(331);
    char buf[32];
    if (read(acc, buf, sizeof(buf)) != 5 || !mem_eq(buf, "hello", 5)) exit(332);
    if (write(acc, "world", 5) != 5) exit(333);
    if (read(cli, buf, sizeof(buf)) != 5 || !mem_eq(buf, "world", 5)) exit(334);
    close(acc);
    close(cli);
    close(srv);

    // connect sem listener -> ECONNREFUSED (porta efemera recem-liberada).
    int cli2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (cli2 < 0) exit(303);
    set_addr(&sa, LOOPBACK, sport);
    *__errno() = 0;
    if (connect(cli2, &sa, sizeof(sa)) != -1 || *__errno() != ECONNREFUSED) exit(303);
    close(cli2);

    // 2) UDP loopback com remetente.
    int u1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    int u2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (u1 < 0 || u2 < 0) exit(304);
    set_addr(&sa, LOOPBACK, 0);
    if (bind(u1, &sa, sizeof(sa)) != 0) exit(304);
    blen = sizeof(bound);
    if (getsockname(u1, &bound, &blen) != 0) exit(304);
    unsigned short uport = get_port(&bound);
    if (uport == 0) exit(304);
    // bind duplicado na mesma porta -> EADDRINUSE.
    int u3 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (u3 < 0) exit(304);
    set_addr(&sa, LOOPBACK, uport);
    *__errno() = 0;
    if (bind(u3, &sa, sizeof(sa)) != -1 || *__errno() != EADDRINUSE) exit(305);
    close(u3);
    // u2 envia para u1; u1 recebe com o endereco de u2 (autobind).
    set_addr(&sa, LOOPBACK, uport);
    if (sendto(u2, "ping", 4, 0, &sa, sizeof(sa)) != 4) exit(305);
    struct sockaddr_in from;
    unsigned int flen = sizeof(from);
    if (recvfrom(u1, buf, sizeof(buf), 0, &from, &flen) != 4) exit(305);
    if (!mem_eq(buf, "ping", 4)) exit(305);
    if (from.sin_family != AF_INET || get_ip(&from) != LOOPBACK) exit(305);
    unsigned short uport2 = get_port(&from);
    if (uport2 == 0 || uport2 == uport) exit(305);
    // connect em u2 + sendto sem endereco.
    set_addr(&sa, LOOPBACK, uport);
    if (connect(u2, &sa, sizeof(sa)) != 0) exit(306);
    if (sendto(u2, "pong", 4, 0, 0, 0) != 4) exit(306);
    flen = sizeof(from);
    if (recvfrom(u1, buf, sizeof(buf), 0, &from, &flen) != 4) exit(306);
    if (!mem_eq(buf, "pong", 4)) exit(306);
    if (get_port(&from) != uport2) exit(306);
    close(u2);
    close(u1);

    // 3) Erros.
    int e1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (e1 < 0) exit(307);
    set_addr(&sa, 0x0A000001u /* 10.0.0.1 */, 1234);
    *__errno() = 0;
    if (bind(e1, &sa, sizeof(sa)) != -1 || *__errno() != EADDRNOTAVAIL) exit(307);
    close(e1);
    int e2 = socket(AF_INET6, SOCK_STREAM, 0);
    if (e2 != -1) exit(307);
    if (*__errno() != EAFNOSUPPORT) exit(307);

    out("inet ok\n");
    exit(38);
}
