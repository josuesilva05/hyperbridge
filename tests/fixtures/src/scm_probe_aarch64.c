// Fixture G3 "scm": sendmsg/recvmsg com SCM_RIGHTS (passagem de fds) em
// sockets AF_UNIX, scatter/gather por iovecs e controle por mensagem.
//   1) stream: envia "fd" + fd de /system/build.prop; recvmsg devolve os
//      bytes, cmsghdr (SOL_SOCKET/SCM_RIGHTS) e um fd novo (!= original)
//      que le o mesmo arquivo.
//   2) stream sem controle: recvmsg zera msg_controllen.
//   3) dgram: envia fd da ponta de escrita de um pipe; escrita no fd
//      recebido chega na ponta de leitura; mensagem seguinte nao herda
//      controle.
//   4) scatter/gather: sendmsg com 2 iovecs, recvmsg com 2 iovecs.
//   5) dois fds num unico cmsg.
// Saida esperada: "scm ok\n"; exit(33). Falhas: 251..259.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c scm_probe_aarch64.c -o scm_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc scm_probe.o -o scm_probe_aarch64.elf

struct iovec {
    void* iov_base;
    unsigned long iov_len;
};
struct msghdr {
    void* msg_name;
    unsigned int msg_namelen;
    unsigned int pad0;
    struct iovec* msg_iov;
    unsigned long msg_iovlen;
    void* msg_control;
    unsigned long msg_controllen;
    int msg_flags;
    int pad1;
};
struct cmsghdr {
    unsigned long cmsg_len;
    int cmsg_level;
    int cmsg_type;
};

extern long read(int fd, void* buf, unsigned long count);
extern long pread(int fd, void* buf, unsigned long count, long offset);
extern long write(int fd, const void* buf, unsigned long count);
extern int open(const char* path, int flags);
extern int close(int fd);
extern int pipe2(int fds[2], int flags);
extern int socketpair(int domain, int type, int protocol, int sv[2]);
extern long sendmsg(int fd, const struct msghdr* msg, int flags);
extern long recvmsg(int fd, struct msghdr* msg, int flags);
extern void exit(int code) __attribute__((noreturn));

#define AF_UNIX 1
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOL_SOCKET 1
#define SCM_RIGHTS 1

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

static int contains(const char* hay, const char* needle) {
    if (!hay || !needle || !*needle) return 0;
    for (; *hay; hay++) {
        const char* h = hay;
        const char* n = needle;
        while (*h && *n && *h == *n) {
            h++;
            n++;
        }
        if (!*n) return 1;
    }
    return 0;
}

static void zero(void* p, unsigned long n) {
    unsigned char* b = (unsigned char*)p;
    for (unsigned long i = 0; i < n; i++) b[i] = 0;
}

static long send_with_fds(int sock, const void* data, unsigned long len, const int* fds, int nfds) {
    struct msghdr m;
    zero(&m, sizeof(m));
    struct iovec iov;
    iov.iov_base = (void*)data;
    iov.iov_len = len;
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    char ctrl[64];
    zero(ctrl, sizeof(ctrl));
    if (nfds > 0) {
        unsigned long clen = 16 + 4 * (unsigned long)nfds;
        struct cmsghdr* h = (struct cmsghdr*)ctrl;
        h->cmsg_len = clen;
        h->cmsg_level = SOL_SOCKET;
        h->cmsg_type = SCM_RIGHTS;
        for (int i = 0; i < nfds; i++) {
            int fd = fds[i];
            unsigned long off = 16 + 4 * (unsigned long)i;
            ctrl[off + 0] = (char)(fd & 0xff);
            ctrl[off + 1] = (char)((fd >> 8) & 0xff);
            ctrl[off + 2] = (char)((fd >> 16) & 0xff);
            ctrl[off + 3] = (char)((fd >> 24) & 0xff);
        }
        m.msg_control = ctrl;
        m.msg_controllen = (clen + 7) & ~7UL;
    }
    return sendmsg(sock, &m, 0);
}

static int fd_from_ctrl(const char* ctrl) {
    unsigned long off = 16;
    return (int)((unsigned char)ctrl[off] | ((unsigned char)ctrl[off + 1] << 8) |
                 ((unsigned char)ctrl[off + 2] << 16) | ((unsigned char)ctrl[off + 3] << 24));
}

void _start(void) {
    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) exit(251);
    int f = open("/system/build.prop", 0);
    if (f < 0) exit(251);

    // 1) stream: envia "fd" + fd do arquivo.
    if (send_with_fds(sv[0], "fd", 2, &f, 1) != 2) exit(252);
    char buf[64];
    char ctrl[64];
    zero(buf, sizeof(buf));
    zero(ctrl, sizeof(ctrl));
    struct msghdr rm;
    zero(&rm, sizeof(rm));
    struct iovec riov;
    riov.iov_base = buf;
    riov.iov_len = sizeof(buf);
    rm.msg_iov = &riov;
    rm.msg_iovlen = 1;
    rm.msg_control = ctrl;
    rm.msg_controllen = sizeof(ctrl);
    long rc = recvmsg(sv[1], &rm, 0);
    if (rc != 2) exit(252);
    if (!mem_eq(buf, "fd", 2)) exit(252);
    if (rm.msg_controllen != 20) exit(252);
    struct cmsghdr* h = (struct cmsghdr*)ctrl;
    if (h->cmsg_len != 20 || h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS) exit(253);
    int g = fd_from_ctrl(ctrl);
    if (g < 0 || g == f) exit(253);
    char b1[512];
    char b2[512];
    // pread: o fd recebido compartilha a descricao de arquivo (offset) com f.
    long n1 = pread(f, b1, sizeof(b1) - 1, 0);
    long n2 = pread(g, b2, sizeof(b2) - 1, 0);
    if (n1 <= 0 || n2 <= 0) exit(253);
    b1[n1] = 0;
    b2[n2] = 0;
    if (!contains(b2, "=") || n1 != n2 || !mem_eq(b1, b2, (unsigned long)n1)) exit(253);
    close(g);

    // 2) stream sem controle: msg_controllen zerado no retorno.
    if (send_with_fds(sv[0], "hello", 5, 0, 0) != 5) exit(254);
    zero(buf, sizeof(buf));
    rm.msg_controllen = 0;
    rm.msg_control = 0;
    riov.iov_len = sizeof(buf);
    rc = recvmsg(sv[1], &rm, 0);
    if (rc != 5 || !mem_eq(buf, "hello", 5)) exit(254);
    if (rm.msg_controllen != 0) exit(254);
    close(sv[0]);
    close(sv[1]);

    // 3) dgram: fd da escrita de um pipe; proxima mensagem sem controle.
    int dg[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, dg) != 0) exit(255);
    int p[2] = {-1, -1};
    if (pipe2(p, 0) != 0) exit(255);
    if (send_with_fds(dg[0], "x", 1, &p[1], 1) != 1) exit(255);
    zero(buf, sizeof(buf));
    zero(ctrl, sizeof(ctrl));
    zero(&rm, sizeof(rm));
    riov.iov_base = buf;
    riov.iov_len = sizeof(buf);
    rm.msg_iov = &riov;
    rm.msg_iovlen = 1;
    rm.msg_control = ctrl;
    rm.msg_controllen = sizeof(ctrl);
    rc = recvmsg(dg[1], &rm, 0);
    if (rc != 1 || buf[0] != 'x') exit(255);
    if (rm.msg_controllen != 20) exit(255);
    int g2 = fd_from_ctrl(ctrl);
    if (g2 < 0 || g2 == p[1]) exit(256);
    if (write(g2, "z", 1) != 1) exit(256);
    char zb = 0;
    if (read(p[0], &zb, 1) != 1 || zb != 'z') exit(256);
    close(g2);
    // Mensagem seguinte sem controle: nao herda cmsg.
    if (send_with_fds(dg[0], "plain", 5, 0, 0) != 5) exit(257);
    zero(buf, sizeof(buf));
    zero(ctrl, sizeof(ctrl));
    zero(&rm, sizeof(rm));
    riov.iov_base = buf;
    riov.iov_len = sizeof(buf);
    rm.msg_iov = &riov;
    rm.msg_iovlen = 1;
    rm.msg_control = ctrl;
    rm.msg_controllen = sizeof(ctrl);
    rc = recvmsg(dg[1], &rm, 0);
    if (rc != 5 || !mem_eq(buf, "plain", 5)) exit(257);
    if (rm.msg_controllen != 0) exit(257);

    // 4) scatter/gather: 2 iovecs no envio, 2 no recebimento.
    {
        char a1[2] = {'h', 'e'};
        char a2[3] = {'l', 'l', 'o'};
        struct iovec siov[2];
        siov[0].iov_base = a1;
        siov[0].iov_len = 2;
        siov[1].iov_base = a2;
        siov[1].iov_len = 3;
        struct msghdr sm;
        zero(&sm, sizeof(sm));
        sm.msg_iov = siov;
        sm.msg_iovlen = 2;
        if (sendmsg(dg[0], &sm, 0) != 5) exit(258);
        char r1[3] = {'A', 'A', 'A'};
        char r2[4] = {'B', 'B', 'B', 'B'};
        struct iovec riov2[2];
        riov2[0].iov_base = r1;
        riov2[0].iov_len = 3;
        riov2[1].iov_base = r2;
        riov2[1].iov_len = 4;
        struct msghdr rmm;
        zero(&rmm, sizeof(rmm));
        rmm.msg_iov = riov2;
        rmm.msg_iovlen = 2;
        rc = recvmsg(dg[1], &rmm, 0);
        if (rc != 5) exit(258);
        if (!mem_eq(r1, "hel", 3)) exit(258);
        if (!mem_eq(r2, "lo", 2) || r2[2] != 'B') exit(258);
    }

    // 5) dois fds num unico cmsg (stream).
    int sv2[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv2) != 0) exit(259);
    int p2[2] = {-1, -1};
    if (pipe2(p2, 0) != 0) exit(259);
    int two[2] = {f, p2[1]};
    if (send_with_fds(sv2[0], "2f", 2, two, 2) != 2) exit(259);
    zero(buf, sizeof(buf));
    zero(ctrl, sizeof(ctrl));
    zero(&rm, sizeof(rm));
    riov.iov_base = buf;
    riov.iov_len = sizeof(buf);
    rm.msg_iov = &riov;
    rm.msg_iovlen = 1;
    rm.msg_control = ctrl;
    rm.msg_controllen = sizeof(ctrl);
    rc = recvmsg(sv2[1], &rm, 0);
    if (rc != 2 || !mem_eq(buf, "2f", 2)) exit(259);
    if (rm.msg_controllen != 24) exit(259);
    h = (struct cmsghdr*)ctrl;
    if (h->cmsg_len != 24 || h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS) exit(259);
    int fa = fd_from_ctrl(ctrl);
    unsigned long off2 = 20;
    int fb = (int)((unsigned char)ctrl[off2] | ((unsigned char)ctrl[off2 + 1] << 8) |
                   ((unsigned char)ctrl[off2 + 2] << 16) | ((unsigned char)ctrl[off2 + 3] << 24));
    if (fa < 0 || fb < 0 || fa == f || fb == p2[1]) exit(259);
    if (write(fb, "q", 1) != 1) exit(259);
    if (read(p2[0], &zb, 1) != 1 || zb != 'q') exit(259);

    out("scm ok\n");
    exit(33);
}
