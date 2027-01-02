// Fixture G3 "netlink": getifaddrs() real da libc sobre AF_NETLINK virtual
// (NETLINK_ROUTE): conversa RTM_GETLINK/RTM_GETADDR e recebe lo + 127.0.0.1/8
// + ::1/128; confere nomes, flags, endereço e netmask.
// Saida esperada: "netlink ok\n"; exit(61). Falhas: 611..616.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c netlink_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc p.o -o netlink_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern void exit(int code) __attribute__((noreturn));
extern int getifaddrs(void* ifap);
extern void freeifaddrs(void* ifa);

#define SYS_socket 198
#define SYS_bind 200
#define SYS_sendto 206
#define SYS_recvfrom 207
#define SYS_close 57

static long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ __volatile__("svc #0"
                         : "+r"(x0)
                         : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                         : "memory");
    return x0;
}

static unsigned int rd32(const unsigned char* p) {
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8) | ((unsigned int)p[2] << 16) |
           ((unsigned int)p[3] << 24);
}
static unsigned short rd16(const unsigned char* p) {
    return (unsigned short)(p[0] | (p[1] << 8));
}
static void wr32(unsigned char* p, unsigned int v) {
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}
static void wr16(unsigned char* p, unsigned short v) {
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
}
static void zero(unsigned char* p, int n) {
    for (int i = 0; i < n; i++) p[i] = 0;
}

struct sockaddr {
    unsigned short sa_family;
    char sa_data[14];
};

struct ifaddrs {
    struct ifaddrs* ifa_next;
    char* ifa_name;
    unsigned int ifa_flags;
    struct sockaddr* ifa_addr;
    struct sockaddr* ifa_netmask;
    struct sockaddr* ifa_broadaddr;
    void* ifa_data;
};

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int str_eq(const char* a, const char* b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static unsigned short fam(const struct sockaddr* sa) {
    const unsigned char* p = (const unsigned char*)sa;
    return (unsigned short)(p[0] | (p[1] << 8));
}

void _start(void) {
    struct ifaddrs* list = 0;
    if (getifaddrs(&list) != 0) exit(611);
    int got_lo = 0, got_v4 = 0, got_v6 = 0, count = 0;
    for (struct ifaddrs* p = list; p; p = p->ifa_next) {
        count++;
        if (p->ifa_name && str_eq(p->ifa_name, "lo") && (p->ifa_flags & 0x9) == 0x9)
            got_lo = 1;
        if (!p->ifa_addr) continue;
        unsigned short f = fam(p->ifa_addr);
        const unsigned char* a = (const unsigned char*)p->ifa_addr;
        const unsigned char* m = (const unsigned char*)p->ifa_netmask;
        if (f == 2 && a[4] == 127 && a[5] == 0 && a[6] == 0 && a[7] == 1 && m &&
            m[4] == 255 && m[5] == 0 && m[6] == 0 && m[7] == 0)
            got_v4 = 1;
        if (f == 10 && a[8] == 0 && a[23] == 1 && m && m[8] == 0xff && m[9] == 0xff)
            got_v6 = 1;
    }
    freeifaddrs(list);
    if (count == 0) exit(612);
    if (!got_lo) exit(613);
    if (!got_v4) exit(614);
    if (!got_v6) exit(615);

    // Netlink cru: socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE), bind e dumps
    // RTM_GETROUTE (rotas lo IPv4/IPv6) e RTM_GETNEIGH (vizinhos lo).
    long fd = sc6(SYS_socket, 16, 3, 0, 0, 0, 0);
    if (fd < 3) exit(616);
    unsigned char snl[12];
    zero(snl, 12);
    wr16(snl, 16);
    if (sc6(SYS_bind, fd, (long)snl, 12, 0, 0, 0) != 0) exit(616);

    unsigned char req[32];
    unsigned char rbuf[4096];
    // RTM_GETROUTE dump AF_INET.
    zero(req, sizeof(req));
    wr32(req, 28);
    wr16(req + 4, 26);
    wr16(req + 6, 0x301);
    wr32(req + 8, 0x11111111);
    req[16] = 2;
    if (sc6(SYS_sendto, fd, (long)req, 28, 0, 0, 0) != 28) exit(616);
    long n = sc6(SYS_recvfrom, fd, (long)rbuf, sizeof(rbuf), 0, 0, 0);
    if (n <= 0) exit(616);
    int r8 = 0, r32 = 0, done = 0;
    int off = 0;
    while (off + 16 <= (int)n) {
        unsigned int mlen = rd32(rbuf + off);
        if (mlen < 16 || off + (int)mlen > (int)n) exit(616);
        unsigned short mtype = rd16(rbuf + off + 4);
        if (mtype == 24) {
            const unsigned char* msg = rbuf + off + 16;
            int body = (int)mlen - 16;
            if (body < 12) exit(616);
            if (msg[0] != 2 || msg[5] != 2 || (msg[4] != 254 && msg[4] != 255))
                exit(616);
            int dst_len = msg[1];
            const unsigned char* dst = 0;
            int oif = -1;
            int a = 12;
            while (a + 4 <= body) {
                unsigned short alen = rd16(msg + a);
                unsigned short atype = rd16(msg + a + 2);
                if (alen < 4 || a + alen > body) break;
                if (atype == 1) dst = msg + a + 4;
                if (atype == 4 && alen >= 8) oif = (int)rd32(msg + a + 4);
                a += (alen + 3) & ~3;
            }
            if (!dst || oif != 1) exit(617);
            if (dst_len == 8 && dst[0] == 127 && dst[1] == 0 && dst[2] == 0 &&
                dst[3] == 0)
                r8++;
            if (dst_len == 32 && dst[0] == 127 && dst[3] == 1) r32++;
        }
        if (mtype == 3) done = 1;
        off += (int)((mlen + 3) & ~3);
    }
    if (!done || r8 < 1 || r32 < 1) exit(617);

    // RTM_GETROUTE dump AF_INET6 -> ::1/128 local.
    zero(req, sizeof(req));
    wr32(req, 28);
    wr16(req + 4, 26);
    wr16(req + 6, 0x301);
    wr32(req + 8, 0x12121212);
    req[16] = 10;
    if (sc6(SYS_sendto, fd, (long)req, 28, 0, 0, 0) != 28) exit(618);
    n = sc6(SYS_recvfrom, fd, (long)rbuf, sizeof(rbuf), 0, 0, 0);
    if (n <= 0) exit(618);
    int v6_route = 0;
    done = 0;
    off = 0;
    while (off + 16 <= (int)n) {
        unsigned int mlen = rd32(rbuf + off);
        if (mlen < 16 || off + (int)mlen > (int)n) exit(618);
        unsigned short mtype = rd16(rbuf + off + 4);
        if (mtype == 24) {
            const unsigned char* msg = rbuf + off + 16;
            int body = (int)mlen - 16;
            if (body < 12 || msg[0] != 10 || msg[1] != 128) exit(618);
            int a = 12;
            while (a + 4 <= body) {
                unsigned short alen = rd16(msg + a);
                unsigned short atype = rd16(msg + a + 2);
                if (alen < 4 || a + alen > body) break;
                if (atype == 1 && alen >= 20 && msg[a + 4 + 15] == 1) v6_route = 1;
                a += (alen + 3) & ~3;
            }
        }
        if (mtype == 3) done = 1;
        off += (int)((mlen + 3) & ~3);
    }
    if (!done || !v6_route) exit(618);

    // RTM_GETNEIGH dump -> neigh permanente 127.0.0.1 em lo.
    zero(req, sizeof(req));
    wr32(req, 28);
    wr16(req + 4, 30);
    wr16(req + 6, 0x301);
    wr32(req + 8, 0x21212121);
    req[16] = 2;
    if (sc6(SYS_sendto, fd, (long)req, 28, 0, 0, 0) != 28) exit(619);
    n = sc6(SYS_recvfrom, fd, (long)rbuf, sizeof(rbuf), 0, 0, 0);
    if (n <= 0) exit(619);
    int neigh = 0;
    done = 0;
    off = 0;
    while (off + 16 <= (int)n) {
        unsigned int mlen = rd32(rbuf + off);
        if (mlen < 16 || off + (int)mlen > (int)n) exit(619);
        unsigned short mtype = rd16(rbuf + off + 4);
        if (mtype == 28) {
            const unsigned char* msg = rbuf + off + 16;
            int body = (int)mlen - 16;
            if (body < 12) exit(619);
            if (msg[0] != 2 || msg[4] != 1 || rd16(msg + 8) != 0x80 || msg[11] != 1)
                exit(619);
            int got_dst = 0, got_ll = 0;
            int a = 12;
            while (a + 4 <= body) {
                unsigned short alen = rd16(msg + a);
                unsigned short atype = rd16(msg + a + 2);
                if (alen < 4 || a + alen > body) break;
                if (atype == 1 && alen >= 8 && msg[a + 4] == 127 &&
                    msg[a + 7] == 1)
                    got_dst = 1;
                if (atype == 2 && alen >= 10) got_ll = 1;
                a += (alen + 3) & ~3;
            }
            if (got_dst && got_ll) neigh++;
        }
        if (mtype == 3) done = 1;
        off += (int)((mlen + 3) & ~3);
    }
    if (!done || neigh < 1) exit(619);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);

    out("netlink ok\n");
    exit(61);
}
