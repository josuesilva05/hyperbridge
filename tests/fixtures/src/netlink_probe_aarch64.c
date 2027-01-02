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
    out("netlink ok\n");
    exit(61);
}
