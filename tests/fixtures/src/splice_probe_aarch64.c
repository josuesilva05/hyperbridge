// Fixture G3 "splice": splice/tee/vmsplice entre memfd, iovecs e pipes,
// offsets explícitos, capacidade de pipe, EAGAIN e SPLICE_F_NONBLOCK.
// Saida esperada: "splice ok\n"; exit(60). Falhas: 601..608.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c splice_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc p.o -o splice_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern void exit(int code) __attribute__((noreturn));

#define SYS_memfd_create 279
#define SYS_pwrite64 68
#define SYS_pread64 67
#define SYS_lseek 62
#define SYS_pipe2 59
#define SYS_vmsplice 75
#define SYS_splice 76
#define SYS_tee 77
#define SYS_read 63
#define SYS_close 57

#define SEEK_SET 0
#define O_NONBLOCK 0o4000
#define SPLICE_F_NONBLOCK 2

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

static long sc(long n, long a0, long a1, long a2, long a3) {
    return sc6(n, a0, a1, a2, a3, 0, 0);
}

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int eq(const char* a, const char* b, int n) {
    for (int i = 0; i < n; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}

void _start(void) {
    char buf[32];
    long src = sc(SYS_memfd_create, (long)"hbsplice", 0, 0, 0);
    long dst = sc(SYS_memfd_create, (long)"hbdst", 0, 0, 0);
    if (src < 3 || dst < 3) exit(601);
    if (sc(SYS_pwrite64, src, (long)"abcdefghij", 10, 0) != 10) exit(601);
    if (sc(SYS_lseek, src, 0, SEEK_SET, 0) != 0) exit(601);

    int p1[2];
    if (sc(SYS_pipe2, (long)p1, 0, 0, 0) != 0) exit(602);
    // memfd -> pipe (4 bytes; posicao da fonte avanca).
    if (sc6(SYS_splice, src, 0, p1[1], 0, 4, 0) != 4) exit(602);
    if (sc(SYS_lseek, src, 0, 1, 0) != 4) exit(602);
    if (sc(SYS_read, p1[0], (long)buf, 4, 0) != 4 || !eq(buf, "abcd", 4)) exit(602);
    // memfd -> pipe -> memfd (3 bytes; pipe origin consome).
    if (sc6(SYS_splice, src, 0, p1[1], 0, 3, 0) != 3) exit(603);
    if (sc(SYS_lseek, src, 0, 1, 0) != 7) exit(603);
    if (sc6(SYS_splice, p1[0], 0, dst, 0, 3, 0) != 3) exit(603);
    if (sc(SYS_pread64, dst, (long)buf, 3, 0) != 3 || !eq(buf, "efg", 3)) exit(603);

    // tee duplica sem consumir.
    int p2[2], p3[2];
    if (sc(SYS_pipe2, (long)p2, 0, 0, 0) != 0 || sc(SYS_pipe2, (long)p3, 0, 0, 0) != 0)
        exit(604);
    if (sc6(SYS_splice, src, 0, p2[1], 0, 3, 0) != 3) exit(604); // "hij"
    if (sc(SYS_tee, p2[0], p3[1], 2, SPLICE_F_NONBLOCK) != 2) exit(604);
    if (sc(SYS_tee, p2[0], p3[1], 2, SPLICE_F_NONBLOCK) != 2) exit(604);
    if (sc(SYS_read, p2[0], (long)buf, 3, 0) != 3 || !eq(buf, "hij", 3)) exit(605);
    if (sc(SYS_read, p3[0], (long)buf, 4, 0) != 4 || !eq(buf, "hihi", 4)) exit(605);

    // offset explícito na fonte (1) e destino (3): copia "bc" para dst+3.
    unsigned long off_in = 1, off_out = 3;
    if (sc6(SYS_splice, src, (long)&off_in, dst, (long)&off_out, 2, 0) != 2) exit(606);
    if (off_in != 3 || off_out != 5) exit(606);
    if (sc(SYS_pread64, dst, (long)buf, 5, 0) != 5) exit(606);
    if (!eq(buf, "efg", 3) || !eq(buf + 3, "bc", 2)) exit(606);

    // pipe vazio com escritor aberto e NONBLOCK -> EAGAIN.
    int p4[2];
    if (sc(SYS_pipe2, (long)p4, O_NONBLOCK, 0, 0) != 0) exit(607);
    if (sc6(SYS_splice, p4[0], 0, dst, 0, 4, SPLICE_F_NONBLOCK) != -11) exit(607);
    // vmsplice: iovec -> pipe e pipe -> iovec; vazio -> EAGAIN.
    struct iovec {
        void* base;
        unsigned long len;
    } iov;
    char vbuf[8];
    vbuf[0] = 'V'; vbuf[1] = 'M'; vbuf[2] = '!';
    iov.base = vbuf;
    iov.len = 3;
    if (sc(SYS_vmsplice, p4[1], (long)&iov, 1, 0) != 3) exit(607);
    char rbuf[8];
    iov.base = rbuf;
    iov.len = 8;
    if (sc(SYS_vmsplice, p4[0], (long)&iov, 1, 0) != 3) exit(607);
    if (!eq(rbuf, "VM!", 3)) exit(607);
    if (sc(SYS_vmsplice, p4[0], (long)&iov, 1, SPLICE_F_NONBLOCK) != -11) exit(607);
    if (sc(SYS_vmsplice, src, (long)&iov, 1, 0) != -9) exit(607);
    // destino pipe cheio? pipe de leitura como origem invalida em tee -> EINVAL.
    if (sc(SYS_tee, p4[0], p4[0], 1, 0) != -22) exit(608);
    // fd invalido -> EBADF.
    if (sc6(SYS_splice, 999, 0, dst, 0, 1, 0) != -9) exit(608);

    out("splice ok\n");
    exit(60);
}
