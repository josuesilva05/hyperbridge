// Fixture G3 "fileops": pwrite64 (posicao preservada, Extensao com zeros,
// ESPIPE em pipe, selo EPERM) e sendfile (memfd->memfd com offset explicito,
// posicao corrente, memfd->pipe, memfd->socketpair, erros).
// Saida esperada: "fileops ok\n"; exit(64). Falhas: 781..799.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c fileops_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc p.o -o fileops_probe_aarch64.elf

extern void exit(int code) __attribute__((noreturn));

#define SYS_pwrite64 68
#define SYS_sendfile 71
#define SYS_pread64 67
#define SYS_memfd_create 279
#define SYS_fcntl 25
#define SYS_read 63
#define SYS_write 64
#define SYS_lseek 62
#define SYS_close 57
#define SYS_pipe2 59
#define SYS_socketpair 199
#define F_ADD_SEALS 1033
#define F_SEAL_WRITE 8
#define ESPIPE 29
#define EBADF 9
#define EFAULT 14
#define EINVAL 22
#define EPERM 1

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
    sc5(SYS_write, 1, (long)s, n, 0, 0);
}

static int eq(const char* a, const char* b, int n) {
    for (int i = 0; i < n; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

static long memfd(const char* name, long flags) {
    return sc5(SYS_memfd_create, (long)name, flags, 0, 0, 0);
}
static long lseek_(long fd, long off, long whence) {
    return sc5(SYS_lseek, fd, off, whence, 0, 0);
}
static long wr(long fd, const void* b, long n) {
    return sc5(SYS_write, fd, (long)b, n, 0, 0);
}
static long rd(long fd, void* b, long n) {
    return sc5(SYS_read, fd, (long)b, n, 0, 0);
}

void _start(void) {
    unsigned char buf[64];

    // 1) pwrite64 em memfd.
    long mf = memfd("rw", 0);
    if (mf < 3) exit(781);
    if (wr(mf, "abcdef", 6) != 6) exit(781);
    if (sc5(SYS_pwrite64, mf, (long)"XY", 2, 2, 0) != 2) exit(782);
    if (lseek_(mf, 0, 1) != 6) exit(782); // posicao preservada
    if (sc5(SYS_pread64, mf, (long)buf, 6, 0, 0) != 6) exit(783);
    if (!eq((char*)buf, "abXYef", 6)) exit(783);
    if (lseek_(mf, 0, 2) != 6) exit(783);
    if (sc5(SYS_pwrite64, mf, (long)"Z", 1, 10, 0) != 1) exit(784);
    if (lseek_(mf, 0, 2) != 11) exit(784);
    if (sc5(SYS_pread64, mf, (long)buf, 11, 0, 0) != 11) exit(785);
    if (buf[6] != 0 || buf[7] != 0 || buf[8] != 0 || buf[9] != 0 ||
        buf[10] != 'Z')
        exit(785);
    if (lseek_(mf, 0, 1) != 11) exit(785); // ultimo SEEK_END deixou pos=11

    // pwrite64 em pipe -> ESPIPE.
    int pp[2];
    if (sc5(SYS_pipe2, (long)pp, 0, 0, 0, 0) != 0) exit(786);
    if (sc5(SYS_pwrite64, pp[1], (long)"x", 1, 0, 0) != -ESPIPE) exit(786);

    // pwrite64 em memfd selado para escrita -> EPERM.
    long sf = memfd("seal", 2);
    if (sf < 3) exit(787);
    if (wr(sf, "abc", 3) != 3) exit(787);
    if (sc5(SYS_fcntl, sf, F_ADD_SEALS, F_SEAL_WRITE, 0, 0) != 0) exit(787);
    if (sc5(SYS_pwrite64, sf, (long)"Q", 1, 0, 0) != -EPERM) exit(788);

    // 2) sendfile memfd -> memfd com offset explicito (posicao da fonte e do
    //    destino nao mudam pelo offset_ptr).
    long src = memfd("src", 0);
    long dst = memfd("dst", 0);
    if (src < 3 || dst < 3) exit(789);
    if (wr(src, "HELLO WORLD", 11) != 11) exit(789);
    unsigned long off = 0;
    if (sc5(SYS_sendfile, dst, src, (long)&off, 5, 0) != 5) exit(790);
    if (off != 5) exit(790);
    if (lseek_(src, 0, 1) != 11) exit(791); // fonte nao mudou
    if (lseek_(dst, 0, 1) != 5) exit(791);  // destino avancou 5
    if (lseek_(dst, 0, 0) != 0) exit(791);
    if (rd(dst, buf, 5) != 5 || !eq((char*)buf, "HELLO", 5)) exit(792);

    // sendfile sem offset_ptr usa a posicao corrente da fonte.
    if (lseek_(src, 0, 0) != 0) exit(792);
    if (lseek_(dst, 5, 0) != 5) exit(793);
    if (sc5(SYS_sendfile, dst, src, 0, 6, 0) != 6) exit(793);
    if (lseek_(src, 0, 1) != 6) exit(793);
    if (lseek_(dst, 0, 0) != 0) exit(794);
    if (rd(dst, buf, 11) != 11 || !eq((char*)buf, "HELLOHELLO ", 11))
        exit(794);

    // 3) sendfile memfd -> pipe.
    long s2 = memfd("p", 0);
    if (s2 < 3) exit(795);
    if (wr(s2, "PIPE!", 5) != 5) exit(795);
    unsigned long off2 = 0;
    if (sc5(SYS_sendfile, pp[1], s2, (long)&off2, 5, 0) != 5) exit(796);
    if (off2 != 5) exit(796);
    if (rd(pp[0], buf, 5) != 5 || !eq((char*)buf, "PIPE!", 5)) exit(796);

    // 4) sendfile memfd -> socketpair AF_UNIX stream.
    long s3 = memfd("s", 0);
    if (s3 < 3) exit(797);
    if (wr(s3, "SOCK!", 5) != 5) exit(797);
    int sv[2];
    if (sc5(SYS_socketpair, 1, 1, 0, (long)sv, 0) != 0) exit(797);
    unsigned long off3 = 0;
    if (sc5(SYS_sendfile, sv[0], s3, (long)&off3, 5, 0) != 5) exit(798);
    if (off3 != 5) exit(798);
    if (rd(sv[1], buf, 5) != 5 || !eq((char*)buf, "SOCK!", 5)) exit(798);

    // 5) Erros: fd invalido, fonte pipe, offset_ptr invalido, count 0, EOF.
    if (sc5(SYS_sendfile, 999, src, 0, 1, 0) != -EBADF) exit(799);
    if (sc5(SYS_sendfile, dst, pp[0], 0, 1, 0) != -EINVAL) exit(799);
    if (sc5(SYS_sendfile, dst, src, 0x1234, 1, 0) != -EFAULT) exit(799);
    if (sc5(SYS_sendfile, dst, src, 0, 0, 0) != 0) exit(799);
    unsigned long eof = 11;
    if (sc5(SYS_sendfile, dst, src, (long)&eof, 5, 0) != 0) exit(799);
    if (eof != 11) exit(799);

    out("fileops ok\n");
    exit(64);
}
