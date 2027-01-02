// Fixture G3 "extras": memfd_create + F_ADD_SEALS/F_GET_SEALS, fallocate
// (mode 0/KEEP_SIZE/PUNCH_HOLE/ZERO_RANGE), sync_file_range, ioctl basico
// (TIOCGWINSZ/TIOCSWINSZ/TCGETS/FIONREAD/TIOCGPGRP), getcpu, rseq no-op e
// membarrier (QUERY/registro/barreiras privadas).
// Saida esperada: "extras ok\n"; exit(62). Falhas: 701..749.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c extras_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc p.o -o extras_probe_aarch64.elf

extern void exit(int code) __attribute__((noreturn));
extern long syscall(long number, ...);

#define SYS_mmap 222
#define SYS_munmap 215
#define SYS_memfd_create 279
#define SYS_fcntl 25
#define SYS_read 63
#define SYS_pread64 67
#define SYS_write 64
#define SYS_lseek 62
#define SYS_ftruncate 46
#define SYS_fallocate 47
#define SYS_sync_file_range 84
#define SYS_ioctl 29
#define SYS_getcpu 168
#define SYS_rseq 293
#define SYS_membarrier 283
#define SYS_pipe2 59
#define SYS_close 57
#define SYS_getpgid 155
#define SYS_dup 23

#define O_NONBLOCK 0x800
#define F_GETFD 1
#define F_ADD_SEALS 1033
#define F_GET_SEALS 1034
#define MFD_CLOEXEC 1
#define MFD_ALLOW_SEALING 2
#define F_SEAL_SEAL 0x1
#define F_SEAL_SHRINK 0x2
#define F_SEAL_GROW 0x4
#define F_SEAL_WRITE 0x8
#define F_SEAL_FUTURE_WRITE 0x10
#define MAP_PRIVATE 2
#define PROT_READ 1
#define PROT_WRITE 2
#define POLLIN 1
#define EINTR 4
#define EBADF 9
#define EFAULT 14
#define EINVAL 22
#define ENOTTY 25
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

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    sc5(SYS_write, 1, (long)s, n, 0, 0);
}

static long memfd(const char* name, long flags) {
    return sc5(SYS_memfd_create, (long)name, flags, 0, 0, 0);
}
static long fcntl_(long fd, long cmd, long arg) {
    return sc5(SYS_fcntl, fd, cmd, arg, 0, 0);
}
static long wr(long fd, const void* b, long n) {
    return sc5(SYS_write, fd, (long)b, n, 0, 0);
}
static long rd(long fd, void* b, long n) {
    return sc5(SYS_read, fd, (long)b, n, 0, 0);
}
static long lseek_(long fd, long off, long whence) {
    return sc5(SYS_lseek, fd, off, whence, 0, 0);
}
static long ftruncate_(long fd, long len) {
    return sc5(SYS_ftruncate, fd, len, 0, 0, 0);
}
static long fallocate_(long fd, long mode, long off, long len) {
    return sc5(SYS_fallocate, fd, mode, off, len, 0);
}
static long sync_file_range_(long fd, long off, long nbytes, long flags) {
    return sc5(SYS_sync_file_range, fd, off, nbytes, flags, 0);
}
static long ioctl_(long fd, long req, long arg) {
    return sc5(SYS_ioctl, fd, req, arg, 0, 0);
}

static int eq(const char* a, const char* b, int n) {
    for (int i = 0; i < n; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

static unsigned char g_buf[256];

void _start(void) {
    // 1) memfd_create + leitura/escrita/lseek/ftruncate/pread/dup.
    if (memfd("x", 4) != -EINVAL) exit(701); // HUGETLB nao suportado
    long fd = memfd("probe", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 3) exit(701);
    if (fcntl_(fd, F_GETFD, 0) != 1) exit(702);
    if (wr(fd, "hello", 5) != 5) exit(702);
    if (lseek_(fd, 0, 0) != 0) exit(703);
    for (int i = 0; i < 5; i++) g_buf[i] = 0;
    if (rd(fd, g_buf, 5) != 5 || !eq((char*)g_buf, "hello", 5)) exit(703);
    if (lseek_(fd, 0, 2) != 5) exit(704);
    if (ftruncate_(fd, 10) != 0) exit(704);
    if (lseek_(fd, 0, 2) != 10) exit(704);
    if (lseek_(fd, 5, 0) != 5) exit(705);
    if (wr(fd, "world", 5) != 5) exit(705);
    // pread nao mexe na posicao (10 apos a escrita).
    if (sc5(SYS_pread64, fd, (long)g_buf, 5, 0, 0) != 5) exit(706);
    if (!eq((char*)g_buf, "hello", 5)) exit(706);
    if (lseek_(fd, 0, 1) != 10) exit(706);
    // dup compartilha conteudo/posicao/selos.
    long fd2 = sc5(SYS_dup, fd, 0, 0, 0, 0);
    if (fd2 < 3) exit(707);
    if (lseek_(fd2, 0, 0) != 0) exit(707);
    if (rd(fd2, g_buf, 10) != 10 || !eq((char*)g_buf, "helloworld", 10))
        exit(707);
    if (lseek_(fd, 0, 1) != 10) exit(708);
    if (sc5(SYS_close, fd2, 0, 0, 0, 0) != 0) exit(708);

    // 2) fallocate: modo 0 estende, KEEP_SIZE nao muda tamanho, PUNCH e
    //    ZERO_RANGE zeram; modo invalido -> EINVAL; sync_file_range valida.
    long ff = memfd("falloc", 0);
    if (ff < 3) exit(709);
    if (fallocate_(ff, 0, 20, 10) != 0) exit(709);
    if (lseek_(ff, 0, 2) != 30) exit(710);
    if (fallocate_(ff, 1, 100, 10) != 0) exit(710);
    if (lseek_(ff, 0, 2) != 30) exit(711);
    if (fallocate_(ff, 2, 0, 5) != -EINVAL) exit(711); // PUNCH sem KEEP_SIZE
    if (lseek_(ff, 0, 0) != 0) exit(711);
    if (wr(ff, "abcdef", 6) != 6) exit(712);
    if (fallocate_(ff, 3, 1, 3) != 0) exit(712); // PUNCH_HOLE|KEEP_SIZE
    if (lseek_(ff, 0, 0) != 0) exit(712);
    for (int i = 0; i < 6; i++) g_buf[i] = 0xFF;
    if (rd(ff, g_buf, 6) != 6) exit(713);
    if (g_buf[0] != 'a' || g_buf[1] != 0 || g_buf[2] != 0 || g_buf[3] != 0 ||
        g_buf[4] != 'e' || g_buf[5] != 'f')
        exit(713);
    if (lseek_(ff, 0, 2) != 30) exit(713); // PUNCH|KEEP_SIZE preserva tamanho
    if (fallocate_(ff, 4, 10, 4) != 0) exit(714); // ZERO_RANGE
    if (fallocate_(ff, 8, 0, 1) != -EINVAL) exit(714);
    if (sync_file_range_(ff, 0, 0, 0) != 0) exit(715);
    if (sync_file_range_(ff, 0, 0, 8) != -EINVAL) exit(715);
    if (sync_file_range_(999, 0, 0, 0) != -EBADF) exit(715);

    // 3) Selos: sem MFD_ALLOW_SEALING -> EPERM; mascara invalida -> EINVAL;
    //    GROW impede estender; SHRINK impede encurtar; WRITE impede escrita
    //    e fallocate; SEAL trava novos selos.
    long ns = memfd("noseal", 0);
    if (ns < 3) exit(716);
    if (fcntl_(ns, F_ADD_SEALS, F_SEAL_GROW) != -EPERM) exit(716);
    if (fcntl_(ns, F_GET_SEALS, 0) != 0) exit(716);
    if (sc5(SYS_close, ns, 0, 0, 0, 0) != 0) exit(717);
    long sf = memfd("seal", MFD_ALLOW_SEALING);
    if (sf < 3) exit(717);
    if (wr(sf, "0123456789", 10) != 10) exit(717);
    if (fcntl_(sf, F_ADD_SEALS, 0x100) != -EINVAL) exit(718);
    if (fcntl_(sf, F_ADD_SEALS, F_SEAL_GROW) != 0) exit(718);
    if (fcntl_(sf, F_GET_SEALS, 0) != F_SEAL_GROW) exit(718);
    if (lseek_(sf, 10, 0) != 10) exit(719);
    if (wr(sf, "X", 1) != -EPERM) exit(719);
    if (ftruncate_(sf, 20) != -EPERM) exit(719);
    if (ftruncate_(sf, 5) != 0) exit(720);
    if (ftruncate_(sf, 10) != -EPERM) exit(720);
    if (fcntl_(sf, F_ADD_SEALS, F_SEAL_SHRINK) != 0) exit(721);
    if (fcntl_(sf, F_GET_SEALS, 0) != (F_SEAL_GROW | F_SEAL_SHRINK)) exit(721);
    if (ftruncate_(sf, 4) != -EPERM) exit(721);
    if (fcntl_(sf, F_ADD_SEALS, F_SEAL_WRITE) != 0) exit(722);
    if (fcntl_(sf, F_GET_SEALS, 0) != (F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_WRITE))
        exit(722);
    if (lseek_(sf, 0, 0) != 0) exit(722);
    if (wr(sf, "Z", 1) != -EPERM) exit(723);
    if (fallocate_(sf, 0, 0, 1) != -EPERM) exit(723);
    if (fcntl_(sf, F_ADD_SEALS, F_SEAL_SEAL) != 0) exit(724);
    if (fcntl_(sf, F_GET_SEALS, 0) !=
        (F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_WRITE | F_SEAL_SEAL))
        exit(724);
    if (fcntl_(sf, F_ADD_SEALS, F_SEAL_FUTURE_WRITE) != -EPERM) exit(724);
    // F_ADD_SEALS em fd que nao e memfd -> EINVAL.
    int pp[2];
    if (sc5(SYS_pipe2, (long)pp, 0, 0, 0, 0) != 0) exit(725);
    if (fcntl_(pp[0], F_ADD_SEALS, F_SEAL_GROW) != -EINVAL) exit(725);
    if (fcntl_(pp[0], F_GET_SEALS, 0) != -EINVAL) exit(725);

    // 4) ioctl: TIOCGWINSZ/TIOCSWINSZ no console, FIONREAD no pipe,
    //    TIOCGPGRP, TCGETS e request invalido.
    unsigned char win[8];
    for (int i = 0; i < 8; i++) win[i] = 0;
    if (ioctl_(1, 0x5413, (long)win) != 0) exit(726);
    int rows = win[0] | (win[1] << 8);
    int cols = win[2] | (win[3] << 8);
    if (rows <= 0 || cols <= 0) exit(726);
    unsigned char setwin[8];
    for (int i = 0; i < 8; i++) setwin[i] = 0;
    setwin[0] = 30;
    setwin[2] = 100;
    if (ioctl_(1, 0x5414, (long)setwin) != 0) exit(727);
    if (wr(pp[1], "abcd", 4) != 4) exit(727);
    unsigned int avail = 0;
    if (ioctl_(pp[0], 0x541B, (long)&avail) != 0 || avail != 4) exit(727);
    int pgrp = -1;
    if (ioctl_(1, 0x540F, (long)&pgrp) != 0) exit(728);
    if (pgrp != (int)sc5(SYS_getpgid, 0, 0, 0, 0, 0)) exit(728);
    if (ioctl_(1, 0x5401, (long)g_buf) != 0) exit(728);
    if (ioctl_(1, 0x1234, 0) != -ENOTTY) exit(729);
    if (ioctl_(999, 0x5413, 0) != -EBADF) exit(729);
    if (sc5(SYS_close, pp[0], 0, 0, 0, 0) != 0) exit(729);
    if (sc5(SYS_close, pp[1], 0, 0, 0, 0) != 0) exit(729);

    // 5) getcpu e rseq no-op.
    unsigned int cpu = 7, node = 7;
    if (sc5(SYS_getcpu, (long)&cpu, (long)&node, 0, 0, 0) != 0) exit(730);
    if (cpu != 0 || node != 0) exit(730);
    if (sc5(SYS_getcpu, 0, 0, 0, 0, 0) != 0) exit(730);
    if (sc5(SYS_getcpu, 0x1234, 0, 0, 0, 0) != -EFAULT) exit(731);
    unsigned char rseq[32];
    for (int i = 0; i < 32; i++) rseq[i] = 0;
    if (sc5(SYS_rseq, (long)rseq, 32, 0, 0, 0) != 0) exit(731);
    if (sc5(SYS_rseq, (long)rseq, 16, 0, 0, 0) != -EINVAL) exit(732);
    if (sc5(SYS_rseq, (long)rseq, 32, 1, 0, 0) != -EINVAL) exit(732);

    // 6) membarrier: QUERY anuncia barreiras privadas; registro/execucao ok.
    long mask = sc5(SYS_membarrier, 0, 0, 0, 0, 0);
    if ((mask & 8) == 0 || (mask & 16) == 0) exit(733);
    if (sc5(SYS_membarrier, 64, 0, 0, 0, 0) != 0) exit(733);
    if (sc5(SYS_membarrier, 8, 0, 0, 0, 0) != 0) exit(734);
    if (sc5(SYS_membarrier, 16, 0, 0, 0, 0) != 0) exit(734);
    if (sc5(SYS_membarrier, 0, 1, 0, 0, 0) != -EINVAL) exit(734);
    if (sc5(SYS_membarrier, 2, 0, 0, 0, 0) != -EINVAL) exit(735);

    // 7) mmap(MAP_PRIVATE) le o conteudo do memfd (escritas no mapping nao
    //    voltam para o memfd; limitacao documentada).
    long mf = memfd("map", MFD_ALLOW_SEALING);
    if (mf < 3) exit(735);
    if (wr(mf, "MAPOK", 5) != 5) exit(735);
    long p = sc6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, mf, 0);
    if (p < 0) exit(736);
    if (!eq((char*)p, "MAPOK", 5)) exit(736);
    if (sc5(SYS_munmap, p, 4096, 0, 0, 0) != 0) exit(737);

    if (sc5(SYS_close, fd, 0, 0, 0, 0) != 0) exit(737);
    if (sc5(SYS_close, ff, 0, 0, 0, 0) != 0) exit(738);
    if (sc5(SYS_close, sf, 0, 0, 0, 0) != 0) exit(738);
    if (sc5(SYS_close, mf, 0, 0, 0, 0) != 0) exit(738);

    out("extras ok\n");
    exit(62);
}
