// Fixture G3 "vfs": VFS de escrita sobre /data/local/tmp do sysroot —
// mkdirat, openat(O_CREAT|O_TRUNC|O_APPEND|O_EXCL), write/read/lseek,
// ftruncate, fsync, fchmod/fchmodat, renameat, fstat (st_size), unlinkat
// (arquivo e AT_REMOVEDIR), caminhos relativos ao cwd (chdir/getcwd).
// Saida esperada: "vfs ok\n"; exit(49). Falhas: 501..520.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c vfs_probe_aarch64.c -o vfs_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc vfs_probe.o -o vfs_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern long syscall(long number, ...);
extern void exit(int code) __attribute__((noreturn));

#define SYS_getcwd 17
#define SYS_mkdirat 34
#define SYS_unlinkat 35
#define SYS_renameat 38
#define SYS_chdir 49
#define SYS_fchmodat 53
#define SYS_fchmod 52
#define SYS_openat 56
#define SYS_close 57
#define SYS_lseek 62
#define SYS_read 63
#define SYS_write 64
#define SYS_fstat 80
#define SYS_fsync 82
#define SYS_ftruncate 46

#define AT_FDCWD (-100L)
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0o100
#define O_EXCL 0o200
#define O_TRUNC 0o1000
#define O_APPEND 0o2000
#define AT_REMOVEDIR 0x200
#define SEEK_SET 0

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int eq(const char* a, const char* b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

// svc cru: devolve o valor/erro do kernel (negativo) sem a traducao do libc.
static long sc(long n, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ __volatile__("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    return x0;
}

void _start(void) {
    char buf[128];
    const char* dir = "/data/local/tmp/hb_vfs_dir";

    // mkdirat absoluto + EEXIST.
    if (sc(SYS_mkdirat, AT_FDCWD, (long)dir, 0755, 0) != 0) exit(501);
    if (sc(SYS_mkdirat, AT_FDCWD, (long)dir, 0755, 0) != -17) exit(502);
    // chdir + getcwd relativo.
    if (sc(SYS_chdir, (long)dir, 0, 0, 0) != 0) exit(503);
    if (sc(SYS_getcwd, (long)buf, sizeof(buf), 0, 0) <= 0) exit(504);
    if (!eq(buf, dir)) exit(505);

    // cria/trunca a.txt, escreve, le, trunca para 3.
    long fd = sc(SYS_openat, AT_FDCWD, (long)"a.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 3) exit(506);
    if (sc(SYS_write, fd, (long)"hello", 5, 0) != 5) exit(507);
    if (sc(SYS_lseek, fd, 0, SEEK_SET, 0) != 0) exit(508);
    if (sc(SYS_read, fd, (long)buf, 16, 0) != 5) exit(509);
    if (buf[0] != 'h' || buf[4] != 'o') exit(509);
    if (sc(SYS_ftruncate, fd, 3, 0, 0) != 0) exit(510);
    if (sc(SYS_lseek, fd, 0, SEEK_SET, 0) != 0) exit(511);
    if (sc(SYS_read, fd, (long)buf, 16, 0) != 3) exit(512);
    if (buf[0] != 'h' || buf[2] != 'l') exit(512);
    if (sc(SYS_fsync, fd, 0, 0, 0) != 0) exit(513);
    if (sc(SYS_fchmod, fd, 0600, 0, 0) != 0) exit(513);
    if (sc(SYS_close, fd, 0, 0, 0) != 0) exit(513);

    // O_APPEND adiciona no fim.
    fd = sc(SYS_openat, AT_FDCWD, (long)"a.txt", O_WRONLY | O_APPEND, 0);
    if (fd < 3) exit(514);
    if (sc(SYS_write, fd, (long)"!", 1, 0) != 1) exit(514);
    sc(SYS_close, fd, 0, 0, 0);
    fd = sc(SYS_openat, AT_FDCWD, (long)"a.txt", O_RDONLY, 0);
    if (fd < 3) exit(515);
    if (sc(SYS_read, fd, (long)buf, 16, 0) != 4) exit(515);
    if (buf[0] != 'h' || buf[3] != '!') exit(515);
    sc(SYS_close, fd, 0, 0, 0);

    // renameat + ENOENT no antigo + fstat do novo.
    if (sc(SYS_renameat, AT_FDCWD, (long)"a.txt", AT_FDCWD, (long)"b.txt") != 0) exit(516);
    if (sc(SYS_openat, AT_FDCWD, (long)"a.txt", O_RDONLY, 0) != -2) exit(516);
    fd = sc(SYS_openat, AT_FDCWD, (long)"b.txt", O_RDONLY, 0);
    if (fd < 3) exit(517);
    unsigned char st[128];
    for (int i = 0; i < 128; i++) st[i] = 0;
    if (sc(SYS_fstat, fd, (long)st, 0, 0) != 0) exit(517);
    long size = 0;
    for (int i = 0; i < 8; i++) size |= ((long)st[48 + i]) << (8 * i);
    if (size != 4) exit(517);
    sc(SYS_close, fd, 0, 0, 0);
    if (sc(SYS_fchmodat, AT_FDCWD, (long)"b.txt", 0640, 0) != 0) exit(518);
    if (sc(SYS_fchmodat, AT_FDCWD, (long)"nope.txt", 0640, 0) != -2) exit(518);
    // O_EXCL em arquivo existente -> EEXIST.
    if (sc(SYS_openat, AT_FDCWD, (long)"b.txt", O_WRONLY | O_CREAT | O_EXCL, 0644) != -17) exit(519);

    // unlinkat arquivo + ENOENT.
    if (sc(SYS_unlinkat, AT_FDCWD, (long)"b.txt", 0, 0) != 0) exit(520);
    if (sc(SYS_unlinkat, AT_FDCWD, (long)"b.txt", 0, 0) != -2) exit(520);

    // Subdiretorio relativo + arquivo dentro + AT_REMOVEDIR.
    if (sc(SYS_mkdirat, AT_FDCWD, (long)"sub", 0755, 0) != 0) exit(521);
    fd = sc(SYS_openat, AT_FDCWD, (long)"sub/c.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 3) exit(521);
    if (sc(SYS_write, fd, (long)"xyz", 3, 0) != 3) exit(522);
    sc(SYS_close, fd, 0, 0, 0);
    if (sc(SYS_unlinkat, AT_FDCWD, (long)"sub/c.txt", 0, 0) != 0) exit(523);
    if (sc(SYS_unlinkat, AT_FDCWD, (long)"sub", AT_REMOVEDIR, 0) != 0) exit(523);

    // Volta para / e remove o diretorio principal.
    if (sc(SYS_chdir, (long)"/", 0, 0, 0) != 0) exit(524);
    if (sc(SYS_getcwd, (long)buf, sizeof(buf), 0, 0) <= 0) exit(524);
    if (!eq(buf, "/")) exit(524);
    if (sc(SYS_unlinkat, AT_FDCWD, (long)dir, AT_REMOVEDIR, 0) != 0) exit(525);

    out("vfs ok\n");
    exit(49);
}
