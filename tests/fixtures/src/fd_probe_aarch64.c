// Fixture G3 "fd": tabela de fds por processo + FD_CLOEXEC.
//   1) open/pipe/dup3/fcntl flags: F_GETFD/F_SETFD, F_DUPFD_CLOEXEC,
//      dup3 sem/com CLOEXEC;
//   2) pipe compartilhado no fork: filho fecha a leitura e escreve; pai
//      fecha a escrita, le "C" e recebe EOF quando o filho sai (close de
//      saida libera a ponta escritora);
//   3) fechar fd no filho nao fecha o fd no pai; offset de arquivo host
//      compartilhado pelo fork (filho le 4 bytes, pai le os 4 seguintes);
//   4) execve de um helper estatico: fecha fd21 (dup3 O_CLOEXEC) e fd22
//      (F_SETFD), mantem fd20 (sem CLOEXEC); pai continua com seus fds.
// Saida esperada: "fd ok\n"; exit(50). Falhas: 551..583.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c fd_probe_aarch64.c -o fd_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc fd_probe.o -o fd_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern int fork(void);
extern void exit(int code) __attribute__((noreturn));

#define SYS_openat 56
#define SYS_close 57
#define SYS_read 63
#define SYS_write 64
#define SYS_lseek 62
#define SYS_fcntl 25
#define SYS_dup3 24
#define SYS_pipe2 59
#define SYS_unlinkat 35
#define SYS_wait4 260
#define SYS_execve 221
#define SYS_mkdirat 34
#define SYS_exit_group 94

#define AT_FDCWD (-100L)
#define O_RDONLY 0
#define O_RDWR 2
#define O_CREAT 0o100
#define O_TRUNC 0o1000
#define O_CLOEXEC 0o2000000
#define SEEK_SET 0
#define F_DUPFD 0
#define F_GETFD 1
#define F_SETFD 2
#define F_DUPFD_CLOEXEC 1030
#define FD_CLOEXEC 1

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static long sc(long n, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ __volatile__("svc #0"
                         : "+r"(x0)
                         : "r"(x1), "r"(x2), "r"(x3), "r"(x8)
                         : "memory");
    return x0;
}

static int wait_code(long pid) {
    int st = 0;
    long w = sc(SYS_wait4, pid, (long)&st, 0, 0);
    if (w != pid) return -1000;
    if ((st & 0x7f) != 0) return -(st & 0x7f);
    return (st >> 8) & 0xff;
}

void _start(void) {
    char buf[32];
    const char* dir = "/data/local/tmp";
    (void)sc(SYS_mkdirat, AT_FDCWD, (long)dir, 0755, 0);
    const char* path = "/data/local/tmp/hb_fd_test";

    // 1) Flags de fd: O_CLOEXEC, F_GETFD/F_SETFD, F_DUPFD(_CLOEXEC), dup3.
    long f = sc(SYS_openat, AT_FDCWD, (long)path,
                O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (f < 3) exit(551);
    if (sc(SYS_fcntl, f, F_GETFD, 0, 0) != FD_CLOEXEC) exit(552);
    if (sc(SYS_fcntl, f, F_SETFD, 0, 0) != 0) exit(552);
    if (sc(SYS_fcntl, f, F_GETFD, 0, 0) != 0) exit(553);
    long d1 = sc(SYS_fcntl, f, F_DUPFD, 50, 0);
    if (d1 < 50) exit(554);
    if (sc(SYS_fcntl, d1, F_GETFD, 0, 0) != 0) exit(554);
    long d2 = sc(SYS_fcntl, f, F_DUPFD_CLOEXEC, 60, 0);
    if (d2 < 60) exit(555);
    if (sc(SYS_fcntl, d2, F_GETFD, 0, 0) != FD_CLOEXEC) exit(555);
    if (sc(SYS_dup3, d1, 20, 0, 0) != 20) exit(556);
    if (sc(SYS_dup3, d1, 21, O_CLOEXEC, 0) != 21) exit(557);
    if (sc(SYS_dup3, d1, 22, 0, 0) != 22) exit(557);
    if (sc(SYS_fcntl, 20, F_GETFD, 0, 0) != 0) exit(558);
    if (sc(SYS_fcntl, 21, F_GETFD, 0, 0) != FD_CLOEXEC) exit(558);
    if (sc(SYS_fcntl, 22, F_SETFD, FD_CLOEXEC, 0) != 0) exit(559);
    if (sc(SYS_fcntl, 22, F_GETFD, 0, 0) != FD_CLOEXEC) exit(559);
    sc(SYS_close, f, 0, 0, 0);
    sc(SYS_close, d1, 0, 0, 0);
    sc(SYS_close, d2, 0, 0, 0);

    // 2) Offset compartilhado no fork + pipe com EOF ao filho sair.
    long af = sc(SYS_openat, AT_FDCWD, (long)path, O_RDWR | O_TRUNC, 0);
    if (af < 3) exit(560);
    if (sc(SYS_write, af, (long)"0123456789AB", 12, 0) != 12) exit(561);
    if (sc(SYS_lseek, af, 0, SEEK_SET, 0) != 0) exit(561);
    if (sc(SYS_read, af, (long)buf, 4, 0) != 4) exit(561);
    if (buf[0] != '0' || buf[3] != '3') exit(561);
    long pid = fork();
    if (pid == 0) {
        if (sc(SYS_read, af, (long)buf, 4, 0) != 4) sc(SYS_exit_group, 562, 0, 0, 0);
        if (buf[0] != '4' || buf[3] != '7') sc(SYS_exit_group, 563, 0, 0, 0);
        sc(SYS_close, af, 0, 0, 0);
        sc(SYS_exit_group, 21, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(562);
    int wc = wait_code(pid);
    if (wc != 21) exit(564 + ((wc < 0) ? 1 : 0));
    if (sc(SYS_read, af, (long)buf, 4, 0) != 4) exit(565);
    if (buf[0] != '8' || buf[3] != 'B') exit(565); // offset compartilhado

    // Pipe: filho fecha a leitura e escreve; pai fecha escrita e le EOF depois.
    int pf[2];
    if (sc(SYS_pipe2, (long)pf, 0, 0, 0) != 0) exit(566);
    pid = fork();
    if (pid == 0) {
        sc(SYS_close, (long)pf[0], 0, 0, 0);
        if (sc(SYS_write, (long)pf[1], (long)"C", 1, 0) != 1) sc(SYS_exit_group, 566, 0, 0, 0);
        sc(SYS_close, (long)pf[1], 0, 0, 0);
        sc(SYS_close, af, 0, 0, 0); // fechar no filho nao afeta o pai
        sc(SYS_exit_group, 22, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(566);
    sc(SYS_close, (long)pf[1], 0, 0, 0);
    if (sc(SYS_read, (long)pf[0], (long)buf, 8, 0) != 1 || buf[0] != 'C') exit(567);
    if (sc(SYS_read, (long)pf[0], (long)buf, 8, 0) != 0) exit(567); // EOF após filho sair
    sc(SYS_close, (long)pf[0], 0, 0, 0);
    wc = wait_code(pid);
    if (wc != 22) exit(568);
    // fd af do pai continua valido depois do close do filho.
    if (sc(SYS_lseek, af, 0, SEEK_SET, 0) != 0) exit(568);
    sc(SYS_close, af, 0, 0, 0);
    sc(SYS_unlinkat, AT_FDCWD, (long)path, 0, 0);

    // 3) execve fecha 21/22 e mantem 20; fds do pai (20..22) intactos.
    pid = fork();
    if (pid == 0) {
        char* argv[2];
        argv[0] = (char*)"/system/bin/hb_fd_exec_test.elf";
        argv[1] = 0;
        char* envp[1];
        envp[0] = 0;
        sc(SYS_execve, (long)argv[0], (long)argv, (long)envp, 0);
        sc(SYS_exit_group, 99, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(568);
    wc = wait_code(pid);
    if (wc != 77) exit(570 + ((wc < 0) ? 1 : (wc & 0x0f)));
    if (sc(SYS_fcntl, 20, F_GETFD, 0, 0) != 0) exit(572);
    if (sc(SYS_fcntl, 21, F_GETFD, 0, 0) != FD_CLOEXEC) exit(572);
    if (sc(SYS_fcntl, 22, F_GETFD, 0, 0) != FD_CLOEXEC) exit(573);
    sc(SYS_close, 20, 0, 0, 0);
    sc(SYS_close, 21, 0, 0, 0);
    sc(SYS_close, 22, 0, 0, 0);

    out("fd ok\n");
    exit(50);
}
