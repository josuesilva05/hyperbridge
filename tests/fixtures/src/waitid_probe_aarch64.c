// Fixture G3 "waitid": coleta de filhos via waitid (syscall 95) com
// siginfo_t (SIGCHLD + si_code CLD_EXITED/KILLED/STOPPED + si_pid/si_status),
// WNOWAIT, WNOHANG, WNOHANG sem filhos (ECHILD), WSTOPPED bloqueante e
// WEXITED apos SIGKILL de filho parado.
// Saida esperada: "waitid ok\n"; exit(58). Falhas: 581..589.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c waitid_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc p.o -o waitid_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern int fork(void);
extern void exit(int code) __attribute__((noreturn));

#define SYS_wait4 260
#define SYS_waitid 95
#define SYS_kill 129
#define SYS_getpid 172
#define SYS_exit_group 94

#define P_ALL 0
#define P_PID 1
#define WNOHANG 1
#define WSTOPPED 2
#define WEXITED 4
#define WNOWAIT 0x01000000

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

static long sc4(long n, long a0, long a1, long a2, long a3) {
    return sc5(n, a0, a1, a2, a3, 0);
}

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int ld32(const unsigned char* p) {
    return (int)(p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24));
}

static void check_info(const unsigned char* si, int code, long pid, int status) {
    if (ld32(si + 0) != 17) exit(581);
    if (ld32(si + 8) != code) exit(582);
    if (ld32(si + 16) != pid) exit(583);
    if (ld32(si + 24) != status) exit(584);
}

void _start(void) {
    unsigned char si[128];
    for (int i = 0; i < 128; i++) si[i] = 0;

    // 1) filho sai 7; waitid com WNOWAIT devolve siginfo mas criança segue
    //    coletável por wait4.
    long pid = fork();
    if (pid == 0) {
        sc4(SYS_exit_group, 7, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(581);
    if (sc5(SYS_waitid, P_PID, pid, (long)si, WEXITED | WNOWAIT, 0) != 0)
        exit(581);
    check_info(si, 1, pid, 7);
    int st = 0;
    long w = sc4(SYS_wait4, pid, (long)&st, WNOHANG, 0);
    if (w != pid || (st & 0x7f) != 0 || ((st >> 8) & 0xff) != 7) exit(585);

    // 2) filho morto por SIGTERM -> CLD_KILLED (2), status 15.
    pid = fork();
    if (pid == 0) {
        long me = sc4(SYS_getpid, 0, 0, 0, 0);
        sc4(SYS_kill, me, 15, 0, 0);
        sc4(SYS_exit_group, 90, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(586);
    if (sc5(SYS_waitid, P_PID, pid, (long)si, WEXITED, 0) != 0) exit(586);
    check_info(si, 2, pid, 15);

    // 3) filho para (SIGSTOP): waitid WSTOPPED bloqueia e recebe CLD_STOPPED
    //    (5) status 19; depois SIGKILL e waitid WEXITED -> CLD_KILLED 9.
    pid = fork();
    if (pid == 0) {
        long me = sc4(SYS_getpid, 0, 0, 0, 0);
        sc4(SYS_kill, me, 19, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(587);
    if (sc5(SYS_waitid, P_PID, pid, (long)si, WSTOPPED, 0) != 0) exit(587);
    check_info(si, 5, pid, 19);
    if (sc4(SYS_kill, pid, 9, 0, 0) != 0) exit(588);
    if (sc5(SYS_waitid, P_PID, pid, (long)si, WEXITED, 0) != 0) exit(588);
    check_info(si, 2, pid, 9);

    // 4) validação: which inválido/options vazias -> EINVAL; sem filhos -> ECHILD.
    if (sc5(SYS_waitid, 9, 0, (long)si, WEXITED, 0) != -22) exit(589);
    if (sc5(SYS_waitid, P_ALL, 0, (long)si, 0, 0) != -22) exit(589);
    if (sc5(SYS_waitid, P_ALL, 0, (long)si, WEXITED | WNOHANG, 0) != -10)
        exit(589);

    out("waitid ok\n");
    exit(58);
}
