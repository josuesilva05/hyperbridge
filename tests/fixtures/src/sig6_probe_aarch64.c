// Fixture G3 "sig6": job control (SIGSTOP/SIGTSTP/SIGCONT) + wait4 com
// WUNTRACED/WCONTINUED + kill entre processos.
//   1) filho SIGSTOP default: pai wait4(WUNTRACED) ve parada 19; SIGCONT;
//      wait4(WCONTINUED) ve 0xffff; filho escreve "cont" e sai 5.
//   2) filho parado morto por SIGKILL: wait4(0) ve sinal 9.
//   3) SIGTSTP default para (20); SIGCONT retoma; filho escreve "tstp" e sai 6.
//   4) SIGTSTP ignorado (SIG_IGN): kill self 20 nao para; escreve "ign" e sai 7.
// Saida esperada: "cont\ntstp\nign\nsig6 ok\n"; exit(46). Falhas: 461..476.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c sig6_probe_aarch64.c -o sig6_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc sig6_probe.o -o sig6_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern int fork(void);
extern long syscall(long number, ...);
extern void _exit(int code) __attribute__((noreturn));
extern void exit(int code) __attribute__((noreturn));
extern void* signal(int sig, void* handler);
extern int getpid(void);

#define SYS_kill 129
#define SYS_wait4 260

#define SIGCONT 18
#define SIGSTOP 19
#define SIGTSTP 20
#define SIGKILL 9

#define WUNTRACED 2
#define WCONTINUED 8

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static volatile int g_st = 0;

static int is_stopped(int st, int sig) {
    return (st & 0xff) == 0x7f && ((st >> 8) & 0xff) == sig;
}

static int is_exited(int st, int code) {
    return (st & 0x7f) == 0 && ((st >> 8) & 0xff) == code;
}

static int is_signaled(int st, int sig) {
    return (st & 0x7f) == sig;
}

void _start(void) {
    long pid, w;

    // 1) SIGSTOP -> WUNTRACED -> SIGCONT -> WCONTINUED -> exit 5.
    pid = fork();
    if (pid == 0) {
        syscall(SYS_kill, getpid(), SIGSTOP);
        write(1, "cont\n", 5);
        _exit(5);
    }
    if (pid < 0) exit(461);
    w = syscall(SYS_wait4, pid, &g_st, WUNTRACED, 0);
    if (w != pid) exit(461);
    if (!is_stopped(g_st, SIGSTOP)) exit(462);
    if (syscall(SYS_kill, pid, SIGCONT) != 0) exit(463);
    w = syscall(SYS_wait4, pid, &g_st, WCONTINUED, 0);
    if (w != pid) exit(464);
    if (g_st != 0xffff) exit(465);
    w = syscall(SYS_wait4, pid, &g_st, 0, 0);
    if (w != pid) exit(466);
    if (!is_exited(g_st, 5)) exit(467);

    // 2) SIGKILL em filho parado.
    pid = fork();
    if (pid == 0) {
        syscall(SYS_kill, getpid(), SIGSTOP);
        _exit(91);
    }
    if (pid < 0) exit(468);
    w = syscall(SYS_wait4, pid, &g_st, WUNTRACED, 0);
    if (w != pid || !is_stopped(g_st, SIGSTOP)) exit(469);
    if (syscall(SYS_kill, pid, SIGKILL) != 0) exit(470);
    w = syscall(SYS_wait4, pid, &g_st, 0, 0);
    if (w != pid) exit(471);
    if (!is_signaled(g_st, SIGKILL)) exit(472);

    // 3) SIGTSTP default para; SIGCONT retoma -> exit 6.
    pid = fork();
    if (pid == 0) {
        syscall(SYS_kill, getpid(), SIGTSTP);
        write(1, "tstp\n", 5);
        _exit(6);
    }
    if (pid < 0) exit(473);
    w = syscall(SYS_wait4, pid, &g_st, WUNTRACED, 0);
    if (w != pid || !is_stopped(g_st, SIGTSTP)) exit(473);
    if (syscall(SYS_kill, pid, SIGCONT) != 0) exit(474);
    w = syscall(SYS_wait4, pid, &g_st, WCONTINUED, 0);
    if (w != pid || g_st != 0xffff) exit(474);
    w = syscall(SYS_wait4, pid, &g_st, 0, 0);
    if (w != pid || !is_exited(g_st, 6)) exit(475);

    // 4) SIGTSTP ignorado.
    pid = fork();
    if (pid == 0) {
        signal(SIGTSTP, (void*)1); /* SIG_IGN */
        syscall(SYS_kill, getpid(), SIGTSTP);
        write(1, "ign\n", 4);
        _exit(7);
    }
    if (pid < 0) exit(476);
    w = syscall(SYS_wait4, pid, &g_st, 0, 0);
    if (w != pid || !is_exited(g_st, 7)) exit(476);

    out("sig6 ok\n");
    exit(46);
}
