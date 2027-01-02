// Fixture G3 "proc6": estado de processo (cwd, umask, rlimits, ações de
// sinal) por processo + fork/execve.
//   1) pai: chdir("/system"), umask(022), rlimit NOFILE=300/400, handler
//      SIGUSR1; fork herda tudo.
//   2) filho: confere herança, muda cwd para /system/lib64, umask 077,
//      rlimit 100/200, SIGUSR2=SIG_IGN e execve um helper estatico;
//      o helper confere que exec preservou cwd/umask/rlimit/SIG_IGN e
//      resetou o handler SIGUSR1 para SIG_DFL (exit 80).
//   3) pai após wait: seu cwd/umask/rlimit/SIGUSR1/SIGUSR2 continuam os
//      originais (nada vazou do filho) e /proc/self/cwd aponta /system.
// Saida esperada: "proc6 ok\n"; exit(53). Falhas: 531..539.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c proc6_probe_aarch64.c -o p6.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc p6.o -o proc6_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern int fork(void);
extern void exit(int code) __attribute__((noreturn));

#define SYS_chdir 49
#define SYS_getcwd 17
#define SYS_readlinkat 78
#define SYS_rt_sigaction 134
#define SYS_getrlimit 163
#define SYS_setrlimit 164
#define SYS_umask 166
#define SYS_execve 221
#define SYS_wait4 260
#define SYS_exit_group 94
#define AT_FDCWD (-100L)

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
    write(1, s, n);
}

static int str_eq(const char* a, const char* b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static void handler(int sig) {
    (void)sig;
}

static int cwd_is(const char* want) {
    char buf[64];
    if (sc(SYS_getcwd, (long)buf, sizeof(buf), 0, 0) <= 0) return 0;
    return str_eq(buf, want);
}

static int get_lim(unsigned long* cur, unsigned long* max) {
    unsigned long lim[2] = {0, 0};
    if (sc(SYS_getrlimit, 7, (long)lim, 0, 0) != 0) return 0;
    *cur = lim[0];
    *max = lim[1];
    return 1;
}

static int set_lim(unsigned long cur, unsigned long max) {
    unsigned long lim[2];
    lim[0] = cur;
    lim[1] = max;
    return sc(SYS_setrlimit, 7, (long)lim, 0, 0) == 0;
}

static int get_action(int sig, unsigned long* handler) {
    unsigned long act[4] = {0xdead, 0, 0, 0};
    if (sc5(SYS_rt_sigaction, sig, 0, (long)act, 8, 0) != 0) return 0;
    *handler = act[0];
    return 1;
}

static int set_handler(int sig, unsigned long handler, unsigned long flags) {
    unsigned long act[4];
    act[0] = handler;
    act[1] = flags;
    act[2] = 0;
    act[3] = 0;
    return sc5(SYS_rt_sigaction, sig, (long)act, 0, 8, 0) == 0;
}

void _start(void) {
    if (sc(SYS_chdir, (long)"/system", 0, 0, 0) != 0) exit(531);
    if (!cwd_is("/system")) exit(531);
    sc(SYS_umask, 022, 0, 0, 0);
    if (!set_lim(300, 400)) exit(532);
    if (!set_handler(10, (unsigned long)handler, 0)) exit(533);

    unsigned long h = 0;
    if (!get_action(10, &h) || h != (unsigned long)handler) exit(534);

    long pid = fork();
    if (pid == 0) {
        unsigned long cur = 0, max = 0, ch = 0;
        if (!cwd_is("/system")) sc(SYS_exit_group, 535, 0, 0, 0);
        long oldm = sc(SYS_umask, 077, 0, 0, 0);
        if (oldm != 022) sc(SYS_exit_group, 535, 0, 0, 0);
        if (!get_lim(&cur, &max) || cur != 300 || max != 400)
            sc(SYS_exit_group, 536, 0, 0, 0);
        if (!get_action(10, &ch) || ch != (unsigned long)handler)
            sc(SYS_exit_group, 536, 0, 0, 0);
        if (sc(SYS_chdir, (long)"/system/lib64", 0, 0, 0) != 0)
            sc(SYS_exit_group, 537, 0, 0, 0);
        if (!set_lim(100, 200)) sc(SYS_exit_group, 537, 0, 0, 0);
        if (!set_handler(12, 1, 0)) sc(SYS_exit_group, 537, 0, 0, 0);
        char* argv[2];
        argv[0] = (char*)"/system/bin/hb_proc_state_exec.elf";
        argv[1] = 0;
        char* envp[1];
        envp[0] = 0;
        sc(SYS_execve, (long)argv[0], (long)argv, (long)envp, 0);
        sc(SYS_exit_group, 538, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(534);
    int st = 0;
    long w = sc(SYS_wait4, pid, (long)&st, 0, 0);
    if (w != pid) exit(535);
    if ((st & 0x7f) != 0 || ((st >> 8) & 0xff) != 80) exit(536);

    // Estado do pai intacto.
    if (!cwd_is("/system")) exit(537);
    if (sc(SYS_umask, 022, 0, 0, 0) != 022) exit(537);
    unsigned long cur = 0, max = 0;
    if (!get_lim(&cur, &max) || cur != 300 || max != 400) exit(538);
    unsigned long h1 = 0, h2 = 0;
    if (!get_action(10, &h1) || h1 != (unsigned long)handler) exit(538);
    if (!get_action(12, &h2) || h2 != 0) exit(539);
    char link[64];
    long ln = sc5(SYS_readlinkat, AT_FDCWD, (long)"/proc/self/cwd", (long)link,
                  sizeof(link), 0);
    if (ln != 7) exit(539);
    for (int i = 0; i < 7; i++) {
        if (link[i] != "/system"[i]) exit(539);
    }

    out("proc6 ok\n");
    exit(53);
}
