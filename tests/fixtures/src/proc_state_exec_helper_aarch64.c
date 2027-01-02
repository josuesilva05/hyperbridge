// Fixture G3 "proc-state-exec-helper": ELF estatico para verificar estado de
// processo preservado/resetado pelo execve:
//   - cwd preservado ("/system/lib64")
//   - umask preservado (0o077)
//   - rlimit NOFILE preservado (100/200)
//   - SIGUSR1 (handler capturado) resetado para SIG_DFL (0)
//   - SIGUSR2 (SIG_IGN=1) preservado
// Sai 80 se tudo correto; 81..85 caso contrario.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fno-pic -c proc_state_exec_helper_aarch64.c -o h.o
//   ld.lld -m aarch64elf -static h.o -o proc_state_exec_helper_aarch64.elf

typedef unsigned long u64;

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

#define SYS_getcwd 17
#define SYS_rt_sigaction 134
#define SYS_getrlimit 163
#define SYS_umask 166
#define SYS_exit_group 94

static int str_eq(const char* a, const char* b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

void _start(void) {
    char buf[64];
    if (sc5(SYS_getcwd, (long)buf, sizeof(buf), 0, 0, 0) <= 0) {
        sc5(SYS_exit_group, 81, 0, 0, 0, 0);
    }
    if (!str_eq(buf, "/system/lib64")) sc5(SYS_exit_group, 81, 0, 0, 0, 0);

    long old_mask = sc5(SYS_umask, 022, 0, 0, 0, 0);
    if (old_mask != 077) sc5(SYS_exit_group, 82, 0, 0, 0, 0);

    unsigned long lim[2] = {0, 0};
    if (sc5(SYS_getrlimit, 7, (long)lim, 0, 0, 0) != 0)
        sc5(SYS_exit_group, 83, 0, 0, 0, 0);
    if (lim[0] != 100 || lim[1] != 200) sc5(SYS_exit_group, 83, 0, 0, 0, 0);

    unsigned long act[4] = {0xdead, 0xbeef, 0, 0};
    if (sc5(SYS_rt_sigaction, 10, 0, (long)act, 8, 0) != 0)
        sc5(SYS_exit_group, 84, 0, 0, 0, 0);
    if (act[0] != 0) sc5(SYS_exit_group, 84, 0, 0, 0, 0);

    for (int i = 0; i < 4; i++) act[i] = 0xdead;
    if (sc5(SYS_rt_sigaction, 12, 0, (long)act, 8, 0) != 0)
        sc5(SYS_exit_group, 85, 0, 0, 0, 0);
    if (act[0] != 1) sc5(SYS_exit_group, 85, 0, 0, 0, 0);

    sc5(SYS_exit_group, 80, 0, 0, 0, 0);
    for (;;) {
    }
}
