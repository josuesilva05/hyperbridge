// Fixture G3 "proc5": /proc/self/{exe,cmdline,status,stat} por processo.
//  1) processo principal: exe = /system/bin/linker64, cmdline padrao
//     "/system/bin/probe\0", Pid/Tgid do status e campo 1 do stat = getpid;
//  2) fork: filho herda cmdline/exe, mas status/stat mostram o pid dele;
//  3) execve no filho de helper estatico: /proc/self/exe aponta o helper e
//     cmdline vira argv do execve ("helper\0hello\0world\0"); o pai continua
//     com o cmdline/exe originais (mapas por processo).
// Saida esperada: "proc5 ok\n"; exit(52). Falhas: 521..528.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c proc5_probe_aarch64.c -o proc5.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc proc5.o -o proc5_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern int fork(void);
extern void exit(int code) __attribute__((noreturn));

#define SYS_openat 56
#define SYS_close 57
#define SYS_read 63
#define SYS_readlinkat 78
#define SYS_exit_group 94
#define SYS_getpid 172
#define SYS_execve 221
#define SYS_wait4 260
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

static int eq(const char* a, const char* b, long n) {
    for (long i = 0; i < n; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}

static int str_eq(const char* a, const char* b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static long read_file(const char* path, char* buf, long max) {
    long fd = sc(SYS_openat, AT_FDCWD, (long)path, 0, 0);
    if (fd < 3) return -1;
    long n = sc(SYS_read, fd, (long)buf, max, 0);
    sc(SYS_close, fd, 0, 0, 0);
    return n;
}

static const char def_cmd[] = "/system/bin/probe";

static int default_cmd_is(const char* buf, long n) {
    long l = 0;
    while (def_cmd[l]) l++;
    return n == l + 1 && eq(buf, def_cmd, l + 1);
}

static int exe_is(const char* want) {
    char buf[96];
    long n = sc5(SYS_readlinkat, AT_FDCWD, (long)"/proc/self/exe", (long)buf, sizeof(buf), 0);
    long wl = 0;
    while (want[wl]) wl++;
    return n == wl && eq(buf, want, wl);
}

// Procura "Key:\t<num>" no buffer e compara com num.
static int status_has(const char* buf, long n, const char* key, long num) {
    long kl = 0;
    while (key[kl]) kl++;
    for (long i = 0; i + kl < n; i++) {
        if (!eq(buf + i, key, kl)) continue;
        long j = i + kl;
        char digits[24];
        int d = 0;
        while (j < n && buf[j] >= '0' && buf[j] <= '9' && d < 23) {
            digits[d++] = buf[j++];
        }
        if (d == 0) return 0;
        long v = 0;
        for (int k = 0; k < d; k++) v = v * 10 + (digits[k] - '0');
        return v == num;
    }
    return 0;
}

// Campo 1 do /proc/self/stat = pid decimal seguido de espaco.
static int stat_pid_is(const char* buf, long n, long num) {
    if (n <= 0) return 0;
    long v = 0;
    long i = 0;
    while (i < n && buf[i] >= '0' && buf[i] <= '9') {
        v = v * 10 + (buf[i] - '0');
        i++;
    }
    return i > 0 && i < n && buf[i] == ' ' && v == num;
}

static int check_self(long pid, int check_default_exe) {
    char buf[2048];
    long n;
    if (check_default_exe && !exe_is("/system/bin/linker64")) return 0;
    n = read_file("/proc/self/status", buf, sizeof(buf));
    if (n <= 0) return 0;
    if (!status_has(buf, n, "Pid:\t", pid)) return 0;
    if (!status_has(buf, n, "Tgid:\t", pid)) return 0;
    n = read_file("/proc/self/stat", buf, sizeof(buf));
    if (!stat_pid_is(buf, n, pid)) return 0;
    return 1;
}

void _start(void) {
    char buf[256];
    long mypid = sc(SYS_getpid, 0, 0, 0, 0);
    if (!check_self(mypid, 1)) exit(521);
    long n = read_file("/proc/self/cmdline", buf, sizeof(buf));
    if (!default_cmd_is(buf, n)) exit(522);

    long pid = fork();
    if (pid == 0) {
        long cp = sc(SYS_getpid, 0, 0, 0, 0);
        if (cp == mypid) sc(SYS_exit_group, 523, 0, 0, 0);
        if (!check_self(cp, 1)) sc(SYS_exit_group, 524, 0, 0, 0);
        long cn = read_file("/proc/self/cmdline", buf, sizeof(buf));
        if (!default_cmd_is(buf, cn)) sc(SYS_exit_group, 525, 0, 0, 0);
        char* argv[4];
        argv[0] = (char*)"/system/bin/hb_proc_exe_test.elf";
        argv[1] = (char*)"hello";
        argv[2] = (char*)"world";
        argv[3] = 0;
        char* envp[3];
        envp[0] = (char*)"A=B";
        envp[1] = (char*)"C=D";
        envp[2] = 0;
        sc(SYS_execve, (long)argv[0], (long)argv, (long)envp, 0);
        sc(SYS_exit_group, 526, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(523);
    int st = 0;
    long w = sc(SYS_wait4, pid, (long)&st, 0, 0);
    if (w != pid) exit(524);
    if ((st & 0x7f) != 0 || ((st >> 8) & 0xff) != 78) exit(525);
    // Pai intacto apos o exec do filho.
    if (!check_self(mypid, 1)) exit(527);
    n = read_file("/proc/self/cmdline", buf, sizeof(buf));
    if (!default_cmd_is(buf, n)) exit(528);

    out("proc5 ok\n");
    exit(52);
}
