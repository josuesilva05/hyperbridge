// Fixture G3 "aosp-toybox": executa o binario REAL do sistema AOSP API 30
// (`/system/bin/toybox`, extraido do system.img pelo sysroot_from_super.py)
// no kernel via fork+execve dinamico, comprovando linker64 + libc reais +
// libs NEEDED (libcrypto/libz/liblog/libprocessgroup/libselinux/libm/libdl).
//  1) toybox echo "toybox hello" -> stdout "toybox hello\n", exit 0;
//  2) toybox pwd (cwd "/") -> stdout "/\n", exit 0;
//  3) toybox false -> exit 1.
// Saida esperada: "toybox hello\n/\ntoybox ok\n"; exit(55). Falhas: 551..559.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c aosp_toybox_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc p.o -o aosp_toybox_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern int fork(void);
extern void exit(int code) __attribute__((noreturn));

#define SYS_execve 221
#define SYS_wait4 260
#define SYS_exit_group 94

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

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int run_toybox(char* const* argv, int expect_code, int fail) {
    long pid = fork();
    if (pid == 0) {
        char* envp[2];
        envp[0] = (char*)"PATH=/system/bin";
        envp[1] = 0;
        sc(SYS_execve, (long)"/system/bin/toybox", (long)argv, (long)envp, 0);
        sc(SYS_exit_group, 90, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(fail);
    int st = 0;
    long w = sc(SYS_wait4, pid, (long)&st, 0, 0);
    if (w != pid) exit(fail);
    if ((st & 0x7f) != 0) exit(fail + 1);
    if (((st >> 8) & 0xff) != expect_code) exit(fail + 2);
    return 0;
}

void _start(void) {
    char* a_echo[4];
    a_echo[0] = (char*)"toybox";
    a_echo[1] = (char*)"echo";
    a_echo[2] = (char*)"toybox hello";
    a_echo[3] = 0;
    run_toybox(a_echo, 0, 551);

    char* a_pwd[3];
    a_pwd[0] = (char*)"toybox";
    a_pwd[1] = (char*)"pwd";
    a_pwd[2] = 0;
    run_toybox(a_pwd, 0, 554);

    char* a_false[3];
    a_false[0] = (char*)"toybox";
    a_false[1] = (char*)"false";
    a_false[2] = 0;
    run_toybox(a_false, 1, 557);

    out("toybox ok\n");
    exit(55);
}
