// Fixture G3 "proc-exe-helper": ELF estatico minimo executado por execve.
// Confere /proc/self/exe e /proc/self/cmdline do processo apos o exec:
//   exe = "/system/bin/hb_proc_exe_test.elf"
//   cmdline = "<exe>\0hello\0world\0"
// Sai 78 se correto, 79 caso contrario.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fno-pic -c proc_exe_helper_aarch64.c -o h.o
//   ld.lld -m aarch64elf -static h.o -o proc_exe_helper_aarch64.elf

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

#define SYS_openat 56
#define SYS_read 63
#define SYS_readlinkat 78
#define SYS_exit_group 94
#define AT_FDCWD (-100L)

static const char exe_path[] = "/system/bin/hb_proc_exe_test.elf";
static const char cmd_expected[] = "/system/bin/hb_proc_exe_test.elf\0hello\0world";

void _start(void) {
    char buf[128];
    long n = sc5(SYS_readlinkat, AT_FDCWD, (long)"/proc/self/exe", (long)buf,
                 sizeof(buf), 0);
    long elen = 0;
    while (exe_path[elen]) elen++;
    if (n != elen) sc5(SYS_exit_group, 79, 0, 0, 0, 0);
    for (long i = 0; i < elen; i++) {
        if (buf[i] != exe_path[i]) sc5(SYS_exit_group, 79, 0, 0, 0, 0);
    }
    long fd = sc5(SYS_openat, AT_FDCWD, (long)"/proc/self/cmdline", 0, 0, 0);
    if (fd < 3) sc5(SYS_exit_group, 79, 0, 0, 0, 0);
    long rn = sc5(SYS_read, fd, (long)buf, sizeof(buf), 0, 0);
    sc5(57, fd, 0, 0, 0, 0);
    const long cexp = (long)sizeof(cmd_expected); // inclui os NULs
    if (rn != cexp) sc5(SYS_exit_group, 79, 0, 0, 0, 0);
    for (long i = 0; i < cexp; i++) {
        if (buf[i] != cmd_expected[i]) sc5(SYS_exit_group, 79, 0, 0, 0, 0);
    }
    long efd = sc5(SYS_openat, AT_FDCWD, (long)"/proc/self/environ", 0, 0, 0);
    if (efd < 3) sc5(SYS_exit_group, 79, 0, 0, 0, 0);
    long en = sc5(SYS_read, efd, (long)buf, sizeof(buf), 0, 0);
    sc5(57, efd, 0, 0, 0, 0);
    const char env_expected[] = "A=B\0C=D";
    const long eexp = (long)sizeof(env_expected);
    if (en != eexp) sc5(SYS_exit_group, 79, 0, 0, 0, 0);
    for (long i = 0; i < eexp; i++) {
        if (buf[i] != env_expected[i]) sc5(SYS_exit_group, 79, 0, 0, 0, 0);
    }
    sc5(SYS_exit_group, 78, 0, 0, 0, 0);
    for (;;) {
    }
}
