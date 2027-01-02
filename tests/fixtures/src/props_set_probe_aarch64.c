// Fixture G3 "props2": __system_property_set real da libc pelo protocolo
// antigo (/dev/socket/property_service, prop_msg 128 B) atualiza o store
// virtual do kernel; um novo processo pos-execve enxerga o valor.
// Saida esperada: "props2 ok\n"; exit(63). Falhas: 631..638.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c props_set_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc p.o -o props_set_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern int fork(void);
extern void exit(int code) __attribute__((noreturn));
extern int __system_property_set(const char* name, const char* value);
extern const void* __system_property_find(const char* name);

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

static int wait_code(long pid) {
    int st = 0;
    if (sc(SYS_wait4, pid, (long)&st, 0, 0) != pid) return -1000;
    if ((st & 0x7f) != 0) return -(st & 0x7f);
    return (st >> 8) & 0xff;
}

void _start(void) {
    long pid = fork();
    if (pid == 0) {
        int r = __system_property_set("persist.hb.test", "hello-prop");
        if (r != 0) {
            char c = (char)('0' + (r & 7));
            char msg[4] = {'s', 'e', 't', c};
            write(2, msg, 4);
            sc(SYS_exit_group, 631, 0, 0, 0);
        }
        sc(SYS_exit_group, 5, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(632);
    int wc = wait_code(pid);
    if (wc != 5) exit(633);
    if (!__system_property_find("ro.build.version.sdk")) exit(634);

    // Novo processo via execve: libc remapeia /dev/__properties__ do kernel.
    pid = fork();
    if (pid == 0) {
        char* argv[2];
        argv[0] = (char*)"/system/bin/hb_props_test.elf";
        argv[1] = 0;
        char* envp[1];
        envp[0] = 0;
        sc(SYS_execve, (long)argv[0], (long)argv, (long)envp, 0);
        sc(SYS_exit_group, 635, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(636);
    wc = wait_code(pid);
    if (wc != 77) exit(637);
    out("props2 ok\n");
    exit(63);
}
