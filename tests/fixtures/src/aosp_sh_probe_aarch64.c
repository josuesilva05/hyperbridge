// Fixture G3 "aosp-sh": executa o shell REAL do AOSP API 30
// (`/system/bin/sh`, extraido do system.img; fora do repo) via fork+execve
// dinamico, rodando um script com o toybox real:
//   sh -c 'echo shell ok; toybox echo inner; toybox mkdir -p /data/local/tmp/hb_sh_dir; echo data123 > /data/local/tmp/hb_sh_dir/f; toybox cat /data/local/tmp/hb_sh_dir/f; toybox rm -r /data/local/tmp/hb_sh_dir'
// exercitando shell/PATH/exec/wait/stdio herdados do kernel.
// Saida esperada: "shell ok\ninner\ndata123\nsh ok\n"; exit(57). Falhas: 571..578.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c aosp_sh_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc p.o -o aosp_sh_probe_aarch64.elf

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

void _start(void) {
    long pid = fork();
    if (pid == 0) {
        char* argv[4];
        argv[0] = (char*)"sh";
        argv[1] = (char*)"-c";
        argv[2] = (char*)"echo shell ok; toybox echo inner; toybox mkdir -p /data/local/tmp/hb_sh_dir; echo data123 > /data/local/tmp/hb_sh_dir/f; toybox cat /data/local/tmp/hb_sh_dir/f; toybox rm -r /data/local/tmp/hb_sh_dir";
        argv[3] = 0;
        char* envp[3];
        envp[0] = (char*)"PATH=/system/bin";
        envp[1] = (char*)"HOME=/";
        envp[2] = 0;
        sc(SYS_execve, (long)"/system/bin/sh", (long)argv, (long)envp, 0);
        sc(SYS_exit_group, 91, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(571);
    int st = 0;
    long w = sc(SYS_wait4, pid, (long)&st, 0, 0);
    if (w != pid) exit(572);
    if ((st & 0x7f) != 0) exit(573);
    if (((st >> 8) & 0xff) != 0) exit(574);
    out("sh ok\n");
    exit(57);
}
