// Fixture G3 "aosp-logcat": executa o binario REAL do sistema AOSP API 30
// `/system/bin/logcat` (extraido do system.img; fora do repo) contra o logd
// virtual do kernel. O probe escreve dois logs via liblog real
// (__android_log_write) e o filho faz execve de logcat -d -t 10 para drenar
// os buffers pelo protocolo /dev/socket/logdr; confere stdout do logcat.
// Saida esperada: "aosp-logcat ok\n"; exit(56). Falhas: 561..569.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c aosp_logcat_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc -ldl p.o -o aosp_logcat_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern int fork(void);
extern void exit(int code) __attribute__((noreturn));
extern void* dlopen(const char* name, int flags);
extern void* dlsym(void* handle, const char* sym);

typedef int (*log_write_fn)(int prio, const char* tag, const char* msg);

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
    void* h = dlopen("liblog.so", 2);
    if (!h) exit(561);
    log_write_fn lw = (log_write_fn)dlsym(h, "__android_log_write");
    if (!lw) exit(562);
    if (lw(4, "hbreal", "real log one") < 0) exit(563);
    if (lw(5, "hbreal", "real log two") < 0) exit(563);

    long pid = fork();
    if (pid == 0) {
        char* argv[5];
        argv[0] = (char*)"logcat";
        argv[1] = (char*)"-d";
        argv[2] = (char*)"-t";
        argv[3] = (char*)"10";
        argv[4] = 0;
        char* envp[2];
        envp[0] = (char*)"PATH=/system/bin";
        envp[1] = 0;
        sc(SYS_execve, (long)"/system/bin/logcat", (long)argv, (long)envp, 0);
        sc(SYS_exit_group, 91, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(564);
    int st = 0;
    long w = sc(SYS_wait4, pid, (long)&st, 0, 0);
    if (w != pid) exit(565);
    if ((st & 0x7f) != 0) exit(566);
    if (((st >> 8) & 0xff) != 0) exit(567);
    out("aosp-logcat ok\n");
    exit(56);
}
