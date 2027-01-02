// Fixture G3 "proc3": fork de verdade (snapshot COW por processo) + exec
// no filho sem afetar o pai.
//   1) fork() da libc: filho grava 42 num global, escreve "kid\n" e sai 7;
//      pai coleta no wait4 e confirma que o global continua 0 (COW).
//   2) fork() de novo: filho faz execve do ELF estatico ("exec ok\n", sai
//      39); pai coleta 39 no wait4, a memoria do pai continua intacta
//      (global ainda 0) e imprime "proc3 ok".
// Saida esperada: "kid\nexec ok\nproc3 ok\n"; exit(42). Falhas: 361..366.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c proc3_probe_aarch64.c -o proc3_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc proc3_probe.o -o proc3_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern int fork(void);
extern long syscall(long number, ...);
extern void _exit(int code) __attribute__((noreturn));
extern void exit(int code) __attribute__((noreturn));

#define SYS_execve 221
#define SYS_wait4 260

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static volatile int g_counter = 0;
static volatile int g_status = 0;

void _start(void) {
    // 1) COW: escrita do filho nao vaza para o pai.
    long pid = fork();
    if (pid == 0) {
        g_counter = 42;
        write(1, "kid\n", 4);
        _exit(7);
    }
    if (pid < 0) exit(361);
    long w = syscall(SYS_wait4, pid, &g_status, 0, 0);
    if (w != pid) exit(362);
    if ((g_status >> 8) != 7) exit(370 + ((g_status >> 8) & 0x3f));
    if (g_counter != 0) exit(380 + (g_counter & 0x3f));

    // 2) execve no filho nao troca a imagem do pai.
    pid = fork();
    if (pid == 0) {
        char* argv[2];
        argv[0] = (char*)"/system/bin/hb_exec_test.elf";
        argv[1] = 0;
        char* envp[1];
        envp[0] = 0;
        syscall(SYS_execve, "/system/bin/hb_exec_test.elf", argv, envp);
        _exit(90);
    }
    if (pid < 0) exit(364);
    w = syscall(SYS_wait4, pid, &g_status, 0, 0);
    if (w != pid) exit(365);
    if ((g_status >> 8) != 39) exit(365);
    if (g_counter != 0) exit(366);

    out("proc3 ok\n");
    exit(42);
}
