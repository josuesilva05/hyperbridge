// Fixture G3 "proc2": fork-like (clone sem CLONE_THREAD) + wait4 + execve.
//   1) fork: filho (clone retorna 0 nele) escreve "kid\n" e sai com
//      _exit(7) via SYS_exit; pai bloqueia em wait4 e coleta
//      WEXITSTATUS == 7, getpid do filho == tid (atravessado por
//      CLONE_CHILD_SETTID), segundo wait4 -> ECHILD.
//   2) wait4(WNOHANG) sem filhos -> -1 ECHILD.
//   3) execve da thread principal para um ELF estatico do sysroot
//      (/system/bin/hb_exec_test.elf): escreve "exec ok\n" e sai 39.
//      (Neste kernel o espaco de enderecos e unico: execve a partir de um
//      filho fork tambem trocaria a imagem do pai; por isso a fase de exec
//      roda na thread principal no fim do probe.)
// Saida esperada: "kid\nexec ok\n"; exit(39). Falhas: 311..316.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c proc2_probe_aarch64.c -o proc2_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc proc2_probe.o -o proc2_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern int* __errno(void);
extern long syscall(long number, ...);
extern int getpid(void);
extern int fork(void);
extern void exit(int code) __attribute__((noreturn));

#define SYS_clone 220
#define SYS_exit 93
#define SYS_execve 221
#define SYS_wait4 260
#define SIGCHLD 17
#define CLONE_CHILD_SETTID 0x01000000
#define CLONE_CHILD_CLEARTID 0x00200000
#define WNOHANG 1
#define ECHILD 10

static volatile int g_child_tid = 0;
static volatile int g_status = 0;

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static long do_fork(void) {
    // Clone cru (nao fork() da libc: com stack compartilhada o epilogo do
    // fork() do bionic falha o stack-protector). O filho confere a propria
    // identidade via gettid cru (o getpid cacheado do TLS e o do pai).
    unsigned long flags = SIGCHLD | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    return syscall(SYS_clone, flags, 0, 0, 0, &g_child_tid);
}

void _start(void) {
    // 1) fork + _exit(7) no filho (se getpid bater com o tid escrito).
    long pid = do_fork();
    if (pid == 0) {
        // Filho: getpid() deve ser o pid; CLONE_CHILD_SETTID gravou o tid.
        long me = syscall(178);
        int code = (me == g_child_tid && me > 1000) ? 7 : 8;
        write(1, "kid\n", 4);
        syscall(SYS_exit, code);
        exit(9);
    }
    if (pid < 0) exit(311);
    long w = syscall(SYS_wait4, pid, &g_status, 0, 0);
    if (w != pid) exit(312);
    if ((g_status >> 8) != 7) exit(313);
    if ((g_status & 0x7f) != 0) exit(313);
    // Segundo wait4 no mesmo filho -> ECHILD.
    *__errno() = 0;
    long w2 = syscall(SYS_wait4, pid, &g_status, 0, 0);
    if (w2 != -1 || *__errno() != ECHILD) exit(314);

    // 2) wait4(WNOHANG) sem filhos -> ECHILD.
    *__errno() = 0;
    long w3 = syscall(SYS_wait4, -1, &g_status, WNOHANG, 0);
    if (w3 != -1 || *__errno() != ECHILD) exit(315);

    // 3) execve estatico na thread principal.
    char* argv[3];
    argv[0] = (char*)"/system/bin/hb_exec_test.elf";
    argv[1] = (char*)"arg1";
    argv[2] = 0;
    char* envp[2];
    envp[0] = (char*)"HB=1";
    envp[1] = 0;
    syscall(SYS_execve, "/system/bin/hb_exec_test.elf", argv, envp);
    exit(316);
}
