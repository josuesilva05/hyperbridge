// Fixture G3 "proc4": execve de binario DINAMICO no kernel (linker64 real
// carregado pelo execve) + arenas de mmap por processo.
//   1) mmap anonimo 4 KiB, preenche 0x5A;
//   2) fork(): filho faz execve("/system/bin/hb_exec_dyn_test.elf") — um
//      probe PIE que imprime "A"x16 e sai 9 (o kernel carrega o PIE em
//      EXEC_MAIN_BIAS e o linker64 em EXEC_LINKER_BIAS via PT_INTERP);
//   3) pai coleta o status no wait4 (9<<8), confere que a pagina 0x5A
//      continua intacta (memoria separada) e faz um novo mmap: com arenas
//      por processo ele recebe um endereco novo (se o execve do filho
//      tivesse zerado a arena global do kernel, o mmap colidiria com a
//      pagina 1 e falharia com ENOMEM); preenche 0xA5 e confere.
// Saida esperada: "AAAAAAAAAAAAAAAAproc4 ok\n"; exit(43). Falhas: 431..438.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c proc4_probe_aarch64.c -o proc4_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc proc4_probe.o -o proc4_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern int fork(void);
extern long syscall(long number, ...);
extern void _exit(int code) __attribute__((noreturn));
extern void exit(int code) __attribute__((noreturn));

#define SYS_mmap 222
#define SYS_execve 221
#define SYS_wait4 260

#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 2
#define MAP_ANONYMOUS 0x20

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static volatile int g_status = 0;

void _start(void) {
    unsigned char* p1 = (unsigned char*)syscall(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE,
                                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)p1 > (unsigned long)-4096) exit(431);
    for (int i = 0; i < 4096; i++) p1[i] = 0x5A;

    long pid = fork();
    if (pid == 0) {
        char* argv[2];
        argv[0] = (char*)"/system/bin/hb_exec_dyn_test.elf";
        argv[1] = 0;
        char* envp[1];
        envp[0] = 0;
        syscall(SYS_execve, "/system/bin/hb_exec_dyn_test.elf", argv, envp);
        _exit(90);
    }
    if (pid < 0) exit(432);
    long w = syscall(SYS_wait4, pid, &g_status, 0, 0);
    if (w != pid) exit(433);
    if ((g_status >> 8) != 9) exit(434);
    for (int i = 0; i < 4096; i++) {
        if (p1[i] != 0x5A) exit(435);
    }

    // Nova alocacao no pai depois do execve do filho: arena propria do pai.
    unsigned char* p2 = (unsigned char*)syscall(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE,
                                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)p2 > (unsigned long)-4096) exit(436);
    if (p2 == p1) exit(437);
    for (int i = 0; i < 4096; i++) p2[i] = 0xA5;
    for (int i = 0; i < 4096; i++) {
        if (p2[i] != 0xA5) exit(438);
    }
    for (int i = 0; i < 4096; i++) {
        if (p1[i] != 0x5A) exit(439);
    }

    out("proc4 ok\n");
    exit(43);
}
