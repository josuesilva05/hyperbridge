// Fixture G3 "shared": mmap(MAP_SHARED) de memfd sincroniza escritas de
// volta no msync/munmap/exit do processo (e em fork com estado Rc
// compartilhado); MAP_PRIVATE continua isolado.
// Saida esperada: "shared ok\n"; exit(59). Falhas: 591..598.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c shared_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc p.o -o shared_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern int fork(void);
extern void exit(int code) __attribute__((noreturn));

#define SYS_pread64 67
#define SYS_pwrite64 68
#define SYS_ftruncate 46
#define SYS_mmap 222
#define SYS_munmap 215
#define SYS_msync 227
#define SYS_memfd_create 279
#define SYS_wait4 260
#define SYS_exit_group 94

#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_SHARED 1
#define MAP_PRIVATE 2
#define MS_SYNC 4

static long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ __volatile__("svc #0"
                         : "+r"(x0)
                         : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                         : "memory");
    return x0;
}

static long sc(long n, long a0, long a1, long a2, long a3) {
    return sc6(n, a0, a1, a2, a3, 0, 0);
}

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int eq4(const char* a, const char* b) {
    for (int i = 0; i < 4; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}

static int pread4(long fd, long off, char* out) {
    return sc(SYS_pread64, fd, (long)out, 4, off) == 4;
}

void _start(void) {
    char buf[4];
    long fd = sc(SYS_memfd_create, (long)"hbshared", 0, 0, 0);
    if (fd < 3) exit(591);
    if (sc(SYS_ftruncate, fd, 8192, 0, 0) != 0) exit(591);
    if (sc(SYS_pwrite64, fd, (long)"AAAA", 4, 0) != 4) exit(591);
    if (sc(SYS_pwrite64, fd, (long)"BBBB", 4, 4096) != 4) exit(591);

    long p = sc6(SYS_mmap, 0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p < 0 || p == -1) exit(592);
    if (!eq4((char*)p, "AAAA")) exit(592);
    if (!eq4((char*)(p + 4096), "BBBB")) exit(592);

    // Escreve via ponteiro e sincroniza com msync.
    char* m = (char*)p;
    m[0] = 'C'; m[1] = 'C'; m[2] = 'C'; m[3] = 'C';
    m[4096] = 'D'; m[4097] = 'D'; m[4098] = 'D'; m[4099] = 'D';
    if (sc(SYS_msync, p, 8192, MS_SYNC, 0) != 0) exit(593);
    if (!pread4(fd, 0, buf) || !eq4(buf, "CCCC")) exit(593);
    if (!pread4(fd, 4096, buf) || !eq4(buf, "DDDD")) exit(593);

    // Fork: filho modifica a página mapeada e munmap sincroniza no memfd
    // compartilhado; pai vê o novo byte no arquivo.
    long pid = fork();
    if (pid == 0) {
        ((char*)p)[1] = 'Z';
        if (sc(SYS_munmap, p, 8192, 0, 0) != 0) sc(SYS_exit_group, 594, 0, 0, 0);
        sc(SYS_exit_group, 5, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(594);
    int st = 0;
    if (sc(SYS_wait4, pid, (long)&st, 0, 0) != pid || (st & 0x7f) != 0 ||
        ((st >> 8) & 0xff) != 5)
        exit(594);
    if (!pread4(fd, 0, buf) || buf[0] != 'C' || buf[1] != 'Z') exit(595);

    // munmap do pai sincroniza a alteração pendente.
    m[2] = 'Q';
    if (sc(SYS_munmap, p, 8192, 0, 0) != 0) exit(596);
    if (!pread4(fd, 0, buf) || buf[2] != 'Q') exit(596);

    // MAP_PRIVATE não volta para o memfd.
    long pp = sc6(SYS_mmap, 0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    if (pp < 0 || pp == -1) exit(597);
    if (!eq4((char*)pp, buf) && ((char*)pp)[0] != 'C') exit(597);
    ((char*)pp)[0] = 'X';
    if (sc(SYS_munmap, pp, 8192, 0, 0) != 0) exit(597);
    if (!pread4(fd, 0, buf) || buf[0] != 'C') exit(598);

    // Coerência viva: dois mapeamentos MAP_SHARED e o fd veem as escritas
    // uns dos outros imediatamente, sem msync/munmap/remapeamento.
    long pl = sc6(SYS_mmap, 0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (pl < 0 || pl == -1) exit(589);
    char* live = (char*)pl;
    if (live[0] != 'C' || live[1] != 'Z' || live[2] != 'Q') exit(589);
    live[3] = 'W';
    if (!pread4(fd, 0, buf) || !eq4(buf, "CZQW")) exit(589);
    // Escrita pelo fd visível na hora no mapeamento.
    if (sc(SYS_pwrite64, fd, (long)"FD!!", 4, 0) != 4) exit(590);
    if (!eq4(live, "FD!!")) exit(590);
    // Escrita na segunda página também fica viva.
    if (sc(SYS_pwrite64, fd, (long)"MEM!", 4, 4096) != 4) exit(590);
    if (!eq4(live + 4096, "MEM!")) exit(590);
    if (sc(SYS_pwrite64, fd, (long)"LIVE", 4, 0) != 4) exit(589);
    // Filho forkado escreve na página compartilhada; pai vê sem sync.
    live[4] = 'I';
    long pid2 = fork();
    if (pid2 == 0) {
        live[4] = 'K';
        sc(SYS_exit_group, 7, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid2 < 0) exit(589);
    int st2 = 0;
    if (sc(SYS_wait4, pid2, (long)&st2, 0, 0) != pid2 ||
        (st2 & 0x7f) != 0 || ((st2 >> 8) & 0xff) != 7)
        exit(589);
    if (live[4] != 'K') exit(590);
    if (sc(SYS_munmap, pl, 8192, 0, 0) != 0) exit(590);

    out("shared ok\n");
    exit(59);
}
