// Fixture G3 "hb-elf-test": binário dinâmico freestanding que exercita
// relocações e APIs do linker/bionic reais, sem headers (declarações mínimas).
//
//   - TLS inicial-exec (__thread) — relocação TLS no executável
//   - ponteiro global para função da libc (relocação de dados + PLT)
//   - malloc/free (scudo)
//   - dlopen de biblioteca inexistente -> dlerror() não nulo
//   - dlopen("libz.so") + dlsym("zlibVersion") -> imprime versão
//   - dl_iterate_phdr: conta módulos e procura "libc.so" nos nomes
//   - saída esperada: "OK\n<versão>\nelf-test ok\n"; exit(0)
//
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -ftls-model=initial-exec \
//         -c elf_test_aarch64.c -o elf_test.o
//   ld.lld -m aarch64elf -pie --dynamic-linker=/system/bin/linker64 \
//         --no-as-needed -L<sysroot>/system/lib64 -lc -ldl elf_test.o \
//         -o elf_test_aarch64.elf

typedef unsigned long u64;
typedef unsigned long usize;

struct dl_phdr_info {
    u64 dlpi_addr;
    const char* dlpi_name;
    const void* dlpi_phdr;
    unsigned short dlpi_phnum;
    unsigned long dlpi_adds;
    unsigned long dlpi_subs;
    usize dlpi_tls_modid;
    void* dlpi_tls_data;
};

struct Dl_info {
    const char* dli_fname;
    void* dli_fbase;
    const char* dli_sname;
    void* dli_saddr;
};

extern long write(int fd, const void* buf, unsigned long count);
extern long read(int fd, void* buf, unsigned long count);
extern int open(const char* path, int flags, ...);
extern int close(int fd);
extern void* malloc(unsigned long size);
extern void free(void* ptr);
extern void exit(int code) __attribute__((noreturn));
extern void* dlopen(const char* name, int flag);
extern void* dlsym(void* handle, const char* symbol);
extern char* dlerror(void);
extern int dlclose(void* handle);
extern int dl_iterate_phdr(int (*cb)(struct dl_phdr_info*, unsigned long, void*), void* data);
extern int dladdr(const void* addr, struct Dl_info* info);

static const char msg_ok[] = "elf-test ok\n";

// TLS initial-exec: o linker resolve o offset TPREL relativo ao TP do thread.
// Bionic exige que o segmento PT_TLS do executável tenha alinhamento >= 64.
static __thread long tls_counter __attribute__((aligned(64))) = 5;

// Ponteiro global para função da libc: exige relocação de dados (RELATIVE/
// GLOB_DAT) no executável.
static long (*write_ptr)(int, const void*, unsigned long) = write;

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int contains(const char* hay, const char* needle) {
    if (!hay || !needle || !*needle) return 0;
    for (; *hay; hay++) {
        const char* h = hay;
        const char* n = needle;
        while (*h && *n && *h == *n) {
            h++;
            n++;
        }
        if (!*n) return 1;
    }
    return 0;
}

static int str_eq(const char* a, const char* b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static int g_mods = 0;
static int g_saw_libc = 0;
static char g_maps[2048];

static int phdr_cb(struct dl_phdr_info* info, unsigned long size, void* data) {
    (void)size;
    (void)data;
    g_mods++;
    const char* name = info->dlpi_name;
    if (name) {
        for (const char* p = name; *p; p++) {
            if (p[0] == 'l' && p[1] == 'i' && p[2] == 'b' && p[3] == 'c' &&
                p[4] == '.' && p[5] == 's' && p[6] == 'o') {
                g_saw_libc = 1;
                break;
            }
        }
    }
    return 0;
}

void _start(void) {
    // 1) TLS
    tls_counter += 7;
    if (tls_counter != 12) exit(41);

    // 2) ponteiro de função via relocação de dados
    long (*wp)(int, const void*, unsigned long) = write_ptr;
    char* buf = (char*)malloc(16);
    if (!buf) exit(42);
    buf[0] = 'O';
    buf[1] = 'K';
    buf[2] = '\n';
    if (wp(1, buf, 3) != 3) exit(43);
    free(buf);

    // 3) dlopen de erro + dlerror
    void* bad = dlopen("libdoesnotexist_xyz.so", 2);
    if (bad != 0) exit(44);
    if (dlerror() == 0) exit(45);

    // 4) dlopen libz + dlsym
    void* h = dlopen("libz.so", 2);
    if (!h) exit(46);
    const char* (*zv)(void) = (const char* (*)(void))dlsym(h, "zlibVersion");
    if (!zv) exit(47);
    const char* v = zv();
    if (!v) exit(48);
    out(v);
    write(1, "\n", 1);
    dlclose(h);

    // 5) dl_iterate_phdr
    if (dl_iterate_phdr(phdr_cb, 0) != 0) exit(49);
    if (g_mods < 2) exit(50);
    if (!g_saw_libc) exit(51);

    // 6) /proc/self/maps dinâmico: abre, lê e procura permissões r-xp e rw-p
    int mfd = open("/proc/self/maps", 0);
    if (mfd < 0) exit(52);
    long mn = read(mfd, g_maps, sizeof(g_maps) - 1);
    close(mfd);
    if (mn <= 0) exit(53);
    g_maps[mn] = 0;
    int has_rx = 0, has_rw = 0;
    for (long i = 0; i + 4 <= mn; i++) {
        if (g_maps[i] == ' ' && g_maps[i + 1] == 'r') {
            if (g_maps[i + 2] == '-' && g_maps[i + 3] == 'x') has_rx = 1;
            if (g_maps[i + 2] == 'w' && g_maps[i + 3] == '-') has_rw = 1;
        }
    }
    if (!has_rx || !has_rw) exit(54);
    out("maps ok\n");

    // 7) dlsym(RTLD_DEFAULT) + dladdr de símbolo da libc
    void* pm = dlsym((void*)0, "malloc");
    if (!pm) exit(55);
    struct Dl_info di;
    if (!dladdr((void*)&write, &di)) exit(56);
    if (!contains(di.dli_fname, "libc.so")) exit(57);
    if (!di.dli_sname || !str_eq(di.dli_sname, "write")) exit(58);
    out("dladdr ok\n");

    // 8) /proc/self/status e /proc/self/cmdline sintéticos
    int sfd = open("/proc/self/status", 0);
    if (sfd < 0) exit(59);
    long sn = read(sfd, g_maps, sizeof(g_maps) - 1);
    close(sfd);
    if (sn <= 0) exit(60);
    g_maps[sn] = 0;
    if (!contains(g_maps, "Name:") || !contains(g_maps, "Threads:")) exit(61);
    int cfd = open("/proc/self/cmdline", 0);
    if (cfd < 0) exit(62);
    long cn = read(cfd, g_maps, sizeof(g_maps) - 1);
    close(cfd);
    if (cn <= 0) exit(63);
    g_maps[cn] = 0;
    if (g_maps[0] != '/') exit(64);
    out("proc ok\n");

    out(msg_ok);
    exit(0);
}
