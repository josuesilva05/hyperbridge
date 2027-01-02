// Fixture G3 "dir": opendir/readdir/closedir (getdents64 + openat de
// diretorio no kernel) sobre o sysroot.
//   - /system/lib64 deve conter libc.so, libm.so e libz.so
//   - /system/bin deve conter linker64
//   - diretorio inexistente -> opendir devolve NULL
// Saida esperada: "dir ok\n"; exit(19). Falhas: 101..106.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c dir_probe_aarch64.c -o dir_probe.o
//   ld.lld -m aarch64elf -pie --dynamic-linker=/system/bin/linker64 \
//         --no-as-needed -L<sysroot>/system/lib64 -lc dir_probe.o \
//         -o dir_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern void exit(int code) __attribute__((noreturn));

struct dirent {
    unsigned long d_ino;
    long d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[256];
};
extern void* opendir(const char* name);
extern struct dirent* readdir(void* dir);
extern int closedir(void* dir);

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int str_eq(const char* a, const char* b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

// Le o diretorio e devolve bitmask de nomes encontrados (bit0=libc.so,
// bit1=libm.so, bit2=libz.so, bit3=linker64); conta entradas em *count.
static unsigned list_dir(const char* path, int* count, int* saw_dot) {
    void* d = opendir(path);
    if (!d) return 0;
    unsigned mask = 0;
    int n = 0;
    struct dirent* e;
    while ((e = readdir(d)) != 0) {
        n++;
        if (str_eq(e->d_name, ".")) *saw_dot = 1;
        if (str_eq(e->d_name, "libc.so")) mask |= 1;
        if (str_eq(e->d_name, "libm.so")) mask |= 2;
        if (str_eq(e->d_name, "libz.so")) mask |= 4;
        if (str_eq(e->d_name, "linker64")) mask |= 8;
    }
    closedir(d);
    *count = n;
    return mask;
}

void _start(void) {
    int n = 0;
    int dot = 0;
    unsigned mask = list_dir("/system/lib64", &n, &dot);
    if (!dot) exit(101);
    if (n < 3) exit(102);
    if ((mask & 7) != 7) exit(103);

    int n2 = 0;
    int dot2 = 0;
    unsigned mask2 = list_dir("/system/bin", &n2, &dot2);
    if (!(mask2 & 8)) exit(104);

    if (opendir("/no/such/dir") != 0) exit(105);

    out("dir ok\n");
    exit(19);
}
