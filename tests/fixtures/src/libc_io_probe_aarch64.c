// Fixture G3 "libc-io": mais cobertura de libc real —
//   - snprintf (stdio formatting)
//   - fopen/fread/fclose em arquivo do sysroot (/system/build.prop)
//   - qsort com função de comparação (chamada de volta pelo libc)
// Saída esperada: "io ok\n"; exit(16).
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c libc_io_probe_aarch64.c -o libc_io_probe.o
//   ld.lld -m aarch64elf -pie --dynamic-linker=/system/bin/linker64 \
//         --no-as-needed -L<sysroot>/system/lib64 -lc libc_io_probe.o \
//         -o libc_io_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern int snprintf(char* buf, unsigned long size, const char* fmt, ...);
extern void* fopen(const char* path, const char* mode);
extern unsigned long fread(void* ptr, unsigned long size, unsigned long nmemb, void* stream);
extern int fclose(void* stream);
extern void qsort(void* base, unsigned long nmemb, unsigned long size,
                  int (*compar)(const void*, const void*));
extern void exit(int code) __attribute__((noreturn));

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static char g_file_buf[256];

static int cmp_int(const void* a, const void* b) {
    int x = *(const int*)a;
    int y = *(const int*)b;
    return (x > y) - (x < y);
}

void _start(void) {
    // 1) snprintf
    char sbuf[32];
    int n = snprintf(sbuf, sizeof(sbuf), "v=%d", 7);
    if (n != 3) exit(71);
    if (sbuf[0] != 'v' || sbuf[1] != '=' || sbuf[2] != '7' || sbuf[3] != 0) exit(72);

    // 2) stdio de arquivo no sysroot: lê /system/build.prop
    void* f = fopen("/system/build.prop", "r");
    if (!f) exit(73);
    unsigned long got = fread(g_file_buf, 1, sizeof(g_file_buf) - 1, f);
    fclose(f);
    if (got == 0) exit(74);
    g_file_buf[got] = 0;
    int has_eq = 0;
    for (unsigned long i = 0; i < got; i++) {
        if (g_file_buf[i] == '=') {
            has_eq = 1;
            break;
        }
    }
    if (!has_eq) exit(75);

    // 3) qsort com callback de comparação
    int arr[6] = {5, 1, 4, 2, 6, 3};
    qsort(arr, 6, sizeof(int), cmp_int);
    for (int i = 0; i < 6; i++) {
        if (arr[i] != i + 1) exit(76);
    }

    out("io ok\n");
    exit(16);
}
