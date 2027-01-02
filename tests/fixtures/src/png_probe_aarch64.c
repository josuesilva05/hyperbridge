// Fixture G3 "png": dlopen de uma biblioteca C++ do AOSP (libpng.so) cujas
// dependencias DT_NEEDED incluem libc++.so e libz.so -> o linker carrega a
// cadeia (libpng -> libc++ -> libc; libpng -> libz), roda constructors C++ e
// dlsym no handle de libpng tambem encontra simbolos das dependencias
// (zlib: crc32/zlibVersion). Valida png_access_version_number e png_sig_cmp.
// Saida esperada: "png ok\n"; exit(28). Falhas: 191..196.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c png_probe_aarch64.c -o png_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc -ldl png_probe.o \
//         -o png_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern void exit(int code) __attribute__((noreturn));
extern void* dlopen(const char* name, int flags);
extern void* dlsym(void* handle, const char* sym);

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int mem_eq(const void* a, const void* b, unsigned long n) {
    const unsigned char* x = (const unsigned char*)a;
    const unsigned char* y = (const unsigned char*)b;
    for (unsigned long i = 0; i < n; i++) {
        if (x[i] != y[i]) return 0;
    }
    return 1;
}

typedef unsigned long (*access_fn)(void);
typedef int (*sig_cmp_fn)(const unsigned char*, unsigned long, unsigned long);
typedef unsigned long (*crc32_fn)(unsigned long, const unsigned char*, unsigned int);
typedef const char* (*zver_fn)(void);

void _start(void) {
    void* h = dlopen("libpng.so", 2 /* RTLD_NOW */);
    if (!h) exit(191);

    access_fn access = (access_fn)dlsym(h, "png_access_version_number");
    if (!access) exit(192);
    unsigned long ver = access();
    // libpng 1.6.x -> 106xx; exige >= 1.6.
    if (ver < 10600 || ver >= 20000) exit(193);

    sig_cmp_fn sig_cmp = (sig_cmp_fn)dlsym(h, "png_sig_cmp");
    if (!sig_cmp) exit(194);
    static const unsigned char png_sig[8] = {0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a};
    if (sig_cmp(png_sig, 0, 8) != 0) exit(194);
    if (sig_cmp((const unsigned char*)"notapng", 0, 7) == 0) exit(194);
    static const unsigned char jpeg_sig[3] = {0xff, 0xd8, 0xff};
    if (sig_cmp(jpeg_sig, 0, 3) == 0) exit(194);

    // Simbolos das dependencias via handle de libpng: libz (crc32 = 0xCBF43926
    // para "123456789").
    crc32_fn crc = (crc32_fn)dlsym(h, "crc32");
    if (!crc) exit(195);
    unsigned long c = crc(0, (const unsigned char*)"123456789", 9);
    if (c != 0xCBF43926UL) exit(195);
    zver_fn zver = (zver_fn)dlsym(h, "zlibVersion");
    if (!zver) exit(196);
    const char* zv = zver();
    if (!zv || zv[0] != '1') exit(196);

    // png_sig_cmp parcial: comeca em 0 e compara so os 4 primeiros bytes.
    if (sig_cmp(png_sig, 0, 4) != 0) exit(196);

    out("png ok\n");
    exit(28);
}
