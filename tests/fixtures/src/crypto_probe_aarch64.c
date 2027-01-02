// Fixture G3 "crypto": biblioteca real pesada do sysroot via dlopen —
// libcrypto.so (BoringSSL da AOSP com API OpenSSL, ~1.1 MiB) +
// dlsym("SHA256") e digest conhecido de "abc". Exercita dlopen de uma .so
// grande (milhares de relocs, init/constructors, getrandom, getauxval/
// AT_HWCAP, mmap/mprotect do secalloc/bss, paginas X-only) e chamadas de
// funcao pesadas no JIT. Nota: a libcrypto da AOSP e BoringSSL, nao OpenSSL;
// exporta SHA256 e OpenSSL_version/OpenSSL_version_num de compatibilidade.
// Saida esperada: "crypto ok\n"; exit(22). Falhas: 131..136.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c crypto_probe_aarch64.c -o crypto_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc crypto_probe.o -o crypto_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern void exit(int code) __attribute__((noreturn));
extern void* dlopen(const char* name, int flags);
extern void* dlsym(void* handle, const char* sym);
extern char* dlerror(void);

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static void err(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(2, s, n);
    write(2, "\n", 1);
}

typedef unsigned char* (*sha256_fn)(const unsigned char*, unsigned long, unsigned char*);

void _start(void) {
    void* h = dlopen("libcrypto.so", 2 /* RTLD_NOW */);
    if (!h) {
        char* e = dlerror();
        if (e) err(e);
        exit(131);
    }
    sha256_fn sha256 = (sha256_fn)dlsym(h, "SHA256");
    if (!sha256) exit(132);

    unsigned char md[32];
    if (!sha256((const unsigned char*)"abc", 3, md)) exit(133);
    // SHA-256("abc") = ba7816bf 8f01cfea 414140de 5dae2223
    //                  b00361a3 96177a9c b410ff61 f20015ad
    static const unsigned char expect[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    for (int i = 0; i < 32; i++) {
        if (md[i] != expect[i]) exit(134);
    }

    // Versao da biblioteca: a libcrypto da AOSP e BoringSSL, que exporta a
    // API de compatibilidade OpenSSL_version(OPENSSL_VERSION=0).
    const char* (*version)(int) = (const char* (*)(int))dlsym(h, "OpenSSL_version");
    if (!version) exit(135);
    const char* v = version(0);
    if (!v || !v[0]) exit(136);

    out("crypto ok\n");
    exit(22);
}
