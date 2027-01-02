// Fixture G3 "props-exec-helper": processo novo (pos-exec) que confere uma
// propriedade definida via __system_property_set por outro processo e uma
// propriedade sintetica padrao. Sai 77 se correto, 78/79 se nao.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c props_exec_helper_aarch64.c -o h.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc h.o -o props_exec_helper_aarch64.elf

extern int __system_property_get(const char* name, char* value);
extern void exit(int code) __attribute__((noreturn));

static int str_eq(const char* a, const char* b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

void _start(void) {
    char buf[128];
    int n = __system_property_get("persist.hb.test", buf);
    if (n <= 0 || !str_eq(buf, "hello-prop")) exit(78);
    n = __system_property_get("ro.build.version.sdk", buf);
    if (n <= 0 || !str_eq(buf, "30")) exit(79);
    exit(77);
}
