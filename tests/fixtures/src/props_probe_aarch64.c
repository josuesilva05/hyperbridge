// Fixture G3 "props": area de propriedades real do bionic API 30 via
// /dev/__properties__ gerada pelo kernel (property_info + properties_serial +
// area de contexto): __system_property_get/find/foreach/read_callback.
// Saida esperada: "props ok\n"; exit(63). Falhas: 751..779.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c props_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc p.o -o props_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern void exit(int code) __attribute__((noreturn));

extern void __system_properties_init(void);
extern int __system_property_get(const char* name, char* value);
extern const void* __system_property_find(const char* name);
extern int __system_property_foreach(void (*propfn)(const void* pi, void* cookie), void* cookie);
extern void __system_property_read_callback(
    const void* pi,
    void (*callback)(void* cookie, const char* name, const char* value, unsigned int serial),
    void* cookie);

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int streq(const char* a, const char* b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static int slen(const char* s) {
    int n = 0;
    while (s[n]) n++;
    return n;
}

static int g_count = 0;
static void count_cb(const void* pi, void* cookie) {
    (void)pi;
    (void)cookie;
    g_count++;
}

static char g_name[128];
static char g_value[128];
static void read_cb(void* cookie, const char* name, const char* value, unsigned int serial) {
    (void)cookie;
    int i = 0;
    while (name[i] && i < 127) {
        g_name[i] = name[i];
        i++;
    }
    g_name[i] = 0;
    int j = 0;
    while (value[j] && j < 127) {
        g_value[j] = value[j];
        j++;
    }
    g_value[j] = 0;
    if (serial == 0 && value[0] != 0) exit(769);
}

static void chk(const char* key, const char* expected, int fail) {
    char buf[128];
    for (int i = 0; i < 128; i++) buf[i] = 0xFF;
    int n = __system_property_get(key, buf);
    if (n != slen(expected)) exit(fail);
    if (!streq(buf, expected)) exit(fail);
}

void _start(void) {
    __system_properties_init();
    chk("ro.build.version.sdk", "30", 751);
    chk("ro.build.version.release", "11", 752);
    chk("ro.build.version.codename", "REL", 753);
    chk("ro.product.model", "HyperBridge", 754);
    chk("ro.product.device", "generic_arm64", 755);
    chk("ro.build.fingerprint",
        "Android/hyperbridge/generic_arm64:11/RP1A/200720.009/1:userdebug/test-keys", 756);
    chk("ro.debuggable", "1", 757);
    chk("ro.hardware", "hyperbridge", 758);
    chk("persist.sys.timezone", "UTC", 759);
    chk("sys.boot_completed", "1", 760);
    chk("init.svc.adbd", "stopped", 761);

    // Propriedade inexistente: retorna 0 e zera o buffer.
    char buf[128];
    for (int i = 0; i < 128; i++) buf[i] = 'X';
    int n = __system_property_get("does.not.exist", buf);
    if (n != 0 || buf[0] != 0) exit(762);

    // __system_property_find acha os ponteiros e rejeita inexistentes.
    const void* pi = __system_property_find("ro.product.model");
    if (!pi) exit(763);
    if (__system_property_find("nope.nope") != 0) exit(763);

    // read_callback entrega nome completo, valor e serial com tamanho.
    __system_property_read_callback(pi, read_cb, 0);
    if (!streq(g_name, "ro.product.model") || !streq(g_value, "HyperBridge"))
        exit(764);

    // foreach percorre todas as propriedades da area sintetica (23).
    g_count = 0;
    if (__system_property_foreach(count_cb, 0) != 0) exit(765);
    if (g_count != 23) exit(766);

    out("props ok\n");
    exit(63);
}
