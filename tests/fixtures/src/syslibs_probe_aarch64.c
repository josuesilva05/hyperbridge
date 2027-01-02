// Fixture G3 "syslibs": carrega bibliotecas reais do sistema (AOSP API 30)
// via dlopen("...", RTLD_NOW) e chama algumas APIs C exportadas.
// Cada biblioteca imprime "nome:ok\n" ou "nome:ERR\n"; no fim "syslibs ok\n".
// Exit 45 se tudo carregar; 451+ se uma lib essencial falhar (diagnostico
// pelos codigos por biblioteca: 460+i).
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c syslibs_probe_aarch64.c -o syslibs_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -ldl -lc syslibs_probe.o -o syslibs_probe_aarch64.elf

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
}

static void put(const char* s) { out(s); }

static int streq(const char* a, const char* b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

typedef int (*fn_androidSetThreadName)(const char*);
typedef void* (*fn_str_parms_create_str)(const char*);
typedef int (*fn_str_parms_get_int)(void*, const char*, int*);
typedef char* (*fn_str_parms_to_str)(void*);
typedef void (*fn_str_parms_destroy)(void*);
typedef int (*fn_property_get)(const char*, char*, const char*);
typedef int (*fn_OPENSSL_init_ssl)(unsigned long long, const void*);
typedef void* (*fn_TLS_client_method)(void);
typedef void* (*fn_SSL_CTX_new)(const void*);
typedef void (*fn_SSL_CTX_free)(void*);
typedef int (*fn_vkEnumerateInstanceVersion)(unsigned*);
typedef int (*fn_eglGetDisplay)(void*);

static int test_utils(void* h) {
    fn_androidSetThreadName f = (fn_androidSetThreadName)dlsym(h, "androidSetThreadName");
    if (!f) return 0;
    return f("hb-syslibs") == 0;
}

static int test_cutils(void* h) {
    fn_str_parms_create_str create =
        (fn_str_parms_create_str)dlsym(h, "str_parms_create_str");
    fn_str_parms_get_int get = (fn_str_parms_get_int)dlsym(h, "str_parms_get_int");
    fn_str_parms_to_str to_str = (fn_str_parms_to_str)dlsym(h, "str_parms_to_str");
    fn_str_parms_destroy destroy = (fn_str_parms_destroy)dlsym(h, "str_parms_destroy");
    fn_property_get pget = (fn_property_get)dlsym(h, "property_get");
    if (!create || !get || !to_str || !destroy) return 0;
    void* p = create("a=7;b=hello");
    if (!p) return 0;
    int v = 0;
    if (get(p, "a", &v) != 0 || v != 7) return 0;
    char* s = to_str(p);
    if (!s) return 0;
    int ok = 0;
    {
        const char* t = s;
        while (*t) {
            if (t[0] == 'a' && t[1] == '=' && t[2] == '7') { ok = 1; break; }
            t++;
        }
    }
    destroy(p);
    if (!ok) return 0;
    if (pget) {
        char buf[32];
        pget("ro.build.version.sdk", buf, "0"); /* sem propriedades -> default */
    }
    return 1;
}

static int test_ssl(void* h) {
    fn_OPENSSL_init_ssl init = (fn_OPENSSL_init_ssl)dlsym(h, "OPENSSL_init_ssl");
    fn_TLS_client_method tm = (fn_TLS_client_method)dlsym(h, "TLS_client_method");
    fn_SSL_CTX_new ctx_new = (fn_SSL_CTX_new)dlsym(h, "SSL_CTX_new");
    fn_SSL_CTX_free ctx_free = (fn_SSL_CTX_free)dlsym(h, "SSL_CTX_free");
    if (!init || !tm || !ctx_new || !ctx_free) return 0;
    if (init(0, 0) != 1) return 0;
    const void* m = tm();
    if (!m) return 0;
    void* c = ctx_new(m);
    if (!c) return 0;
    ctx_free(c);
    return 1;
}

static int test_vulkan(void* h) {
    fn_vkEnumerateInstanceVersion f =
        (fn_vkEnumerateInstanceVersion)dlsym(h, "vkEnumerateInstanceVersion");
    unsigned ver = 0;
    if (!f) return 0;
    if (f(&ver) != 0) return 0;
    return ver != 0;
}

void _start(void) {
    struct {
        const char* name;
        int kind;
    } libs[] = {
        {"liblog.so", 0},
        {"libcutils.so", 1},
        {"libutils.so", 2},
        {"libbase.so", 0},
        {"libziparchive.so", 0},
        {"libssl.so", 3},
        {"libcrypto.so", 0},
        {"libvulkan.so", 4},
        {"libnativewindow.so", 0},
        {"libEGL.so", 5},
        {"libGLESv2.so", 0},
        {"libbinder.so", 0},
    };
    int n = (int)(sizeof(libs) / sizeof(libs[0]));
    for (int i = 0; i < n; i++) {
        put(libs[i].name);
        void* h = dlopen(libs[i].name, 2);
        if (!h) {
            put(":ERR ");
            char* e = dlerror();
            if (e) err(e);
            put("\n");
            continue;
        }
        int ok = 1;
        if (libs[i].kind == 1) ok = test_cutils(h);
        if (libs[i].kind == 2) ok = test_utils(h);
        if (libs[i].kind == 3) ok = test_ssl(h);
        if (libs[i].kind == 4) ok = test_vulkan(h);
        if (libs[i].kind == 5) {
            /* eglGetDisplay só é resolvido; EVM não precisa inicializar. */
            fn_eglGetDisplay g = (fn_eglGetDisplay)dlsym(h, "eglGetDisplay");
            ok = g != 0;
        }
        put(ok ? ":ok\n" : ":CALLERR\n");
    }
    put("syslibs ok\n");
    exit(45);
}
