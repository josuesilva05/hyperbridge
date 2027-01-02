// Fixture G3 "syslibs2": dlopen de bibliotecas de sistema mais pesadas
// (C++/binder/HIDL/EGL): libsync, libui, libgui, libinput e libOpenSLES
// (cadeia libwilhelm), mais chamada basica de slCreateEngine/Destroy.
// Saida esperada: "syslibs2 ok\n"; exit(62). Falhas: 621..626.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c syslibs2_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc -ldl p.o -o syslibs2_probe_aarch64.elf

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

struct SLObjectItf_;
typedef const struct SLObjectItf_* const* SLObjectItf;
struct SLObjectItf_ {
    int (*Realize)(SLObjectItf self, int async);
    int (*Resume)(SLObjectItf self);
    int (*GetState)(SLObjectItf self, int* pState);
    int (*GetInterface)(SLObjectItf self, const void* iid, void* pInterface);
    int (*Destroy)(SLObjectItf self);
};
typedef int (*fn_slCreateEngine)(SLObjectItf* pEngine, unsigned numOptions,
                                 const void* pEngineOptions, unsigned numInterfaces,
                                 const void* pInterfaceIds, const void* pInterfaceRequired);

void _start(void) {
    struct {
        const char* name;
        const char* sym;
    } libs[] = {
        {"libsync.so", "sync_file_info"},
        {"libui.so", "_Z11decodeRange19android_dataspace_t"},
        {"libgui.so", "_ZN20DebugEGLImageTracker11getInstanceEv"},
        {"libinput.so", "_ZN7android10InputEvent6nextIdEv"},
    };
    int n = (int)(sizeof(libs) / sizeof(libs[0]));
    for (int i = 0; i < n; i++) {
        out(libs[i].name);
        void* h = dlopen(libs[i].name, 2);
        if (!h) {
            out(":ERR ");
            char* e = dlerror();
            if (e) out(e);
            out("\n");
            exit(621 + i);
        }
        void* f = dlsym(h, libs[i].sym);
        if (!f) {
            out(":SYMERR\n");
            exit(621 + i);
        }
        out(":ok\n");
    }
    // libOpenSLES depende de libmedia -> libandroidicu (ausente no system
    // partition sem APEX com.android.i18n): deve falhar de forma limpa com
    // dlerror; se disponivel, exercita slCreateEngine/Destroy.
    void* h = dlopen("libOpenSLES.so", 2);
    if (h) {
        fn_slCreateEngine create = (fn_slCreateEngine)dlsym(h, "slCreateEngine");
        if (!create) exit(626);
        SLObjectItf eng = 0;
        if (create(&eng, 0, 0, 0, 0, 0) != 0 || !eng) exit(626);
        if ((*eng)->Destroy(eng) != 0) exit(626);
    } else if (!dlerror()) {
        exit(626);
    }
    out("syslibs2 ok\n");
    exit(62);
}
