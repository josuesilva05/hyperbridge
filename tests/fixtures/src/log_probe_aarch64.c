// Fixture G3 "log": liblog.so real (dlopen) + logd virtual do kernel.
// __android_log_write / __android_log_print / __android_log_buf_write abrem
// um socket AF_UNIX SOCK_DGRAM, conectam em /dev/socket/logdw e escrevem o
// datagrama binario de log; o kernel captura em android_log_raw.
// Saida esperada: "log ok\n"; exit(44). Falhas: 451..456.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c log_probe_aarch64.c -o log_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc log_probe.o -o log_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern void exit(int code) __attribute__((noreturn));
extern void* dlopen(const char* name, int flags);
extern void* dlsym(void* handle, const char* sym);
extern char* dlerror(void);

typedef int (*log_write_fn)(int prio, const char* tag, const char* msg);
typedef int (*log_buf_write_fn)(int buf_id, int prio, const char* tag, const char* msg);
typedef int (*log_print_fn)(int prio, const char* tag, const char* fmt, ...);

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

#define LOG_ID_SYSTEM 3
#define LOG_PRI_INFO 4
#define LOG_PRI_WARN 5

void _start(void) {
    void* h = dlopen("liblog.so", 2);
    if (!h) {
        err("dlopen: ");
        char* e = dlerror();
        if (e) err(e);
        err("\n");
        exit(451);
    }
    log_write_fn log_write = (log_write_fn)dlsym(h, "__android_log_write");
    log_buf_write_fn log_buf_write =
        (log_buf_write_fn)dlsym(h, "__android_log_buf_write");
    log_print_fn log_print = (log_print_fn)dlsym(h, "__android_log_print");
    if (!log_write || !log_buf_write || !log_print) exit(452);

    if (log_write(LOG_PRI_INFO, "hbtag", "hello log") < 0) exit(453);
    if (log_print(LOG_PRI_WARN, "hbtag", "value=%d", 42) < 0) exit(454);
    if (log_buf_write(LOG_ID_SYSTEM, 6, "hbbuf", "system msg") < 0) exit(455);

    out("log ok\n");
    exit(44);
}
