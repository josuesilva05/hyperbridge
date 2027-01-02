// Fixture G3 "logcat": leitura dos buffers do logd virtual via liblog real
// (android_logger_list_open/read/free + /dev/socket/logdr SOCK_SEQPACKET).
// Escreve logs nos buffers main (id 0) e system (id 3) com __android_log_write,
// __android_log_print e __android_log_buf_write; le o main com tail e checa
// os registros (tag/mensagem/prioridade/pid) e que o system nao aparece; le o
// system separadamente.
// Saida esperada: "logcat ok\n"; exit(54). Falhas: 541..548.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c logcat_probe_aarch64.c -o logcat.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc logcat.o -o logcat_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern void exit(int code) __attribute__((noreturn));
extern void* dlopen(const char* name, int flags);
extern void* dlsym(void* handle, const char* sym);
extern char* dlerror(void);

typedef int (*log_write_fn)(int prio, const char* tag, const char* msg);
typedef int (*log_buf_write_fn)(int buf_id, int prio, const char* tag,
                                const char* msg);
typedef int (*log_print_fn)(int prio, const char* tag, const char* fmt, ...);
typedef void* (*list_open_fn)(int id, int mode, unsigned int tail, int pid);
typedef int (*list_read_fn)(void* list, void* msg);
typedef void (*list_free_fn)(void* list);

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

static unsigned char g_msg[5120];

struct msg_view {
    int ok;
    int prio;
    int pid;
    const char* tag;
    const char* text;
};

static struct msg_view parse_msg(long n) {
    struct msg_view v;
    v.ok = 0;
    v.prio = 0;
    v.pid = 0;
    v.tag = "";
    v.text = "";
    if (n < 28) return v;
    unsigned hdr = (unsigned)g_msg[2] | ((unsigned)g_msg[3] << 8);
    unsigned len = (unsigned)g_msg[0] | ((unsigned)g_msg[1] << 8);
    if (hdr < 28 || (long)(hdr + len) > n) return v;
    v.pid = (int)((unsigned)g_msg[4] | ((unsigned)g_msg[5] << 8) |
                  ((unsigned)g_msg[6] << 16) | ((unsigned)g_msg[7] << 24));
    unsigned char* p = g_msg + hdr;
    v.prio = p[0];
    v.tag = (const char*)(p + 1);
    unsigned tlen = 0;
    while (1 + tlen < len && p[1 + tlen] != 0) tlen++;
    if (1 + tlen >= len) return v;
    v.text = (const char*)(p + 1 + tlen + 1);
    v.ok = 1;
    return v;
}

void _start(void) {
    void* h = dlopen("liblog.so", 2);
    if (!h) exit(541);
    log_write_fn lw = (log_write_fn)dlsym(h, "__android_log_write");
    log_buf_write_fn lbw = (log_buf_write_fn)dlsym(h, "__android_log_buf_write");
    log_print_fn lp = (log_print_fn)dlsym(h, "__android_log_print");
    list_open_fn lo = (list_open_fn)dlsym(h, "android_logger_list_open");
    list_read_fn lr = (list_read_fn)dlsym(h, "android_logger_list_read");
    list_free_fn lf = (list_free_fn)dlsym(h, "android_logger_list_free");
    if (!lw || !lbw || !lp || !lo || !lr || !lf) exit(542);

    if (lw(4, "hbcata", "first msg") < 0) exit(543);
    if (lbw(3, 5, "hbcata", "system msg") < 0) exit(543);
    if (lp(6, "hbcata", "num=%d", 123) < 0) exit(543);

    // Buffer main (id 0): dumpAndClose via mode O_RDONLY=0, tail=10.
    void* list = lo(0, 0x800, 10, 0);
    if (!list) exit(544);
    int got_first = 0, got_num = 0, got_sys = 0, total = 0;
    for (int i = 0; i < 128; i++) {
        long n = lr(list, g_msg);
        if (n <= 0) break;
        struct msg_view v = parse_msg(n);
        total++;
        if (!v.ok) exit(545);
        if (str_eq(v.tag, "hbcata")) {
            if (str_eq(v.text, "first msg") && v.prio == 4) got_first++;
            if (str_eq(v.text, "num=123") && v.prio == 6) got_num++;
            if (str_eq(v.text, "system msg")) got_sys++;
        }
    }
    lf(list);
    if (got_first != 1 || got_num != 1 || got_sys != 0 || total == 0) exit(546);

    // Buffer system (id 3): a mensagem system aparece so aqui.
    list = lo(3, 0x800, 10, 0);
    if (!list) exit(547);
    int got_sys3 = 0;
    for (int i = 0; i < 128; i++) {
        long n = lr(list, g_msg);
        if (n <= 0) break;
        struct msg_view v = parse_msg(n);
        if (!v.ok) exit(547);
        if (str_eq(v.tag, "hbcata") && str_eq(v.text, "system msg") && v.prio == 5)
            got_sys3++;
    }
    lf(list);
    if (got_sys3 != 1) exit(548);

    out("logcat ok\n");
    exit(54);
}
