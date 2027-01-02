// Fixture G3 "proc": arquivos sinteticos de /proc + sysinfo/getrusage +
// nomes de thread (prctl PR_SET_NAME/PR_GET_NAME e pthread_*name_np, que no
// bionic leem /proc/self/task/<tid>/comm).
//   1) /proc/self/stat (pid 1000, comm "(probe)", estado R, 52 campos)
//   2) /proc/self/statm (paginas > 0)
//   3) /proc/self/limits ("Max open files", "Max stack size")
//   4) /proc/self/status (Tgid/State/VmSize/Threads/CapEff)
//   5) /proc/self/comm + /proc/self/task/<tid>/comm + pthread_setname_np/
//      pthread_getname_np (worker "hbworker") + prctl na main
//   6) sysinfo e getrusage
// Saida esperada: "proc ok\n"; exit(31). Falhas: 221..229.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c proc_probe_aarch64.c -o proc_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc proc_probe.o -o proc_probe_aarch64.elf

struct sysinfo {
    long uptime;
    unsigned long loads[3];
    unsigned long totalram;
    unsigned long freeram;
    unsigned long sharedram;
    unsigned long bufferram;
    unsigned long totalswap;
    unsigned long freeswap;
    unsigned short procs;
    unsigned long totalhigh;
    unsigned long freehigh;
    unsigned int mem_unit;
    char _f[0];
};
struct rusage {
    long ru[18];
};

extern long read(int fd, void* buf, unsigned long count);
extern long write(int fd, const void* buf, unsigned long count);
extern int open(const char* path, int flags);
extern int close(int fd);
extern int sched_yield(void);
extern int pthread_create(void* thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);
extern unsigned long pthread_self(void);
extern int pthread_setname_np(unsigned long thread, const char* name);
extern int pthread_getname_np(unsigned long thread, char* name, unsigned long len);
extern long syscall(long number, ...);
extern int sysinfo(struct sysinfo* info);
extern int getrusage(int who, struct rusage* ru);
extern int prctl(int option, ...);
extern void exit(int code) __attribute__((noreturn));

#define PR_SET_NAME 15
#define PR_GET_NAME 16
#define SYS_gettid 178

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static unsigned long slen(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    return n;
}

static int str_eq(const char* a, const char* b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static int contains(const char* hay, const char* needle) {
    if (!hay || !needle || !*needle) return 0;
    for (; *hay; hay++) {
        const char* h = hay;
        const char* n = needle;
        while (*h && *n && *h == *n) {
            h++;
            n++;
        }
        if (!*n) return 1;
    }
    return 0;
}

static char g_buf[8192];

static long read_file(const char* path) {
    int fd = open(path, 0);
    if (fd < 0) return -1;
    long n = read(fd, g_buf, sizeof(g_buf) - 1);
    close(fd);
    if (n < 0) return -1;
    g_buf[n] = 0;
    return n;
}

static void u64_to_str(char* dst, unsigned long v) {
    char tmp[24];
    int n = 0;
    if (v == 0) {
        dst[0] = '0';
        dst[1] = 0;
        return;
    }
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    for (int i = 0; i < n; i++) dst[i] = tmp[n - 1 - i];
    dst[n] = 0;
}

static volatile long g_tid = 0;
static volatile int g_started = 0;

static void* worker(void* arg) {
    (void)arg;
    g_tid = syscall(SYS_gettid);
    pthread_setname_np(pthread_self(), "hbworker");
    g_started = 1;
    for (int i = 0; i < 40; i++) sched_yield();
    return 0;
}

void _start(void) {
    // 1) /proc/self/stat: pid 1000, comm (probe), estado R, 52 campos.
    if (read_file("/proc/self/stat") <= 0) exit(221);
    if (!contains(g_buf, "1000 (probe) R ")) exit(221);
    int fields = 0;
    for (const char* p = g_buf; *p; p++) {
        if (*p == ' ' && p[1] && p[1] != '\n' && p[1] != ' ') fields++;
    }
    if (fields < 51) exit(222);

    // 2) /proc/self/statm: "size resident ..." com size > 100 paginas.
    if (read_file("/proc/self/statm") <= 0) exit(222);
    long size_pages = 0;
    for (const char* p = g_buf; *p >= '0' && *p <= '9'; p++) size_pages = size_pages * 10 + (*p - '0');
    if (size_pages < 100) exit(222);

    // 3) /proc/self/limits.
    if (read_file("/proc/self/limits") <= 0) exit(223);
    if (!contains(g_buf, "Max open files") || !contains(g_buf, "Max stack size")) exit(223);

    // 4) /proc/self/status.
    if (read_file("/proc/self/status") <= 0) exit(224);
    if (!contains(g_buf, "Tgid:\t1000") || !contains(g_buf, "State:\tR ")) exit(224);
    if (!contains(g_buf, "VmSize:") || !contains(g_buf, "Threads:") || !contains(g_buf, "CapEff:")) exit(224);

    // 5a) /proc/self/comm (nome default "probe\n").
    if (read_file("/proc/self/comm") <= 0) exit(225);
    if (!str_eq(g_buf, "probe\n")) exit(225);

    // 5b) Worker: pthread_setname_np -> prctl -> /proc/self/task/<tid>/comm;
    //     main le via pthread_getname_np e pelo /proc.
    unsigned long th = 0;
    if (pthread_create(&th, 0, worker, 0) != 0) exit(225);
    while (!g_started) sched_yield();
    char name[32];
    if (pthread_getname_np(th, name, sizeof(name)) != 0) exit(226);
    if (!str_eq(name, "hbworker")) exit(226);
    char path[64] = "/proc/self/task/";
    char num[24];
    u64_to_str(num, (unsigned long)g_tid);
    unsigned long plen = slen(path);
    for (unsigned long i = 0; num[i]; i++) path[plen + i] = num[i];
    plen += slen(num);
    path[plen++] = '/';
    path[plen++] = 'c';
    path[plen++] = 'o';
    path[plen++] = 'm';
    path[plen++] = 'm';
    path[plen] = 0;
    if (read_file(path) <= 0) exit(226);
    if (!str_eq(g_buf, "hbworker\n")) exit(226);
    if (pthread_join((void*)th, 0) != 0) exit(226);

    // 5c) prctl direto na main: PR_SET_NAME / PR_GET_NAME e /proc/self/comm.
    char mbuf[16];
    if (prctl(PR_SET_NAME, "mainx", 0, 0, 0) != 0) exit(227);
    for (int i = 0; i < 16; i++) mbuf[i] = '?';
    if (prctl(PR_GET_NAME, mbuf, 0, 0, 0) != 0) exit(227);
    if (!str_eq(mbuf, "mainx")) exit(227);
    if (read_file("/proc/self/comm") <= 0) exit(227);
    if (!str_eq(g_buf, "mainx\n")) exit(227);

    // 6) sysinfo e getrusage.
    struct sysinfo si;
    for (unsigned long i = 0; i < sizeof(si); i++) ((char*)&si)[i] = 0x5A;
    if (sysinfo(&si) != 0) exit(228);
    if (si.procs < 1 || si.mem_unit != 1 || si.totalram == 0 || si.freeram == 0) exit(228);
    struct rusage ru;
    for (unsigned long i = 0; i < sizeof(ru); i++) ((char*)&ru)[i] = 0x5A;
    if (getrusage(0, &ru) != 0) exit(229);
    if (ru.ru[0] != 0 || ru.ru[1] != 0) exit(229);

    out("proc ok\n");
    exit(31);
}
