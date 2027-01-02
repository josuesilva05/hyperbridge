// Fixture G3 "misc": syscalls diversas.
//   1) umask (padrao 022), getcwd/chdir.
//   2) getrlimit/setrlimit/prlimit64 (NOFILE, STACK, EINVAL).
//   3) /dev/urandom e /dev/random (bytes aleatorios distintos), /dev/zero
//      (zeros infinitos: nao da EOF).
//   4) statx (arquivo e diretorio: mask/tamanho/modo; ENOENT).
//   5) sched_setscheduler/sched_getparam/getpgid/setsid.
// Saida esperada: "misc ok\n"; exit(36). Falhas: 281..289.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c misc_probe_aarch64.c -o misc_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc misc_probe.o -o misc_probe_aarch64.elf

struct rlimit {
    unsigned long rlim_cur;
    unsigned long rlim_max;
};
struct statx_timestamp {
    long tv_sec;
    unsigned int tv_nsec;
    int pad;
};
struct statx {
    unsigned int stx_mask;
    unsigned int stx_blksize;
    unsigned long stx_attributes;
    unsigned int stx_nlink;
    unsigned int stx_uid;
    unsigned int stx_gid;
    unsigned short stx_mode;
    unsigned short pad1;
    unsigned long stx_ino;
    unsigned long stx_size;
    unsigned long stx_blocks;
    unsigned long stx_attributes_mask;
    struct statx_timestamp ts[4];
    unsigned int stx_rdev_major;
    unsigned int stx_rdev_minor;
    unsigned int stx_dev_major;
    unsigned int stx_dev_minor;
    unsigned long stx_mnt_id;
    unsigned int stx_dio_mem_align;
    unsigned int stx_dio_offset_align;
    unsigned long spare[12];
};
struct sched_param {
    int sched_priority;
};

extern long read(int fd, void* buf, unsigned long count);
extern long write(int fd, const void* buf, unsigned long count);
extern int open(const char* path, int flags);
extern int close(int fd);
extern int* __errno(void);
extern int getpid(void);
extern unsigned int umask(unsigned int mask);
extern char* getcwd(char* buf, unsigned long size);
extern int chdir(const char* path);
extern int getrlimit(int resource, struct rlimit* rlim);
extern int setrlimit(int resource, const struct rlimit* rlim);
extern int prlimit64(int pid, int resource, const struct rlimit* new_limit, struct rlimit* old_limit);
extern int statx(int dirfd, const char* pathname, int flags, unsigned int mask, struct statx* buf);
extern int sched_setscheduler(int pid, int policy, const struct sched_param* param);
extern int sched_getparam(int pid, struct sched_param* param);
extern int getpgid(int pid);
extern int setsid(void);
extern void exit(int code) __attribute__((noreturn));

#define AT_FDCWD (-100)
#define RLIMIT_STACK 3
#define RLIMIT_NOFILE 7
#define STATX_BASIC_STATS 0x7ff
#define STATX_SIZE 0x200
#define ENOENT 2
#define EINVAL 22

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

static int all_zero(const unsigned char* p, unsigned long n) {
    for (unsigned long i = 0; i < n; i++) {
        if (p[i] != 0) return 0;
    }
    return 1;
}

void _start(void) {
    // 1) umask e cwd.
    unsigned int t = umask(0077);
    if (t != 0022) exit(281);
    t = umask(0022);
    if (t != 0077) exit(281);
    t = umask(0022);
    if (t != 0022) exit(281);
    char cwd[64];
    char* p = getcwd(cwd, sizeof(cwd));
    if (p != cwd) exit(282);
    if (cwd[0] != '/') exit(282);
    if (chdir("/") != 0) exit(282);
    if (getcwd(cwd, sizeof(cwd)) != cwd) exit(282);
    if (cwd[0] != '/' ) exit(282);

    // 2) rlimits.
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) exit(283);
    if (rl.rlim_cur != 32768 || rl.rlim_max != 32768) exit(283);
    if (getrlimit(RLIMIT_STACK, &rl) != 0) exit(283);
    if (rl.rlim_cur != 8UL * 1024 * 1024) exit(283);
    struct rlimit n1 = {1024, 4096};
    if (setrlimit(RLIMIT_NOFILE, &n1) != 0) exit(283);
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) exit(283);
    if (rl.rlim_cur != 1024 || rl.rlim_max != 4096) exit(283);
    struct rlimit bad = {8192, 1024};
    *__errno() = 0;
    if (setrlimit(RLIMIT_NOFILE, &bad) != -1 || *__errno() != EINVAL) exit(284);
    struct rlimit n2 = {2048, 4096};
    struct rlimit old;
    if (prlimit64(0, RLIMIT_NOFILE, &n2, &old) != 0) exit(284);
    if (old.rlim_cur != 1024 || old.rlim_max != 4096) exit(284);
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0 || rl.rlim_cur != 2048) exit(284);
    *__errno() = 0;
    if (getrlimit(99, &rl) != -1 || *__errno() != EINVAL) exit(284);

    // 3) /dev/urandom, /dev/random, /dev/zero.
    unsigned char a[32];
    unsigned char b[32];
    int f = open("/dev/urandom", 0);
    if (f < 0) exit(285);
    if (read(f, a, sizeof(a)) != 32) exit(285);
    close(f);
    if (all_zero(a, sizeof(a))) exit(285);
    f = open("/dev/urandom", 0);
    if (f < 0) exit(285);
    if (read(f, b, sizeof(b)) != 32) exit(285);
    close(f);
    if (all_zero(b, sizeof(b))) exit(285);
    if (mem_eq(a, b, sizeof(a))) exit(285);
    f = open("/dev/random", 0);
    if (f < 0) exit(285);
    if (read(f, a, 16) != 16 || all_zero(a, 16)) exit(285);
    close(f);
    f = open("/dev/zero", 0);
    if (f < 0) exit(286);
    if (read(f, a, 16) != 16 || !all_zero(a, 16)) exit(286);
    if (read(f, a, 16) != 16 || !all_zero(a, 16)) exit(286); // nao da EOF
    if (write(f, "abc", 3) != 3) exit(286);
    close(f);

    // 4) statx.
    struct statx st;
    for (unsigned long i = 0; i < sizeof(st); i++) ((char*)&st)[i] = 0x5A;
    if (statx(AT_FDCWD, "/system/build.prop", 0, STATX_BASIC_STATS, &st) != 0) exit(287);
    if ((st.stx_mask & STATX_BASIC_STATS) != STATX_BASIC_STATS) exit(287);
    if ((st.stx_mask & STATX_SIZE) == 0) exit(287);
    if (st.stx_size == 0) exit(287);
    if ((st.stx_mode & 0xF000) != 0x8000) exit(287);
    if (st.stx_ino == 0) exit(287);
    struct statx st2;
    if (statx(AT_FDCWD, "/system/lib64", 0, STATX_BASIC_STATS, &st2) != 0) exit(287);
    if ((st2.stx_mode & 0xF000) != 0x4000) exit(287);
    *__errno() = 0;
    if (statx(AT_FDCWD, "/no/such/file", 0, STATX_BASIC_STATS, &st) != -1 || *__errno() != ENOENT) exit(287);

    // 5) sched/getpgid/setsid.
    struct sched_param sp;
    sp.sched_priority = 5;
    if (sched_setscheduler(0, 0, &sp) != 0) exit(288);
    sp.sched_priority = 9;
    if (sched_getparam(0, &sp) != 0) exit(288);
    if (sp.sched_priority != 0) exit(288);
    int pid = getpid();
    if (getpgid(0) != pid) exit(289);
    if (getpgid(pid) != pid) exit(289);
    if (setsid() != pid) exit(289);

    out("misc ok\n");
    exit(36);
}
