// Fixture G3 "procgrp": grupos de processos e job control real —
// setpgid/getpgid/getsid/setsid por processo, heranca no fork, kill(0) e
// kill(-pgid) por grupo, wait4(-pgid) e waitid(P_PGID) por grupo.
// Saida esperada: "procgrp ok\n"; exit(61). Falhas: 611..699.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c procgrp_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc p.o -o procgrp_probe_aarch64.elf

extern int fork(void);
extern void exit(int code) __attribute__((noreturn));
extern void _exit(int code) __attribute__((noreturn));

#define SYS_getpid 172
#define SYS_kill 129
#define SYS_setpgid 154
#define SYS_getpgid 155
#define SYS_getsid 156
#define SYS_setsid 157
#define SYS_wait4 260
#define SYS_waitid 95
#define SYS_pipe2 59
#define SYS_read 63
#define SYS_write 64

#define SIGTERM 15
#define P_PGID 2
#define WEXITED 4
#define WNOHANG 1
#define EPERM 1
#define EINVAL 22
#define ESRCH 3
#define ECHILD 10

static long sc5(long n, long a0, long a1, long a2, long a3, long a4) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    __asm__ __volatile__("svc #0"
                         : "+r"(x0)
                         : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8)
                         : "memory");
    return x0;
}

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    sc5(SYS_write, 1, (long)s, n, 0, 0);
}

static long getpid_(void) { return sc5(SYS_getpid, 0, 0, 0, 0, 0); }
static long setpgid_(long pid, long pgid) { return sc5(SYS_setpgid, pid, pgid, 0, 0, 0); }
static long getpgid_(long pid) { return sc5(SYS_getpgid, pid, 0, 0, 0, 0); }
static long getsid_(long pid) { return sc5(SYS_getsid, pid, 0, 0, 0, 0); }
static long setsid_(void) { return sc5(SYS_setsid, 0, 0, 0, 0, 0); }
static long kill_(long pid, long sig) { return sc5(SYS_kill, pid, sig, 0, 0, 0); }
static long wait4_(long pid, int* st, long opt) {
    return sc5(SYS_wait4, pid, (long)st, opt, 0, 0);
}
static long waitid_(long which, long id, unsigned char* si, long opt) {
    return sc5(SYS_waitid, which, id, (long)si, opt, 0);
}
static long pipe2_(int* fds) { return sc5(SYS_pipe2, (long)fds, 0, 0, 0, 0); }
static void wr(int fd, char c) {
    sc5(SYS_write, fd, (long)&c, 1, 0, 0);
}
static char rd(int fd) {
    char c = 0;
    long r = sc5(SYS_read, fd, (long)&c, 1, 0, 0);
    if (r != 1) _exit(699);
    return c;
}

static void block_on_read(int fd) {
    for (;;) {
        char c;
        long r = sc5(SYS_read, fd, (long)&c, 1, 0, 0);
        if (r == 1) return;
    }
}

static int ld32(const unsigned char* p) {
    return (int)(p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24));
}

static int is_signaled(int st, int sig) {
    return (st & 0x7f) == sig && ((st >> 8) & 0xff) == 0;
}
static int is_exited(int st, int code) {
    return (st & 0x7f) == 0 && ((st >> 8) & 0xff) == code;
}

void _start(void) {
    long pid = getpid_();
    int st = 0;

    // 1) getpgid/getsid/setsid basicos + validacoes.
    if (getpgid_(0) != pid || getpgid_(pid) != pid) exit(611);
    if (getsid_(0) != pid || getsid_(pid) != pid) exit(611);
    if (setsid_() != pid) exit(612);
    if (getpgid_(0) != pid || getsid_(0) != pid) exit(612);
    if (setpgid_(0, 0) != -EPERM) exit(613); // lider de sessao
    if (setpgid_(0, -1) != -EINVAL) exit(613);
    if (getpgid_(999999) != -ESRCH) exit(614);
    if (getsid_(999999) != -ESRCH) exit(614);

    // 2) fork herda pgid/sid; filho cria grupo (setpgid(0,0)), segundo filho
    //    entra no grupo via setpgid do pai; kill(-pgid, SIGTERM) mata os dois
    //    (wait4(-pgid) reporta ambos) sem afetar o pai; grupo vazio -> ESRCH.
    int ready[2], hold[2];
    if (pipe2_(ready) != 0 || pipe2_(hold) != 0) exit(615);
    long a = fork();
    if (a < 0) exit(615);
    if (a == 0) {
        if (setpgid_(0, 0) != 0) _exit(71);
        if (getpgid_(0) != getpid_()) _exit(72);
        if (getsid_(0) != pid) _exit(73); // herdou sid do pai
        wr(ready[1], 'A');
        block_on_read(hold[0]);
        _exit(74);
    }
    if (rd(ready[0]) != 'A') exit(616);
    long b = fork();
    if (b < 0) exit(616);
    if (b == 0) {
        wr(ready[1], 'B');
        block_on_read(hold[0]);
        _exit(75);
    }
    if (setpgid_(b, a) != 0) exit(617);
    if (rd(ready[0]) != 'B') exit(617);
    if (getpgid_(a) != a || getpgid_(b) != a) exit(618);
    if (getpgid_(0) != pid) exit(618);
    if (getsid_(a) != pid || getsid_(b) != pid) exit(618);
    if (kill_(-a, SIGTERM) != 0) exit(619);
    long w1 = wait4_(-a, &st, 0);
    if (w1 != a && w1 != b) exit(620);
    if (!is_signaled(st, SIGTERM)) exit(620);
    long w2 = wait4_(-a, &st, 0);
    if (w2 != a && w2 != b) exit(621);
    if (w2 == w1) exit(621);
    if (!is_signaled(st, SIGTERM)) exit(621);
    if (kill_(-a, 0) != -ESRCH) exit(622);
    if (setpgid_(a, a) != -ESRCH) exit(622);

    // 3) setsid em filho: nova sessao e grupo proprios; wait4 coleta exit 7.
    long c = fork();
    if (c < 0) exit(623);
    if (c == 0) {
        long me = getpid_();
        if (setsid_() != me) _exit(76);
        if (getpgid_(0) != me || getsid_(0) != me) _exit(77);
        if (setsid_() != -EPERM) _exit(78);
        _exit(7);
    }
    long wc = wait4_(c, &st, 0);
    if (wc != c || !is_exited(st, 7)) exit(624);
    if (getsid_(0) != pid || getpgid_(0) != pid) exit(624);

    // 4) waitid(P_PGID): dois filhos no grupo de c1, saidas 9 e 8.
    int ready2[2], go2[2];
    if (pipe2_(ready2) != 0 || pipe2_(go2) != 0) exit(625);
    long c1 = fork();
    if (c1 < 0) exit(625);
    if (c1 == 0) {
        if (setpgid_(0, 0) != 0) _exit(81);
        wr(ready2[1], '1');
        _exit(9);
    }
    if (rd(ready2[0]) != '1') exit(626);
    long c2 = fork();
    if (c2 < 0) exit(626);
    if (c2 == 0) {
        wr(ready2[1], '2');
        block_on_read(go2[0]);
        _exit(8);
    }
    if (setpgid_(c2, c1) != 0) exit(627);
    if (rd(ready2[0]) != '2') exit(627);
    wr(go2[1], 'x'); // libera c2
    unsigned char si[128];
    for (int i = 0; i < 128; i++) si[i] = 0;
    int got1 = 0, got2 = 0;
    for (int k = 0; k < 2; k++) {
        for (int i = 0; i < 128; i++) si[i] = 0;
        if (waitid_(P_PGID, c1, si, WEXITED) != 0) exit(628);
        if (ld32(si) != 17 || ld32(si + 8) != 1) exit(628);
        long cp = ld32(si + 16);
        int cs = ld32(si + 24);
        if (cp == c1 && cs == 9) got1 = 1;
        else if (cp == c2 && cs == 8) got2 = 1;
        else exit(629);
    }
    if (!got1 || !got2) exit(629);
    for (int i = 0; i < 128; i++) si[i] = 0;
    if (waitid_(P_PGID, 0, si, WEXITED | WNOHANG) != -ECHILD) exit(630);

    // 5) kill(0, SIGTERM) dentro do grupo: filho A liberado pelo pai mata
    //    A e B (mesmo grupo) sem matar o pai (outro grupo).
    int ready3[2], go3[2], block3[2];
    if (pipe2_(ready3) != 0 || pipe2_(go3) != 0 || pipe2_(block3) != 0)
        exit(631);
    long ga = fork();
    if (ga < 0) exit(631);
    if (ga == 0) {
        if (setpgid_(0, 0) != 0) _exit(82);
        wr(ready3[1], 'A');
        block_on_read(go3[0]);
        if (kill_(0, SIGTERM) != 0) _exit(83);
        _exit(84);
    }
    if (rd(ready3[0]) != 'A') exit(632);
    long gb = fork();
    if (gb < 0) exit(632);
    if (gb == 0) {
        wr(ready3[1], 'B');
        block_on_read(block3[0]);
        _exit(85);
    }
    if (setpgid_(gb, ga) != 0) exit(633);
    if (rd(ready3[0]) != 'B') exit(633);
    wr(go3[1], 'x');
    long g1 = wait4_(-ga, &st, 0);
    if (g1 != ga && g1 != gb) exit(634);
    if (!is_signaled(st, SIGTERM)) exit(634);
    long g2 = wait4_(-ga, &st, 0);
    if (g2 != ga && g2 != gb) exit(635);
    if (g2 == g1) exit(635);
    if (!is_signaled(st, SIGTERM)) exit(635);
    if (kill_(-ga, 0) != -ESRCH) exit(636);
    if (getpgid_(0) != pid) exit(636);

    out("procgrp ok\n");
    exit(61);
}
