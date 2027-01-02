// Fixture G3 "sig2": sinais completos no bionic.
//   1) sigprocmask(SIG_BLOCK, SIGUSR1) + kill(getpid, SIGUSR1): handler NAO
//      roda; sigpending mostra SIGUSR1; SIG_UNBLOCK entrega na hora (handler
//      roda durante a syscall e o fluxo continua).
//   2) raise/kill/tkill entregam direto (SIGUSR1/SIGUSR2).
//   3) kill para pid inexistente -> -1 ESRCH.
//   4) sigaltstack real: handler com SA_ONSTACK roda na pilha alternativa
//      (variavel local dentro do buffer; sigaltstack reporta SS_ONSTACK),
//      depois volta para a pilha normal; SS_DISABLE desliga.
// Saida esperada: "sig2 ok\n"; exit(32). Falhas: 231..246 e 50..56.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c sig2_probe_aarch64.c -o sig2_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc sig2_probe.o -o sig2_probe_aarch64.elf

struct ksigaction {
    int sa_flags;
    int pad;
    void (*sa_handler)(int);
    unsigned long sa_mask;
    void (*sa_restorer)(void);
};
struct kstack {
    void* ss_sp;
    int ss_flags;
    int pad;
    unsigned long ss_size;
};

extern long write(int fd, const void* buf, unsigned long count);
extern void exit(int code) __attribute__((noreturn));
extern int* __errno(void);
extern int getpid(void);
extern long syscall(long number, ...);
extern int kill(int pid, int sig);
extern int raise(int sig);
extern int sigaction(int sig, const struct ksigaction* act, struct ksigaction* old);
extern int sigprocmask(int how, const unsigned long* set, unsigned long* old);
extern int sigpending(unsigned long* set);
extern int sigaltstack(const struct kstack* ss, struct kstack* old);

#define SYS_gettid 178
#define SYS_tkill 130
#define SIGUSR1 10
#define SIGUSR2 12
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2
#define SA_ONSTACK 0x08000000
#define SS_ONSTACK 1
#define SS_DISABLE 2
#define ESRCH 3

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static volatile int g_u1 = 0;
static volatile int g_u2 = 0;

static void on_usr1(int sig) {
    if (sig == SIGUSR1) g_u1++;
}

static char g_alt[64 * 1024] __attribute__((aligned(16)));
static volatile int g_u2_on_alt = 0;
static volatile int g_u2_onstack_flag = 0;

static void on_usr2(int sig) {
    if (sig != SIGUSR2) return;
    g_u2++;
    char local = 0;
    unsigned long p = (unsigned long)&local;
    unsigned long lo = (unsigned long)g_alt;
    if (p >= lo && p < lo + sizeof(g_alt)) g_u2_on_alt = 1;
    struct kstack cur;
    if (sigaltstack(0, &cur) == 0 && (cur.ss_flags & SS_ONSTACK)) g_u2_onstack_flag = 1;
}

static int install(int sig, void (*fn)(int), int flags) {
    struct ksigaction act;
    for (unsigned long i = 0; i < sizeof(act); i++) ((char*)&act)[i] = 0;
    act.sa_flags = flags;
    act.sa_handler = fn;
    return sigaction(sig, &act, 0);
}

void _start(void) {
    if (install(SIGUSR1, on_usr1, 0) != 0) exit(231);
    if (install(SIGUSR2, on_usr2, 0) != 0) exit(231);

    // 1) Bloqueia SIGUSR1; kill(getpid) nao entrega, vira pendente.
    unsigned long set = 1UL << (SIGUSR1 - 1);
    unsigned long old = 0;
    if (sigprocmask(SIG_BLOCK, &set, &old) != 0) exit(232);
    if (old & set) exit(232);
    unsigned long pend = 0;
    if (sigpending(&pend) != 0) exit(232);
    if (pend & set) exit(232);
    if (kill(getpid(), SIGUSR1) != 0) exit(232);
    if (g_u1 != 0) exit(233);
    if (sigpending(&pend) != 0) exit(233);
    if ((pend & set) == 0) exit(233);
    // Desbloqueia: o pendente e entregue durante a syscall.
    if (sigprocmask(SIG_UNBLOCK, &set, 0) != 0) exit(233);
    if (g_u1 != 1) exit(234);
    if (sigpending(&pend) != 0) exit(234);
    if (pend & set) exit(234);

    // 2) raise + kill diretos.
    if (raise(SIGUSR1) != 0) exit(234);
    if (g_u1 != 2) exit(234);
    if (kill(getpid(), SIGUSR1) != 0) exit(234);
    if (g_u1 != 3) exit(234);
    long tid = syscall(SYS_gettid);
    long tk = syscall(SYS_tkill, tid, SIGUSR1);
    if (tk != 0) exit(240);
    if (g_u1 != 4) exit(241);

    // SIG_SETMASK + consulta com set=NULL.
    unsigned long both = (1UL << (SIGUSR1 - 1)) | (1UL << (SIGUSR2 - 1));
    if (sigprocmask(SIG_SETMASK, &both, 0) != 0) exit(242);
    unsigned long cur = 0;
    if (sigprocmask(SIG_BLOCK, 0, &cur) != 0) exit(243);
    if ((cur & both) != both) exit(244);
    unsigned long none = 0;
    if (sigprocmask(SIG_SETMASK, &none, 0) != 0) exit(245);
    if (sigprocmask(SIG_BLOCK, 0, &cur) != 0 || (cur & (set | both)) != 0) exit(246);

    // 3) kill para pid inexistente -> ESRCH.
    *__errno() = 0;
    if (kill(99999, SIGUSR1) != -1) exit(236);
    if (*__errno() != ESRCH) exit(236);

    // 4) sigaltstack real + SA_ONSTACK.
    struct kstack ss;
    ss.ss_sp = g_alt;
    ss.ss_flags = 0;
    ss.pad = 0;
    ss.ss_size = sizeof(g_alt);
    struct kstack oldss;
    oldss.ss_flags = -1;
    if (sigaltstack(&ss, &oldss) != 0) exit(50);
    // O bionic ja instala uma pilha alternativa default na main thread:
    // oldss pode vir habilitado (flags 0) ou SS_DISABLE; nunca SS_ONSTACK.
    if (oldss.ss_flags & SS_ONSTACK) exit(51);
    struct kstack q;
    if (sigaltstack(0, &q) != 0) exit(52);
    if (q.ss_sp != g_alt) exit(53);
    if (q.ss_size != sizeof(g_alt)) exit(54);
    if (q.ss_flags & SS_ONSTACK) exit(55);
    // Instala SIGUSR2 com SA_ONSTACK e dispara.
    if (install(SIGUSR2, on_usr2, SA_ONSTACK) != 0) exit(56);
    if (raise(SIGUSR2) != 0) exit(238);
    if (g_u2 != 1) exit(238);
    if (!g_u2_on_alt) exit(238);
    if (!g_u2_onstack_flag) exit(238);
    // De volta na pilha normal: SS_ONSTACK limpo.
    if (sigaltstack(0, &q) != 0) exit(238);
    if (q.ss_flags & SS_ONSTACK) exit(238);
    // Desliga a pilha alternativa.
    struct kstack off;
    off.ss_sp = 0;
    off.ss_flags = SS_DISABLE;
    off.pad = 0;
    off.ss_size = 0;
    if (sigaltstack(&off, 0) != 0) exit(239);
    if (sigaltstack(0, &q) != 0) exit(239);
    if ((q.ss_flags & SS_DISABLE) == 0) exit(239);

    out("sig2 ok\n");
    exit(32);
}
