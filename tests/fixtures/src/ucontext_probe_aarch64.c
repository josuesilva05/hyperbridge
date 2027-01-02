// Fixture G3 "ucontext": ucontext_t real no frame SA_SIGINFO (layout
// bionic/Linux arm64: uc_mcontext em +176; fault_address +0, regs[31] +8,
// sp +256, pc +264, pstate +272; fpsimd em __reserved +288).
// O handler confere fault_address/si_addr, altera regs[0]=0x1234,
// regs[1]=0xBEEF e pc+=4 para pular a instrucao que faltou; rt_sigreturn
// restaura do uc_mcontext e o programa continua.
// Saida esperada: "ucontext ok\n"; exit(48). Falhas: 491..499.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c ucontext_probe_aarch64.c -o ucontext_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc ucontext_probe.o -o ucontext_probe_aarch64.elf

struct ksigaction {
    int sa_flags;
    int pad;
    void (*sa_handler)(int);
    unsigned long sa_mask;
    void (*sa_restorer)(void);
};

extern long write(int fd, const void* buf, unsigned long count);
extern long syscall(long number, ...);
extern int sigaction(int sig, const struct ksigaction* act, struct ksigaction* old);
extern void exit(int code) __attribute__((noreturn));

// Funcoes em assembly: fault_ldr_x0 carrega de NULL para x0 e retorna x0;
// fault_ldr_x1 carrega de NULL para x1 (handler pula o ldr) e devolve x1.
__asm__(
    ".text\n"
    ".global fault_ldr_x0\n"
    ".type fault_ldr_x0,%function\n"
    "fault_ldr_x0:\n"
    "  mov x0, #0\n"
    ".global fault_ldr_x0_insn\n"
    "fault_ldr_x0_insn:\n"
    "  ldr x0, [x0]\n"
    "  ret\n"
    ".global fault_ldr_x1\n"
    ".type fault_ldr_x1,%function\n"
    "fault_ldr_x1:\n"
    "  mov x0, #0\n"
    ".global fault_ldr_x1_insn\n"
    "fault_ldr_x1_insn:\n"
    "  ldr x1, [x0]\n"
    "  mov x0, x1\n"
    "  ret\n");
extern unsigned long fault_ldr_x0(void);
extern unsigned long fault_ldr_x1(void);
extern char fault_ldr_x0_insn[];
extern char fault_ldr_x1_insn[];

#define SIGSEGV 11
#define SA_SIGINFO 4

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static unsigned long ld64(const unsigned char* p) {
    unsigned long v = 0;
    for (int i = 0; i < 8; i++) v |= ((unsigned long)p[i]) << (8 * i);
    return v;
}

static void st64(unsigned char* p, unsigned long v) {
    for (int i = 0; i < 8; i++) p[i] = (unsigned char)(v >> (8 * i));
}

static volatile int g_hits = 0;
static volatile unsigned long g_si_addr = 0;
static volatile unsigned long g_fault_addr = 0;
static volatile unsigned long g_pc = 0;
static volatile unsigned long g_sp = 0;
static volatile unsigned long g_pstate = 0;
static volatile int g_fpsimd_ok = 0;

static void on_segv(int sig, void* info, void* uctx) {
    (void)sig;
    unsigned char* uc = (unsigned char*)uctx;
    unsigned char* mc = uc + 176;
    unsigned char* si = (unsigned char*)info;
    g_hits++;
    g_si_addr = ld64(si + 16);
    g_fault_addr = ld64(mc + 0);
    g_pc = ld64(mc + 264);
    g_sp = ld64(mc + 256);
    g_pstate = ld64(mc + 272);
    /* fpsimd_context em __reserved (+288): magic/size, fpsr, fpcr, vregs. */
    unsigned char* res = mc + 288;
    unsigned int magic = (unsigned int)res[0] | ((unsigned int)res[1] << 8) |
                         ((unsigned int)res[2] << 16) | ((unsigned int)res[3] << 24);
    unsigned int size = (unsigned int)res[4] | ((unsigned int)res[5] << 8) |
                        ((unsigned int)res[6] << 16) | ((unsigned int)res[7] << 24);
    g_fpsimd_ok = (magic == 0x46508001u && size == 0x210u);
    /* Salta a instrucao que faltou e injeta x0/x1. */
    st64(mc + 8 + 0 * 8, 0x1234UL);
    st64(mc + 8 + 1 * 8, 0xBEEFUL);
    st64(mc + 264, ld64(mc + 264) + 4);
}


void _start(void) {
    struct ksigaction act;
    for (unsigned long i = 0; i < sizeof(act); i++) ((char*)&act)[i] = 0;
    act.sa_flags = SA_SIGINFO;
    act.sa_handler = (void (*)(int))on_segv;
    if (sigaction(SIGSEGV, &act, 0) != 0) exit(491);

    unsigned long r0 = fault_ldr_x0();
    if (g_hits != 1) exit(492);
    if (r0 != 0x1234UL) exit(493);
    if (g_pc != (unsigned long)fault_ldr_x0_insn) exit(494);
    if (g_si_addr != 0 || g_fault_addr != 0) exit(495);
    if (g_sp == 0 || g_fpsimd_ok != 1) exit(496);

    unsigned long r1 = fault_ldr_x1();
    if (g_hits != 2) exit(497);
    if (r1 != 0xBEEFUL) exit(498);
    if (g_pc != (unsigned long)fault_ldr_x1_insn) exit(499);

    out("ucontext ok\n");
    exit(48);
}
