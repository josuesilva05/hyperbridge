// Fixture G3 "signalfd": signalfd4 (syscall 74) lendo sinais pendentes
// bloqueados como struct signalfd_siginfo (128 B), EAGAIN em O_NONBLOCK,
// leitura bloqueante acordada por outra thread, atualizacao de mascara,
// poll readiness e validacoes.
// Saida esperada: "signalfd ok\n"; exit(59). Falhas: 601..619.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c signalfd_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc p.o -o signalfd_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern void exit(int code) __attribute__((noreturn));
extern int getpid(void);
extern int kill(int pid, int sig);
extern int sigprocmask(int how, const unsigned long* set, unsigned long* old);
extern int sigpending(unsigned long* set);
extern int poll(void* fds, unsigned long nfds, int timeout);
extern int fcntl(int fd, int cmd, ...);
extern int pthread_create(void* thread, const void* attr, void* (*start)(void*), void* arg);
extern int pthread_join(void* thread, void** retval);
extern void* memcpy(void* d, const void* s, unsigned long n);

struct pollfd {
    int fd;
    short events;
    short revents;
};

#define SYS_signalfd4 74
#define SYS_close 57
#define O_NONBLOCK 0x800
#define F_SETFL 4
#define SIG_BLOCK 0
#define SIGUSR1 10
#define SIGUSR2 12
#define POLLIN 1
#define EAGAIN 11
#define EBADF 9
#define EINVAL 22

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
    write(1, s, n);
}

static int ld32(const unsigned char* p) {
    return (int)(p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24));
}

static long signalfd4(long fd, const unsigned long* mask, unsigned long sz, long flags) {
    return sc5(SYS_signalfd4, fd, (long)mask, sz, flags, 0);
}

static void* killer(void* arg) {
    (void)arg;
    kill(getpid(), SIGUSR2);
    return 0;
}

void _start(void) {
    unsigned long block = (1UL << (SIGUSR1 - 1)) | (1UL << (SIGUSR2 - 1));
    if (sigprocmask(SIG_BLOCK, &block, 0) != 0) exit(601);

    // 1) signalfd4 invalido: sizemask errado / fd inexistente.
    unsigned long mask1 = 1UL << (SIGUSR1 - 1);
    unsigned long mask2 = 1UL << (SIGUSR2 - 1);
    if (signalfd4(-1, &mask1, 4, 0) != -EINVAL) exit(601);
    if (signalfd4(99, &mask1, 8, 0) != -EBADF) exit(601);

    // 2) fd O_NONBLOCK: EAGAIN sem pendencia; sinal fora da mascara nao
    //    preenche; SIGUSR1 pendente vira siginfo (signo/pid) e limpa pendencia.
    long fd = signalfd4(-1, &mask1, 8, O_NONBLOCK);
    if (fd < 0) exit(602);
    unsigned char si[128];
    long r = sc5(63, fd, (long)si, 128, 0, 0);
    if (r != -EAGAIN) exit(603);
    if (kill(getpid(), SIGUSR2) != 0) exit(604);
    r = sc5(63, fd, (long)si, 128, 0, 0);
    if (r != -EAGAIN) exit(604);
    if (kill(getpid(), SIGUSR1) != 0) exit(605);
    r = sc5(63, fd, (long)si, 128, 0, 0);
    if (r != 128) exit(605);
    if (ld32(si) != SIGUSR1) exit(606);
    if (ld32(si + 16) != getpid()) exit(606);
    if (ld32(si + 8) != 0) exit(606); // SI_USER
    r = sc5(63, fd, (long)si, 128, 0, 0);
    if (r != -EAGAIN) exit(607);
    unsigned long pend = 0;
    if (sigpending(&pend) != 0) exit(607);
    if (pend & mask1) exit(607); // consumido pelo signalfd
    if ((pend & mask2) == 0) exit(608); // SIGUSR2 continua pendente

    // 3) Atualiza mascara para SIGUSR2 no mesmo fd: le o pendente.
    if (signalfd4(fd, &mask2, 8, 0) != fd) exit(608);
    r = sc5(63, fd, (long)si, 128, 0, 0);
    if (r != 128 || ld32(si) != SIGUSR2) exit(609);
    r = sc5(63, fd, (long)si, 128, 0, 0);
    if (r != -EAGAIN) exit(609);

    // 4) poll readiness: sem pendente timeout; com pendente POLLIN; apos
    //    consumir volta a nao pronto.
    struct pollfd pfd;
    pfd.fd = (int)fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, 5) != 0 || pfd.revents != 0) exit(610);
    if (kill(getpid(), SIGUSR2) != 0) exit(611);
    pfd.revents = 0;
    if (poll(&pfd, 1, 50) != 1 || (pfd.revents & POLLIN) == 0) exit(611);
    r = sc5(63, fd, (long)si, 128, 0, 0);
    if (r != 128 || ld32(si) != SIGUSR2) exit(612);
    pfd.revents = 0;
    if (poll(&pfd, 1, 5) != 0 || pfd.revents != 0) exit(612);

    // 5) Leitura bloqueante acordada por outra thread que envia SIGUSR2.
    unsigned long mask12 = mask1 | mask2;
    if (signalfd4(fd, &mask12, 8, 0) != fd) exit(613);
    if (fcntl(fd, F_SETFL, 0) != 0) exit(613); // limpa O_NONBLOCK
    unsigned long t = 0;
    if (pthread_create(&t, 0, killer, 0) != 0) exit(613);
    r = sc5(63, fd, (long)si, 128, 0, 0);
    if (r != 128 || ld32(si) != SIGUSR2) exit(614);
    if (pthread_join((void*)t, 0) != 0) exit(614);
    if (fcntl(fd, F_SETFL, O_NONBLOCK) != 0) exit(615);
    r = sc5(63, fd, (long)si, 128, 0, 0);
    if (r != -EAGAIN) exit(615);

    // 6) count < 128 -> EINVAL; close invalida o fd.
    r = sc5(63, fd, (long)si, 64, 0, 0);
    if (r != -EINVAL) exit(616);
    if (sc5(SYS_close, fd, 0, 0, 0, 0) != 0) exit(616);
    if (sc5(63, fd, (long)si, 128, 0, 0) != -EBADF) exit(617);

    out("signalfd ok\n");
    exit(59);
}
