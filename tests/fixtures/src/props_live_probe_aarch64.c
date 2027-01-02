// Fixture G3 "props-live": atualizacao AO VIVO da area /dev/__properties__
// ja mapeada. __system_property_set (protocolo antigo via property_service)
// atualiza o store do kernel e o kernel reescreve as paginas mapeadas da
// area (mesmo somente-leitura) no proprio processo, em threads/processos
// forkados e no pai apos o wait4 -- sem novo execve/remapeamento.
// Saida esperada: "props-live ok\n"; exit(64). Falhas: 661..679.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c props_live_probe_aarch64.c -o p.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc p.o -o props_live_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern int fork(void);
extern void exit(int code) __attribute__((noreturn));
extern void __system_properties_init(void);
extern int __system_property_get(const char* name, char* value);
extern int __system_property_set(const char* name, const char* value);
extern const void* __system_property_find(const char* name);

#define SYS_wait4 260
#define SYS_exit_group 94

static long sc(long n, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ __volatile__("svc #0"
                         : "+r"(x0)
                         : "r"(x1), "r"(x2), "r"(x3), "r"(x8)
                         : "memory");
    return x0;
}

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int streq(const char* a, const char* b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static int slen(const char* s) {
    int n = 0;
    while (s[n]) n++;
    return n;
}

static void chk(const char* key, const char* expected, int fail) {
    char buf[160];
    for (int i = 0; i < 160; i++) buf[i] = 0xFF;
    int n = __system_property_get(key, buf);
    if (n != slen(expected)) exit(fail);
    if (!streq(buf, expected)) exit(fail);
}

static int wait_code(long pid) {
    int st = 0;
    if (sc(SYS_wait4, pid, (long)&st, 0, 0) != pid) return -1000;
    if ((st & 0x7f) != 0) return -(st & 0x7f);
    return (st >> 8) & 0xff;
}

void _start(void) {
    __system_properties_init();

    // Antes de qualquer set, a propriedade nova nao existe.
    char buf[160];
    if (__system_property_get("persist.hb.live", buf) != 0) exit(661);

    // 1. Nova propriedade: set + get no MESMO processo (area ja mapeada).
    if (__system_property_set("persist.hb.live", "live-one") != 0) exit(662);
    chk("persist.hb.live", "live-one", 663);
    if (!__system_property_find("persist.hb.live")) exit(664);

    // 2. Mudanca de valor com tamanho diferente numa propriedade existente.
    if (__system_property_set("persist.sys.timezone", "America/Sao_Paulo") != 0)
        exit(665);
    chk("persist.sys.timezone", "America/Sao_Paulo", 666);

    // 3. Filho forkado cria propriedade nova: ele ve na hora e o pai ve
    //    depois do wait4 (ambos tinham a area mapeada antes do set).
    long pid = fork();
    if (pid == 0) {
        int r = __system_property_set("persist.hb.child", "from-child");
        if (r != 0) sc(SYS_exit_group, 667, 0, 0, 0);
        char b[160];
        int n = __system_property_get("persist.hb.child", b);
        if (n != slen("from-child") || !streq(b, "from-child"))
            sc(SYS_exit_group, 668, 0, 0, 0);
        // Filho tambem enxerga as atualizacoes anteriores do pai.
        n = __system_property_get("persist.hb.live", b);
        if (n != slen("live-one") || !streq(b, "live-one"))
            sc(SYS_exit_group, 669, 0, 0, 0);
        sc(SYS_exit_group, 5, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(670);
    int wc = wait_code(pid);
    if (wc != 5) exit(671);
    chk("persist.hb.child", "from-child", 672);
    chk("persist.hb.live", "live-one", 673);
    chk("persist.sys.timezone", "America/Sao_Paulo", 674);

    // 4. Filho altera uma propriedade ja mapeada no pai; o pai ve o novo
    //    valor ao retomar do wait4.
    pid = fork();
    if (pid == 0) {
        if (__system_property_set("persist.hb.live", "kid-set") != 0)
            sc(SYS_exit_group, 675, 0, 0, 0);
        char b[160];
        int n = __system_property_get("persist.hb.live", b);
        if (n != slen("kid-set") || !streq(b, "kid-set"))
            sc(SYS_exit_group, 676, 0, 0, 0);
        sc(SYS_exit_group, 6, 0, 0, 0);
        for (;;) {
        }
    }
    if (pid < 0) exit(677);
    wc = wait_code(pid);
    if (wc != 6) exit(678);
    chk("persist.hb.live", "kid-set", 679);

    out("props-live ok\n");
    exit(64);
}
