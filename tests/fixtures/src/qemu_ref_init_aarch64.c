// Init estatico minimo para o runner de referencia AOSP API 30 no
// qemu-system-aarch64 (kernel-ranchu): monta /proc, executa /probe com
// stdout/stderr redirecionados para arquivos, imprime os bytes em hex com
// marcadores e o codigo de saida. Sem libc (syscalls crus).
// Compilado com clang/lld do host:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fno-pic -c qemu_ref_init_aarch64.c -o i.o
//   ld.lld -m aarch64elf -static -e _start -o qemu_ref_init_aarch64.elf i.o

#define SYS_openat 56
#define SYS_close 57
#define SYS_read 63
#define SYS_write 64
#define SYS_exit_group 94
#define SYS_clone 220
#define SYS_execve 221
#define SYS_wait4 260
#define SYS_mount 40
#define SYS_lseek 62
#define SYS_dup3 24
#define AT_FDCWD (-100)
#define O_RDWR 2
#define O_CREAT 0x40
#define O_TRUNC 0x200
#define SIGCHLD 17

static long sysc(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ __volatile__("svc #0"
                         : "+r"(x0)
                         : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                         : "memory");
    return x0;
}

static unsigned long slen(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    return n;
}

static void puts_raw(const char* s) {
    sysc(SYS_write, 1, (long)s, (long)slen(s), 0, 0, 0);
}

static void put_hex(const char* s) {
    static const char hex[] = "0123456789abcdef";
    char out[256];
    unsigned long n = slen(s);
    unsigned long i = 0;
    while (i < n) {
        unsigned long j = 0;
        while (i < n && j + 2 <= sizeof(out)) {
            unsigned char c = (unsigned char)s[i++];
            out[j++] = hex[c >> 4];
            out[j++] = hex[c & 15];
        }
        sysc(SYS_write, 1, (long)out, (long)j, 0, 0, 0);
    }
}

static void dump_file(const char* name, long fd) {
    static char buf[65536];
    puts_raw(name);
    puts_raw(" ");
    sysc(SYS_lseek, fd, 0, 0, 0, 0, 0);
    for (;;) {
        long n = sysc(SYS_read, fd, (long)buf, sizeof(buf) - 1, 0, 0, 0);
        if (n <= 0) break;
        buf[n] = 0;
        put_hex(buf);
    }
    puts_raw("\n");
}

static void put_dec(const char* prefix, long v) {
    char tmp[32];
    int i = 0;
    if (v == 0) {
        tmp[i++] = '0';
    } else {
        while (v > 0) {
            tmp[i++] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    char out[64];
    int j = 0;
    while (prefix[j] && j < 32) {
        out[j] = prefix[j];
        j++;
    }
    while (i > 0) out[j++] = tmp[--i];
    out[j++] = '\n';
    sysc(SYS_write, 1, (long)out, j, 0, 0, 0);
}

void _start(void) {
    // /proc para /proc/self/* dos probes (best-effort).
    sysc(SYS_mount, (long)"proc", (long)"/proc", (long)"proc", 0, 0, 0);

    long out = sysc(SYS_openat, AT_FDCWD, (long)"/tmp/out",
                    O_RDWR | O_CREAT | O_TRUNC, 0600, 0, 0);
    long err = sysc(SYS_openat, AT_FDCWD, (long)"/tmp/err",
                    O_RDWR | O_CREAT | O_TRUNC, 0600, 0, 0);
    if (out < 0 || err < 0) {
        puts_raw("HB_REF_INIT_FAIL\n");
        sysc(SYS_exit_group, 99, 0, 0, 0, 0, 0);
    }

    puts_raw("HB_REF_BEGIN\n");
    long pid = sysc(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid == 0) {
        sysc(SYS_dup3, out, 1, 0, 0, 0, 0);
        sysc(SYS_dup3, err, 2, 0, 0, 0, 0);
        char* argv[2];
        argv[0] = (char*)"/probe";
        argv[1] = 0;
        char* envp[5];
        envp[0] = (char*)"PATH=/system/bin:/bin";
        envp[1] = (char*)"ANDROID_ROOT=/system";
        envp[2] = (char*)"ANDROID_DATA=/data";
        envp[3] = (char*)"HOME=/";
        envp[4] = 0;
        sysc(SYS_execve, (long)argv[0], (long)argv, (long)envp, 0, 0, 0);
        sysc(SYS_exit_group, 127, 0, 0, 0, 0, 0);
        for (;;) {
        }
    }
    int status = 0;
    if (pid > 0) {
        sysc(SYS_wait4, pid, (long)&status, 0, 0, 0, 0);
    } else {
        status = 127 << 8;
    }
    dump_file("HB_REF_OUT", out);
    dump_file("HB_REF_ERR", err);
    long code = (status & 0x7f) == 0 ? ((status >> 8) & 0xff) : (128 + (status & 0x7f));
    put_dec("HB_REF_EXIT ", code);
    sysc(SYS_close, out, 0, 0, 0, 0, 0);
    sysc(SYS_close, err, 0, 0, 0, 0, 0);
    sysc(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    for (;;) {
    }
}
