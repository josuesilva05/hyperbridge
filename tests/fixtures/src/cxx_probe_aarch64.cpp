// Fixture G3 "cxx": excecoes C++ com libc++.so real do sysroot —
// unwind (_Unwind_RaiseException / __gxx_personality_v0), __cxa_throw/begin_catch,
// chamada de destrutor de objeto local durante o unwind, rethrow (throw;)
// e tipos diferentes (int, double, excecao com destrutor).
// Saida esperada: "cxx ok\n"; exit(21). Falhas: 121..128.
// Compilado/linkado com:
//   clang++ --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//           -fno-stack-protector -fPIC -fno-rtti -c cxx_probe_aarch64.cpp \
//           -o cxx_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//           --dynamic-linker=/system/bin/linker64 --no-as-needed \
//           -L<sysroot>/system/lib64 -lc++ -lc cxx_probe.o \
//           -o cxx_probe_aarch64.elf
// Nota: o ld.lld (ao contrario do ld.bfd) NAO gera PT_GNU_EH_FRAME por
// padrao; sem --eh-frame-hdr o unwinder da libc nao acha as FDEs do
// executavel ("terminating with uncaught exception").

extern "C" {
long write(int fd, const void* buf, unsigned long count);
void exit(int code) __attribute__((noreturn));
}

static int g_dtor = 0;
static int g_caught_dtor = 0;

struct Tracker {
    int v;
    ~Tracker() {
        g_dtor = v;
    }
};

struct Boom {
    int code;
    ~Boom() {
        g_caught_dtor = code;
    }
};

static int throw_int(int x) {
    if (x > 0) {
        throw x * 2;
    }
    return -1;
}

static double throw_nested(int depth) {
    Tracker t;
    t.v = depth * 11;
    if (depth == 0) {
        throw 3.5;
    }
    try {
        return throw_nested(depth - 1) + 1.0;
    } catch (double) {
        throw; // rethrow preserva o tipo
    }
}

extern "C" void _start(void) {
    // 1) throw/catch de int com destrutor local rodando durante o unwind.
    int caught = 0;
    try {
        Tracker t;
        t.v = 0x5A;
        throw_int(21);
        exit(121); // nao deve chegar
    } catch (int e) {
        caught = e;
    }
    if (caught != 42) exit(122);
    if (g_dtor != 0x5A) exit(123);

    // 2) throw de double atraves de 3 frames com catch/rethrow e destrutores.
    g_dtor = 0;
    double got = 0.0;
    try {
        throw_nested(3);
        exit(124);
    } catch (double d) {
        got = d;
    }
    if (got != 3.5) exit(125);
    if (g_dtor != 33) exit(126); // Tracker do frame depth=3 destruido por ultimo

    // 3) throw de objeto com destrutor: copia lancada e destruida ao sair do catch.
    try {
        Boom b;
        b.code = 77;
        throw b;
    } catch (const Boom& e) {
        if (e.code != 77) exit(127);
    }
    if (g_caught_dtor != 77) exit(128);
    if (g_dtor != 33) exit(129);

    write(1, "cxx ok\n", 7);
    exit(21);
}
