// Stub guest (AArch64) de libEGL para o HLE do G4: cada export EGL vira
// `svc #1` com o id do host call em x16 (ver hyperbridge-graphics/src/hle.rs).
//
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fno-builtin -fno-asynchronous-unwind-tables \
//         -fPIC -c libEGL_stub.c -o libEGL_stub.o
//   ld.lld -m aarch64elf -shared -soname libEGL.so libEGL_stub.o \
//         -o tests/fixtures/gfx/libEGL_stub_aarch64.elf
// (SONAME = libEGL.so; o teste copia o fixture como libEGL.so no sysroot).

typedef unsigned int EGLBoolean;
typedef int EGLint;
typedef unsigned int EGLenum;
typedef void *EGLDisplay;
typedef void *EGLConfig;
typedef void *EGLSurface;
typedef void *EGLContext;

static inline __attribute__((always_inline)) long hle_call(
    long id, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    register long x16 __asm__("x16") = id;
    __asm__ volatile("svc #1"
                     : "+r"(x0)
                     : "r"(x16), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}

#define PTR(p) ((long)(unsigned long)(p))

EGLDisplay eglGetDisplay(void *display_id) {
    return (EGLDisplay)(unsigned long)hle_call(
        0x200, PTR(display_id), 0, 0, 0, 0, 0);
}

EGLBoolean eglInitialize(EGLDisplay display, EGLint *major, EGLint *minor) {
    return (EGLBoolean)hle_call(
        0x201, PTR(display), PTR(major), PTR(minor), 0, 0, 0);
}

EGLBoolean eglChooseConfig(EGLDisplay display, const EGLint *attrib_list,
                           EGLConfig *configs, EGLint config_size,
                           EGLint *num_config) {
    return (EGLBoolean)hle_call(0x202, PTR(display), PTR(attrib_list),
                                PTR(configs), (long)config_size,
                                PTR(num_config), 0);
}

EGLSurface eglCreatePbufferSurface(EGLDisplay display, EGLConfig config,
                                   const EGLint *attrib_list) {
    return (EGLSurface)(unsigned long)hle_call(
        0x203, PTR(display), PTR(config), PTR(attrib_list), 0, 0, 0);
}

EGLBoolean eglBindAPI(EGLenum api) {
    return (EGLBoolean)hle_call(0x204, (long)api, 0, 0, 0, 0, 0);
}

EGLContext eglCreateContext(EGLDisplay display, EGLConfig config,
                            EGLContext share_context,
                            const EGLint *attrib_list) {
    return (EGLContext)(unsigned long)hle_call(
        0x205, PTR(display), PTR(config), PTR(share_context),
        PTR(attrib_list), 0, 0);
}

EGLBoolean eglMakeCurrent(EGLDisplay display, EGLSurface draw,
                          EGLSurface read, EGLContext context) {
    return (EGLBoolean)hle_call(0x206, PTR(display), PTR(draw), PTR(read),
                                PTR(context), 0, 0);
}

EGLBoolean eglDestroyContext(EGLDisplay display, EGLContext context) {
    return (EGLBoolean)hle_call(0x207, PTR(display), PTR(context), 0, 0, 0, 0);
}

EGLBoolean eglDestroySurface(EGLDisplay display, EGLSurface surface) {
    return (EGLBoolean)hle_call(0x208, PTR(display), PTR(surface), 0, 0, 0, 0);
}

EGLBoolean eglTerminate(EGLDisplay display) {
    return (EGLBoolean)hle_call(0x209, PTR(display), 0, 0, 0, 0, 0);
}

EGLint eglGetError(void) {
    return (EGLint)hle_call(0x20A, 0, 0, 0, 0, 0, 0);
}
