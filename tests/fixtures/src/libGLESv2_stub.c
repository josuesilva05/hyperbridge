// Stub guest (AArch64) de libGLESv2 para o HLE do G4: cada export GLES vira
// `svc #1` com o id do host call em x16 (ver hyperbridge-graphics/src/hle.rs).
//
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fno-builtin -fno-asynchronous-unwind-tables \
//         -fPIC -c libGLESv2_stub.c -o libGLESv2_stub.o
//   ld.lld -m aarch64elf -shared -soname libGLESv2.so libGLESv2_stub.o \
//         -o tests/fixtures/gfx/libGLESv2_stub_aarch64.elf
// (SONAME = libGLESv2.so; o teste copia o fixture como libGLESv2.so).

typedef unsigned int GLenum;
typedef unsigned int GLuint;
typedef int GLint;
typedef int GLsizei;
typedef long GLsizeiptr;
typedef unsigned char GLboolean;
typedef float GLfloat;
typedef char GLchar;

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

static inline __attribute__((always_inline)) long fbits(GLfloat value) {
    union {
        GLfloat f;
        unsigned int u;
    } bits;
    bits.f = value;
    return (long)bits.u;
}

#define PTR(p) ((long)(unsigned long)(p))

GLenum glGetError(void) {
    return (GLenum)hle_call(0x240, 0, 0, 0, 0, 0, 0);
}

void glViewport(GLint x, GLint y, GLsizei width, GLsizei height) {
    hle_call(0x241, (long)x, (long)y, (long)width, (long)height, 0, 0);
}

void glClearColor(GLfloat r, GLfloat g, GLfloat b, GLfloat a) {
    hle_call(0x242, fbits(r), fbits(g), fbits(b), fbits(a), 0, 0);
}

void glClear(GLenum mask) {
    hle_call(0x243, (long)mask, 0, 0, 0, 0, 0);
}

void glFinish(void) {
    hle_call(0x244, 0, 0, 0, 0, 0, 0);
}

struct hb_read_pixels_args {
    long long x;
    long long y;
    long long width;
    long long height;
    unsigned long long format;
    unsigned long long type;
    unsigned long long pixels;
};

void glReadPixels(GLint x, GLint y, GLsizei width, GLsizei height,
                  GLenum format, GLenum type, void *pixels) {
    struct hb_read_pixels_args args;
    args.x = (long long)x;
    args.y = (long long)y;
    args.width = (long long)width;
    args.height = (long long)height;
    args.format = (unsigned long long)format;
    args.type = (unsigned long long)type;
    args.pixels = (unsigned long long)(unsigned long)pixels;
    hle_call(0x245, PTR(&args), 0, 0, 0, 0, 0);
}

void glEnable(GLenum cap) {
    hle_call(0x246, (long)cap, 0, 0, 0, 0, 0);
}

void glDisable(GLenum cap) {
    hle_call(0x247, (long)cap, 0, 0, 0, 0, 0);
}

void glPixelStorei(GLenum pname, GLint param) {
    hle_call(0x248, (long)pname, (long)param, 0, 0, 0, 0);
}

GLuint glCreateShader(GLenum type) {
    return (GLuint)hle_call(0x249, (long)type, 0, 0, 0, 0, 0);
}

void glShaderSource(GLuint shader, GLsizei count,
                    const GLchar *const *string, const GLint *length) {
    hle_call(0x24A, (long)shader, (long)count, PTR(string), PTR(length), 0, 0);
}

void glCompileShader(GLuint shader) {
    hle_call(0x24B, (long)shader, 0, 0, 0, 0, 0);
}

void glGetShaderiv(GLuint shader, GLenum pname, GLint *params) {
    hle_call(0x24C, (long)shader, (long)pname, PTR(params), 0, 0, 0);
}

void glGetShaderInfoLog(GLuint shader, GLsizei bufSize, GLsizei *length,
                        GLchar *infoLog) {
    hle_call(0x24D, (long)shader, (long)bufSize, PTR(length), PTR(infoLog), 0,
             0);
}

void glDeleteShader(GLuint shader) {
    hle_call(0x24E, (long)shader, 0, 0, 0, 0, 0);
}

GLuint glCreateProgram(void) {
    return (GLuint)hle_call(0x24F, 0, 0, 0, 0, 0, 0);
}

void glAttachShader(GLuint program, GLuint shader) {
    hle_call(0x250, (long)program, (long)shader, 0, 0, 0, 0);
}

void glBindAttribLocation(GLuint program, GLuint index, const GLchar *name) {
    hle_call(0x251, (long)program, (long)index, PTR(name), 0, 0, 0);
}

void glLinkProgram(GLuint program) {
    hle_call(0x252, (long)program, 0, 0, 0, 0, 0);
}

void glGetProgramiv(GLuint program, GLenum pname, GLint *params) {
    hle_call(0x253, (long)program, (long)pname, PTR(params), 0, 0, 0);
}

void glGetProgramInfoLog(GLuint program, GLsizei bufSize, GLsizei *length,
                         GLchar *infoLog) {
    hle_call(0x254, (long)program, (long)bufSize, PTR(length), PTR(infoLog), 0,
             0);
}

void glUseProgram(GLuint program) {
    hle_call(0x255, (long)program, 0, 0, 0, 0, 0);
}

void glDeleteProgram(GLuint program) {
    hle_call(0x256, (long)program, 0, 0, 0, 0, 0);
}

GLint glGetUniformLocation(GLuint program, const GLchar *name) {
    return (GLint)hle_call(0x257, (long)program, PTR(name), 0, 0, 0, 0);
}

void glUniform4f(GLint location, GLfloat v0, GLfloat v1, GLfloat v2,
                 GLfloat v3) {
    hle_call(0x258, (long)location, fbits(v0), fbits(v1), fbits(v2), fbits(v3),
             0);
}

void glUniform1f(GLint location, GLfloat v0) {
    hle_call(0x259, (long)location, fbits(v0), 0, 0, 0, 0);
}

void glUniformMatrix4fv(GLint location, GLsizei count, GLboolean transpose,
                        const GLfloat *value) {
    hle_call(0x25A, (long)location, (long)count, (long)transpose, PTR(value), 0,
             0);
}

void glGenBuffers(GLsizei n, GLuint *buffers) {
    hle_call(0x25B, (long)n, PTR(buffers), 0, 0, 0, 0);
}

void glBindBuffer(GLenum target, GLuint buffer) {
    hle_call(0x25C, (long)target, (long)buffer, 0, 0, 0, 0);
}

void glBufferData(GLenum target, GLsizeiptr size, const void *data,
                  GLenum usage) {
    hle_call(0x25D, (long)target, (long)size, PTR(data), (long)usage, 0, 0);
}

void glDeleteBuffers(GLsizei n, const GLuint *buffers) {
    hle_call(0x25E, (long)n, PTR(buffers), 0, 0, 0, 0);
}

void glEnableVertexAttribArray(GLuint index) {
    hle_call(0x25F, (long)index, 0, 0, 0, 0, 0);
}

void glVertexAttribPointer(GLuint index, GLint size, GLenum type,
                           GLboolean normalized, GLsizei stride,
                           const void *pointer) {
    hle_call(0x260, (long)index, (long)size, (long)type,
             (long)(unsigned int)normalized, (long)stride, PTR(pointer));
}

void glDrawArrays(GLenum mode, GLint first, GLsizei count) {
    hle_call(0x261, (long)mode, (long)first, (long)count, 0, 0, 0);
}

void glDrawElements(GLenum mode, GLsizei count, GLenum type,
                    const void *indices) {
    hle_call(0x262, (long)mode, (long)count, (long)type, PTR(indices), 0, 0);
}

void glActiveTexture(GLenum texture) {
    hle_call(0x263, (long)texture, 0, 0, 0, 0, 0);
}

void glGenTextures(GLsizei n, GLuint *textures) {
    hle_call(0x264, (long)n, PTR(textures), 0, 0, 0, 0);
}

void glBindTexture(GLenum target, GLuint texture) {
    hle_call(0x265, (long)target, (long)texture, 0, 0, 0, 0);
}

struct hb_tex_image_2d_args {
    unsigned long long target;
    long long level;
    long long internal_format;
    long long width;
    long long height;
    long long border;
    unsigned long long format;
    unsigned long long type;
    unsigned long long pixels;
};

void glTexImage2D(GLenum target, GLint level, GLint internalformat,
                  GLsizei width, GLsizei height, GLint border, GLenum format,
                  GLenum type, const void *pixels) {
    struct hb_tex_image_2d_args args;
    args.target = (unsigned long long)target;
    args.level = (long long)level;
    args.internal_format = (long long)internalformat;
    args.width = (long long)width;
    args.height = (long long)height;
    args.border = (long long)border;
    args.format = (unsigned long long)format;
    args.type = (unsigned long long)type;
    args.pixels = (unsigned long long)(unsigned long)pixels;
    hle_call(0x266, PTR(&args), 0, 0, 0, 0, 0);
}

void glTexParameteri(GLenum target, GLenum pname, GLint param) {
    hle_call(0x267, (long)target, (long)pname, (long)param, 0, 0, 0);
}

void glDeleteTextures(GLsizei n, const GLuint *textures) {
    hle_call(0x268, (long)n, PTR(textures), 0, 0, 0, 0);
}

void glGetIntegerv(GLenum pname, GLint *data) {
    hle_call(0x269, (long)pname, PTR(data), 0, 0, 0, 0);
}

void glScissor(GLint x, GLint y, GLsizei width, GLsizei height) {
    hle_call(0x26A, (long)x, (long)y, (long)width, (long)height, 0, 0);
}

void glBlendFunc(GLenum sfactor, GLenum dfactor) {
    hle_call(0x26B, (long)sfactor, (long)dfactor, 0, 0, 0, 0);
}

void glDepthFunc(GLenum func) {
    hle_call(0x26C, (long)func, 0, 0, 0, 0, 0);
}

void glCullFace(GLenum mode) {
    hle_call(0x26D, (long)mode, 0, 0, 0, 0, 0);
}

void glFrontFace(GLenum mode) {
    hle_call(0x26E, (long)mode, 0, 0, 0, 0, 0);
}

void glDepthMask(GLboolean flag) {
    hle_call(0x26F, (long)(unsigned int)flag, 0, 0, 0, 0, 0);
}
