// Fixture G4: probe PIE dinâmico que desenha um quad texturizado indexado
// (textura 2x2, VBO + EBO, glUniformMatrix4fv, glDrawElements, depth/scissor/
// blend state) via EGL/GLES (stubs `svc #1` -> GfxHle -> ANGLE), valida os
// quatro quadrantes e sai com 78 em sucesso (131..149 em falha).
//
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fno-builtin -fno-asynchronous-unwind-tables \
//         -fPIC -c gfx_textured_probe_aarch64.c -o gfx_textured_probe.o
//   ld.lld -m aarch64elf -pie --dynamic-linker=/system/bin/linker64 \
//         --no-as-needed tests/fixtures/gfx/libEGL_stub_aarch64.elf \
//         tests/fixtures/gfx/libGLESv2_stub_aarch64.elf \
//         gfx_textured_probe.o -o tests/fixtures/gfx_textured_probe_aarch64.elf

typedef unsigned int GLenum;
typedef unsigned int GLuint;
typedef int GLint;
typedef int GLsizei;
typedef long GLsizeiptr;
typedef unsigned char GLboolean;
typedef float GLfloat;
typedef char GLchar;
typedef unsigned int EGLBoolean;
typedef int EGLint;
typedef unsigned int EGLenum;
typedef void *EGLDisplay;
typedef void *EGLConfig;
typedef void *EGLSurface;
typedef void *EGLContext;

static long sys_write(int fd, const void *buf, long len) {
    register long x8 __asm__("x8") = 64;
    register long x0 __asm__("x0") = fd;
    register long x1 __asm__("x1") = (long)(unsigned long)buf;
    register long x2 __asm__("x2") = len;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2)
                     : "memory");
    return x0;
}

static __attribute__((noreturn)) void sys_exit(int code) {
    register long x8 __asm__("x8") = 93;
    register long x0 __asm__("x0") = code;
    __asm__ volatile("svc #0" : : "r"(x8), "r"(x0) : "memory");
    __builtin_unreachable();
}

static void print(const char *s) {
    long len = 0;
    while (s[len]) len++;
    sys_write(1, s, len);
}

extern EGLDisplay eglGetDisplay(void *display_id);
extern EGLBoolean eglInitialize(EGLDisplay display, EGLint *major,
                                EGLint *minor);
extern EGLBoolean eglChooseConfig(EGLDisplay display, const EGLint *attrib_list,
                                  EGLConfig *configs, EGLint config_size,
                                  EGLint *num_config);
extern EGLSurface eglCreatePbufferSurface(EGLDisplay display, EGLConfig config,
                                          const EGLint *attrib_list);
extern EGLBoolean eglBindAPI(EGLenum api);
extern EGLContext eglCreateContext(EGLDisplay display, EGLConfig config,
                                   EGLContext share_context,
                                   const EGLint *attrib_list);
extern EGLBoolean eglMakeCurrent(EGLDisplay display, EGLSurface draw,
                                 EGLSurface read, EGLContext context);
extern EGLBoolean eglDestroyContext(EGLDisplay display, EGLContext context);
extern EGLBoolean eglDestroySurface(EGLDisplay display, EGLSurface surface);
extern EGLBoolean eglTerminate(EGLDisplay display);

extern GLenum glGetError(void);
extern void glViewport(GLint x, GLint y, GLsizei width, GLsizei height);
extern void glClearColor(GLfloat r, GLfloat g, GLfloat b, GLfloat a);
extern void glClear(GLenum mask);
extern void glFinish(void);
extern void glReadPixels(GLint x, GLint y, GLsizei width, GLsizei height,
                         GLenum format, GLenum type, void *pixels);
extern void glEnable(GLenum cap);
extern void glDisable(GLenum cap);
extern void glPixelStorei(GLenum pname, GLint param);
extern GLuint glCreateShader(GLenum type);
extern void glShaderSource(GLuint shader, GLsizei count,
                           const GLchar *const *string, const GLint *length);
extern void glCompileShader(GLuint shader);
extern void glGetShaderiv(GLuint shader, GLenum pname, GLint *params);
extern void glDeleteShader(GLuint shader);
extern GLuint glCreateProgram(void);
extern void glAttachShader(GLuint program, GLuint shader);
extern void glBindAttribLocation(GLuint program, GLuint index,
                                 const GLchar *name);
extern void glLinkProgram(GLuint program);
extern void glGetProgramiv(GLuint program, GLenum pname, GLint *params);
extern void glUseProgram(GLuint program);
extern void glDeleteProgram(GLuint program);
extern GLint glGetUniformLocation(GLuint program, const GLchar *name);
extern void glUniformMatrix4fv(GLint location, GLsizei count,
                               GLboolean transpose, const GLfloat *value);
extern void glGenBuffers(GLsizei n, GLuint *buffers);
extern void glBindBuffer(GLenum target, GLuint buffer);
extern void glBufferData(GLenum target, GLsizeiptr size, const void *data,
                         GLenum usage);
extern void glDeleteBuffers(GLsizei n, const GLuint *buffers);
extern void glEnableVertexAttribArray(GLuint index);
extern void glVertexAttribPointer(GLuint index, GLint size, GLenum type,
                                  GLboolean normalized, GLsizei stride,
                                  const void *pointer);
extern void glDrawArrays(GLenum mode, GLint first, GLsizei count);
extern void glDrawElements(GLenum mode, GLsizei count, GLenum type,
                           const void *indices);
extern void glActiveTexture(GLenum texture);
extern void glGenTextures(GLsizei n, GLuint *textures);
extern void glBindTexture(GLenum target, GLuint texture);
extern void glTexImage2D(GLenum target, GLint level, GLint internalformat,
                         GLsizei width, GLsizei height, GLint border,
                         GLenum format, GLenum type, const void *pixels);
extern void glTexParameteri(GLenum target, GLenum pname, GLint param);
extern void glDeleteTextures(GLsizei n, const GLuint *textures);
extern void glGetIntegerv(GLenum pname, GLint *data);
extern void glScissor(GLint x, GLint y, GLsizei width, GLsizei height);
extern void glBlendFunc(GLenum sfactor, GLenum dfactor);
extern void glDepthFunc(GLenum func);
extern void glCullFace(GLenum mode);
extern void glFrontFace(GLenum mode);
extern void glDepthMask(GLboolean flag);

static const char vs_src[] =
    "#version 100\n"
    "attribute vec2 a_pos;\n"
    "attribute vec2 a_uv;\n"
    "varying vec2 v_uv;\n"
    "uniform mat4 u_mvp;\n"
    "void main() {\n"
    "    v_uv = a_uv;\n"
    "    gl_Position = u_mvp * vec4(a_pos, 0.0, 1.0);\n"
    "}\n";

static const char fs_src[] =
    "#version 100\n"
    "precision mediump float;\n"
    "varying vec2 v_uv;\n"
    "uniform sampler2D u_tex;\n"
    "void main() {\n"
    "    gl_FragColor = texture2D(u_tex, v_uv);\n"
    "}\n";

static const GLfloat vertices[] = {
    -1.0f, -1.0f, 0.0f, 0.0f,
    1.0f,  -1.0f, 1.0f, 0.0f,
    1.0f,  1.0f,  1.0f, 1.0f,
    -1.0f, 1.0f,  0.0f, 1.0f,
};

static const unsigned short indices[] = {0, 1, 2, 0, 2, 3};

// Linha 0 = v=0 (embaixo): vermelho, verde; linha 1 = v=1 (cima): azul, branco.
static const unsigned char texels[16] = {
    255, 0,   0,   255, 0,   255, 0,   255,
    0,   0,   255, 255, 255, 255, 255, 255,
};

static const GLint cfg_attrs[] = {
    0x3033, 1, 0x3040, 4, 0x3024, 8, 0x3023, 8,
    0x3022, 8, 0x3021, 8, 0x3025, 24, 0x3038,
};

static const GLint pbuffer_attrs[] = {
    0x3057, 32, 0x3056, 32, 0x3038,
};

static const GLint context_attrs[] = {
    0x3098, 2, 0x3038,
};

static const GLfloat identity[16] = {
    1.0f, 0.0f, 0.0f, 0.0f,
    0.0f, 1.0f, 0.0f, 0.0f,
    0.0f, 0.0f, 1.0f, 0.0f,
    0.0f, 0.0f, 0.0f, 1.0f,
};

static GLuint compile_shader(GLenum type, const char *src) {
    GLuint shader = glCreateShader(type);
    if (!shader) return 0;
    const GLchar *strings[1] = {src};
    const GLint lengths[1] = {0};
    glShaderSource(shader, 1, strings, lengths);
    glCompileShader(shader);
    GLint status = 0;
    glGetShaderiv(shader, 0x8B81, &status);
    if (!status) return 0;
    return shader;
}

static int near(unsigned int value, unsigned int expected) {
    return value + 2 >= expected && value <= expected + 2;
}

__attribute__((noreturn)) void _start(void) {
    EGLDisplay display = eglGetDisplay((void *)0);
    if (!display) sys_exit(131);
    EGLint major = 0, minor = 0;
    if (!eglInitialize(display, &major, &minor)) sys_exit(132);
    EGLConfig config = 0;
    EGLint num_config = 0;
    if (!eglChooseConfig(display, cfg_attrs, &config, 1, &num_config) ||
        num_config < 1 || !config) {
        sys_exit(133);
    }
    EGLSurface surface =
        eglCreatePbufferSurface(display, config, pbuffer_attrs);
    if (!surface) sys_exit(134);
    if (!eglBindAPI(0x30A0)) sys_exit(135);
    EGLContext context =
        eglCreateContext(display, config, (EGLContext)0, context_attrs);
    if (!context) sys_exit(136);
    if (!eglMakeCurrent(display, surface, surface, context)) sys_exit(137);

    GLint max_texture = 0;
    glGetIntegerv(0x0D33, &max_texture); // GL_MAX_TEXTURE_SIZE
    if (max_texture < 32) sys_exit(138);

    GLuint tex = 0;
    glGenTextures(1, &tex);
    if (!tex) sys_exit(139);
    glActiveTexture(0x84C0); // GL_TEXTURE0
    glBindTexture(0x0DE1, tex); // GL_TEXTURE_2D
    glTexParameteri(0x0DE1, 0x2801, 0x2600); // MIN_FILTER, NEAREST
    glTexParameteri(0x0DE1, 0x2800, 0x2600); // MAG_FILTER, NEAREST
    glTexParameteri(0x0DE1, 0x2802, 0x812F); // WRAP_S, CLAMP_TO_EDGE
    glTexParameteri(0x0DE1, 0x2803, 0x812F); // WRAP_T, CLAMP_TO_EDGE
    glTexImage2D(0x0DE1, 0, 0x1908, 2, 2, 0, 0x1908, 0x1401, texels);

    GLuint vs = compile_shader(0x8B31, vs_src);
    if (!vs) sys_exit(140);
    GLuint fs = compile_shader(0x8B30, fs_src);
    if (!fs) sys_exit(141);
    GLuint program = glCreateProgram();
    if (!program) sys_exit(142);
    glAttachShader(program, vs);
    glAttachShader(program, fs);
    glBindAttribLocation(program, 0, "a_pos");
    glBindAttribLocation(program, 1, "a_uv");
    glLinkProgram(program);
    GLint linked = 0;
    glGetProgramiv(program, 0x8B82, &linked);
    if (!linked) sys_exit(143);
    glDeleteShader(vs);
    glDeleteShader(fs);

    GLuint buffers[2] = {0, 0};
    glGenBuffers(2, buffers);
    if (!buffers[0] || !buffers[1]) sys_exit(144);
    glBindBuffer(0x8892, buffers[0]); // GL_ARRAY_BUFFER
    glBufferData(0x8892, sizeof(vertices), vertices, 0x88E4);
    glBindBuffer(0x8893, buffers[1]); // GL_ELEMENT_ARRAY_BUFFER
    glBufferData(0x8893, sizeof(indices), indices, 0x88E4);

    glViewport(0, 0, 32, 32);
    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glDepthMask(1);
    glClear(0x4100); // COLOR_BUFFER_BIT | DEPTH_BUFFER_BIT
    glEnable(0x0B71); // GL_DEPTH_TEST
    glDepthFunc(0x0203); // GL_LEQUAL
    glDisable(0x0B44); // GL_CULL_FACE (face winding não é o foco aqui)
    glCullFace(0x0405); // GL_BACK
    glFrontFace(0x0901); // GL_CCW
    glBlendFunc(0x0302, 0x0303); // SRC_ALPHA, ONE_MINUS_SRC_ALPHA
    glEnable(0x0BE2); // GL_BLEND
    glScissor(0, 0, 32, 32);
    glEnable(0x0C11); // GL_SCISSOR_TEST
    glPixelStorei(0x0D05, 1); // GL_PACK_ALIGNMENT

    glUseProgram(program);
    GLint mvp = glGetUniformLocation(program, "u_mvp");
    if (mvp < 0) sys_exit(145);
    glUniformMatrix4fv(mvp, 1, 0, identity);
    glBindBuffer(0x8892, buffers[0]);
    glEnableVertexAttribArray(0);
    glVertexAttribPointer(0, 2, 0x1406, 0, 16, (const void *)0);
    glEnableVertexAttribArray(1);
    glVertexAttribPointer(1, 2, 0x1406, 0, 16, (const void *)8);
    glBindBuffer(0x8893, buffers[1]);
    glDrawElements(0x0004, 6, 0x1403, (const void *)0); // TRIANGLES, UNSIGNED_SHORT
    glFinish();
    if (glGetError() != 0) sys_exit(146);

    unsigned char pixels[32 * 32 * 4];
    glReadPixels(0, 0, 32, 32, 0x1908, 0x1401, pixels);
    if (glGetError() != 0) sys_exit(147);

    const int coords[4][2] = {{8, 8}, {24, 8}, {8, 24}, {24, 24}};
    const unsigned int expected[4][3] = {
        {255, 0, 0}, {0, 255, 0}, {0, 0, 255}, {255, 255, 255},
    };
    for (int q = 0; q < 4; q++) {
        int i = (coords[q][1] * 32 + coords[q][0]) * 4;
        if (!near(pixels[i + 0], expected[q][0]) ||
            !near(pixels[i + 1], expected[q][1]) ||
            !near(pixels[i + 2], expected[q][2])) {
            sys_exit(148);
        }
    }
    unsigned int lit = 0;
    for (int i = 0; i < 32 * 32; i++) {
        if (pixels[i * 4] || pixels[i * 4 + 1] || pixels[i * 4 + 2]) lit++;
    }
    if (lit < 900) sys_exit(149);

    glDeleteBuffers(2, buffers);
    glDeleteTextures(1, &tex);
    glDeleteProgram(program);
    if (!eglMakeCurrent(display, (EGLSurface)0, (EGLSurface)0,
                        (EGLContext)0)) {
        sys_exit(150);
    }
    eglDestroyContext(display, context);
    eglDestroySurface(display, surface);
    if (!eglTerminate(display)) sys_exit(151);

    print("gfx3d ok\n");
    sys_exit(78);
}
