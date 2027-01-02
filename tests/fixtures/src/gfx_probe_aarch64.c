// Fixture G4: probe PIE dinâmico freestanding que desenha um triângulo via
// EGL/GLES (libEGL.so/libGLESv2.so stubs -> `svc #1` HLE -> ANGLE), lê os
// pixels e sai com 77 em sucesso (101..112 em falha).
//
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fno-builtin -fno-asynchronous-unwind-tables \
//         -fPIC -c gfx_probe_aarch64.c -o gfx_probe.o
//   ld.lld -m aarch64elf -pie --dynamic-linker=/system/bin/linker64 \
//         --no-as-needed tests/fixtures/gfx/libEGL_stub_aarch64.elf \
//         tests/fixtures/gfx/libGLESv2_stub_aarch64.elf \
//         gfx_probe.o -o tests/fixtures/gfx_probe_aarch64.elf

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

static __attribute__((noreturn)) void fail(int code) {
    sys_exit(code);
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
extern EGLint eglGetError(void);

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
extern void glGetShaderInfoLog(GLuint shader, GLsizei bufSize, GLsizei *length,
                               GLchar *infoLog);
extern void glDeleteShader(GLuint shader);
extern GLuint glCreateProgram(void);
extern void glAttachShader(GLuint program, GLuint shader);
extern void glBindAttribLocation(GLuint program, GLuint index,
                                 const GLchar *name);
extern void glLinkProgram(GLuint program);
extern void glGetProgramiv(GLuint program, GLenum pname, GLint *params);
extern void glGetProgramInfoLog(GLuint program, GLsizei bufSize,
                                GLsizei *length, GLchar *infoLog);
extern void glUseProgram(GLuint program);
extern void glDeleteProgram(GLuint program);
extern GLint glGetUniformLocation(GLuint program, const GLchar *name);
extern void glUniform4f(GLint location, GLfloat v0, GLfloat v1, GLfloat v2,
                        GLfloat v3);
extern void glUniform1f(GLint location, GLfloat v0);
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

static const char vs_src[] =
    "#version 100\n"
    "attribute vec2 a_pos;\n"
    "attribute vec3 a_color;\n"
    "varying vec3 v_color;\n"
    "void main() {\n"
    "    v_color = a_color;\n"
    "    gl_Position = vec4(a_pos, 0.0, 1.0);\n"
    "}\n";

static const char fs_src[] =
    "#version 100\n"
    "precision mediump float;\n"
    "varying vec3 v_color;\n"
    "uniform vec4 u_tint;\n"
    "void main() {\n"
    "    gl_FragColor = vec4(v_color * u_tint.rgb, 1.0);\n"
    "}\n";

static const GLfloat vertices[15] = {
    0.0f,   0.85f,  1.0f,  0.15f, 0.15f,
    -0.85f, -0.75f, 0.15f, 0.9f,  0.25f,
    0.85f,  -0.75f, 0.2f,  0.35f, 1.0f,
};

static const GLint cfg_attrs[] = {
    0x3033, 1,    // EGL_SURFACE_TYPE, EGL_PBUFFER_BIT
    0x3040, 4,    // EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT
    0x3024, 8,    // EGL_RED_SIZE
    0x3023, 8,    // EGL_GREEN_SIZE
    0x3022, 8,    // EGL_BLUE_SIZE
    0x3021, 8,    // EGL_ALPHA_SIZE
    0x3025, 24,   // EGL_DEPTH_SIZE
    0x3038,       // EGL_NONE
};

static const GLint pbuffer_attrs[] = {
    0x3057, 32,   // EGL_WIDTH
    0x3056, 32,   // EGL_HEIGHT
    0x3038,       // EGL_NONE
};

static const GLint context_attrs[] = {
    0x3098, 2,    // EGL_CONTEXT_CLIENT_VERSION, 2
    0x3038,       // EGL_NONE
};

__attribute__((noreturn)) void _start(void) {
    EGLDisplay display = eglGetDisplay((void *)0);
    if (!display) fail(101);
    EGLint major = 0, minor = 0;
    if (!eglInitialize(display, &major, &minor)) fail(102);
    if (major < 1 || minor < 4) fail(103);

    EGLConfig config = 0;
    EGLint num_config = 0;
    if (!eglChooseConfig(display, cfg_attrs, &config, 1, &num_config)) {
        fail(104);
    }
    if (num_config < 1 || !config) fail(105);

    EGLSurface surface = eglCreatePbufferSurface(display, config, pbuffer_attrs);
    if (!surface) fail(106);
    if (!eglBindAPI(0x30A0)) fail(107); // EGL_OPENGL_ES_API
    EGLContext context =
        eglCreateContext(display, config, (EGLContext)0, context_attrs);
    if (!context) fail(108);
    if (!eglMakeCurrent(display, surface, surface, context)) fail(109);

    GLuint vs = glCreateShader(0x8B31); // GL_VERTEX_SHADER
    if (!vs) fail(110);
    const GLchar *vs_strings[1] = {vs_src};
    const GLint vs_lengths[1] = {0}; // 0 => string terminada em NUL
    glShaderSource(vs, 1, vs_strings, vs_lengths);
    glCompileShader(vs);
    GLint status = 0;
    glGetShaderiv(vs, 0x8B81, &status); // GL_COMPILE_STATUS
    if (!status) {
        char log[256];
        GLsizei log_len = 0;
        glGetShaderInfoLog(vs, 256, &log_len, log);
        sys_write(1, log, log_len);
        fail(111);
    }

    GLuint fs = glCreateShader(0x8B30); // GL_FRAGMENT_SHADER
    if (!fs) fail(112);
    const GLchar *fs_strings[1] = {fs_src};
    const GLint fs_lengths[1] = {sizeof(fs_src) - 1};
    glShaderSource(fs, 1, fs_strings, fs_lengths);
    glCompileShader(fs);
    status = 0;
    glGetShaderiv(fs, 0x8B81, &status);
    if (!status) fail(113);

    GLuint program = glCreateProgram();
    if (!program) fail(114);
    glAttachShader(program, vs);
    glAttachShader(program, fs);
    glBindAttribLocation(program, 0, "a_pos");
    glBindAttribLocation(program, 1, "a_color");
    glLinkProgram(program);
    status = 0;
    glGetProgramiv(program, 0x8B82, &status); // GL_LINK_STATUS
    if (!status) {
        char log[256];
        GLsizei log_len = 0;
        glGetProgramInfoLog(program, 256, &log_len, log);
        sys_write(1, log, log_len);
        fail(115);
    }
    glDeleteShader(vs);
    glDeleteShader(fs);

    GLuint vbo = 0;
    glGenBuffers(1, &vbo);
    if (!vbo) fail(116);
    glBindBuffer(0x8892, vbo); // GL_ARRAY_BUFFER
    glBufferData(0x8892, sizeof(vertices), vertices, 0x88E4); // GL_STATIC_DRAW

    glViewport(0, 0, 32, 32);
    glDisable(0x0B71); // GL_DEPTH_TEST
    glClearColor(16.0f / 255.0f, 32.0f / 255.0f, 48.0f / 255.0f, 1.0f);
    glClear(0x4000); // GL_COLOR_BUFFER_BIT
    glUseProgram(program);
    glBindBuffer(0x8892, vbo);
    glEnableVertexAttribArray(0);
    glVertexAttribPointer(0, 2, 0x1406, 0, 20, (const void *)0);
    glEnableVertexAttribArray(1);
    glVertexAttribPointer(1, 3, 0x1406, 0, 20, (const void *)8);
    GLint tint = glGetUniformLocation(program, "u_tint");
    if (tint < 0) fail(117);
    glUniform4f(tint, 1.0f, 1.0f, 1.0f, 1.0f);
    glDrawArrays(0x0004, 0, 3); // GL_TRIANGLES
    glFinish();
    if (glGetError() != 0) fail(118);

    unsigned char pixels[32 * 32 * 4];
    glReadPixels(0, 0, 32, 32, 0x1908, 0x1401, pixels);
    if (glGetError() != 0) fail(119);

    unsigned int bg0 = pixels[0], bg1 = pixels[1], bg2 = pixels[2];
    unsigned int non_bg = 0;
    for (int i = 0; i < 32 * 32; i++) {
        unsigned int r = pixels[i * 4 + 0];
        unsigned int g = pixels[i * 4 + 1];
        unsigned int b = pixels[i * 4 + 2];
        if (r != bg0 || g != bg1 || b != bg2) non_bg++;
    }
    unsigned int center_idx = (16 * 32 + 16) * 4;
    unsigned int cr = pixels[center_idx + 0];
    unsigned int cg = pixels[center_idx + 1];
    unsigned int cb = pixels[center_idx + 2];
    if (non_bg < 100) fail(120);
    if (cr == bg0 && cg == bg1 && cb == bg2) fail(121);
    if (eglGetError() != 0x3000) fail(122); // EGL_SUCCESS

    glDeleteBuffers(1, &vbo);
    glDeleteProgram(program);
    if (!eglMakeCurrent(display, (EGLSurface)0, (EGLSurface)0,
                        (EGLContext)0)) {
        fail(123);
    }
    eglDestroyContext(display, context);
    eglDestroySurface(display, surface);
    if (!eglTerminate(display)) fail(124);

    print("gfx ok\n");
    sys_exit(77);
}
