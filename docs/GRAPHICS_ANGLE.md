# Gráficos G4: ANGLE offscreen no host

Primeira fatia executável do G4, sem binários proprietários (`libunity.so`/
`libil2cpp.so` ainda não estão no repositório nem no ambiente):

- `hyperbridge-host-win/src/angle.rs`: carregador dinâmico de `libEGL.dll` +
  `libGLESv2.dll` (`LoadLibraryExW` com `LOAD_WITH_ALTERED_SEARCH_PATH` para
  resolver DLLs irmãs como `libc++.dll`/`zlib1.dll`), com wrappers seguros para
  o subconjunto EGL/GLES2 usado (inclui `eglSwapInterval`/`eglSwapBuffers`).
- `hyperbridge-host-win/src/window.rs`: janela Win32 oculta mínima
  (`CreateWindowExW` classe nativa `STATIC`, sem `WS_VISIBLE`; `DestroyWindow`
  no `Drop`), usada como alvo de `eglCreateWindowSurface`.
- `hyperbridge-graphics` (`#![forbid(unsafe_code)]`): `OffscreenContext`
  (EGL Pbuffer + contexto GLES2) e `WindowedContext` (EGL window surface sobre
  a janela oculta, `eglSwapInterval(0)`, swap via `eglSwapBuffers` sem
  `glReadPixels`/`glFinish` por frame); cena controlada (clear + triângulo com
  shaders/VBO), `render_frame`/`render_frames` com baseline de frame time e
  `read_screenshot` sob demanda no offscreen (RGBA8, orientação top-left,
  FNV-1a 64 e PPM).
- `hyperbridge-diagnostics::FrameProfiler`: p50/p99/p99.9 (nearest-rank),
  média/min/máx, jitter e contagem acima de orçamento de vsync.
- **HLE `svc #1` EGL/GLES** (`hyperbridge-graphics/src/hle.rs`): `GfxHle`
  traduz chamadas EGL/GLES do guest para o ANGLE do host. Handles de display/
  config/surface/context são ids opacos validados contra tabelas internas
  (nunca ponteiros crus do host); strings, atributos, shaders, uniforms,
  buffers e pixels são lidos/escritos na `GuestMemory`. A composição
  `hyperbridge_runtime::KernelGraphicsServices` atende os ids de gráficos e
  repassa os demais host calls (ex.: `log`) ao `MinimalKernel`.
  - EGL: `eglGetDisplay`, `eglInitialize`, `eglChooseConfig`,
    `eglCreatePbufferSurface`, `eglBindAPI`, `eglCreateContext`,
    `eglMakeCurrent`, `eglDestroyContext`, `eglDestroySurface`, `eglTerminate`,
    `eglGetError`.
  - GLES2: `glGetError`, `glGetIntegerv` (pname escalar), `glViewport`,
    `glClearColor`, `glClear`, `glFinish`, `glReadPixels`, `glEnable`/
    `glDisable`, `glPixelStorei`, `glScissor`, `glBlendFunc`, `glDepthFunc`,
    `glCullFace`, `glFrontFace`, `glDepthMask`, shaders/programas
    (`glCreateShader`, `glShaderSource`, `glCompileShader`, `glGetShaderiv`,
    `glGetShaderInfoLog`, `glDeleteShader`, `glCreateProgram`, `glAttachShader`,
    `glBindAttribLocation`, `glLinkProgram`, `glGetProgramiv`,
    `glGetProgramInfoLog`, `glUseProgram`, `glDeleteProgram`), uniforms
    (`glGetUniformLocation`, `glUniform4f`, `glUniform1f`,
    `glUniformMatrix4fv`), buffers/draw (`glGenBuffers`, `glBindBuffer`,
    `glBufferData`, `glDeleteBuffers`, `glEnableVertexAttribArray`,
    `glVertexAttribPointer`, `glDrawArrays`, `glDrawElements` com EBO ou
    índices de cliente copiados para o host) e texturas (`glActiveTexture`,
    `glGenTextures`, `glBindTexture`, `glTexImage2D` RGBA/UNSIGNED_BYTE,
    `glTexParameteri`, `glDeleteTextures`).
  - `glShaderSource`: `length[i] == 0` (ou ponteiro `length` nulo) lê string
    terminada em NUL; `length[i] > 0` lê exatamente aquele tamanho.
  - `glReadPixels`: o stub passa um ponteiro para 7 `u64` na memória guest
    (`x, y, width, height, format, type, pixels`); só RGBA/UNSIGNED_BYTE.
  - `glTexImage2D`: o stub passa um ponteiro para 9 `u64` (`target, level,
    internalformat, width, height, border, format, type, pixels`); só
    RGBA/UNSIGNED_BYTE, sem PBO.
  - Limitação de segurança: `glVertexAttribPointer` exige VBO vinculado
    (`bound_array_buffer != 0`); arrays de vértice de cliente (ponteiro guest)
    são rejeitados com `GL_INVALID_OPERATION` até existir cópia/ponte própria.
- **Fixtures guest do HLE**: `tests/fixtures/gfx/libEGL_stub_aarch64.elf` e
  `libGLESv2_stub_aarch64.elf` (stubs AArch64 freestanding sem libc com
  SONAME `libEGL.so`/`libGLESv2.so`, que movem floats para registradores e
  emitem `svc #1` com o id em `x16`) e os probes PIE dinâmicos
  `tests/fixtures/gfx_probe_aarch64.elf` (triângulo, exit 77, `gfx ok`) e
  `tests/fixtures/gfx_textured_probe_aarch64.elf` (quad texturizado indexado
  com VBO+EBO, `glUniformMatrix4fv`, estados de depth/blend/scissor e textura
  2x2 validada nos quatro quadrantes; exit 78, `gfx3d ok`). Fontes em
  `tests/fixtures/src/libEGL_stub.c`, `libGLESv2_stub.c`,
  `gfx_probe_aarch64.c` e `gfx_textured_probe_aarch64.c`. Os arquivos usam
  extensão `.elf` (e não `.so`) para não colidir com a regra do `.gitignore`
  que proíbe bibliotecas proprietárias `*.so`.

## Requisitos externos

As DLLs do ANGLE não são redistribuídas pelo repositório. A descoberta procura,
em ordem:

1. `HB_ANGLE_DIR` (diretório com `libEGL.dll` e `libGLESv2.dll`);
2. `%LOCALAPPDATA%\hyperbridge\angle`;
3. `%ProgramFiles%\qemu` (instalação do QEMU no Windows normalmente traz ANGLE);
4. diretórios do `PATH`.

No ambiente de desenvolvimento atual as DLLs estão em `C:\Program Files\qemu`.
O teste `offscreen_angle` imprime `skip:` e passa se o ANGLE não estiver
disponível, então o CI sem GPU/ANGLE continua verde; com ANGLE presente ele
valida contexto, baseline e screenshot.

## Uso

```powershell
cargo test -p hyperbridge-graphics -- --nocapture
cargo run -p hyperbridge-graphics --example offscreen_baseline -- 60 out.ppm
cargo run -p hyperbridge-graphics --example window_baseline -- 60

# Sonda guest (linker64 real + Dynarmic + ANGLE):
$env:HB_AOSP_SYSROOT = "$env:LOCALAPPDATA\hyperbridge\aosp-30\sysroot"
$env:HB_DYNARMIC_LIBDIR = "$PWD\native\dynarmic-bridge\build-msvc"
$env:HB_BOOST_INCLUDE_DIR = "$env:LOCALAPPDATA\Temp\boost-src\boost_1_86_0"
cargo test -p hyperbridge-runtime --features dynarmic --test g4_graphics_probe -- --nocapture
```

O exemplo `offscreen_baseline` imprime um JSON com `gl_version`/`gl_renderer`,
dimensões, `p50_ns`/`p99_ns`/`p999_ns`/`max_ns`/`mean_ns`/`jitter_ns`,
cobertura do triângulo (`non_bg_pixels`) e `screenshot_hash`; o
`window_baseline` usa `WindowedContext` e reporta `surface="window"`, `hwnd` e
o mesmo baseline (o teste `window_angle` cobre 30+5 frames e imprime o
baseline com `--nocapture`). A sonda `g4_graphics_probe` monta um
sysroot temporário mínimo (apenas `linker64` + os stubs de EGL/GLES), executa
cada probe PIE no runtime e exige `gfx ok`/exit 77 (triângulo) e `gfx3d ok`/
exit 78 (quad texturizado com `texture_uploads >= 1`), além de `draws >= 1` e
`readbacks >= 1`; se `HB_AOSP_SYSROOT` ou ANGLE faltarem, imprime `skip:` e
passa. Os testes ANGLE deste workspace serializam o display default com um
mutex porque `eglInitialize`/`eglTerminate` são estado global do ANGLE.

## Como regerar os fixtures guest

```powershell
$clang = "C:\Program Files\LLVM\bin\clang.exe"
$lld = "C:\Program Files\LLVM\bin\ld.lld.exe"
$flags = @("--target=aarch64-linux-gnu", "-nostdlib", "-ffreestanding", "-O2",
           "-fno-stack-protector", "-fno-builtin", "-fno-asynchronous-unwind-tables", "-fPIC")
& $clang @flags -c tests/fixtures/src/libEGL_stub.c -o libEGL_stub.o
& $lld -m aarch64elf -shared -soname libEGL.so libEGL_stub.o `
    -o tests/fixtures/gfx/libEGL_stub_aarch64.elf
& $clang @flags -c tests/fixtures/src/libGLESv2_stub.c -o libGLESv2_stub.o
& $lld -m aarch64elf -shared -soname libGLESv2.so libGLESv2_stub.o `
    -o tests/fixtures/gfx/libGLESv2_stub_aarch64.elf
& $clang @flags -c tests/fixtures/src/gfx_probe_aarch64.c -o gfx_probe.o
& $lld -m aarch64elf -pie --dynamic-linker=/system/bin/linker64 --no-as-needed `
    tests/fixtures/gfx/libEGL_stub_aarch64.elf `
    tests/fixtures/gfx/libGLESv2_stub_aarch64.elf `
    gfx_probe.o -o tests/fixtures/gfx_probe_aarch64.elf
& $clang @flags -c tests/fixtures/src/gfx_textured_probe_aarch64.c -o gfx_textured_probe.o
& $lld -m aarch64elf -pie --dynamic-linker=/system/bin/linker64 --no-as-needed `
    tests/fixtures/gfx/libEGL_stub_aarch64.elf `
    tests/fixtures/gfx/libGLESv2_stub_aarch64.elf `
    gfx_textured_probe.o -o tests/fixtures/gfx_textured_probe_aarch64.elf
```

## Escopo e próximos passos

Cobrimos o caminho offscreen (Pbuffer) no host e o HLE guest EGL/GLES2 via
`svc #1` com stubs próprios, incluindo texturas RGBA, desenho indexado,
matriz de uniform e estados básicos. Ainda faltam para o G4 completo:

- mais cobertura GLES para o engine real (arrays de cliente de vértice,
  compressão/PBO, `glTexSubImage2D`, `glGenerateMipmap`, `glDrawElements` com
  múltiplos atributos de cliente, shaders/extensões e `glGetString`) e
  roteamento das chamadas de `libunity.so`/`libil2cpp.so` para o HLE (seam no
  linker/HLE de libs);
- superfície de janela: caminho ANGLE/D3D11 com HWND oculto e swap sem
  readback por frame já coberto (`WindowedContext`); faltam controle explícito
  de swapchain DXGI/flip, pacing e integração com o input/janela do guest;
- crash dump completo e wiring do fastmem VEH ao JIT;
- inventário JNI/Java e harness de cena controlada com `libunity.so` +
  `libil2cpp.so` reais (bloqueado pela ausência desses binários proprietários).
