# Gráficos G4: ANGLE offscreen no host

Primeira fatia executável do G4, sem binários proprietários (`libunity.so`/
`libil2cpp.so` ainda não estão no repositório nem no ambiente):

- `hyperbridge-host-win/src/angle.rs`: carregador dinâmico de `libEGL.dll` +
  `libGLESv2.dll` (`LoadLibraryExW` com `LOAD_WITH_ALTERED_SEARCH_PATH` para
  resolver DLLs irmãs como `libc++.dll`/`zlib1.dll`), com wrappers seguros para
  o subconjunto EGL/GLES2 usado. É a única ilha `unsafe` desta fatia.
- `hyperbridge-graphics` (`#![forbid(unsafe_code)]`): `OffscreenContext`
  (EGL Pbuffer + contexto GLES2), cena controlada (clear + triângulo com
  shaders/VBO), `render_frame`/`render_frames` com baseline de frame time e
  `read_screenshot` sob demanda (RGBA8, orientação top-left, FNV-1a 64 e PPM).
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
  - GLES2: `glGetError`, `glViewport`, `glClearColor`, `glClear`, `glFinish`,
    `glReadPixels`, `glEnable`/`glDisable`, `glPixelStorei`, shaders/programas
    (`glCreateShader`, `glShaderSource`, `glCompileShader`, `glGetShaderiv`,
    `glGetShaderInfoLog`, `glDeleteShader`, `glCreateProgram`, `glAttachShader`,
    `glBindAttribLocation`, `glLinkProgram`, `glGetProgramiv`,
    `glGetProgramInfoLog`, `glUseProgram`, `glDeleteProgram`), uniforms
    (`glGetUniformLocation`, `glUniform4f`, `glUniform1f`,
    `glUniformMatrix4fv`) e buffers/draw (`glGenBuffers`, `glBindBuffer`,
    `glBufferData`, `glDeleteBuffers`, `glEnableVertexAttribArray`,
    `glVertexAttribPointer`, `glDrawArrays`).
  - `glShaderSource`: `length[i] == 0` (ou ponteiro `length` nulo) lê string
    terminada em NUL; `length[i] > 0` lê exatamente aquele tamanho.
  - `glReadPixels`: o stub passa um ponteiro para 7 `u64` na memória guest
    (`x, y, width, height, format, type, pixels`); só RGBA/UNSIGNED_BYTE.
- **Fixtures guest do HLE**: `tests/fixtures/gfx/libEGL_stub_aarch64.elf` e
  `libGLESv2_stub_aarch64.elf` (stubs AArch64 freestanding sem libc com
  SONAME `libEGL.so`/`libGLESv2.so`, que movem floats para registradores e
  emitem `svc #1` com o id em `x16`) e `tests/fixtures/gfx_probe_aarch64.elf`
  (PIE dinâmico). Fontes em `tests/fixtures/src/libEGL_stub.c`,
  `libGLESv2_stub.c` e `gfx_probe_aarch64.c`. O probe compila shaders, desenha
  o triângulo, faz `glReadPixels(32x32)`, valida fundo/centro e sai com 77
  (`gfx ok`). Os arquivos usam extensão `.elf` (e não `.so`) para não colidir
  com a regra do `.gitignore` que proíbe bibliotecas proprietárias `*.so`.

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

# Sonda guest (linker64 real + Dynarmic + ANGLE):
$env:HB_AOSP_SYSROOT = "$env:LOCALAPPDATA\hyperbridge\aosp-30\sysroot"
$env:HB_DYNARMIC_LIBDIR = "$PWD\native\dynarmic-bridge\build-msvc"
$env:HB_BOOST_INCLUDE_DIR = "$env:LOCALAPPDATA\Temp\boost-src\boost_1_86_0"
cargo test -p hyperbridge-runtime --features dynarmic --test g4_graphics_probe -- --nocapture
```

O exemplo imprime um JSON com `gl_version`/`gl_renderer`, dimensões, `p50_ns`/
`p99_ns`/`p999_ns`/`max_ns`/`mean_ns`/`jitter_ns`, cobertura do triângulo
(`non_bg_pixels`) e `screenshot_hash`. A sonda `g4_graphics_probe` monta um
sysroot temporário mínimo (apenas `linker64` + os stubs de EGL/GLES), executa o
probe PIE no runtime e exige `gfx ok`, exit 77, `draws >= 1` e `readbacks >= 1`;
se `HB_AOSP_SYSROOT` ou ANGLE faltarem, imprime `skip:` e passa.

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
```

## Escopo e próximos passos

Cobrimos o caminho offscreen (Pbuffer) no host e o HLE guest EGL/GLES2 via
`svc #1` com stubs próprios. Ainda faltam para o G4 completo:

- cobertura GLES maior (texturas, `glTexImage2D`, `glDrawElements`, estados e
  extensões) e roteamento das chamadas de `libunity.so`/`libil2cpp.so` para o
  HLE (seam no linker/HLE de libs);
- superfície de janela/swapchain DXGI com flip e swap sem readback por frame;
- crash dump completo e wiring do fastmem VEH ao JIT;
- inventário JNI/Java e harness de cena controlada com `libunity.so` +
  `libil2cpp.so` reais (bloqueado pela ausência desses binários proprietários).
