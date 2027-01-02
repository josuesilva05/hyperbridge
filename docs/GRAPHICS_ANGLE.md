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
```

O exemplo imprime um JSON com `gl_version`/`gl_renderer`, dimensões, `p50_ns`/
`p99_ns`/`p999_ns`/`max_ns`/`mean_ns`/`jitter_ns`, cobertura do triângulo
(`non_bg_pixels`) e `screenshot_hash`.

## Escopo e próximos passos

Esta fatia cobre o caminho offscreen (Pbuffer) no host. Ainda faltam para o G4
completo:

- ponte HLE `svc #1` de EGL/GLES para o guest (hoje o guest carrega
  `libEGL.so`/`libGLESv2.so` reais apenas como `dlopen`);
- superfície de janela/swapchain DXGI com flip e swap sem readback por frame;
- crash dump completo e wiring do fastmem VEH ao JIT;
- inventário JNI/Java e harness de cena controlada com `libunity.so` +
  `libil2cpp.so` reais (bloqueado pela ausência desses binários proprietários).
