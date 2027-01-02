# tests/graphics

Testes gráficos do G4 ficam junto aos crates:

- `crates/hyperbridge-graphics/tests/offscreen_angle.rs`: EGL Pbuffer + GLES2
  offscreen, baseline e screenshot no host.
- `crates/hyperbridge-graphics/tests/window_angle.rs`: `WindowedContext` com
  janela Win32 oculta + EGL window surface + `eglSwapBuffers` (sem readback por
  frame), baseline de frames; `examples/window_baseline.rs` imprime o JSON.
- `crates/hyperbridge-graphics/tests/hle_validation.rs`: validação de handles
  opacos e erros do HLE EGL/GLES.
- `crates/hyperbridge-runtime/tests/g4_unity_donor_probe.rs`: carga real de
  `libunity.so`/`libil2cpp.so` de doador Unity externo via harness JNI mínimo
  e VFS overlays (ver `docs/G4_UNITY_DONOR.md`).
- `crates/hyperbridge-runtime/tests/g4_graphics_probe.rs`: probes guest PIE
  dinâmicos em AArch64 (`gfx_probe_aarch64.elf` e
  `gfx_textured_probe_aarch64.elf`) ligados aos stubs
  `tests/fixtures/gfx/libEGL_stub_aarch64.elf` e `libGLESv2_stub_aarch64.elf`
  (SONAME `libEGL.so`/`libGLESv2.so`), executados no `linker64` real sob
  Dynarmic + ANGLE (`gfx ok` exit 77; `gfx3d ok` exit 78 com textura, EBO e
  estados GL).

Ver `docs/GRAPHICS_ANGLE.md` para ABI, comandos e limitações.
