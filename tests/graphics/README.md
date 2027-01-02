# tests/graphics

Testes gráficos do G4 ficam junto aos crates:

- `crates/hyperbridge-graphics/tests/offscreen_angle.rs`: EGL Pbuffer + GLES2
  offscreen, baseline e screenshot no host.
- `crates/hyperbridge-graphics/tests/hle_validation.rs`: validação de handles
  opacos e erros do HLE EGL/GLES.
- `crates/hyperbridge-runtime/tests/g4_graphics_probe.rs`: probes guest PIE
  dinâmicos em AArch64 (`gfx_probe_aarch64.elf` e
  `gfx_textured_probe_aarch64.elf`) ligados aos stubs
  `tests/fixtures/gfx/libEGL_stub_aarch64.elf` e `libGLESv2_stub_aarch64.elf`
  (SONAME `libEGL.so`/`libGLESv2.so`), executados no `linker64` real sob
  Dynarmic + ANGLE (`gfx ok` exit 77; `gfx3d ok` exit 78 com textura, EBO e
  estados GL).

Ver `docs/GRAPHICS_ANGLE.md` para ABI, comandos e limitações.
