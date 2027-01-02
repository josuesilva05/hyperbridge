# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Workspace structure with 21 `hyperbridge-*` crates and active G0/G1
  `default-members`.
- `hyperbridge-core`: `ExitReason`, `GuestExecution`, `GuestCpuContext`,
  `HostError`, typed IDs and generational `HandleTable`.
- `hyperbridge-memory`: 4 KB-paged guest address space with permissions,
  mapping/protection and validated multi-page reads/writes.
- `hyperbridge-scheduler`: guest thread state machine, ready queue, `RunLease`
  exclusivity and wake/resume/reap transitions.
- `hyperbridge-dispatcher`: `ExitReason` dispatch with simulated syscalls,
  blocking dispositions and diagnostics; dispatcher never blocks.
- `hyperbridge-diagnostics`: bounded event ring buffer, guest crash dump
  formatting and `FrameProfiler` (p50/p99/p99.9, jitter, vsync budget).
- `hyperbridge-host-win`: initial Windows host capabilities boundary; dynamic
  ANGLE loader (`libEGL.dll`/`libGLESv2.dll`) and hidden Win32 window
  (`HiddenWindow`) for EGL window surfaces.
- `hyperbridge-graphics` (G4 foundation): EGL Pbuffer + GLES2 offscreen context
  via ANGLE, controlled scene (clear + shaders/VBO triangle), multi-frame
  baseline and on-demand screenshot (RGBA8/PPM/hash); `GfxHle` EGL/GLES2 HLE
  for guest `svc #1` with opaque validated handles and guest memory access.
- Guest EGL/GLES stubs (`libEGL_stub_aarch64.elf`/`libGLESv2_stub_aarch64.elf`,
  SONAME `libEGL.so`/`libGLESv2.so`) and dynamic probes
  `gfx_probe_aarch64.elf`/`gfx_textured_probe_aarch64.elf`;
  `g4_graphics_probe` runs both on real `linker64` + Dynarmic + ANGLE
  (`gfx ok` exit 77; `gfx3d ok` exit 78 with texture upload and indexed draw)
  and `KernelGraphicsServices` composes graphics HLE with `MinimalKernel`.
  HLE expanded with RGBA textures, `glDrawElements`, `glGetIntegerv`, scissor/
  blend/depth/cull state; client-side vertex arrays are rejected safely
  without a bound VBO.
- `WindowedContext` EGL window surface over hidden Win32 window with
  `eglSwapInterval(0)` and per-frame `eglSwapBuffers` without readback;
  `window_angle` test and `window_baseline` example.
- Real Unity IL2CPP donor bring-up (external, not committed): `MinimalKernel`
  VFS overlays, `libandroid.so` native stub, minimal JNI JavaVM/JNIEnv harness
  with 240 thunks, and `g4_unity_donor_probe` loading real
  `libmain.so`/`libunity.so`/`libil2cpp.so` through real `linker64` + Dynarmic
  to `NativeLoader.load -> 1` / `IL2CPP JNI_OnLoad` (13 classes, 67 native
  methods); `madvise` now accepts reserved `PROT_NONE` ranges. Details in
  `docs/G4_UNITY_DONOR.md`.
- `tests/fixtures/unity_jni_probe_aarch64.elf` (NDK r21e) and JNI thunk table;
  `tests/fixtures/libandroid_stub_aarch64.elf` and
  `libnativehelper_stub_aarch64.elf`.
- `hyperbridge-runtime`: minimal composition root.
- Proposal documentation v3.4 (`docs/PROPOSTA_NUCLEO.md`), gate plan
  (`docs/GATES.md`), native Dynarmic bridge checklist, CI workflow, issue/PR
  templates, security and contribution policies.

### Fixed

- `tools/aosp-ref-runner`: remove kernel printk lines with timestamps before
  parsing `HB_REF_*` markers, preventing interleaved serial console output from
  truncating captured stdout/stderr to empty in the AOSP reference differential.

## [0.1.0] - 2027-01-01

### Added

- Initial repository scaffold and G0/G1 nucleus implementation.
