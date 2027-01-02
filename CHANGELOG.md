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
  ANGLE loader (`libEGL.dll`/`libGLESv2.dll`).
- `hyperbridge-graphics` (G4 foundation): EGL Pbuffer + GLES2 offscreen context
  via ANGLE, controlled scene (clear + shaders/VBO triangle), multi-frame
  baseline and on-demand screenshot (RGBA8/PPM/hash).
- `hyperbridge-runtime`: minimal composition root.
- Proposal documentation v3.4 (`docs/PROPOSTA_NUCLEO.md`), gate plan
  (`docs/GATES.md`), native Dynarmic bridge checklist, CI workflow, issue/PR
  templates, security and contribution policies.

## [0.1.0] - 2027-01-01

### Added

- Initial repository scaffold and G0/G1 nucleus implementation.
