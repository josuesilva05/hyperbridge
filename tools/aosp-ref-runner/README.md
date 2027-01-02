# tools/aosp-ref-runner

Oráculo de referência do **G3**: executa o mesmo binário dinâmico AArch64
contra o userland AOSP API 30 real (`linker64`, `libc.so`, `libm.so`, ...,
extraídos do sysroot da imagem) sobre o `kernel-ranchu` da mesma imagem num
Linux ARM64 real emulado (`qemu-system-aarch64`).

O `ref_runner.py` monta um initramfs mínimo (CPIO newc) com:

- `qemu_ref_init_aarch64.elf` (init estático que monta `/proc`, faz
  fork/execve de `/probe`, redireciona stdout/stderr para arquivos e imprime
  os bytes em hex com marcadores `HB_REF_OUT`/`HB_REF_ERR`/`HB_REF_EXIT`);
- o probe alvo em `/probe`;
- `system/bin/linker64`, `system/build.prop` e as bibliotecas `DT_NEEDED`
  (recursivas) + `libz.so` (para `dlopen`), copiadas do `HB_AOSP_SYSROOT`.

```powershell
$env:HB_AOSP_SYSROOT="$env:LOCALAPPDATA\hyperbridge\aosp-30\sysroot"
python tools/aosp-ref-runner/ref_runner.py --probe tests/fixtures/ndk_probe_aarch64.elf --plain
# exit=66
# stdout_hex=6e646b206f6b0a   ("ndk ok\n")
```

Variáveis/opções: `HB_AOSP_KERNEL` (default
`%LOCALAPPDATA%\hyperbridge\aosp-30\zip\arm64-v8a\kernel-ranchu`),
`HB_QEMU_AARCH64` (default `C:\Program Files\qemu\qemu-system-aarch64.exe`),
`--timeout` (padrão 15 s), `--json` ou `--plain`.

O teste Rust
`g3_reference_differential_matches_aosp_api30_execution` (em
`crates/hyperbridge-runtime/tests/g3_linker_probe.rs`) usa este runner para
comparar `Dynarmic + MinimalKernel` contra o AOSP API 30 real em 9 probes
dinâmicos; é pulado automaticamente se Python, QEMU ou o kernel da imagem não
estiverem disponíveis.

Requisitos (fora do repo): Python 3, `qemu-system-aarch64`, sysroot API 30
(`docs/SYSROOT_API30.md`) e o `kernel-ranchu` da imagem AOSP API 30
(`assets/aosp-image/manifest.toml`).
