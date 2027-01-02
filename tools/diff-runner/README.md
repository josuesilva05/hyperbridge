# tools/diff-runner

Diferencial **Dynarmic vs Unicorn** para fixtures ELF64 AArch64 estáticos
(seção 3.20 de `docs/PROPOSTA_NUCLEO.md`). Roda cada fixture no oráculo
Unicorn (`tools/unicorn-oracle/oracle.py`) e no Dynarmic + kernel mínimo
(`cargo run -p hyperbridge-runtime --features dynarmic --example run_static`),
comparando `exit` e `stdout`.

```powershell
$env:HB_DYNARMIC_LIBDIR = "C:\...\native\dynarmic-bridge\build-msvc"
$env:HB_BOOST_INCLUDE_DIR = "$env:TEMP\boost-src\boost_1_86_0"
python tools/diff-runner/diff_runner.py
# OK tests/fixtures/hello_aarch64.elf: exit unicorn=42 dynarmic=42 stdout ...
# OK tests/fixtures/mem_aarch64.elf: exit unicorn=16 dynarmic=16 stdout ...
# OK tests/fixtures/diff_probe_aarch64.elf: exit unicorn=68 dynarmic=68 stdout ...
# 3/3 fixtures iguais
```

Fixtures padrão: `hello_aarch64.elf`, `mem_aarch64.elf` e
`diff_probe_aarch64.elf` (ALU 64-bit, mul/div, branches/switch, chamadas,
arrays volatile byte/half/word/dword). Requer Python 3 + `unicorn` (2.1.4)
e a bridge nativa do Dynarmic compilada. Limitações: só ELF estático e
observáveis externos (exit/stdout); binários dinâmicos com bionic/libc são
cobertos pela sonda G3.
