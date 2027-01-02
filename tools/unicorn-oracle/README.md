# tools/unicorn-oracle

Oráculo diferencial para o G2: executa um ELF64 AArch64 estático no
[Unicorn](https://www.unicorn-engine.org/) (motor de emulação baseado no
QEMU, independente do Dynarmic) até `exit`/`exit_group`, com o mesmo kernel
mínimo dos testes (`write(1/2, buf, len)`, `exit`, demais → `-ENOSYS`), e
imprime `{exit, stdout, svc_count, error}` em JSON.

```powershell
python tools/unicorn-oracle/oracle.py tests/fixtures/hello_aarch64.elf
# {"exit": 42, "stdout": "hello aarch64\n", "svc_count": 2, "error": null}
python tools/unicorn-oracle/oracle.py tests/fixtures/mem_aarch64.elf
# {"exit": 16, "stdout": "ok\n", "svc_count": 2, "error": null}
```

Requisitos: Python 3 + `pip install unicorn` (testado com 2.1.4).

Convenções iguais às dos testes de runtime (para comparar com o Dynarmic):
- pilha em `0x3FFF0000` (4 KB RW), `SP = 0x3FFF0F00`;
- `svc #0`: número em `x8`, args em `x0..x5`; Unicorn 2.x entrega o PC já na
  instrução seguinte ao `svc` (o script aceita também o PC no próprio `svc`).

| Fixture | Unicorn | Dynarmic (`cargo test -p hyperbridge-runtime --features dynarmic`) |
|---|---|---|
| `hello_aarch64.elf` | exit 42, stdout `hello aarch64\n` | exit 42, stdout `hello aarch64\n` |
| `mem_aarch64.elf` | exit 16, stdout `ok\n` | exit 16, stdout `ok\n` |

Limitações: só ELF64 LE estático; sem exceções além de `svc`; sem
diferencial de registradores/vetores ainda (só observáveis externos).
