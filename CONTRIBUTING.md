# Contribuindo com o HyperBridge

Obrigado pelo interesse. O HyperBridge é um runtime ARM64/Android modular para
Windows; o desenvolvimento segue os **gates** descritos em
[`docs/GATES.md`](docs/GATES.md) e a arquitetura de
[`docs/PROPOSTA_NUCLEO.md`](docs/PROPOSTA_NUCLEO.md).

## Antes de começar

- Leia o gate atual (`docs/GATES.md`) e escolha uma tarefa que pertença a ele.
- Não pule gates: a camada Java (G5) só começa após G4; anti-cheat/processos
  (G6), 120 fps (G7) e otimizações prematuras ficam para depois.
- Não envie código para burlar/contornar anti-cheat, ban ou verificação de
  integridade. O objetivo é fidelidade de runtime, não evasão.
- Não commite binários proprietários: APKs/XAPKs do Free Fire, `libanogs.so`,
  `libGGP.so`, GMS/Play Store, imagens AOSP completas ou dados de contas.

## Ambiente

- Rust estável (edição 2021, toolchain atual).
- Windows x86-64 (CI também roda em Linux para os crates portáveis).
- Para o backend Dynarmic (G1+): Visual Studio Build Tools (MSVC), CMake e o
  fork Dynarmic fixado conforme `native/dynarmic-bridge/README.md`.

## Comandos de verificação

Todo PR precisa passar (o CI roda os mesmos passos):

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --release
```

## Regras de código

- `#![forbid(unsafe_code)]` nos crates de runtime; `unsafe` só é permitido em
  `hyperbridge-host-win` e na ponte nativa (`native/dynarmic-bridge`), com
  comentário de segurança.
- `hyperbridge-core` é folha: não importe CPU, kernel, GL nem Win32 nele.
- Respeite os contratos das Seções 3.13–3.14: `hb-cpu` emite `ExitReason` e
  não chama kernel/JNI; dispatcher não bloqueia; só o dispatcher/scheduler
  alteram contexto salvo; uma thread nunca executa em duas instâncias JIT.
- Erros são tipados (`HostError`, `SchedulerError`, `MemoryError`, `-errno`);
  não use `panic!` atravessando fronteiras de módulo/FFI.
- Sem `format!`, alocação, log ou leitura de variável de ambiente no hot path
  quando a instrumentação estiver desligada.
- Toda correção de bug vem com teste de regressão; mudanças de CPU/memória/
  syscall devem preferir testes diferenciais contra `qemu-aarch64`/Unicorn.
- Atualize a documentação afetada (`docs/`, `README.md`, `CHANGELOG.md`).

## Fluxo de branches e commits

- Branches curtas a partir de `main`: `feat/...`, `fix/...`, `docs/...`,
  `test/...`, `chore/...`.
- Commits preferencialmente em [Conventional Commits](https://www.conventionalcommits.org/):
  `feat(dispatcher): ...`, `fix(memory): ...`, `test(scheduler): ...`.
- PRs pequenos, com um objetivo por PR e descrição preenchendo o template.
- Ao abrir PR, informe o gate/marco impactado e os comandos executados.

## Licença e proveniência

- Contribuições são aceitas sob a licença MIT (`LICENSE`), inbound = outbound.
- Dependências novas precisam de licença compatível e registro em
  `THIRD_PARTY_NOTICES.md`; código de terceiros só entra com aviso de licença.
- O Tinydroid é referência de estudo (PolyForm Noncommercial); não copie código
  dele sem licença adequada.

## Segurança

Não abra issue pública para vulnerabilidades; siga [`SECURITY.md`](SECURITY.md).
