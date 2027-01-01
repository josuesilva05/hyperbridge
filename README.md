# HyperBridge

[![CI](https://github.com/josuesilva05/hyperbridge/actions/workflows/ci.yml/badge.svg)](https://github.com/josuesilva05/hyperbridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Runtime ARM64/Android modular para Windows x86-64.

A proposta arquitetural está em [`docs/PROPOSTA_NUCLEO.md`](docs/PROPOSTA_NUCLEO.md) (v3.4); o plano de gates está em [`docs/GATES.md`](docs/GATES.md).

## Estado atual (G0/G1 em andamento)

Implementado o esqueleto do workspace e o primeiro núcleo executável/testável:

- `hyperbridge-core`: contratos (`ExitReason`, `GuestCpuContext`, `GuestExecution`), erros, IDs e handles geracionais.
- `hyperbridge-memory`: espaço de endereços guest paginado em 4 KB, permissões, leitura/escrita e validação.
- `hyperbridge-scheduler`: máquina de estados de threads guest (`READY/RUNNING/BLOCKED/WAITING/STOPPED/EXITED`), filas, wakeups e lease de instância JIT.
- `hyperbridge-dispatcher`: interpretação de `ExitReason` com syscalls simuladas, sem bloquear o dispatcher.
- `hyperbridge-diagnostics`: ring buffer de eventos e crash dump básico.
- `hyperbridge-host-win`: fronteira Windows (constantes/alinhamento; VEH/DXGI entram no G1).
- `hyperbridge-runtime`: composition root mínimo.
- Demais crates (`syscall`, `vfs`, `elf`, `linker`, `bionic`, `jni`, `java`, `android`, `graphics`, `audio`, `input`, `network`, `workload-ff`): stubs reservados para os gates seguintes.

Ainda não implementado: backend Dynarmic real (`native/dynarmic-bridge`), fastmem/VEH, syscalls reais, loader ELF/bionic, GPU/ANGLE.

## Rodar os testes

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --release
```

## Documentação

- [`docs/PROPOSTA_NUCLEO.md`](docs/PROPOSTA_NUCLEO.md) — proposta de arquitetura (v3.4).
- [`docs/GATES.md`](docs/GATES.md) — marcos, gates e critérios de decisão.
- [`native/dynarmic-bridge/README.md`](native/dynarmic-bridge/README.md) — checklist bloqueador do G1.
- [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) — licenças e proveniência.

## Contribuindo e segurança

- [`CONTRIBUTING.md`](CONTRIBUTING.md) — padrões de código, testes e fluxo de PR.
- [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) — código de conduta.
- [`SECURITY.md`](SECURITY.md) — como reportar vulnerabilidades.

## Licença

MIT — veja [`LICENSE`](LICENSE). Bibliotecas proprietárias (Free Fire, anti-cheat, GMS)
não são redistribuídas por este repositório.
