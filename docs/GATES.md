# Gates e estado da implementação

Resumo operacional da Seção 4 de [`PROPOSTA_NUCLEO.md`](PROPOSTA_NUCLEO.md).
Não se avança um gate sem o critério de saída do anterior; em especial, a
camada Java só começa depois do G4 e 120 fps é meta pós-viabilidade (G7).

| Gate | Objetivo | Critério de saída | Estado |
|---|---|---|---|
| **G0** | Congelar legado, baseline, escolher fork/commit Dynarmic, scanner de opcodes/HWCAP, esqueleto modular | branch congelado; relatório fork/opcodes; esqueleto compila | Em andamento: workspace/crates criados; `elf-inspector` + `opcode-scanner` implementados e rodados no bionic API 30 real (linker64/libc/libm/...: só CRC32 baseline); fork Dynarmic pinado (`zhkl0228/yuzu-dynarmic` @ 6cccfa5); branch congelado pendente |
| **G1** | Núcleo Dynarmic + saída-e-despacho + scheduler/dispatcher/workers + memória/fastmem inicial + `svc #0`/`#1` mínimo + diagnóstico básico | **Transferência de contexto cross-instance** preserva semântica; binário ELF estático ARM64 roda; scheduler/dispatcher passam estresse com syscalls simuladas; host→guest sem pilha de instâncias | Em andamento: contratos core, memória page-table, scheduler/dispatcher, executor de fatias spike + kernel mínimo (`write`/`exit`/`brk`/`uname`/...), loader ELF estático, fastmem/VEH (fundação + sync c/ page table) testados; spike Dynarmic cross-instance PASS (inclusive `ldxr/stxr` migrando); FFI Rust (`feature dynarmic`) roda ELF estático no Dynarmic real no target MSVC padrão (PCH ligado; `x86_64-pc-windows-gnu` também). JIT usa page table zero-copy direto nas páginas do `GuestMemory`; binários ARM64 reais compilados (clang freestanding): `hello_aarch64.elf` (`write`/`exit(42)`) e `mem_aarch64.elf` (.data RW + pilha, exit 16) rodam no Dynarmic + `MinimalKernel`; estresse de 24 threads em 4 instâncias e block/wakeup com 16 threads verdes; `svc #1` HLE mínimo (host call id 1 = log) testado. Faltam: fastmem VEH ligado ao JIT, pool de instâncias, crash dump completo, differential contra qemu |
| **G2** | Binários ARM64 reais + testes de memória/ABI | binários compilados (TLS, malloc, threads, sinais) batem com `qemu-aarch64`; sem leaks/panics em estresse | Em andamento: fixtures freestanding AArch64 compilados por clang (`hello`/`mem`) batem entre Dynarmic e o oráculo Unicorn (`tools/unicorn-oracle`); faltam binários NDK com TLS/malloc/threads/sinais e differential `qemu-aarch64` (user-mode não vem no instalador Windows) |
| **G3** | `linker64` + bionic reais + `hb-elf-test` | binário dinâmico NDK roda (`dlopen`, TLS, threads); `/proc/self/maps` coerente; `hb-elf-test` passa e bate com AOSP API 30 | Em andamento: imagem API 30 baixada/verificada (SHA-1), sysroot extraído fora do repo por script reproduzível (21 arquivos núcleo, 5,18 MiB; layout bootstrap da API 30 documentado em `docs/SYSROOT_API30.md`), manifesto em `assets/aosp-image/sysroot-api30.toml`; auditoria de opcodes sem LSE/RCpc/dotprod/FP16 (só CRC32 baseline). Sonda `g3_linker_probe`: `linker64` real roda no Dynarmic (~81 fatias de `svc`, sem `unsupported`), faz self-relocation/ifuncs, lê o sysroot, mapeia memória e chega ao carregamento do namespace `(default)`; falha atual: salto p/ `pc=0` antes do `_start` do probe dinâmico. Syscalls de arquivo/memória mínimas implementadas (`openat`/`read`/`pread64`/`fstat`/`newfstatat`/`readlinkat`/`mmap`/`mprotect`/`munmap`/`fcntl`/`dup3`/`writev`/`rt_sigaction`/…); page table do executor reage a mudanças de mapa (geração) |
| **G4** | **Marco principal:** `libunity.so` + `libil2cpp.so` reais em cena controlada via ANGLE | engine inicializa e renderiza N frames; screenshot/contador; baseline p50/p99/p99.9; crash dump; inventário JNI/Java | Não iniciado |
| **G5** | Camada Java/VM (J1) — só após G4 | `UnityPlayerActivity` + Java reais; Activity/looper/contexto; GC/safepoints | Não iniciado |
| **G6** | Anti-cheat e processos (`fork`/`exec`/`wait`/`ptrace`) | libs executam sem lacunas de runtime; cenário fork+ptrace+waitpid; sem patch | Não iniciado |
| **G7** | 120 fps e in-game (pós-viabilidade) | ≥120 fps, p99.9 ≤ 8,33 ms, zero dropped em 60 s, in-game | Não iniciado |

## Prioridades imediatas (G0/G1)

1. ~~Fixar fork/commit do Dynarmic e montar `native/dynarmic-bridge`.~~ Feito: pinado @ 6cccfa5, bridge C++ + spike cross-instance PASS.
2. Provar o **bloqueador de G1**: `SaveContext`/`LoadContext` entre instâncias,
   monitores exclusivos, `HaltExecution`, `InvalidateCacheRange` (checklist em
   `native/dynarmic-bridge/README.md`).
3. ~~Implementar fastmem/VEH sobre a API de `hyperbridge-memory` mantendo a page
   table como fallback.~~ Fundação feita em `hyperbridge-host-win/src/fastmem.rs`
   (reserva VA + VEH commit-on-fault, testada); falta ligar a page table de
   `hyperbridge-memory` (permissões/mapeamento sob demanda) e o Dynarmic.
4. ~~Ligar `svc #0`/`#1` mínimos e o executor de fatias ao dispatcher.~~ Feito via `MiniStepExecutor` (spike em `hyperbridge-cpu`) + `Runtime::run_one_slice`; religar ao Dynarmic quando o spike nativo pousar.
5. ~~Implementar `tools/opcode-scanner` e `tools/elf-inspector`.~~ Feito (heurística de máscaras; refinar com capstone/differential no G2).
