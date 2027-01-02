# native/dynarmic-bridge

Ponte FFI mínima entre `hyperbridge-cpu` (Rust) e o fork pinado do Dynarmic (C++).
Nenhuma lógica de runtime deve morar aqui: só construção/execução de instâncias,
callbacks de memória/SVC e conversão de contexto.

## API mínima a expor

Assinatura atual em `hb_dynarmic_bridge.h` (`hb_jit_create(mem_base, mem_size,
monitor, processor_id, page_table, page_table_bits)`; ver `bridge.cpp`):

- `hb_jit_create(...) -> *mut Jit` — `page_table` (2 tabelas contíguas:
  leitura + escrita) dá fastmem direto ao JIT (`[página_host + off]`);
  entrada nula/fora do espaço/misalinhada cai nos callbacks do buffer.
- `hb_jit_destroy(*mut Jit)`
- `hb_jit_load_context(jit, *const GuestCpuContext)`
- `hb_jit_save_context(jit, *mut GuestCpuContext)`
- `hb_jit_run(jit, ticks) -> ExitReason` (retorna imediatamente ao chamar `HaltExecution`)
- `hb_jit_halt(jit)` (thread-safe, usado por preempção/sinal/safepoint)
- `hb_jit_invalidate_range(jit, addr, len)` (chamado em todas as instâncias do pool)
- callbacks: leitura/escrita de memória (fastmem + fallback page table), `CallSVC`
  (apenas registra o pedido e chama `HaltExecution`), exceções/opcodes não traduzidos.

## Checklist bloqueador do G1 (prova de transferência de contexto)

1. `SaveContext` numa instância A e `LoadContext` em B preservam
   `x0..x30`, `SP`, `PC`, `NZCV`, `FPCR`, `FPSR`, `v0..v31` e `TPIDR_EL0`.
2. Migração repetida A→B→C produz o mesmo resultado que execução contínua numa
   instância (comparar com `qemu-aarch64`/Unicorn).
3. `ldxr/stxr` e atômicos funcionam entre threads que migram de instância:
   `ExclusiveMonitor` precisa ser global/compartilhado, não por instância.
4. `InvalidateCacheRange` é aplicado a todas as instâncias do pool (SMC/IFix).
5. `HaltExecution` interrompe `Run` em execução (inclusive vindo de outro thread)
   e o contexto salvo é consistente no ponto de parada.
6. Cache de tradução não carrega estado obrigatório da thread; blocos podem ser
   retraduzidos em outra instância sem mudar a semântica.

## Fork/commit

**Pinado**: `zhkl0228/yuzu-dynarmic` @ `6cccfa538434825d11c43f2a7c23b8bc48af5cf1`
(ver `third_party/README.md`). Achado de API: este fork **não** expõe
`SaveContext`/`LoadContext` em bloco — a transferência é campo a campo
(`Get/SetRegisters(SP/PC/Pstate/Fpcr/Fpsr/Vectors)` + `tpidr_el0` guardado
pela bridge, apontado via `UserConfig::tpidr_el0`). Monitor exclusivo
global via `UserConfig::global_monitor`.

## Estado do spike (executável `hb_dynarmic_spike`, `SPIKE PASS`)

- [x] 1+2. Save em A / load em B preserva x/SP/PC/NZCV/v/TPIDR e continua
      somando igual à execução contínua. PC pós-`svc` = instrução seguinte.
- [x] 3. Ambas as instâncias com o mesmo `ExclusiveMonitor` global.
      Teste executável: `ldxr` em A → migra p/ B → 1º `stxr` falha
      (reserva pertencia ao PE de A; `svc` no meio também zera a reserva,
      por desenho) → laço refaz `ldxr` no B → sucesso, memória
      incrementa exatamente 1×. `MemoryWriteExclusive*` implementado na
      bridge (default do Dynarmic retorna sempre false).
- [x] 4 (API). `hb_jit_invalidate_range` expõe `InvalidateCacheRange`;
      aplicação ao pool inteiro entra com o pool de instâncias em Rust.
- [x] 5 (parcial). `CallSVC` registra e chama `HaltExecution(UserDefined1)`;
      `hb_jit_run` retorna na hora. Halt vindo de outro thread: API existe
      (`hb_jit_halt`), teste concorrente pendente.
- [x] 6 (parcial). Mesmo código traduzido roda em A e B sem estado de
      thread no cache (prova: migração acima).
- [x] Orçamento de ticks (`b .` com 8 ticks retorna, PC preservado).

Build: ver `CMakeLists.txt` (CMake 3.31, Boost 1.86 headers, Ninja,
`-DDYNARMIC_FRONTENDS=A64`); compilado c/ MinGW g++ 16 — a troca p/ MSVC
fica p/ quando o `cc`/build de produção entrar.

## Build MSVC (target padrão do host, recomendado)

O erro MSVC anterior (`_InterlockedOr` não encontrado) era causado por forçar
`DYNARMIC_USE_PRECOMPILED_HEADERS=OFF`: com o PCH ligado o `common/atomic.h`
compila no MSVC. O `CMakeLists.txt` já liga o PCH no MSVC e desliga no MinGW.

```powershell
cmake -S native/dynarmic-bridge -B native/dynarmic-bridge/build-msvc `
      -G "Visual Studio 17 2022" -A x64 -DBoost_INCLUDE_DIR="<boost_1_86_0>"
cmake --build native/dynarmic-bridge/build-msvc --config Release -j 8
```

Saída em `build-msvc/Release/hb_dynarmic_spike.exe` (`SPIKE PASS`) e libs em
`build-msvc/dynarmic-build/<sub>/Release/*.lib`.

## FFI Rust (feature `dynarmic` do `hyperbridge-cpu`)

O `build.rs` compila `bridge.cpp` via `cc` e linka as libs do spike; aceita
tanto o layout multi-config do gerador Visual Studio (`<sub>/Release`,
`HB_DYNARMIC_CONFIG` sobrescreve) quanto o Ninja (`<sub>`).

```powershell
# target MSVC padrão (usa as libs do build-msvc)
$env:HB_DYNARMIC_LIBDIR="native/dynarmic-bridge/build-msvc"
$env:HB_BOOST_INCLUDE_DIR="<boost_1_86_0>"
cargo test -p hyperbridge-cpu --features dynarmic

# target GNU (libs do build Ninja/g++, menos testado)
$env:HB_DYNARMIC_LIBDIR="native/dynarmic-bridge/build"
$env:CXX="g++"; $env:CC="gcc"
cargo test -p hyperbridge-cpu --features dynarmic --target x86_64-pc-windows-gnu
```

O executor (`DynarmicExecutor`) sincroniza `GuestMemory` ↔ buffer plano
alinhado a 4 KB por fatia e deriva a page table leitura/escrita (2^30 de
espaço, `silently_mirror=false`) da `GuestMemory`; monitor exclusivo
global via `DynarmicMonitor`. Limitação do spike: buffer plano cobre
vaddrs até 256 MiB; a integração final usa a região fastmem
(`sync_in`/`sync_out`) em vez de cópia por fatia.
