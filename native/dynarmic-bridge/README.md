# native/dynarmic-bridge

Ponte FFI mínima entre `hyperbridge-cpu` (Rust) e o fork pinado do Dynarmic (C++).
Nenhuma lógica de runtime deve morar aqui: só construção/execução de instâncias,
callbacks de memória/SVC e conversão de contexto.

## API mínima a expor

- `hb_jit_create(config) -> *mut Jit`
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

Ainda não vendorizado. Candidatos verificados em 01/01/2027 (ver
`docs/PROPOSTA_NUCLEO.md` §2.1): `zhkl0228/yuzu-dynarmic`, `martin-beck/dynarmic`,
`touchHLE/dynarmic`. Fixar o commit escolhido em `third_party/` antes de ligar o
build C++.
