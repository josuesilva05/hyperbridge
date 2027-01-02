#pragma once

#include <stddef.h>
#include <stdint.h>

// Ponte FFI mínima Rust/C++ <-> Dynarmic (fork pinado, ver
// third_party/README.md). Espelha `GuestCpuContext` do core Rust:
// transferência de contexto é feita campo a campo via Get/Set do Jit
// (este fork não expõe SaveContext/LoadContext em bloco).

#ifdef __cplusplus
extern "C" {
#endif

typedef struct HbVector {
    uint64_t lo;
    uint64_t hi;
} HbVector;

typedef struct HbGuestContext {
    uint64_t x[31];
    uint64_t sp;
    uint64_t pc;
    uint32_t nzcv;
    uint32_t fpcr;
    uint32_t fpsr;
    HbVector v[32];
    uint64_t tpidr_el0;
} HbGuestContext;

typedef struct HbJit HbJit;
typedef struct HbExclusiveMonitor HbExclusiveMonitor;

// Callbacks de memória operam sobre um buffer guest plano
// [mem_base, mem_base + mem_size) indexado pelo endereço virtual.
// `monitor` pode ser NULL (monitor próprio por instância) ou um
// monitor global compartilhado entre instâncias do pool.
//
// `page_table` (opcional, pode ser NULL): 3 tabelas contíguas de
// `1 << (page_table_bits - 12)` ponteiros `void*` cada — leitura,
// escrita (separate_page_table_for_writes) e execução (busca de
// instrução; vazia = NX/ausente). Entrada não-nula = início da página
// host (4 KB) daquele vaddr; nula = fallback para callbacks.
HbJit* hb_jit_create(void* mem_base, size_t mem_size, HbExclusiveMonitor* monitor, size_t processor_id,
                     void** page_table, size_t page_table_bits);
void hb_jit_destroy(HbJit* jit);

HbExclusiveMonitor* hb_exclusive_monitor_create(size_t processor_count);
void hb_exclusive_monitor_destroy(HbExclusiveMonitor* monitor);
const void* hb_jit_monitor_ptr(const HbJit* jit);

void hb_jit_load_context(HbJit* jit, const HbGuestContext* ctx);
void hb_jit_save_context(const HbJit* jit, HbGuestContext* ctx);

// Executa no máximo `ticks` (contagem de ciclos via callbacks) e
// retorna o HaltReason bruto do Dynarmic (0 = contagem esgotada ou
// saída natural; UserDefined1 = svc, ver hb_jit_last_svc).
uint32_t hb_jit_run(HbJit* jit, uint64_t ticks);
void hb_jit_halt(HbJit* jit); // thread-safe, HaltReason::UserDefined1
void hb_jit_invalidate_range(HbJit* jit, uint64_t addr, size_t len);
void hb_jit_clear_cache(HbJit* jit);

uint32_t hb_jit_last_svc(const HbJit* jit);       // imm do último SVC (0 se nenhum)
uint32_t hb_jit_fallback_count(const HbJit* jit); // nº de InterpreterFallback
uint64_t hb_jit_exception_pc(const HbJit* jit);   // último ExceptionRaised (0 se nenhum)
uint64_t hb_jit_memory_fault_addr(const HbJit* jit);  // endereço do último fault de dados
uint32_t hb_jit_memory_fault_write(const HbJit* jit); // 1 se o fault foi escrita
uint32_t hb_jit_fetch_fault(const HbJit* jit); // 1 se o último ExceptionRaised foi NoExecuteFault
uint64_t hb_jit_fallback_pc(const HbJit* jit);    // PC do último InterpreterFallback (0 se nenhum)

// Trace opcional dos PCs de bloco (chamados em AddTicks), p/ depuração.
void hb_jit_set_trace(HbJit* jit, int enable);
void hb_jit_set_step_trace(HbJit* jit, int enable);
size_t hb_jit_trace_copy(const HbJit* jit, uint64_t* out, size_t max_n); // últimas max_n entradas, mais antiga primeiro

#ifdef __cplusplus
}
#endif
