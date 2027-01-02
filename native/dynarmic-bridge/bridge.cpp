#include "hb_dynarmic_bridge.h"

#include <algorithm>
#include <cstring>
#include <memory>
#include <optional>
#include <vector>

#include "dynarmic/interface/A64/a64.h"
#include "dynarmic/interface/exclusive_monitor.h"

// Callbacks de memória. Dois modos:
//  1) page_table (fastmem por página): as entradas (leitura/escrita)
//     apontam direto paras as páginas host (4 KB); o JIT acessa sem
//     callback. Callbacks só rodam em miss/misalinhamento e então
//     consultam a mesma page table (byte a byte, p/ atravessar páginas).
//  2) buffer plano [mem, mem+mem_size) (spike sem page table).
struct GuestCallbacks final : Dynarmic::A64::UserCallbacks {
    uint8_t* mem = nullptr;
    size_t mem_size = 0;
    // [0..entries) leitura; [entries..2*entries) escrita; [2*entries..3*entries)
    // execução (busca de instrução; separada p/ detectar NX).
    uint8_t* const* page_table = nullptr;
    size_t page_table_entries = 0;
    uint64_t tpidr_el0 = 0;

    uint64_t ticks_budget = 0;
    uint32_t last_svc = 0;
    uint32_t fallback_count = 0;
    uint64_t exception_pc = 0;
    uint64_t fallback_pc = 0;
    // Fault de dados (SIGSEGV): primeiro byte inválido + se foi escrita.
    bool faulted = false;
    uint64_t fault_addr = 0;
    bool fault_write = false;
    uint8_t fault_size = 0;
    // Último ExceptionRaised foi NoExecuteFault (busca de instrução em
    // página não executável/ausente): vira MemoryFault{Execute} no Rust.
    bool fetch_fault = false;
    // Trace opcional dos últimos PCs de bloco (via AddTicks), p/ bring-up.
    bool trace = false;
    bool step_trace = false;
    std::vector<uint64_t> trace_pcs;

    // Acesso ao buffer fora dos callbacks (testes/spike preenchem código).
    uint8_t* ptr(uint64_t vaddr) { return mem + vaddr; }
    bool in_range(uint64_t vaddr, size_t n) const { return vaddr + n <= mem_size && vaddr + n >= vaddr; }

    // Fetch de instrução: página ausente vira 0 (opcode indefinido →
    // InterpreterFallback/ExceptionRaised); faults de dados usam os
    // callbacks abaixo com HaltReason::MemoryAbort.
    const uint8_t* exec_page(uint64_t idx) const {
        if (page_table == nullptr || idx >= page_table_entries) return nullptr;
        return page_table[2 * page_table_entries + idx];
    }

    uint8_t fetch_byte(uint64_t vaddr) const {
        vaddr &= 0x00FFFFFFFFFFFFFFull;
        if (page_table != nullptr) {
            const uint8_t* page = exec_page(vaddr >> 12);
            if (page != nullptr) return page[vaddr & 0xFFF];
        }
        return in_range(vaddr, 1) ? mem[vaddr] : 0;
    }

    void raise_fault(uint64_t addr, bool write, uint8_t size) {
        if (!faulted) {
            faulted = true;
            fault_addr = addr;
            fault_write = write;
            fault_size = size;
        }
        if (jit) jit->HaltExecution(Dynarmic::HaltReason::MemoryAbort);
    }

    // Valida e lê `n` bytes (TBI ignorado). Em falta, registra o fault no
    // primeiro byte inválido e devolve false (sem efeitos parciais).
    bool data_read(uint64_t vaddr, uint8_t* out, size_t n) {
        for (size_t i = 0; i < n; ++i) {
            const uint64_t a = (vaddr + i) & 0x00FFFFFFFFFFFFFFull;
            bool ok;
            if (page_table != nullptr) {
                const uint64_t idx = a >> 12;
                ok = idx < page_table_entries && page_table[idx] != nullptr;
            } else {
                ok = in_range(a, 1);
            }
            if (!ok) {
                raise_fault(a, false, static_cast<uint8_t>(n));
                for (size_t j = 0; j < n; ++j) out[j] = 0;
                return false;
            }
        }
        for (size_t i = 0; i < n; ++i) {
            const uint64_t a = (vaddr + i) & 0x00FFFFFFFFFFFFFFull;
            if (page_table != nullptr) {
                out[i] = page_table[a >> 12][a & 0xFFF];
            } else {
                out[i] = mem[a];
            }
        }
        return true;
    }

    bool data_write(uint64_t vaddr, const uint8_t* in, size_t n) {
        for (size_t i = 0; i < n; ++i) {
            const uint64_t a = (vaddr + i) & 0x00FFFFFFFFFFFFFFull;
            bool ok;
            if (page_table != nullptr) {
                const uint64_t idx = a >> 12;
                ok = idx < page_table_entries &&
                     page_table[page_table_entries + idx] != nullptr;
            } else {
                ok = in_range(a, 1);
            }
            if (!ok) {
                raise_fault(a, true, static_cast<uint8_t>(n));
                return false;
            }
        }
        for (size_t i = 0; i < n; ++i) {
            const uint64_t a = (vaddr + i) & 0x00FFFFFFFFFFFFFFull;
            if (page_table != nullptr) {
                uint8_t* page = const_cast<uint8_t*>(page_table[page_table_entries + (a >> 12)]);
                page[a & 0xFFF] = in[i];
            } else {
                mem[a] = in[i];
            }
        }
        return true;
    }

    static uint64_t load_le(const uint8_t* b, size_t n) {
        uint64_t v = 0;
        for (size_t i = 0; i < n; ++i) v |= uint64_t(b[i]) << (8 * i);
        return v;
    }
    static void store_le(uint8_t* b, uint64_t v, size_t n) {
        for (size_t i = 0; i < n; ++i) b[i] = uint8_t(v >> (8 * i));
    }

    std::optional<std::uint32_t> MemoryReadCode(Dynarmic::A64::VAddr vaddr) override {
        const uint64_t a = vaddr & 0x00FFFFFFFFFFFFFFull;
        if (page_table != nullptr) {
            uint8_t b[4];
            for (size_t i = 0; i < 4; ++i) {
                const uint64_t aa = (a + i) & 0x00FFFFFFFFFFFFFFull;
                const uint8_t* pg = exec_page(aa >> 12);
                if (pg == nullptr) return std::nullopt; // ausente/PROT_NONE ou NX
                b[i] = pg[aa & 0xFFF];
            }
            return static_cast<std::uint32_t>(load_le(b, 4));
        }
        if (!in_range(a, 4)) return std::nullopt;
        return static_cast<std::uint32_t>(load_le(mem + a, 4));
    }
    std::uint8_t MemoryRead8(Dynarmic::A64::VAddr vaddr) override {
        uint8_t b[1];
        data_read(vaddr, b, 1);
        return b[0];
    }
    std::uint16_t MemoryRead16(Dynarmic::A64::VAddr vaddr) override {
        uint8_t b[2];
        data_read(vaddr, b, 2);
        return static_cast<std::uint16_t>(load_le(b, 2));
    }
    std::uint32_t MemoryRead32(Dynarmic::A64::VAddr vaddr) override {
        uint8_t b[4];
        data_read(vaddr, b, 4);
        return static_cast<std::uint32_t>(load_le(b, 4));
    }
    std::uint64_t MemoryRead64(Dynarmic::A64::VAddr vaddr) override {
        uint8_t b[8];
        data_read(vaddr, b, 8);
        return load_le(b, 8);
    }
    Dynarmic::A64::Vector MemoryRead128(Dynarmic::A64::VAddr vaddr) override {
        uint8_t b[16];
        data_read(vaddr, b, 16);
        Dynarmic::A64::Vector v{};
        v[0] = load_le(b, 8);
        v[1] = load_le(b + 8, 8);
        return v;
    }
    void MemoryWrite8(Dynarmic::A64::VAddr vaddr, std::uint8_t value) override {
        data_write(vaddr, &value, 1);
    }
    void MemoryWrite16(Dynarmic::A64::VAddr vaddr, std::uint16_t value) override {
        uint8_t b[2];
        store_le(b, value, 2);
        data_write(vaddr, b, 2);
    }
    void MemoryWrite32(Dynarmic::A64::VAddr vaddr, std::uint32_t value) override {
        uint8_t b[4];
        store_le(b, value, 4);
        data_write(vaddr, b, 4);
    }
    void MemoryWrite64(Dynarmic::A64::VAddr vaddr, std::uint64_t value) override {
        uint8_t b[8];
        store_le(b, value, 8);
        data_write(vaddr, b, 8);
    }
    void MemoryWrite128(Dynarmic::A64::VAddr vaddr, Dynarmic::A64::Vector value) override {
        uint8_t b[16];
        store_le(b, value[0], 8);
        store_le(b + 8, value[1], 8);
        data_write(vaddr, b, 16);
    }
    // STXR/LDXR via callbacks: grava somente se o valor atual == esperado
    // (reservação do monitor já validou granule/processador). Um fault marca
    // MemoryAbort e devolve false.
    bool MemoryWriteExclusive8(Dynarmic::A64::VAddr vaddr, std::uint8_t value, std::uint8_t expected) override {
        uint8_t cur;
        if (!data_read(vaddr, &cur, 1)) return false;
        if (cur != expected) return false;
        return data_write(vaddr, &value, 1);
    }
    bool MemoryWriteExclusive16(Dynarmic::A64::VAddr vaddr, std::uint16_t value, std::uint16_t expected) override {
        uint8_t cur[2];
        if (!data_read(vaddr, cur, 2)) return false;
        if (static_cast<std::uint16_t>(load_le(cur, 2)) != expected) return false;
        uint8_t b[2];
        store_le(b, value, 2);
        return data_write(vaddr, b, 2);
    }
    bool MemoryWriteExclusive32(Dynarmic::A64::VAddr vaddr, std::uint32_t value, std::uint32_t expected) override {
        uint8_t cur[4];
        if (!data_read(vaddr, cur, 4)) return false;
        if (static_cast<std::uint32_t>(load_le(cur, 4)) != expected) return false;
        uint8_t b[4];
        store_le(b, value, 4);
        return data_write(vaddr, b, 4);
    }
    bool MemoryWriteExclusive64(Dynarmic::A64::VAddr vaddr, std::uint64_t value, std::uint64_t expected) override {
        uint8_t cur[8];
        if (!data_read(vaddr, cur, 8)) return false;
        if (load_le(cur, 8) != expected) return false;
        uint8_t b[8];
        store_le(b, value, 8);
        return data_write(vaddr, b, 8);
    }
    bool MemoryWriteExclusive128(Dynarmic::A64::VAddr vaddr, Dynarmic::A64::Vector value, Dynarmic::A64::Vector expected) override {
        uint8_t cur[16];
        if (!data_read(vaddr, cur, 16)) return false;
        if (load_le(cur, 8) != expected[0] || load_le(cur + 8, 8) != expected[1]) return false;
        uint8_t b[16];
        store_le(b, value[0], 8);
        store_le(b + 8, value[1], 8);
        return data_write(vaddr, b, 16);
    }
    void InterpreterFallback(Dynarmic::A64::VAddr pc, size_t num_instructions) override {
        (void)num_instructions;
        fallback_pc = pc;
        ++fallback_count;
        if (jit) jit->HaltExecution(Dynarmic::HaltReason::UserDefined2);
    }
    void CallSVC(std::uint32_t swi) override {
        last_svc = swi;
        if (jit) jit->HaltExecution(Dynarmic::HaltReason::UserDefined1);
    }
    void ExceptionRaised(Dynarmic::A64::VAddr pc, Dynarmic::A64::Exception exception) override {
        exception_pc = pc;
        fetch_fault = exception == Dynarmic::A64::Exception::NoExecuteFault;
        if (fetch_fault) {
            faulted = true;
            fault_addr = pc & 0x00FFFFFFFFFFFFFFull;
            fault_write = false;
        }
        if (jit) jit->HaltExecution(Dynarmic::HaltReason::UserDefined3);
    }
    void AddTicks(std::uint64_t ticks) override {
        ticks_budget = ticks >= ticks_budget ? 0 : ticks_budget - ticks;
        if (trace && jit != nullptr) {
            trace_pcs.push_back(jit->GetPC());
            if (trace_pcs.size() > 8192) {
                trace_pcs.erase(trace_pcs.begin(), trace_pcs.begin() + 4096);
            }
        }
    }
    std::uint64_t GetTicksRemaining() override { return ticks_budget; }
    std::uint64_t GetCNTPCT() override { return 0; }

    Dynarmic::A64::Jit* jit = nullptr;
};

struct HbExclusiveMonitor;

struct HbJit {
    // Declarado antes do Jit: destrói depois dele (ordem reversa).
    GuestCallbacks callbacks;
    std::unique_ptr<Dynarmic::A64::Jit> jit;
    HbExclusiveMonitor* monitor = nullptr;
};

struct HbExclusiveMonitor {
    Dynarmic::ExclusiveMonitor monitor;
    explicit HbExclusiveMonitor(size_t n) : monitor(n) {}
};

extern "C" {

HbJit* hb_jit_create(void* mem_base, size_t mem_size, HbExclusiveMonitor* monitor, size_t processor_id,
                     void** page_table, size_t page_table_bits) {
    auto hb = std::make_unique<HbJit>();
    hb->callbacks.mem = static_cast<uint8_t*>(mem_base);
    hb->callbacks.mem_size = mem_size;
    if (page_table != nullptr && page_table_bits >= 12) {
        hb->callbacks.page_table = reinterpret_cast<uint8_t* const*>(page_table);
        hb->callbacks.page_table_entries = size_t{1} << (page_table_bits - 12);
    }

    Dynarmic::A64::UserConfig conf{};
    conf.callbacks = &hb->callbacks;
    conf.processor_id = processor_id;
    conf.global_monitor = monitor ? &monitor->monitor : nullptr;
    conf.tpidr_el0 = &hb->callbacks.tpidr_el0;
    conf.enable_cycle_counting = true;
    if (page_table != nullptr && page_table_bits >= 12) {
        // Fastmem por page table: hits viram acesso direto [page + off];
        // nulos/misalinhados/fora do espaço caem nos callbacks.
        conf.page_table = page_table;
        conf.separate_page_table_for_writes = true;
        conf.page_table_address_space_bits = page_table_bits;
        conf.silently_mirror_page_table = false;
        conf.detect_misaligned_access_via_page_table = 0xF8; // 8|16|32|64|128
        conf.recompile_on_fastmem_failure = true;
        // TBI: ponteiros da heap do scudo/MTE carregam tag no byte 63:56;
        // o JIT ignora esses bits no lookup da page_table (o hardware ARM64
        // com TBI faz o mesmo). Callbacks recebem o endereço cru e mascaram.
        conf.ignore_top_byte = true;
        // Faults precisos: MemoryAbort num callback de memória para a
        // instrução com o PC nela (SIGSEGV/SIGBUS síncrono). O get/set
        // elimination não pode descartar escritas de registrador antes do
        // acesso à memória: senão o contexto salvo no abort fica com
        // registradores antigos e a retentativa (COW/SIGSEGV handler) usa
        // valores errados (ex.: add x8,x0,x23 antes de stp [x8]).
        conf.precise_memory_callbacks = true;
        conf.keep_sets_before_memory_access = true;
    }

    hb->monitor = monitor;
    hb->jit = std::make_unique<Dynarmic::A64::Jit>(conf);
    hb->callbacks.jit = hb->jit.get();
    return hb.release();
}

void hb_jit_destroy(HbJit* jit) { delete jit; }

HbExclusiveMonitor* hb_exclusive_monitor_create(size_t processor_count) {
    return new HbExclusiveMonitor(processor_count);
}

void hb_exclusive_monitor_destroy(HbExclusiveMonitor* monitor) { delete monitor; }

const void* hb_jit_monitor_ptr(const HbJit* jit) {
    // Apenas para o spike afirmar compartilhamento do monitor.
    return jit ? static_cast<const void*>(jit->monitor) : nullptr;
}

void hb_jit_load_context(HbJit* hb, const HbGuestContext* ctx) {
    auto& jit = *hb->jit;
    std::array<uint64_t, 31> regs{};
    std::copy(std::begin(ctx->x), std::end(ctx->x), regs.begin());
    jit.SetRegisters(regs);
    jit.SetSP(ctx->sp);
    jit.SetPC(ctx->pc);
    jit.SetPstate(ctx->nzcv);
    jit.SetFpcr(ctx->fpcr);
    jit.SetFpsr(ctx->fpsr);
    std::array<Dynarmic::A64::Vector, 32> vecs{};
    for (size_t i = 0; i < 32; ++i) vecs[i] = {ctx->v[i].lo, ctx->v[i].hi};
    jit.SetVectors(vecs);
    hb->callbacks.tpidr_el0 = ctx->tpidr_el0;
}

void hb_jit_save_context(const HbJit* hb, HbGuestContext* ctx) {
    const auto& jit = *hb->jit;
    const auto regs = jit.GetRegisters();
    std::copy(regs.begin(), regs.end(), std::begin(ctx->x));
    ctx->sp = jit.GetSP();
    ctx->pc = jit.GetPC();
    ctx->nzcv = jit.GetPstate();
    ctx->fpcr = jit.GetFpcr();
    ctx->fpsr = jit.GetFpsr();
    const auto vecs = jit.GetVectors();
    for (size_t i = 0; i < 32; ++i) ctx->v[i] = {vecs[i][0], vecs[i][1]};
    ctx->tpidr_el0 = hb->callbacks.tpidr_el0;
}

uint32_t hb_jit_run(HbJit* hb, uint64_t ticks) {
    hb->callbacks.ticks_budget = ticks;
    hb->callbacks.last_svc = 0;
    hb->callbacks.faulted = false;
    hb->callbacks.fault_addr = 0;
    hb->callbacks.fault_write = false;
    hb->callbacks.fault_size = 0;
    hb->callbacks.fetch_fault = false;
    if (hb->callbacks.step_trace) {
        uint32_t halt = 0;
        for (size_t i = 0; i < 2000000; ++i) {
            auto& pcs = hb->callbacks.trace_pcs;
            pcs.push_back(hb->jit->GetPC());
            if (pcs.size() > 8192) {
                pcs.erase(pcs.begin(), pcs.begin() + 4096);
            }
            halt = static_cast<uint32_t>(hb->jit->Step());
            if (halt != 0) break;
        }
        return halt;
    }
    const auto reason = hb->jit->Run();
    return static_cast<uint32_t>(reason);
}

void hb_jit_halt(HbJit* hb) { hb->jit->HaltExecution(Dynarmic::HaltReason::UserDefined1); }

void hb_jit_invalidate_range(HbJit* hb, uint64_t addr, size_t len) {
    hb->jit->InvalidateCacheRange(addr, len);
}

void hb_jit_clear_cache(HbJit* hb) {
    hb->jit->ClearCache();
}

uint32_t hb_jit_last_svc(const HbJit* jit) { return jit->callbacks.last_svc; }
uint32_t hb_jit_fallback_count(const HbJit* jit) { return jit->callbacks.fallback_count; }
uint64_t hb_jit_exception_pc(const HbJit* jit) { return jit->callbacks.exception_pc; }
uint64_t hb_jit_memory_fault_addr(const HbJit* jit) { return jit->callbacks.fault_addr; }
uint32_t hb_jit_memory_fault_write(const HbJit* jit) { return jit->callbacks.fault_write ? 1u : 0u; }
uint32_t hb_jit_fetch_fault(const HbJit* jit) { return jit->callbacks.fetch_fault ? 1u : 0u; }
uint64_t hb_jit_fallback_pc(const HbJit* jit) { return jit->callbacks.fallback_pc; }

void hb_jit_set_step_trace(HbJit* jit, int enable) {
    jit->callbacks.step_trace = (enable != 0);
}

void hb_jit_set_trace(HbJit* jit, int enable) {
    jit->callbacks.trace = (enable != 0);
    if (!jit->callbacks.trace) {
        jit->callbacks.trace_pcs.clear();
    }
}

size_t hb_jit_trace_copy(const HbJit* jit, uint64_t* out, size_t max_n) {
    const auto& pcs = jit->callbacks.trace_pcs;
    const size_t n = std::min(pcs.size(), max_n);
    for (size_t i = 0; i < n; ++i) {
        out[i] = pcs[pcs.size() - n + i];
    }
    return n;
}

} // extern "C"
