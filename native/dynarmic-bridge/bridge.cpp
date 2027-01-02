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
    uint8_t* const* page_table = nullptr; // [0..entries) leitura; [entries..2*entries) escrita
    size_t page_table_entries = 0;
    uint64_t tpidr_el0 = 0;

    uint64_t ticks_budget = 0;
    uint32_t last_svc = 0;
    uint32_t fallback_count = 0;
    uint64_t exception_pc = 0;
    uint64_t fallback_pc = 0;
    // Trace opcional dos últimos PCs de bloco (via AddTicks), p/ bring-up.
    bool trace = false;
    bool step_trace = false;
    std::vector<uint64_t> trace_pcs;

    // Acesso ao buffer fora dos callbacks (testes/spike preenchem código).
    uint8_t* ptr(uint64_t vaddr) { return mem + vaddr; }
    bool in_range(uint64_t vaddr, size_t n) const { return vaddr + n <= mem_size && vaddr + n >= vaddr; }

    uint8_t read_byte(uint64_t vaddr) const {
        // TBI: pointer tags de MTE/scudo (top byte) são ignorados no acesso.
        vaddr &= 0x00FFFFFFFFFFFFFFull;
        if (page_table != nullptr) {
            const uint64_t idx = vaddr >> 12;
            if (idx < page_table_entries) {
                const uint8_t* page = page_table[idx];
                if (page != nullptr) return page[vaddr & 0xFFF];
            }
        }
        return in_range(vaddr, 1) ? mem[vaddr] : 0;
    }

    void write_byte(uint64_t vaddr, uint8_t value) {
        vaddr &= 0x00FFFFFFFFFFFFFFull;
        if (page_table != nullptr) {
            const uint64_t idx = vaddr >> 12;
            if (idx < page_table_entries) {
                uint8_t* page = const_cast<uint8_t*>(page_table[page_table_entries + idx]);
                if (page != nullptr) {
                    page[vaddr & 0xFFF] = value;
                    return;
                }
            }
        }
        if (in_range(vaddr, 1)) mem[vaddr] = value;
    }

    std::optional<std::uint32_t> MemoryReadCode(Dynarmic::A64::VAddr vaddr) override {
        return MemoryRead32(vaddr);
    }
    std::uint8_t MemoryRead8(Dynarmic::A64::VAddr vaddr) override {
        return read_byte(vaddr);
    }
    std::uint16_t MemoryRead16(Dynarmic::A64::VAddr vaddr) override {
        uint16_t v = 0;
        for (size_t i = 0; i < 2; ++i) v |= uint16_t(read_byte(vaddr + i)) << (8 * i);
        return v;
    }
    std::uint32_t MemoryRead32(Dynarmic::A64::VAddr vaddr) override {
        uint32_t v = 0;
        for (size_t i = 0; i < 4; ++i) v |= uint32_t(read_byte(vaddr + i)) << (8 * i);
        return v;
    }
    std::uint64_t MemoryRead64(Dynarmic::A64::VAddr vaddr) override {
        uint64_t v = 0;
        for (size_t i = 0; i < 8; ++i) v |= uint64_t(read_byte(vaddr + i)) << (8 * i);
        return v;
    }
    Dynarmic::A64::Vector MemoryRead128(Dynarmic::A64::VAddr vaddr) override {
        Dynarmic::A64::Vector v{};
        for (size_t i = 0; i < 16; ++i) {
            const uint8_t b = read_byte(vaddr + i);
            v[i / 8] |= uint64_t(b) << (8 * (i % 8));
        }
        return v;
    }
    void MemoryWrite8(Dynarmic::A64::VAddr vaddr, std::uint8_t value) override {
        write_byte(vaddr, value);
    }
    void MemoryWrite16(Dynarmic::A64::VAddr vaddr, std::uint16_t value) override {
        for (size_t i = 0; i < 2; ++i) write_byte(vaddr + i, uint8_t(value >> (8 * i)));
    }
    void MemoryWrite32(Dynarmic::A64::VAddr vaddr, std::uint32_t value) override {
        for (size_t i = 0; i < 4; ++i) write_byte(vaddr + i, uint8_t(value >> (8 * i)));
    }
    void MemoryWrite64(Dynarmic::A64::VAddr vaddr, std::uint64_t value) override {
        for (size_t i = 0; i < 8; ++i) write_byte(vaddr + i, uint8_t(value >> (8 * i)));
    }
    void MemoryWrite128(Dynarmic::A64::VAddr vaddr, Dynarmic::A64::Vector value) override {
        for (size_t i = 0; i < 16; ++i) {
            write_byte(vaddr + i, uint8_t(value[i / 8] >> (8 * (i % 8))));
        }
    }
    // STXR/LDXR via callbacks: o default do Dynarmic retorna sempre
    // false; aqui gravamos somente se o valor atual == esperado
    // (reservação do monitor já validou granule/processador).
    bool MemoryWriteExclusive8(Dynarmic::A64::VAddr vaddr, std::uint8_t value, std::uint8_t expected) override {
        if (read_byte(vaddr) != expected) return false;
        write_byte(vaddr, value);
        return true;
    }
    bool MemoryWriteExclusive16(Dynarmic::A64::VAddr vaddr, std::uint16_t value, std::uint16_t expected) override {
        if (MemoryRead16(vaddr) != expected) return false;
        MemoryWrite16(vaddr, value);
        return true;
    }
    bool MemoryWriteExclusive32(Dynarmic::A64::VAddr vaddr, std::uint32_t value, std::uint32_t expected) override {
        if (MemoryRead32(vaddr) != expected) return false;
        MemoryWrite32(vaddr, value);
        return true;
    }
    bool MemoryWriteExclusive64(Dynarmic::A64::VAddr vaddr, std::uint64_t value, std::uint64_t expected) override {
        if (MemoryRead64(vaddr) != expected) return false;
        MemoryWrite64(vaddr, value);
        return true;
    }
    bool MemoryWriteExclusive128(Dynarmic::A64::VAddr vaddr, Dynarmic::A64::Vector value, Dynarmic::A64::Vector expected) override {
        if (MemoryRead128(vaddr) != expected) return false;
        MemoryWrite128(vaddr, value);
        return true;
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
    void ExceptionRaised(Dynarmic::A64::VAddr pc, Dynarmic::A64::Exception /*exception*/) override {
        exception_pc = pc;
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
