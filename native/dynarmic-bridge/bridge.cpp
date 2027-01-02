#include "hb_dynarmic_bridge.h"

#include <algorithm>
#include <cstring>
#include <memory>
#include <optional>

#include "dynarmic/interface/A64/a64.h"
#include "dynarmic/interface/exclusive_monitor.h"

// Callbacks sobre um buffer guest plano. Na integração final o buffer
// passa a ser a região fastmem/`GuestMemory` (ver proposta §3.1); o
// contrato (callbacks + contexto) não muda.
struct GuestCallbacks final : Dynarmic::A64::UserCallbacks {
    uint8_t* mem = nullptr;
    size_t mem_size = 0;
    uint64_t tpidr_el0 = 0;

    uint64_t ticks_budget = 0;
    uint32_t last_svc = 0;
    uint32_t fallback_count = 0;
    uint64_t exception_pc = 0;

    // Acesso ao buffer fora dos callbacks (testes/spike preenchem código).
    uint8_t* ptr(uint64_t vaddr) { return mem + vaddr; }
    bool in_range(uint64_t vaddr, size_t n) const { return vaddr + n <= mem_size && vaddr + n >= vaddr; }

    std::optional<std::uint32_t> MemoryReadCode(Dynarmic::A64::VAddr vaddr) override {
        return MemoryRead32(vaddr);
    }
    std::uint8_t MemoryRead8(Dynarmic::A64::VAddr vaddr) override {
        return in_range(vaddr, 1) ? mem[vaddr] : 0;
    }
    std::uint16_t MemoryRead16(Dynarmic::A64::VAddr vaddr) override {
        uint16_t v = 0;
        if (in_range(vaddr, 2)) std::memcpy(&v, mem + vaddr, 2);
        return v;
    }
    std::uint32_t MemoryRead32(Dynarmic::A64::VAddr vaddr) override {
        uint32_t v = 0;
        if (in_range(vaddr, 4)) std::memcpy(&v, mem + vaddr, 4);
        return v;
    }
    std::uint64_t MemoryRead64(Dynarmic::A64::VAddr vaddr) override {
        uint64_t v = 0;
        if (in_range(vaddr, 8)) std::memcpy(&v, mem + vaddr, 8);
        return v;
    }
    Dynarmic::A64::Vector MemoryRead128(Dynarmic::A64::VAddr vaddr) override {
        Dynarmic::A64::Vector v{};
        if (in_range(vaddr, 16)) std::memcpy(v.data(), mem + vaddr, 16);
        return v;
    }
    void MemoryWrite8(Dynarmic::A64::VAddr vaddr, std::uint8_t value) override {
        if (in_range(vaddr, 1)) mem[vaddr] = value;
    }
    void MemoryWrite16(Dynarmic::A64::VAddr vaddr, std::uint16_t value) override {
        if (in_range(vaddr, 2)) std::memcpy(mem + vaddr, &value, 2);
    }
    void MemoryWrite32(Dynarmic::A64::VAddr vaddr, std::uint32_t value) override {
        if (in_range(vaddr, 4)) std::memcpy(mem + vaddr, &value, 4);
    }
    void MemoryWrite64(Dynarmic::A64::VAddr vaddr, std::uint64_t value) override {
        if (in_range(vaddr, 8)) std::memcpy(mem + vaddr, &value, 8);
    }
    void MemoryWrite128(Dynarmic::A64::VAddr vaddr, Dynarmic::A64::Vector value) override {
        if (in_range(vaddr, 16)) std::memcpy(mem + vaddr, value.data(), 16);
    }
    // STXR/LDXR via callbacks: o default do Dynarmic retorna sempre
    // false; aqui gravamos somente se o valor atual == esperado
    // (reservação do monitor já validou granule/processador).
    bool MemoryWriteExclusive8(Dynarmic::A64::VAddr vaddr, std::uint8_t value, std::uint8_t expected) override {
        if (!in_range(vaddr, 1) || mem[vaddr] != expected) return false;
        mem[vaddr] = value;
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
        (void)pc;
        (void)num_instructions;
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
    const auto reason = hb->jit->Run();
    return static_cast<uint32_t>(reason);
}

void hb_jit_halt(HbJit* hb) { hb->jit->HaltExecution(Dynarmic::HaltReason::UserDefined1); }

void hb_jit_invalidate_range(HbJit* hb, uint64_t addr, size_t len) {
    hb->jit->InvalidateCacheRange(addr, len);
}

uint32_t hb_jit_last_svc(const HbJit* jit) { return jit->callbacks.last_svc; }
uint32_t hb_jit_fallback_count(const HbJit* jit) { return jit->callbacks.fallback_count; }
uint64_t hb_jit_exception_pc(const HbJit* jit) { return jit->callbacks.exception_pc; }

} // extern "C"
