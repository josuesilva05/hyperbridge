// Spike bloqueador do G1 (parcial): transferência de contexto
// cross-instance com o fork Dynarmic pinado.
//
// Programa guest (buffer plano, vaddr == offset):
//   0x1000: add x0, x0, x1     ; 0x8B010000
//   0x1004: add x0, x0, x2     ; 0x8B020000
//   0x1008: svc #0             ; sai da fatia A
//   0x100C: add x0, x0, x3     ; 0x8B030000
//   0x1010: svc #0             ; sai da fatia B
//   0x1014: b .                ; 0x14000000 (só p/ o teste de ticks)
//
// A roda em A até o 1º svc, salva o contexto, carrega em B (instância
// diferente, mesmo monitor exclusivo global) e roda até o 2º svc.
// Passa se o estado arquitetural (x, sp, pc, nzcv, fpcr/fpsr, v, tpidr)
// sobrevive à migração A->B.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "hb_dynarmic_bridge.h"

static int failures = 0;
#define CHECK(cond, msg)                                        \
    do {                                                        \
        if (cond) {                                             \
            std::printf("  ok: %s\n", msg);                     \
        } else {                                                \
            std::printf("  FAIL: %s\n", msg);                   \
            ++failures;                                         \
        }                                                       \
    } while (0)

static void put32(uint8_t* mem, uint64_t addr, uint32_t word) {
    std::memcpy(mem + addr, &word, 4);
}

int main() {
    constexpr size_t MEM_SIZE = 1 << 20;
    std::vector<uint8_t> mem(MEM_SIZE, 0);
    put32(mem.data(), 0x1000, 0x8B010000);
    put32(mem.data(), 0x1004, 0x8B020000);
    put32(mem.data(), 0x1008, 0xD4000001);
    put32(mem.data(), 0x100C, 0x8B030000);
    put32(mem.data(), 0x1010, 0xD4000001);
    put32(mem.data(), 0x1014, 0x14000000);

    HbExclusiveMonitor* monitor = hb_exclusive_monitor_create(2);
    HbJit* a = hb_jit_create(mem.data(), MEM_SIZE, monitor, 0);
    HbJit* b = hb_jit_create(mem.data(), MEM_SIZE, monitor, 1);
    CHECK(hb_jit_monitor_ptr(a) == hb_jit_monitor_ptr(b) && hb_jit_monitor_ptr(a) != nullptr,
          "A e B compartilham o ExclusiveMonitor global");

    HbGuestContext ctx{};
    ctx.x[0] = 10;
    ctx.x[1] = 1;
    ctx.x[2] = 2;
    ctx.x[3] = 4;
    ctx.sp = 0x8000;
    ctx.pc = 0x1000;
    ctx.nzcv = 0x20000000; // C=1 (exemplo arbitrário de flags)
    ctx.fpcr = 0;
    ctx.fpsr = 0;
    ctx.v[1] = {0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL};
    ctx.tpidr_el0 = 0xDEAD0000ULL;

    hb_jit_load_context(a, &ctx);
    const uint32_t halt_a = hb_jit_run(a, 100000);
    std::printf("A: halt=%#x svc=%u fallback=%u\n", halt_a, hb_jit_last_svc(a),
                hb_jit_fallback_count(a));
    HbGuestContext saved{};
    hb_jit_save_context(a, &saved);
    CHECK(hb_jit_last_svc(a) == 0, "A parou no svc #0");
    CHECK(saved.x[0] == 13, "A: x0 = 10+1+2 = 13");
    std::printf("A: pc=%#llx (esperado 0x1008 ou 0x100c)\n",
                static_cast<unsigned long long>(saved.pc));

    // Migração cross-instance: entrar em B com o contexto salvo de A.
    // Se o PC salvo apontar para o próprio svc, voltamos a cair nele —
    // o spike registra isso explicitamente em vez de esconder.
    if (saved.pc == 0x1008) {
        std::printf("  nota: PC pós-svc aponta p/ o svc; avançando +4 na migração\n");
        saved.pc += 4;
    }
    hb_jit_load_context(b, &saved);
    const uint32_t halt_b = hb_jit_run(b, 100000);
    HbGuestContext after_b{};
    hb_jit_save_context(b, &after_b);
    std::printf("B: halt=%#x svc=%u fallback=%u pc=%#llx x0=%llu\n", halt_b,
                hb_jit_last_svc(b), hb_jit_fallback_count(b),
                static_cast<unsigned long long>(after_b.pc),
                static_cast<unsigned long long>(after_b.x[0]));
    CHECK(after_b.x[0] == 17, "B: x0 = 13+4 = 17 (continuação correta)");
    CHECK(after_b.sp == 0x8000, "B: SP preservado");
    CHECK(after_b.tpidr_el0 == 0xDEAD0000ULL, "B: TPIDR_EL0 preservado");
    CHECK(after_b.v[1].lo == 0x1122334455667788ULL &&
              after_b.v[1].hi == 0x99AABBCCDDEEFF00ULL,
          "B: registrador vetorial v1 preservado");
    CHECK(after_b.x[1] == 1 && after_b.x[2] == 2 && after_b.x[3] == 4,
          "B: demais GPRs preservados");

    // Orçamento de ticks: `b .` deve retornar, não travar.
    HbGuestContext spin{};
    spin.pc = 0x1014;
    hb_jit_load_context(a, &spin);
    const uint32_t halt_spin = hb_jit_run(a, 8);
    std::printf("spin: halt=%#x (ticks=8)\n", halt_spin);
    HbGuestContext spin_after{};
    hb_jit_save_context(a, &spin_after);
    CHECK(spin_after.pc == 0x1014, "ticks: PC continua no laço após orçamento");

    hb_jit_destroy(b);
    hb_jit_destroy(a);
    hb_exclusive_monitor_destroy(monitor);

    if (failures == 0) {
        std::printf("SPIKE PASS\n");
        return 0;
    }
    std::printf("SPIKE FAIL (%d)\n", failures);
    return 1;
}
