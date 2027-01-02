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
    HbJit* a = hb_jit_create(mem.data(), MEM_SIZE, monitor, 0, nullptr, 0);
    HbJit* b = hb_jit_create(mem.data(), MEM_SIZE, monitor, 1, nullptr, 0);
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

    // --- Par ldxr/stxr atravessando a migração A -> B ---
    // 0x1100: ldxr x1,[x2] ; 0x1104: brk #0 (migra aqui; svc zeraria a
    // reserva a cada volta do laço, por desenho) ; 0x1108: add x1,x1,#1
    // 0x110C: stxr w3,x1,[x2] ; 0x1110: cbnz w3,0x1100 ; 0x1114: svc #0
    // Esperado: 1º stxr no B falha (reserva era do PE de A), o laço
    // refaz ldxr no B e incrementa exatamente uma vez.
    put32(mem.data(), 0x1100, 0xC85F7C41);
    put32(mem.data(), 0x1104, 0xD4200000);
    put32(mem.data(), 0x1108, 0x91000421);
    put32(mem.data(), 0x110C, 0xC8037C41);
    put32(mem.data(), 0x1110, 0x35FFFF83);
    put32(mem.data(), 0x1114, 0xD4000001);
    const uint64_t cell0 = 41;
    std::memcpy(mem.data() + 0x2000, &cell0, 8);

    HbGuestContext excl{};
    excl.x[2] = 0x2000;
    excl.pc = 0x1100;
    excl.sp = 0x8000;
    hb_jit_load_context(a, &excl);
    (void)hb_jit_run(a, 100000); // para no svc logo após o ldxr
    HbGuestContext excl_saved{};
    hb_jit_save_context(a, &excl_saved);
    CHECK(excl_saved.x[1] == 41, "exclusivo: A fez ldxr (x1=41) antes de migrar");

    hb_jit_load_context(b, &excl_saved);
    HbGuestContext excl_after{};
    bool finished = false;
    for (int attempt = 0; attempt < 8 && !finished; ++attempt) {
        (void)hb_jit_run(b, 100000);
        hb_jit_save_context(b, &excl_after);
        uint64_t cell = 0;
        std::memcpy(&cell, mem.data() + 0x2000, 8);
        std::printf("B tentativa %d: pc=%#llx x1=%llu w3=%llu mem=%llu\n", attempt,
                    static_cast<unsigned long long>(excl_after.pc),
                    static_cast<unsigned long long>(excl_after.x[1]),
                    static_cast<unsigned long long>(excl_after.x[3] & 0xFFFFFFFFULL),
                    static_cast<unsigned long long>(cell));
        finished = excl_after.pc == 0x1118;
        if (!finished) hb_jit_load_context(b, &excl_after);
    }
    uint64_t cell_final = 0;
    std::memcpy(&cell_final, mem.data() + 0x2000, 8);
    CHECK(finished, "exclusivo: laço ldxr/stxr do B eventualmente concluiu");
    CHECK(cell_final == 42, "exclusivo: memória incrementou exatamente uma vez (41->42)");
    CHECK((excl_after.x[3] & 0xFFFFFFFFULL) == 0, "exclusivo: stxr final com status w3=0");

    // Diagnóstico: mesmo laço sem svc entre ldxr e stxr, só no B.
    // 0x1200: ldxr x1,[x2] ; 0x1204: add x1,x1,#1 ; 0x1208: stxr w3,x1,[x2]
    // 0x120C: cbnz w3,0x1200 (imm=-3) ; 0x1210: svc #0
    put32(mem.data(), 0x1200, 0xC85F7C41);
    put32(mem.data(), 0x1204, 0x91000421);
    put32(mem.data(), 0x1208, 0xC8037C41);
    put32(mem.data(), 0x120C, 0x35FFFFA3); // cbnz w3, 0x1200
    put32(mem.data(), 0x1210, 0xD4000001);
    {
        uint64_t cell = 100;
        std::memcpy(mem.data() + 0x2000, &cell, 8);
    }
    HbGuestContext excl2{};
    excl2.x[2] = 0x2000;
    excl2.pc = 0x1200;
    excl2.sp = 0x8000;
    hb_jit_load_context(b, &excl2);
    (void)hb_jit_run(b, 100000);
    HbGuestContext excl2_after{};
    hb_jit_save_context(b, &excl2_after);
    uint64_t cell2 = 0;
    std::memcpy(&cell2, mem.data() + 0x2000, 8);
    std::printf("B sem-svc: pc=%#llx w3=%llu mem=%llu\n",
                static_cast<unsigned long long>(excl2_after.pc),
                static_cast<unsigned long long>(excl2_after.x[3] & 0xFFFFFFFFULL),
                static_cast<unsigned long long>(cell2));
    CHECK(cell2 == 101, "exclusivo intra-Run (sem svc no meio) incrementa");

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
