//! Executor de fatias mínimo em Rust puro (spike/teste do G1).
//!
//! NÃO é o backend Dynarmic: existe para provar, já, o laço completo
//! scheduler → CPU → dispatcher com `svc #0`/`#1` reais (ABI da proposta
//! §3.5), antes do fork nativo ser pinado. O contrato é o mesmo de
//! [`crate::CpuExecutor`]: executa no máximo `ticks` instruções e sai com
//! um `ExitReason`, sem nunca chamar kernel/JNI.
//!
//! Subconjunto decodificado (suficiente p/ binários de spike estilo
//! "movz x8, #nr; svc #0"): `MOVZ`/`MOVN`/`MOVK`, `ADD`/`SUB` imediato
//! (com flags quando `S=1`), `B`, `BL`, `RET`, `SVC`.
//! Todo o resto vira `IllegalInstruction` (nunca trava em silêncio).
//!
//! Convenção de `PC` na saída por SVC: o PC já avança para a instrução
//! seguinte ao `svc` (como um retorno de exceção). Como o dispatcher
//! sempre devolve o controle via saída de fatia, reexecutar a partir do
//! PC salvo não repete o `svc`.

use hyperbridge_core::{
    AccessType, ExitReason, GuestCpuContext, GuestException, GuestExecution, HostCallRequest,
    SyscallRequest,
};
use hyperbridge_memory::GuestMemory;

use crate::{CpuError, CpuExecutor, TimeSlice};

#[derive(Debug, Default)]
pub struct MiniStepExecutor;

fn read_reg(ctx: &GuestCpuContext, reg: u32) -> u64 {
    if reg == 31 {
        0
    } else {
        ctx.x[reg as usize]
    }
}

fn write_reg(ctx: &mut GuestCpuContext, reg: u32, value: u64) {
    if reg != 31 {
        ctx.x[reg as usize] = value;
    }
}

fn sign_extend(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value as u64) << shift) as i64 >> shift
}

/// Avança `pc` em `delta` com checagem; `None` em overflow.
fn advance(pc: u64, delta: i64) -> Option<u64> {
    if delta >= 0 {
        pc.checked_add(delta as u64)
    } else {
        pc.checked_sub(delta.unsigned_abs())
    }
}

fn fault(pc: u64, exception: GuestException) -> ExitReason {
    let _ = pc;
    ExitReason::GuestException(exception)
}

impl CpuExecutor for MiniStepExecutor {
    fn run_slice(
        &mut self,
        execution: &mut GuestExecution,
        memory: &mut GuestMemory,
        slice: TimeSlice,
    ) -> Result<ExitReason, CpuError> {
        if slice.ticks == 0 {
            return Err(CpuError::InvalidTimeSlice);
        }
        let ctx = &mut execution.context;
        for _ in 0..slice.ticks {
            let pc = ctx.pc;
            if memory.validate_access(pc, 4, AccessType::Execute).is_err() {
                let reason = fault(
                    pc,
                    GuestException::MemoryFault {
                        addr: pc,
                        access: AccessType::Execute,
                    },
                );
                execution.exit_reason = Some(reason.clone());
                return Ok(reason);
            }
            let word = match memory.read_u32(pc) {
                Ok(w) => w,
                Err(_) => {
                    let reason = fault(
                        pc,
                        GuestException::MemoryFault {
                            addr: pc,
                            access: AccessType::Execute,
                        },
                    );
                    execution.exit_reason = Some(reason.clone());
                    return Ok(reason);
                }
            };

            // svc #imm16: 1101 0100 000 imm16 00001
            if word & 0xFFE0_001F == 0xD400_0001 {
                let imm = ((word >> 5) & 0xFFFF) as u16;
                let args = [ctx.x[0], ctx.x[1], ctx.x[2], ctx.x[3], ctx.x[4], ctx.x[5]];
                let Some(next) = advance(pc, 4) else {
                    return Err(CpuError::InvalidTimeSlice);
                };
                ctx.pc = next;
                let reason = match imm {
                    0 => ExitReason::Syscall(SyscallRequest::new(ctx.x[8], args)),
                    1 => ExitReason::HostCall(HostCallRequest::new(ctx.x[16] as u32, args)),
                    _ => fault(pc, GuestException::SupervisorCall { pc, imm }),
                };
                execution.exit_reason = Some(reason.clone());
                return Ok(reason);
            }

            // RET Rn: 1101 0110 0001 1111 000000 Rn 00000
            if word & 0xFFFF_FC00 == 0xD65F_0000 {
                let rn = (word >> 5) & 0x1F;
                ctx.pc = read_reg(ctx, rn);
                continue;
            }

            // B / BL: op(31-26) imm26
            if word & 0xFC00_0000 == 0x1400_0000 || word & 0xFC00_0000 == 0x9400_0000 {
                let offset = sign_extend(word & 0x03FF_FFFF, 26) << 2;
                if word & 0xFC00_0000 == 0x9400_0000 {
                    ctx.x[30] = pc.wrapping_add(4);
                }
                ctx.pc = advance(pc, offset).unwrap_or(u64::MAX);
                continue;
            }

            // MOVZ/MOVN/MOVK (wide immediate): bits28-23 = 100101
            if word & 0x1F80_0000 == 0x1280_0000 {
                let sf = word >> 31 & 1 == 1;
                let opc = (word >> 29) & 0b11;
                let hw = (word >> 21) & 0b11;
                if !sf && hw >= 2 {
                    let reason = fault(pc, GuestException::IllegalInstruction { pc, opcode: word });
                    execution.exit_reason = Some(reason.clone());
                    return Ok(reason);
                }
                let imm16 = ((word >> 5) & 0xFFFF) as u64;
                let shift = hw * 16;
                let rd = word & 0x1F;
                let mask: u64 = if sf { u64::MAX } else { 0xFFFF_FFFF };
                let value = match opc {
                    0b00 => !((imm16 << shift) & mask) & mask, // MOVN
                    0b10 => (imm16 << shift) & mask,           // MOVZ
                    0b11 => {
                        let old = read_reg(ctx, rd) & mask;
                        let keep = !((0xFFFFu64 << shift) & mask);
                        (old & keep) | ((imm16 << shift) & mask)
                    }
                    _ => {
                        let reason =
                            fault(pc, GuestException::IllegalInstruction { pc, opcode: word });
                        execution.exit_reason = Some(reason.clone());
                        return Ok(reason);
                    }
                };
                write_reg(ctx, rd, value);
                ctx.pc = advance(pc, 4).unwrap_or(u64::MAX);
                continue;
            }

            // ADD/SUB imediato: bits28-23 = 100010
            if word & 0x1F80_0000 == 0x1100_0000 {
                let sf = word >> 31 & 1 == 1;
                let is_sub = word >> 30 & 1 == 1;
                let set_flags = word >> 29 & 1 == 1;
                let sh = (word >> 22) & 1 == 1;
                let imm12 = ((word >> 10) & 0xFFF) as u64;
                let imm = if sh { imm12 << 12 } else { imm12 };
                let rn = (word >> 5) & 0x1F;
                let rd = word & 0x1F;
                let src = if rn == 31 { ctx.sp } else { ctx.x[rn as usize] };
                let (result, carry, overflow) = if sf {
                    if is_sub {
                        let (r, b) = src.overflowing_sub(imm);
                        let v = ((src ^ imm) & (src ^ r)) >> 63 == 1;
                        (r, !b, v)
                    } else {
                        let (r, c) = src.overflowing_add(imm);
                        let v = (!(src ^ imm) & (src ^ r)) >> 63 == 1;
                        (r, c, v)
                    }
                } else {
                    let (a, im) = (src & 0xFFFF_FFFF, imm & 0xFFFF_FFFF);
                    if is_sub {
                        let (r, borrow) = a.overflowing_sub(im);
                        let v = ((a ^ im) & (a ^ r)) >> 31 & 1 == 1;
                        (r, !borrow, v)
                    } else {
                        let (r, c) = a.overflowing_add(im);
                        let v = (!(a ^ im) & (a ^ r)) >> 31 & 1 == 1;
                        (r, c, v)
                    }
                };
                if set_flags {
                    let width_mask: u64 = if sf { u64::MAX } else { 0xFFFF_FFFF };
                    let result = result & width_mask;
                    let neg = if sf { result >> 63 } else { result >> 31 } == 1;
                    let zero = result == 0;
                    ctx.nzcv = (neg as u32) << 31
                        | (zero as u32) << 30
                        | (carry as u32) << 29
                        | (overflow as u32) << 28;
                }
                if rd == 31 && !set_flags {
                    ctx.sp = result;
                } else {
                    write_reg(ctx, rd, result);
                }
                ctx.pc = advance(pc, 4).unwrap_or(u64::MAX);
                continue;
            }

            // Qualquer outro opcode: falha explícita, nunca loop silencioso.
            let reason = fault(pc, GuestException::IllegalInstruction { pc, opcode: word });
            execution.exit_reason = Some(reason.clone());
            return Ok(reason);
        }

        let reason = ExitReason::TimesliceExpired;
        execution.exit_reason = Some(reason.clone());
        Ok(reason)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyperbridge_core::GuestThreadId;
    use hyperbridge_memory::PageProtection;

    fn setup(words: &[(u64, u32)]) -> (GuestMemory, GuestExecution) {
        let mut mem = GuestMemory::new();
        mem.map_zeroed(0x1000, 4096, PageProtection::ALL).unwrap();
        for (addr, word) in words {
            mem.write_u32(*addr, *word).unwrap();
        }
        let exec =
            GuestExecution::new(GuestThreadId::from_raw(1), GuestCpuContext::with_pc(0x1000));
        (mem, exec)
    }

    fn run(
        mem: &mut GuestMemory,
        exec: &mut GuestExecution,
        ticks: u64,
    ) -> Result<ExitReason, CpuError> {
        MiniStepExecutor::run_slice(&mut MiniStepExecutor, exec, mem, TimeSlice::new(ticks))
    }

    const MOVZ_X8_64: u32 = 0xD280_0808; // movz x8, #64
    const SVC0: u32 = 0xD400_0001;
    const SVC1: u32 = 0xD400_0021;
    const SVC2: u32 = 0xD400_0041;

    #[test]
    fn svc0_exits_with_syscall_number_in_x8_and_advances_pc() {
        let (mut mem, mut exec) = setup(&[(0x1000, MOVZ_X8_64), (0x1004, SVC0)]);
        exec.context.set_x0(111);
        let reason = run(&mut mem, &mut exec, 16).unwrap();
        assert_eq!(
            reason,
            ExitReason::Syscall(SyscallRequest::new(64, [111, 0, 0, 0, 0, 0]))
        );
        assert_eq!(exec.context.x0(), 111);
        assert_eq!(exec.context.pc, 0x1008);
        assert_eq!(exec.exit_reason, Some(reason));
    }

    #[test]
    fn svc1_exits_with_host_call_id_in_x16() {
        let (mut mem, mut exec) = setup(&[(0x1000, SVC1)]);
        exec.context.set_x(16, 7);
        exec.context.set_x0(21);
        let reason = run(&mut mem, &mut exec, 4).unwrap();
        assert_eq!(
            reason,
            ExitReason::HostCall(HostCallRequest::new(7, [21, 0, 0, 0, 0, 0]))
        );
        assert_eq!(exec.context.pc, 0x1004);
    }

    #[test]
    fn unknown_svc_immediate_is_supervisor_call_exception() {
        let (mut mem, mut exec) = setup(&[(0x1000, SVC2)]);
        let reason = run(&mut mem, &mut exec, 4).unwrap();
        assert_eq!(
            reason,
            ExitReason::GuestException(GuestException::SupervisorCall { pc: 0x1000, imm: 2 })
        );
    }

    #[test]
    fn timeslice_expires_after_budget_without_hanging_on_self_branch() {
        let (mut mem, mut exec) = setup(&[(0x1000, 0x1400_0000)]); // b .
        let reason = run(&mut mem, &mut exec, 5).unwrap();
        assert_eq!(reason, ExitReason::TimesliceExpired);
        assert_eq!(exec.context.pc, 0x1000);
    }

    #[test]
    fn bl_ret_roundtrip_then_svc() {
        // 0x1000: bl +8 -> 0x1008 ; 0x1004: svc #0 ; 0x1008: ret (para x30=0x1004)
        let (mut mem, mut exec) =
            setup(&[(0x1000, 0x9400_0002), (0x1004, SVC0), (0x1008, 0xD65F_03C0)]);
        exec.context.set_x(8, 93); // exit
        let reason = run(&mut mem, &mut exec, 16).unwrap();
        assert_eq!(exec.context.x(30), 0x1004);
        assert!(matches!(reason, ExitReason::Syscall(ref r) if r.number == 93));
        assert_eq!(exec.context.pc, 0x1008);
    }

    #[test]
    fn adds_immediate_sets_flags() {
        // adds x0, x1, #1  (x1 = u64::MAX -> x0=0, Z=1, C=1)
        let (mut mem, mut exec) = setup(&[(0x1000, 0xB100_0420), (0x1004, SVC0)]);
        exec.context.set_x(1, u64::MAX);
        exec.context.set_x(8, 1);
        let reason = run(&mut mem, &mut exec, 16).unwrap();
        assert!(matches!(reason, ExitReason::Syscall(_)));
        assert_eq!(exec.context.x0(), 0);
        assert_eq!(exec.context.nzcv, 0x6000_0000); // Z (bit30) | C (bit29)
    }

    #[test]
    fn illegal_and_unmapped_fetch_are_guest_exceptions() {
        let (mut mem, mut exec) = setup(&[(0x1000, 0x0000_0000)]);
        let reason = run(&mut mem, &mut exec, 4).unwrap();
        assert_eq!(
            reason,
            ExitReason::GuestException(GuestException::IllegalInstruction {
                pc: 0x1000,
                opcode: 0
            })
        );
        let (mut mem, mut exec) = setup(&[]);
        exec.context.pc = 0x9000;
        let reason = run(&mut mem, &mut exec, 4).unwrap();
        assert_eq!(
            reason,
            ExitReason::GuestException(GuestException::MemoryFault {
                addr: 0x9000,
                access: AccessType::Execute
            })
        );
    }

    #[test]
    fn zero_tick_slice_is_rejected() {
        let (mut mem, mut exec) = setup(&[(0x1000, SVC0)]);
        assert_eq!(run(&mut mem, &mut exec, 0), Err(CpuError::InvalidTimeSlice));
    }
}
