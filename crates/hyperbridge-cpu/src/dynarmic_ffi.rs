//! FFI do backend Dynarmic (feature `dynarmic`): liga a bridge C++
//! (`native/dynarmic-bridge`) ao contrato `CpuExecutor`.
//!
//! Modelo de memória do spike: a bridge opera sobre um buffer plano
//! indexado pelo endereço virtual; antes/depois de cada fatia
//! sincronizamos as páginas mapeadas de `GuestMemory` ↔ buffer
//! (página a página). A integração final troca isso pela região
//! fastmem/`sync_in`/`sync_out` do `hyperbridge-host-win` (§3.1), sem
//! mudar este contrato. Teto do buffer: endereços virtuais até 256 MiB.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fmt;
use std::marker::PhantomData;

use hyperbridge_core::{
    ExitReason, GuestCpuContext, GuestException, GuestExecution, HostCallRequest, SyscallRequest,
};
use hyperbridge_memory::{GuestMemory, PAGE_SIZE};

use crate::{CpuError, CpuExecutor, TimeSlice};

const MAX_FLAT_BUFFER: u64 = 256 << 20;
const HALT_USER1: u32 = 0x0100_0000; // SVC (bridge)
const HALT_USER2: u32 = 0x0200_0000; // InterpreterFallback
const HALT_USER3: u32 = 0x0400_0000; // ExceptionRaised

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct HbVector {
    lo: u64,
    hi: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct HbGuestContext {
    x: [u64; 31],
    sp: u64,
    pc: u64,
    nzcv: u32,
    fpcr: u32,
    fpsr: u32,
    v: [HbVector; 32],
    tpidr_el0: u64,
}

extern "C" {
    fn hb_jit_create(
        mem_base: *mut u8,
        mem_size: usize,
        monitor: *mut c_void,
        processor_id: usize,
    ) -> *mut c_void;
    fn hb_jit_destroy(jit: *mut c_void);
    fn hb_exclusive_monitor_create(processor_count: usize) -> *mut c_void;
    fn hb_exclusive_monitor_destroy(monitor: *mut c_void);
    fn hb_jit_load_context(jit: *mut c_void, ctx: *const HbGuestContext);
    fn hb_jit_save_context(jit: *const c_void, ctx: *mut HbGuestContext);
    fn hb_jit_run(jit: *mut c_void, ticks: u64) -> u32;
    fn hb_jit_last_svc(jit: *const c_void) -> u32;
    fn hb_jit_exception_pc(jit: *const c_void) -> u64;
}

fn to_hb(ctx: &GuestCpuContext) -> HbGuestContext {
    let mut hb = HbGuestContext {
        x: ctx.x,
        sp: ctx.sp,
        pc: ctx.pc,
        nzcv: ctx.nzcv,
        fpcr: ctx.fpcr,
        fpsr: ctx.fpsr,
        v: [HbVector { lo: 0, hi: 0 }; 32],
        tpidr_el0: ctx.tpidr_el0,
    };
    for (dst, src) in hb.v.iter_mut().zip(ctx.v.iter()) {
        dst.lo = *src as u64;
        dst.hi = (src >> 64) as u64;
    }
    hb
}

fn from_hb(hb: &HbGuestContext) -> GuestCpuContext {
    let mut ctx = GuestCpuContext {
        x: hb.x,
        sp: hb.sp,
        pc: hb.pc,
        nzcv: hb.nzcv,
        fpcr: hb.fpcr,
        fpsr: hb.fpsr,
        v: [0; 32],
        tpidr_el0: hb.tpidr_el0,
    };
    for (dst, src) in ctx.v.iter_mut().zip(hb.v.iter()) {
        *dst = ((src.hi as u128) << 64) | src.lo as u128;
    }
    ctx
}

/// Monitor exclusivo global compartilhado entre executores/instâncias.
pub struct DynarmicMonitor {
    ptr: *mut c_void,
}

impl DynarmicMonitor {
    pub fn new(processor_count: usize) -> Result<Self, CpuError> {
        let ptr = unsafe { hb_exclusive_monitor_create(processor_count) };
        if ptr.is_null() {
            return Err(CpuError::BackendUnavailable);
        }
        Ok(Self { ptr })
    }
}

impl Drop for DynarmicMonitor {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { hb_exclusive_monitor_destroy(self.ptr) };
        }
    }
}

pub struct DynarmicExecutor<'m> {
    jit: *mut c_void,
    buffer: Vec<u8>,
    _monitor: PhantomData<Option<&'m DynarmicMonitor>>,
}

impl<'m> DynarmicExecutor<'m> {
    /// Cria a instância JIT sobre um buffer plano dimensionado ao maior
    /// endereço mapeado (teto `MAX_FLAT_BUFFER` — limitação do spike).
    pub fn new(
        memory: &GuestMemory,
        monitor: Option<&'m DynarmicMonitor>,
    ) -> Result<Self, CpuError> {
        let (_, end) = memory.mapped_range().ok_or(CpuError::BackendUnavailable)?;
        if end > MAX_FLAT_BUFFER {
            return Err(CpuError::BackendUnavailable);
        }
        let mut buffer = vec![0u8; end as usize];
        sync_buffer_from_memory(memory, &mut buffer);
        let monitor_ptr = monitor.map_or(std::ptr::null_mut(), |m| m.ptr);
        let jit = unsafe { hb_jit_create(buffer.as_mut_ptr(), buffer.len(), monitor_ptr, 0) };
        if jit.is_null() {
            return Err(CpuError::BackendUnavailable);
        }
        Ok(Self {
            jit,
            buffer,
            _monitor: PhantomData,
        })
    }
}

impl Drop for DynarmicExecutor<'_> {
    fn drop(&mut self) {
        if !self.jit.is_null() {
            unsafe { hb_jit_destroy(self.jit) };
        }
    }
}

impl fmt::Debug for DynarmicExecutor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynarmicExecutor")
            .field("buffer_len", &self.buffer.len())
            .finish_non_exhaustive()
    }
}

fn sync_buffer_from_memory(memory: &GuestMemory, buffer: &mut [u8]) {
    let Some((start, end)) = memory.mapped_range() else {
        return;
    };
    let mut addr = start;
    while addr < end {
        if memory.is_mapped(addr) {
            let off = addr as usize;
            let chunk = (PAGE_SIZE as usize).min(buffer.len() - off);
            let _ = memory.read_bytes(addr, &mut buffer[off..off + chunk]);
        }
        addr += PAGE_SIZE;
    }
}

fn sync_buffer_to_memory(buffer: &[u8], memory: &mut GuestMemory) {
    let Some((start, end)) = memory.mapped_range() else {
        return;
    };
    let mut addr = start;
    while addr < end {
        if memory.is_mapped(addr) {
            let off = addr as usize;
            let chunk = (PAGE_SIZE as usize).min(buffer.len() - off);
            // Página somente-leitura/execução nega a escrita: o spike
            // ignora o erro (código guest não se altera nesta fase);
            // dados gravados pelo JIT caem em páginas RW graváveis.
            let _ = memory.write_bytes(addr, &buffer[off..off + chunk]);
        }
        addr += PAGE_SIZE;
    }
}

impl CpuExecutor for DynarmicExecutor<'_> {
    fn run_slice(
        &mut self,
        execution: &mut GuestExecution,
        memory: &mut GuestMemory,
        slice: TimeSlice,
    ) -> Result<ExitReason, CpuError> {
        if slice.ticks == 0 {
            return Err(CpuError::InvalidTimeSlice);
        }
        sync_buffer_from_memory(memory, &mut self.buffer);
        let hb_ctx = to_hb(&execution.context);
        unsafe { hb_jit_load_context(self.jit, &hb_ctx) };
        let halt = unsafe { hb_jit_run(self.jit, slice.ticks) };
        let mut saved = HbGuestContext {
            x: [0; 31],
            sp: 0,
            pc: 0,
            nzcv: 0,
            fpcr: 0,
            fpsr: 0,
            v: [HbVector { lo: 0, hi: 0 }; 32],
            tpidr_el0: 0,
        };
        unsafe { hb_jit_save_context(self.jit, &mut saved) };
        let saved_ctx = from_hb(&saved);
        execution.context = saved_ctx.clone();
        sync_buffer_to_memory(&self.buffer, memory);

        let reason = if halt & HALT_USER1 != 0 {
            let imm = unsafe { hb_jit_last_svc(self.jit) };
            let args = [
                saved_ctx.x[0],
                saved_ctx.x[1],
                saved_ctx.x[2],
                saved_ctx.x[3],
                saved_ctx.x[4],
                saved_ctx.x[5],
            ];
            match imm {
                0 => ExitReason::Syscall(SyscallRequest::new(saved_ctx.x[8], args)),
                1 => ExitReason::HostCall(HostCallRequest::new(saved_ctx.x[16] as u32, args)),
                other => ExitReason::GuestException(GuestException::SupervisorCall {
                    pc: saved_ctx.pc.wrapping_sub(4),
                    imm: other as u16,
                }),
            }
        } else if halt & HALT_USER2 != 0 {
            ExitReason::GuestException(GuestException::Unhandled {
                pc: saved_ctx.pc,
                message: "dynarmic InterpreterFallback (opcode não traduzido)".to_string(),
            })
        } else if halt & HALT_USER3 != 0 {
            let pc = unsafe { hb_jit_exception_pc(self.jit) };
            ExitReason::GuestException(GuestException::Unhandled {
                pc,
                message: "dynarmic ExceptionRaised".to_string(),
            })
        } else {
            ExitReason::TimesliceExpired
        };
        execution.exit_reason = Some(reason.clone());
        Ok(reason)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyperbridge_core::GuestThreadId;
    use hyperbridge_memory::PageProtection;

    fn setup_memory(words: &[(u64, u32)]) -> GuestMemory {
        let mut mem = GuestMemory::new();
        mem.map_zeroed(0x1000, 4096, PageProtection::ALL).unwrap();
        for (addr, word) in words {
            mem.write_u32(*addr, *word).unwrap();
        }
        mem
    }

    #[test]
    fn dynarmic_executes_add_and_svc_then_migrates_to_second_instance() {
        // add x0,x0,x1 ; add x0,x0,x2 ; svc #0 ; add x0,x0,x3 ; svc #0
        let mut mem = setup_memory(&[
            (0x1000, 0x8B01_0000),
            (0x1004, 0x8B02_0000),
            (0x1008, 0xD400_0001),
            (0x100C, 0x8B03_0000),
            (0x1010, 0xD400_0001),
        ]);
        let monitor = DynarmicMonitor::new(2).unwrap();
        let mut ctx = GuestCpuContext::with_pc(0x1000);
        ctx.set_x0(10);
        ctx.set_x(1, 1);
        ctx.set_x(2, 2);
        ctx.set_x(3, 4);
        ctx.set_x(8, 64); // __NR_write (simulado pelo chamador)
        ctx.tpidr_el0 = 0xDEAD;

        let mut exec_a = DynarmicExecutor::new(&mem, Some(&monitor)).unwrap();
        let mut execution_a = GuestExecution::new(GuestThreadId::from_raw(1), ctx.clone());
        let reason_a = exec_a
            .run_slice(&mut execution_a, &mut mem, TimeSlice::new(100_000))
            .unwrap();
        assert_eq!(
            reason_a,
            ExitReason::Syscall(SyscallRequest::new(64, [13, 1, 2, 4, 0, 0]))
        );

        let mut exec_b = DynarmicExecutor::new(&mem, Some(&monitor)).unwrap();
        let mut execution_b =
            GuestExecution::new(GuestThreadId::from_raw(1), execution_a.context.clone());
        let _ = exec_b
            .run_slice(&mut execution_b, &mut mem, TimeSlice::new(100_000))
            .unwrap();
        assert_eq!(execution_b.context.x0(), 17);
        assert_eq!(execution_b.context.tpidr_el0, 0xDEAD);
        assert_eq!(execution_b.context.pc, 0x1014);
    }
}
