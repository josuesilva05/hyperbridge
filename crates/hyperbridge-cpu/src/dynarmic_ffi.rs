//! FFI do backend Dynarmic (feature `dynarmic`): liga a bridge C++
//! (`native/dynarmic-bridge`) ao contrato `CpuExecutor`.
//!
//! Modelo de memória do spike: page table leitura/escrita (2^30 de
//! espaço virtual, `silently_mirror=false`) apontando **diretamente**
//! para as páginas de 4 KB do `GuestMemory` — o JIT acessa
//! `[página_host + offset]` sem cópia por fatia. Entrada nula, acesso
//! misalinhado ou fora do espaço cai nos callbacks da bridge, que
//! consultam a mesma page table. A integração final (fastmem/VEH da
//! `hyperbridge-host-win`, §3.1) troca a origem das entradas pela
//! região VA reservada, sem mudar este contrato. `unmap`/remapeamento
//! com o executor vivo exige recriá-lo (limitação do spike G1).

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fmt;
use std::marker::PhantomData;

use hyperbridge_core::{
    AccessType, ExitReason, GuestCpuContext, GuestException, GuestExecution, HostCallRequest,
    SyscallRequest,
};
use hyperbridge_memory::GuestMemory;

use crate::{CpuError, CpuExecutor, TimeSlice};

/// Espaço de endereçamento coberto pela page table (2^34 = 16 GiB) — cobre
/// o probe/linker em 0x1000_0000/0x3000_0000, a arena de mmap pequena
/// (0x2000_0000..0x4000_0000) e as reservas PROT_NONE grandes do scudo
/// em 0x1_0000_0000..0x4_0000_0000.
const PAGE_TABLE_BITS: usize = 34;
const PAGE_TABLE_ENTRIES: usize = 1 << (PAGE_TABLE_BITS - 12);
const HALT_MEMORY_ABORT: u32 = 0x0000_0004; // fault de memória preciso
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
        page_table: *mut usize,
        page_table_bits: usize,
    ) -> *mut c_void;
    fn hb_jit_destroy(jit: *mut c_void);
    fn hb_exclusive_monitor_create(processor_count: usize) -> *mut c_void;
    fn hb_exclusive_monitor_destroy(monitor: *mut c_void);
    fn hb_jit_load_context(jit: *mut c_void, ctx: *const HbGuestContext);
    fn hb_jit_save_context(jit: *const c_void, ctx: *mut HbGuestContext);
    fn hb_jit_run(jit: *mut c_void, ticks: u64) -> u32;
    fn hb_jit_last_svc(jit: *const c_void) -> u32;
    fn hb_jit_exception_pc(jit: *const c_void) -> u64;
    fn hb_jit_fallback_pc(jit: *const c_void) -> u64;
    fn hb_jit_memory_fault_addr(jit: *const c_void) -> u64;
    fn hb_jit_memory_fault_write(jit: *const c_void) -> u32;
    fn hb_jit_fetch_fault(jit: *const c_void) -> u32;
    fn hb_jit_invalidate_range(jit: *mut c_void, addr: u64, len: usize);
    fn hb_jit_clear_cache(jit: *mut c_void);
    fn hb_jit_set_trace(jit: *mut c_void, enable: i32);
    fn hb_jit_set_step_trace(jit: *mut c_void, enable: i32);
    fn hb_jit_trace_copy(jit: *const c_void, out: *mut u64, max_n: usize) -> usize;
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
    page_table: Vec<usize>,
    /// Índices de páginas atualmente escritos na page table (p/ limpeza
    /// incremental no próximo refresh).
    mapped_pages: Vec<usize>,
    generation: u64,
    /// Identidade da GuestMemory da ultima fatia (endereco); processos
    /// forkados usam memorias distintas com geracoes que podem coincidir.
    memory_id: usize,
    _monitor: PhantomData<Option<&'m DynarmicMonitor>>,
}

impl<'m> DynarmicExecutor<'m> {
    /// Cria a instância JIT com page table leitura/escrita apontando
    /// **diretamente** para as páginas do `GuestMemory` (acesso zero-copy:
    /// sem buffer plano nem cópia por fatia). O JIT lê/escreve os bytes
    /// das páginas host; entradas nulas/misalinhadas caem nos callbacks
    /// da bridge, que consultam a mesma page table.
    ///
    /// `map_zeroed`/`unmap`/`protect` no `GuestMemory` incrementam a
    /// geração; `run_slice` reconstrói a page table quando ela muda
    /// (ex.: `mmap` do guest). Remapear o mesmo endereço troca o
    /// ponteiro da página — a reconstrução cobre isso também.
    pub fn new(
        memory: &GuestMemory,
        monitor: Option<&'m DynarmicMonitor>,
    ) -> Result<Self, CpuError> {
        if memory.mapped_range().is_none() {
            return Err(CpuError::BackendUnavailable);
        }
        let mut page_table = vec![0usize; PAGE_TABLE_ENTRIES * 3];
        let mut mapped_pages = Vec::new();
        populate_page_table(memory, &mut page_table, &mut mapped_pages);
        let generation = memory.generation();
        let monitor_ptr = monitor.map_or(std::ptr::null_mut(), |m| m.ptr);
        let jit = unsafe {
            hb_jit_create(
                std::ptr::null_mut(),
                0,
                monitor_ptr,
                0,
                page_table.as_mut_ptr(),
                PAGE_TABLE_BITS,
            )
        };
        if jit.is_null() {
            return Err(CpuError::BackendUnavailable);
        }
        Ok(Self {
            jit,
            page_table,
            mapped_pages,
            generation,
            memory_id: memory as *const GuestMemory as usize,
            _monitor: PhantomData,
        })
    }

    /// Trace instrução a instrução (via `Step()` do Dynarmic) p/ depuração
    /// de bring-up: registra o PC de cada instrução no ring de trace.
    pub fn set_step_trace(&mut self, enabled: bool) {
        unsafe { hb_jit_set_step_trace(self.jit, i32::from(enabled)) };
    }

    /// Liga/desliga o trace de PCs de bloco (via `AddTicks`) p/ depuração
    /// de bring-up. Custo só quando ligado.
    pub fn set_trace(&mut self, enabled: bool) {
        unsafe { hb_jit_set_trace(self.jit, i32::from(enabled)) };
    }

    /// Últimas `max_n` PCs de bloco registrados pelo trace (mais antigo
    /// primeiro). Vazio se o trace nunca foi ligado.
    pub fn last_trace_pcs(&self, max_n: usize) -> Vec<u64> {
        let mut out = vec![0u64; max_n];
        let n = unsafe { hb_jit_trace_copy(self.jit, out.as_mut_ptr(), max_n) };
        out.truncate(n);
        out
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
            .field("page_table_entries", &self.page_table.len())
            .finish_non_exhaustive()
    }
}

/// Escreve na page table (leitura depois escrita) as entradas das páginas
/// atuais de `memory`: entrada `i` = ponteiro host da página `i << 12`, ou 0
/// (fallback p/ callbacks). Páginas sem permissão de leitura/escrita ficam
/// nulas na tabela respectiva. Registra os índices tocados em `touched`.
fn populate_page_table(memory: &GuestMemory, page_table: &mut [usize], touched: &mut Vec<usize>) {
    for (addr, ptr, prot) in memory.iter_pages() {
        if addr >= (1u64 << PAGE_TABLE_BITS) {
            continue;
        }
        let index = (addr >> 12) as usize;
        if index >= PAGE_TABLE_ENTRIES {
            continue;
        }
        let host = ptr as usize;
        // Três tabelas: leitura de dados, escrita e execução (fetch de
        // instrução). `MemoryReadCode` da bridge consulta a tabela de
        // execução, então página mapeada sem X (NX) ou PROT_NONE devolve
        // nullopt → NoExecuteFault → SIGSEGV (si_code ACCERR).
        if prot.read {
            page_table[index] = host;
        }
        // Página COW compartilhada (fork) fica sem entrada de escrita: o
        // store do JIT cai no callback e vira MemoryAbort; o kernel resolve
        // a cópia e repete a instrução.
        if prot.write && !memory.is_cow_shared(addr) {
            page_table[PAGE_TABLE_ENTRIES + index] = host;
        }
        if prot.exec {
            page_table[PAGE_TABLE_ENTRIES * 2 + index] = host;
        }
        touched.push(index);
    }
}

/// Limpa só as entradas tocadas anteriormente e repopula a page table a partir
/// do mapa atual do `GuestMemory` (O(páginas mapeadas), sem zerar a tabela
/// inteira de 64 MiB).
fn refresh_page_table(memory: &GuestMemory, page_table: &mut [usize], touched: &mut Vec<usize>) {
    for &index in touched.iter() {
        page_table[index] = 0;
        page_table[PAGE_TABLE_ENTRIES + index] = 0;
        page_table[PAGE_TABLE_ENTRIES * 2 + index] = 0;
    }
    touched.clear();
    populate_page_table(memory, page_table, touched);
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
        let memory_id = memory as *const GuestMemory as usize;
        if memory_id != self.memory_id {
            // Outro espaço de endereços (processo forkado/exec'd): nenhuma
            // tradução em cache é válida para esta memória.
            unsafe { hb_jit_clear_cache(self.jit) };
            memory.clear_dirty();
            refresh_page_table(memory, &mut self.page_table, &mut self.mapped_pages);
            self.generation = memory.generation();
            self.memory_id = memory_id;
        } else {
            // Mesma memória: invalida só os blocos nas páginas alteradas
            // (mapeadas/desmapeadas/reprotegidas/escritas se executáveis) e
            // reconstrói a page table se o mapa ou as permissões mudaram.
            let generation = memory.generation();
            if generation != self.generation {
                refresh_page_table(memory, &mut self.page_table, &mut self.mapped_pages);
                self.generation = generation;
            }
            for (start, end) in memory.take_dirty_ranges() {
                unsafe { hb_jit_invalidate_range(self.jit, start, (end - start) as usize) };
            }
        }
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

        let reason = if halt & HALT_MEMORY_ABORT != 0 {
            // Callback de dados abortou a instrução (MemoryAbort): o PC salvo
            // aponta para a instrução que faltou.
            let addr = unsafe { hb_jit_memory_fault_addr(self.jit) };
            let write = unsafe { hb_jit_memory_fault_write(self.jit) } != 0;
            ExitReason::GuestException(GuestException::MemoryFault {
                addr,
                access: if write {
                    AccessType::Write
                } else {
                    AccessType::Read
                },
            })
        } else if halt & HALT_USER1 != 0 {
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
            let pc = unsafe { hb_jit_fallback_pc(self.jit) };
            ExitReason::GuestException(GuestException::Unhandled {
                pc,
                message: format!("dynarmic InterpreterFallback (opcode não traduzido) em {pc:#x}"),
            })
        } else if halt & HALT_USER3 != 0 {
            let pc = unsafe { hb_jit_exception_pc(self.jit) };
            let fetch_fault = unsafe { hb_jit_fetch_fault(self.jit) } != 0;
            ExitReason::GuestException(if fetch_fault {
                GuestException::MemoryFault {
                    addr: pc,
                    access: AccessType::Execute,
                }
            } else {
                GuestException::Unhandled {
                    pc,
                    message: "dynarmic ExceptionRaised".to_string(),
                }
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
    fn page_table_is_rebuilt_when_memory_mapping_changes() {
        // ldr x4,[x5] ; svc #0 — x5=0x3000 só é mapeado DEPOIS de criar o executor.
        let mut mem = setup_memory(&[(0x1000, 0xF940_00A4), (0x1004, 0xD400_0001)]);
        let mut ctx = GuestCpuContext::with_pc(0x1000);
        ctx.set_x(4, 0);
        ctx.set_x(5, 0x3000);
        ctx.set_x(8, 1);
        let mut exec = DynarmicExecutor::new(&mem, None).unwrap();
        let mut execution = GuestExecution::new(GuestThreadId::from_raw(1), ctx);

        mem.map_zeroed(0x3000, 4096, PageProtection::READ_WRITE)
            .unwrap();
        mem.write_u64(0x3000, 1234).unwrap();
        let reason = exec
            .run_slice(&mut execution, &mut mem, TimeSlice::new(1000))
            .unwrap();
        assert!(matches!(reason, ExitReason::Syscall(_)));
        assert_eq!(execution.context.x(4), 1234);
        assert_eq!(execution.context.pc, 0x1008);
    }

    #[test]
    fn dynarmic_executes_add_and_svc_then_migrates_to_second_instance() {
        // add x0,x0,x1 ; add x0,x0,x2 ; svc #0 ; ldr x4,[x5] ; add x4,x4,#1 ;
        // str x4,[x5] ; svc #0  (x5 = 0x2000, página RW -> exercita a page table)
        let mut mem = setup_memory(&[
            (0x1000, 0x8B01_0000),
            (0x1004, 0x8B02_0000),
            (0x1008, 0xD400_0001),
            (0x100C, 0xF940_00A4),
            (0x1010, 0x9100_0484),
            (0x1014, 0xF900_00A4),
            (0x1018, 0xD400_0001),
        ]);
        mem.map_zeroed(0x2000, 4096, PageProtection::READ_WRITE)
            .unwrap();
        mem.write_u64(0x2000, 41).unwrap();
        let monitor = DynarmicMonitor::new(2).unwrap();
        let mut ctx = GuestCpuContext::with_pc(0x1000);
        ctx.set_x0(10);
        ctx.set_x(1, 1);
        ctx.set_x(2, 2);
        ctx.set_x(3, 4);
        ctx.set_x(5, 0x2000);
        ctx.set_x(8, 64); // __NR_write (simulado pelo chamador)
        ctx.tpidr_el0 = 0xDEAD;

        let mut exec_a = DynarmicExecutor::new(&mem, Some(&monitor)).unwrap();
        let mut execution_a = GuestExecution::new(GuestThreadId::from_raw(1), ctx.clone());
        let reason_a = exec_a
            .run_slice(&mut execution_a, &mut mem, TimeSlice::new(100_000))
            .unwrap();
        assert_eq!(
            reason_a,
            ExitReason::Syscall(SyscallRequest::new(64, [13, 1, 2, 4, 0, 0x2000]))
        );

        let mut exec_b = DynarmicExecutor::new(&mem, Some(&monitor)).unwrap();
        let mut execution_b =
            GuestExecution::new(GuestThreadId::from_raw(1), execution_a.context.clone());
        let _ = exec_b
            .run_slice(&mut execution_b, &mut mem, TimeSlice::new(100_000))
            .unwrap();
        assert_eq!(execution_b.context.x0(), 13);
        assert_eq!(execution_b.context.x(4), 42);
        assert_eq!(execution_b.context.tpidr_el0, 0xDEAD);
        assert_eq!(execution_b.context.pc, 0x101C);
        // Escrita do JIT na página RW chegou de volta à GuestMemory.
        assert_eq!(mem.read_u64(0x2000).unwrap(), 42);
    }
}
