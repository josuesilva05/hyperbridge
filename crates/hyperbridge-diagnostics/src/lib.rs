//! Diagnóstico mínimo do G0/G1: event log em anel e crash dump legível.
//!
//! Tracing/profiler/replay completos entram conforme a Seção 3.17.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fmt::Write as _;

use hyperbridge_core::{GuestExecution, GuestThreadId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagEvent {
    pub seq: u64,
    pub kind: &'static str,
    pub message: String,
}

#[derive(Debug)]
pub struct Diagnostics {
    capacity: usize,
    events: VecDeque<DiagEvent>,
    next_seq: u64,
    dropped: u64,
}

impl Default for Diagnostics {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl Diagnostics {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            events: VecDeque::with_capacity(capacity.max(1)),
            next_seq: 0,
            dropped: 0,
        }
    }

    /// Registra um evento; quando o anel está cheio, o mais antigo é descartado.
    pub fn record(&mut self, kind: &'static str, message: impl Into<String>) {
        if self.events.len() == self.capacity {
            self.events.pop_front();
            self.dropped += 1;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.events.push_back(DiagEvent {
            seq,
            kind,
            message: message.into(),
        });
    }

    pub fn events(&self) -> &VecDeque<DiagEvent> {
        &self.events
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn clear(&mut self) {
        self.events.clear();
    }
}

/// Gera um dump textual com thread, PCT/SP, registradores gerais e motivo.
pub fn format_crash_dump(execution: &GuestExecution) -> String {
    let mut out = String::new();
    let ctx = &execution.context;
    let _ = writeln!(out, "=== HyperBridge guest crash dump ===");
    let _ = writeln!(out, "thread: {}", execution.thread_id);
    let _ = writeln!(out, "pc: {:#018x}  sp: {:#018x}", ctx.pc, ctx.sp);
    let _ = writeln!(
        out,
        "nzcv: {:#010x}  fpcr: {:#010x}  fpsr: {:#010x}  tpidr_el0: {:#018x}",
        ctx.nzcv, ctx.fpcr, ctx.fpsr, ctx.tpidr_el0
    );
    let _ = writeln!(out, "exit_reason: {:?}", execution.exit_reason);
    out.push_str("registers:\n");
    for (index, value) in ctx.x.iter().enumerate() {
        let _ = write!(out, "  x{index:02} = {value:#018x}");
        if index % 3 == 2 {
            out.push('\n');
        }
    }
    if !ctx.x.len().is_multiple_of(3) {
        out.push('\n');
    }
    let _ = writeln!(out, "vectors (low 64 bits):");
    for (index, value) in ctx.v.iter().enumerate() {
        let _ = write!(out, "  v{index:02} = {:#018x}", *value as u64);
        if index % 4 == 3 {
            out.push('\n');
        }
    }
    out
}

/// Atalho para registrar a criação de uma thread no diagnóstico.
pub fn thread_created(diag: &mut Diagnostics, id: GuestThreadId, pc: u64) {
    diag.record("thread", format!("created thread {id} at pc={pc:#x}"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyperbridge_core::GuestCpuContext;

    #[test]
    fn ring_buffer_drops_oldest_and_counts() {
        let mut diag = Diagnostics::new(2);
        diag.record("sched", "one");
        diag.record("sched", "two");
        diag.record("sched", "three");
        assert_eq!(diag.len(), 2);
        assert_eq!(diag.dropped(), 1);
        let messages: Vec<&str> = diag.events().iter().map(|e| e.message.as_str()).collect();
        assert_eq!(messages, vec!["two", "three"]);
        assert_eq!(diag.events().front().unwrap().seq, 1);
    }

    #[test]
    fn crash_dump_contains_key_state() {
        let tid = GuestThreadId::from_raw(9);
        let mut ctx = GuestCpuContext::with_pc(0x4000);
        ctx.sp = 0x8000;
        ctx.set_x0(0xDEAD_BEEF);
        ctx.set_x(30, 0x1234);
        let exec = GuestExecution::new(tid, ctx);
        let dump = format_crash_dump(&exec);
        assert!(dump.contains("thread: 9"));
        assert!(dump.contains("pc: 0x0000000000004000"));
        assert!(dump.contains("sp: 0x0000000000008000"));
        assert!(dump.contains("x00 = 0x00000000deadbeef"));
        assert!(dump.contains("x30 = 0x0000000000001234"));
    }
}
