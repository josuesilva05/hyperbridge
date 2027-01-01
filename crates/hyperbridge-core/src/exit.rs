use crate::context::GuestCpuContext;
use crate::ids::GuestThreadId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyscallRequest {
    pub number: u64,
    pub args: [u64; 6],
}

impl SyscallRequest {
    pub const fn new(number: u64, args: [u64; 6]) -> Self {
        Self { number, args }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostCallRequest {
    pub id: u32,
    pub args: [u64; 6],
}

impl HostCallRequest {
    pub const fn new(id: u32, args: [u64; 6]) -> Self {
        Self { id, args }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalInfo {
    pub signo: i32,
    pub code: i32,
    pub sender_pid: i32,
    pub fault_addr: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeRange {
    pub start: u64,
    pub len: u64,
}

impl CodeRange {
    pub const fn new(start: u64, len: u64) -> Self {
        Self { start, len }
    }

    pub fn end_exclusive(&self) -> Option<u64> {
        self.start.checked_add(self.len)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessType {
    Read,
    Write,
    Execute,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestException {
    IllegalInstruction { pc: u64, opcode: u32 },
    MemoryFault { addr: u64, access: AccessType },
    AlignmentFault { addr: u64, align: u64 },
    Breakpoint { pc: u64 },
    SupervisorCall { pc: u64, imm: u16 },
    Unhandled { pc: u64, message: String },
}

/// Motivo pelo qual a execução de uma fatia saiu do backend de CPU.
///
/// O `hb-cpu` apenas produz este evento e o `GuestCpuContext` salvo; ele não
/// chama `hb-kernel` nem JNI diretamente (Seção 3.13.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitReason {
    Syscall(SyscallRequest),
    HostCall(HostCallRequest),
    TimesliceExpired,
    SignalPending(SignalInfo),
    CodeInvalidated(CodeRange),
    GuestException(GuestException),
    GuestExited(i32),
}

/// Resultado de uma fatia de execução: thread + contexto + motivo de saída.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestExecution {
    pub thread_id: GuestThreadId,
    pub context: GuestCpuContext,
    pub exit_reason: Option<ExitReason>,
}

impl GuestExecution {
    pub fn new(thread_id: GuestThreadId, context: GuestCpuContext) -> Self {
        Self {
            thread_id,
            context,
            exit_reason: None,
        }
    }

    pub fn with_exit_reason(mut self, reason: ExitReason) -> Self {
        self.exit_reason = Some(reason);
        self
    }

    pub fn take_exit_reason(&mut self) -> Option<ExitReason> {
        self.exit_reason.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_range_end_checks_overflow() {
        assert_eq!(CodeRange::new(0x1000, 0x20).end_exclusive(), Some(0x1020));
        assert_eq!(CodeRange::new(u64::MAX, 1).end_exclusive(), None);
    }

    #[test]
    fn guest_execution_roundtrips_exit_reason() {
        let tid = GuestThreadId::from_raw(1);
        let mut exec = GuestExecution::new(tid, GuestCpuContext::with_pc(0x1000)).with_exit_reason(
            ExitReason::Syscall(SyscallRequest::new(64, [1, 2, 3, 0, 0, 0])),
        );
        assert!(matches!(exec.exit_reason, Some(ExitReason::Syscall(_))));
        assert!(matches!(
            exec.take_exit_reason(),
            Some(ExitReason::Syscall(_))
        ));
        assert_eq!(exec.exit_reason, None);
    }
}
