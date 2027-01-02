//! Dispatcher: interpreta `ExitReason` e coordena transições de estado.
//!
//! O dispatcher **nunca bloqueia**: syscalls não bloqueantes resolvem inline;
//! syscalls bloqueantes retornam um `PendingOpId` e a thread vai para
//! `BLOCKED`/`WAITING` (o trabalho fica com I/O workers). Ver Seção 3.14.

#![forbid(unsafe_code)]

use std::fmt;

use hyperbridge_core::{
    AccessType, CodeRange, ExitReason, GuestCpuContext, GuestException, GuestExecution,
    GuestThreadId, HostCallRequest, HostError, PendingOpId, SyscallRequest,
};
use hyperbridge_diagnostics::Diagnostics;
use hyperbridge_memory::GuestMemory;
use hyperbridge_scheduler::{RunLease, Scheduler, SchedulerError, Transition, WaitReason};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyscallDisposition {
    Complete { return_value: u64 },
    Block { token: PendingOpId },
    Wait { token: PendingOpId },
    Exit { code: i32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostCallDisposition {
    Complete { return_value: u64 },
    Wait { token: PendingOpId },
}

/// Resultado do tratamento de uma falta de memória síncrona (ex.: SIGSEGV).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryFaultAction {
    /// Handler de sinal rodou; o contexto já aponta para ele: thread READY.
    Handled,
    /// Falta de escrita em página COW compartilhada foi resolvida (cópia
    /// privada feita); a instrução que faltou deve ser repetida.
    Resolved,
    /// Sem handler (SIG_DFL/SIG_IGN): thread/processo terminou pelo sinal.
    Terminated,
    /// Serviço não trata (mantém a exceção do convidado como terminal).
    Unhandled,
}

/// Serviços externos chamados pelo dispatcher (kernel simulado no G1,
/// `hb-kernel` real no G2+). Implementações não devem bloquear: operações
/// bloqueantes retornam `Block`/`Wait` com um token.
pub trait ExitServices {
    fn syscall(
        &mut self,
        thread_id: GuestThreadId,
        request: SyscallRequest,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> Result<SyscallDisposition, HostError>;

    fn host_call(
        &mut self,
        thread_id: GuestThreadId,
        request: HostCallRequest,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> Result<HostCallDisposition, HostError>;

    /// Chave do espaço de endereços da thread (0 = memória principal do
    /// runtime). Processos forkados usam o pid como chave.
    fn guest_memory_key(&self, _thread_id: GuestThreadId) -> u64 {
        0
    }

    /// Snapshot de memória de um filho forkado, se o serviço o capturou no
    /// `clone` fork-like (o runtime adota o snapshot na primeira fatia).
    fn take_fork_memory(&mut self, _pid: u64) -> Option<GuestMemory> {
        None
    }

    /// Escritas adiadas para a thread (destino em outro processo), aplicadas
    /// pelo runtime no início da próxima fatia dela.
    fn take_pending_writes(&mut self, _thread_id: GuestThreadId) -> Vec<(u64, Vec<u8>)> {
        Vec::new()
    }

    /// Escritas adiadas que ignoram a proteção de escrita do guest (ex.:
    /// atualização ao vivo de `/dev/__properties__` mapeado só-leitura).
    fn take_forced_writes(&mut self, _thread_id: GuestThreadId) -> Vec<(u64, Vec<u8>)> {
        Vec::new()
    }

    /// Falta de memória síncrona (SIGSEGV): o serviço pode entregar o sinal
    /// no `context` (handler) ou terminar a thread no default.
    fn memory_fault(
        &mut self,
        _thread_id: GuestThreadId,
        _addr: u64,
        _write: bool,
        _context: &mut GuestCpuContext,
        _memory: &mut GuestMemory,
    ) -> MemoryFaultAction {
        MemoryFaultAction::Unhandled
    }
}

/// Serviços que explicitamente não implementam nada (usado para erros/andaime).
#[derive(Debug, Default)]
pub struct UnsupportedServices;

impl ExitServices for UnsupportedServices {
    fn syscall(
        &mut self,
        _thread_id: GuestThreadId,
        request: SyscallRequest,
        _context: &mut GuestCpuContext,
        _memory: &mut GuestMemory,
    ) -> Result<SyscallDisposition, HostError> {
        Err(HostError::new(
            "dispatcher",
            "unsupported_syscall",
            format!("syscall {} has no service configured", request.number),
        ))
    }

    fn host_call(
        &mut self,
        _thread_id: GuestThreadId,
        request: HostCallRequest,
        _context: &mut GuestCpuContext,
        _memory: &mut GuestMemory,
    ) -> Result<HostCallDisposition, HostError> {
        Err(HostError::new(
            "dispatcher",
            "unsupported_host_call",
            format!("host call {} has no service configured", request.id),
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchOutcome {
    Ready {
        thread_id: GuestThreadId,
    },
    Blocked {
        thread_id: GuestThreadId,
        reason: WaitReason,
    },
    Waiting {
        thread_id: GuestThreadId,
        reason: WaitReason,
    },
    Stopped {
        thread_id: GuestThreadId,
    },
    Exited {
        thread_id: GuestThreadId,
        code: i32,
    },
    GuestException {
        thread_id: GuestThreadId,
        exception: GuestException,
    },
    CodeInvalidated {
        thread_id: GuestThreadId,
        range: CodeRange,
    },
    HostFault {
        thread_id: GuestThreadId,
        error: HostError,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchError {
    Scheduler(SchedulerError),
    ThreadMismatch {
        lease: GuestThreadId,
        execution: GuestThreadId,
    },
    MissingExitReason {
        thread_id: GuestThreadId,
    },
}

impl fmt::Display for DispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DispatchError::Scheduler(err) => write!(f, "scheduler error: {err}"),
            DispatchError::ThreadMismatch { lease, execution } => write!(
                f,
                "lease thread {lease} differs from execution thread {execution}"
            ),
            DispatchError::MissingExitReason { thread_id } => {
                write!(f, "execution for thread {thread_id} has no exit reason")
            }
        }
    }
}

impl std::error::Error for DispatchError {}

impl From<SchedulerError> for DispatchError {
    fn from(value: SchedulerError) -> Self {
        DispatchError::Scheduler(value)
    }
}

#[derive(Debug, Default)]
pub struct Dispatcher {
    diagnostics: Diagnostics,
}

impl Dispatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_diagnostics(diagnostics: Diagnostics) -> Self {
        Self { diagnostics }
    }

    pub fn diagnostics(&self) -> &Diagnostics {
        &self.diagnostics
    }

    pub fn diagnostics_mut(&mut self) -> &mut Diagnostics {
        &mut self.diagnostics
    }

    /// Processa o resultado de uma fatia de CPU.
    ///
    /// `lease` identifica a thread e a instância JIT que a executou; `execution`
    /// traz o contexto salvo e o `ExitReason`. O dispatcher aplica o resultado
    /// ao contexto salvo e chama `Scheduler::finish_slice` com a transição.
    pub fn dispatch(
        &mut self,
        scheduler: &mut Scheduler,
        lease: RunLease,
        execution: GuestExecution,
        memory: &mut GuestMemory,
        services: &mut dyn ExitServices,
    ) -> Result<DispatchOutcome, DispatchError> {
        if lease.thread_id != execution.thread_id {
            return Err(DispatchError::ThreadMismatch {
                lease: lease.thread_id,
                execution: execution.thread_id,
            });
        }
        let thread_id = lease.thread_id;
        let reason = execution
            .exit_reason
            .ok_or(DispatchError::MissingExitReason { thread_id })?;
        let mut context = execution.context;

        let (transition, outcome) = match reason {
            ExitReason::Syscall(request) => {
                match services.syscall(thread_id, request, &mut context, memory) {
                    Ok(SyscallDisposition::Complete { return_value }) => {
                        context.set_x0(return_value);
                        (Transition::Ready, DispatchOutcome::Ready { thread_id })
                    }
                    Ok(SyscallDisposition::Block { token }) => {
                        let reason = WaitReason::Io(token);
                        (
                            Transition::Blocked(reason.clone()),
                            DispatchOutcome::Blocked { thread_id, reason },
                        )
                    }
                    Ok(SyscallDisposition::Wait { token }) => {
                        let reason = WaitReason::HostCall(token);
                        (
                            Transition::Waiting(reason.clone()),
                            DispatchOutcome::Waiting { thread_id, reason },
                        )
                    }
                    Ok(SyscallDisposition::Exit { code }) => (
                        Transition::Exited(code),
                        DispatchOutcome::Exited { thread_id, code },
                    ),
                    Err(error) => {
                        self.record_fault(thread_id, &error);
                        (
                            Transition::Stopped,
                            DispatchOutcome::HostFault { thread_id, error },
                        )
                    }
                }
            }
            ExitReason::HostCall(request) => {
                match services.host_call(thread_id, request, &mut context, memory) {
                    Ok(HostCallDisposition::Complete { return_value }) => {
                        context.set_x0(return_value);
                        (Transition::Ready, DispatchOutcome::Ready { thread_id })
                    }
                    Ok(HostCallDisposition::Wait { token }) => {
                        let reason = WaitReason::HostCall(token);
                        (
                            Transition::Waiting(reason.clone()),
                            DispatchOutcome::Waiting { thread_id, reason },
                        )
                    }
                    Err(error) => {
                        self.record_fault(thread_id, &error);
                        (
                            Transition::Stopped,
                            DispatchOutcome::HostFault { thread_id, error },
                        )
                    }
                }
            }
            ExitReason::TimesliceExpired => {
                (Transition::Ready, DispatchOutcome::Ready { thread_id })
            }
            ExitReason::SignalPending(signal) => {
                self.diagnostics.record(
                    "signal",
                    format!("thread {thread_id} pending signal {signal:?}"),
                );
                let reason = WaitReason::Signal;
                (
                    Transition::Waiting(reason.clone()),
                    DispatchOutcome::Waiting { thread_id, reason },
                )
            }
            ExitReason::CodeInvalidated(range) => (
                Transition::Ready,
                DispatchOutcome::CodeInvalidated { thread_id, range },
            ),
            ExitReason::GuestException(exception) => {
                let handled = if let GuestException::MemoryFault { addr, access } = &exception {
                    let write = *access == AccessType::Write;
                    match services.memory_fault(thread_id, *addr, write, &mut context, memory) {
                        MemoryFaultAction::Handled => {
                            self.diagnostics.record(
                                "signal",
                                format!("thread {thread_id} SIGSEGV at {addr:#x} handled"),
                            );
                            Some((Transition::Ready, DispatchOutcome::Ready { thread_id }))
                        }
                        MemoryFaultAction::Resolved => {
                            self.diagnostics.record(
                                "cow",
                                format!("thread {thread_id} COW write resolved at {addr:#x}"),
                            );
                            Some((Transition::Ready, DispatchOutcome::Ready { thread_id }))
                        }
                        MemoryFaultAction::Terminated => {
                            let code = 128 + 11;
                            Some((
                                Transition::Exited(code),
                                DispatchOutcome::Exited { thread_id, code },
                            ))
                        }
                        MemoryFaultAction::Unhandled => None,
                    }
                } else {
                    None
                };
                if let Some(result) = handled {
                    result
                } else {
                    self.diagnostics.record(
                        "fault",
                        format!("thread {thread_id} guest exception: {exception:?}"),
                    );
                    (
                        Transition::Stopped,
                        DispatchOutcome::GuestException {
                            thread_id,
                            exception,
                        },
                    )
                }
            }
            ExitReason::GuestExited(code) => (
                Transition::Exited(code),
                DispatchOutcome::Exited { thread_id, code },
            ),
        };

        let finish_lease = RunLease {
            thread_id: lease.thread_id,
            instance: lease.instance,
            context,
        };
        scheduler.finish_slice(finish_lease, transition)?;
        self.diagnostics.record("dispatch", format!("{outcome:?}"));
        Ok(outcome)
    }

    fn record_fault(&mut self, thread_id: GuestThreadId, error: &HostError) {
        self.diagnostics
            .record("hostfault", format!("thread {thread_id}: {error}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyperbridge_core::{ExitReason, GuestCpuContext, JitInstanceId, PendingOpId};
    use hyperbridge_scheduler::{Scheduler, ThreadState};

    const SIM_ADD: u64 = 2;
    const SIM_BLOCK: u64 = 3;
    const SIM_WAIT: u64 = 4;
    const SIM_EXIT: u64 = 5;

    #[derive(Default)]
    struct SimServices {
        next_token: u64,
    }

    impl SimServices {
        fn token(&mut self) -> PendingOpId {
            self.next_token += 1;
            PendingOpId::from_raw(self.next_token)
        }
    }

    impl ExitServices for SimServices {
        fn syscall(
            &mut self,
            _thread_id: GuestThreadId,
            request: SyscallRequest,
            _context: &mut GuestCpuContext,
            _memory: &mut GuestMemory,
        ) -> Result<SyscallDisposition, HostError> {
            match request.number {
                SIM_ADD => Ok(SyscallDisposition::Complete {
                    return_value: request.args[0].wrapping_add(request.args[1]),
                }),
                SIM_BLOCK => Ok(SyscallDisposition::Block {
                    token: self.token(),
                }),
                SIM_WAIT => Ok(SyscallDisposition::Wait {
                    token: self.token(),
                }),
                SIM_EXIT => Ok(SyscallDisposition::Exit {
                    code: request.args[0] as i32,
                }),
                other => Err(HostError::new(
                    "test",
                    "unsupported",
                    format!("syscall {other}"),
                )),
            }
        }

        fn host_call(
            &mut self,
            _thread_id: GuestThreadId,
            request: HostCallRequest,
            _context: &mut GuestCpuContext,
            _memory: &mut GuestMemory,
        ) -> Result<HostCallDisposition, HostError> {
            match request.id {
                1 => Ok(HostCallDisposition::Complete {
                    return_value: request.args[0] * 2,
                }),
                2 => Ok(HostCallDisposition::Wait {
                    token: self.token(),
                }),
                other => Err(HostError::new(
                    "test",
                    "unsupported_hostcall",
                    format!("host call {other}"),
                )),
            }
        }
    }

    fn inst(raw: u32) -> JitInstanceId {
        JitInstanceId::from_raw(raw)
    }

    fn setup() -> (Scheduler, RunLease, GuestThreadId) {
        let mut sched = Scheduler::new();
        let id = sched.spawn(GuestCpuContext::with_pc(0x1000));
        let lease = sched.start_next(inst(1)).unwrap().unwrap();
        (sched, lease, id)
    }

    fn execution_for(lease: &RunLease, reason: ExitReason) -> GuestExecution {
        GuestExecution::new(lease.thread_id, lease.context.clone()).with_exit_reason(reason)
    }

    #[test]
    fn complete_syscall_sets_x0_and_returns_thread_ready() {
        let (mut sched, lease, id) = setup();
        let mut disp = Dispatcher::new();
        let mut mem = GuestMemory::new();
        let mut services = SimServices::default();
        let req = SyscallRequest::new(SIM_ADD, [20, 22, 0, 0, 0, 0]);
        let execution = execution_for(&lease, ExitReason::Syscall(req));
        let outcome = disp
            .dispatch(&mut sched, lease, execution, &mut mem, &mut services)
            .unwrap();
        assert_eq!(outcome, DispatchOutcome::Ready { thread_id: id });
        assert_eq!(sched.state(id).unwrap(), ThreadState::Ready);
        assert_eq!(sched.context(id).unwrap().x0(), 42);

        let lease2 = sched.start_next(inst(1)).unwrap().unwrap();
        assert_eq!(lease2.context.x0(), 42);
    }

    #[test]
    fn blocking_syscall_releases_instance_until_wakeup() {
        let (mut sched, lease, id) = setup();
        let mut disp = Dispatcher::new();
        let mut mem = GuestMemory::new();
        let mut services = SimServices::default();
        let req = SyscallRequest::new(SIM_BLOCK, [0; 6]);
        let execution = execution_for(&lease, ExitReason::Syscall(req));
        let outcome = disp
            .dispatch(&mut sched, lease, execution, &mut mem, &mut services)
            .unwrap();
        assert_eq!(
            outcome,
            DispatchOutcome::Blocked {
                thread_id: id,
                reason: WaitReason::Io(PendingOpId::from_raw(1))
            }
        );
        assert_eq!(sched.state(id).unwrap(), ThreadState::Blocked);
        // Instance was released; no ready thread and no InstanceBusy error.
        assert_eq!(sched.start_next(inst(1)).unwrap(), None);
        assert!(sched.wake(id).unwrap());
        let lease2 = sched.start_next(inst(1)).unwrap().unwrap();
        assert_eq!(lease2.thread_id, id);
    }

    #[test]
    fn waiting_syscall_and_host_call_use_distinct_reasons() {
        let (mut sched, lease, id) = setup();
        let mut disp = Dispatcher::new();
        let mut mem = GuestMemory::new();
        let mut services = SimServices::default();
        let req = SyscallRequest::new(SIM_WAIT, [0; 6]);
        let execution = execution_for(&lease, ExitReason::Syscall(req));
        let outcome = disp
            .dispatch(&mut sched, lease, execution, &mut mem, &mut services)
            .unwrap();
        assert_eq!(
            outcome,
            DispatchOutcome::Waiting {
                thread_id: id,
                reason: WaitReason::HostCall(PendingOpId::from_raw(1))
            }
        );
        assert_eq!(sched.state(id).unwrap(), ThreadState::Waiting);
    }

    #[test]
    fn host_call_complete_and_wait() {
        let (mut sched, lease, id) = setup();
        let mut disp = Dispatcher::new();
        let mut mem = GuestMemory::new();
        let mut services = SimServices::default();
        let req = HostCallRequest::new(1, [21, 0, 0, 0, 0, 0]);
        let execution = execution_for(&lease, ExitReason::HostCall(req));
        let outcome = disp
            .dispatch(&mut sched, lease, execution, &mut mem, &mut services)
            .unwrap();
        assert_eq!(outcome, DispatchOutcome::Ready { thread_id: id });
        assert_eq!(sched.context(id).unwrap().x0(), 42);

        let lease = sched.start_next(inst(1)).unwrap().unwrap();
        let req = HostCallRequest::new(2, [0; 6]);
        let execution = execution_for(&lease, ExitReason::HostCall(req));
        let outcome = disp
            .dispatch(&mut sched, lease, execution, &mut mem, &mut services)
            .unwrap();
        assert!(matches!(outcome, DispatchOutcome::Waiting { .. }));
    }

    #[test]
    fn timeslice_code_invalidation_and_exit() {
        let (mut sched, lease, id) = setup();
        let mut disp = Dispatcher::new();
        let mut mem = GuestMemory::new();
        let mut services = SimServices::default();
        let execution = execution_for(&lease, ExitReason::TimesliceExpired);
        let outcome = disp
            .dispatch(&mut sched, lease, execution, &mut mem, &mut services)
            .unwrap();
        assert_eq!(outcome, DispatchOutcome::Ready { thread_id: id });

        let lease = sched.start_next(inst(1)).unwrap().unwrap();
        let range = CodeRange::new(0x2000, 64);
        let execution = execution_for(&lease, ExitReason::CodeInvalidated(range));
        let outcome = disp
            .dispatch(&mut sched, lease, execution, &mut mem, &mut services)
            .unwrap();
        assert_eq!(
            outcome,
            DispatchOutcome::CodeInvalidated {
                thread_id: id,
                range
            }
        );

        let lease = sched.start_next(inst(1)).unwrap().unwrap();
        let req = SyscallRequest::new(SIM_EXIT, [9, 0, 0, 0, 0, 0]);
        let execution = execution_for(&lease, ExitReason::Syscall(req));
        let outcome = disp
            .dispatch(&mut sched, lease, execution, &mut mem, &mut services)
            .unwrap();
        assert_eq!(
            outcome,
            DispatchOutcome::Exited {
                thread_id: id,
                code: 9
            }
        );
        assert_eq!(sched.state(id).unwrap(), ThreadState::Exited);
        assert_eq!(sched.reap(id).unwrap(), 9);
    }

    #[test]
    fn unsupported_services_stop_thread_and_record_fault() {
        let (mut sched, lease, id) = setup();
        let mut disp = Dispatcher::new();
        let mut mem = GuestMemory::new();
        let mut services = UnsupportedServices;
        let req = SyscallRequest::new(999, [0; 6]);
        let execution = execution_for(&lease, ExitReason::Syscall(req));
        let outcome = disp
            .dispatch(&mut sched, lease, execution, &mut mem, &mut services)
            .unwrap();
        assert!(matches!(outcome, DispatchOutcome::HostFault { .. }));
        assert_eq!(sched.state(id).unwrap(), ThreadState::Stopped);
        assert!(disp
            .diagnostics()
            .events()
            .iter()
            .any(|event| event.kind == "hostfault"));
    }

    #[test]
    fn guest_exception_stops_thread_with_diagnostic() {
        let (mut sched, lease, id) = setup();
        let mut disp = Dispatcher::new();
        let mut mem = GuestMemory::new();
        let mut services = SimServices::default();
        let ex = GuestException::Breakpoint { pc: 0x1000 };
        let execution = execution_for(&lease, ExitReason::GuestException(ex.clone()));
        let outcome = disp
            .dispatch(&mut sched, lease, execution, &mut mem, &mut services)
            .unwrap();
        assert_eq!(
            outcome,
            DispatchOutcome::GuestException {
                thread_id: id,
                exception: ex
            }
        );
        assert_eq!(sched.state(id).unwrap(), ThreadState::Stopped);
    }

    #[test]
    fn thread_mismatch_and_missing_reason_are_errors() {
        let (mut sched, lease, _id) = setup();
        let mut disp = Dispatcher::new();
        let mut mem = GuestMemory::new();
        let mut services = SimServices::default();
        let other = GuestThreadId::from_raw(999);
        let exec = GuestExecution::new(other, lease.context.clone())
            .with_exit_reason(ExitReason::TimesliceExpired);
        assert_eq!(
            disp.dispatch(&mut sched, lease.clone(), exec, &mut mem, &mut services),
            Err(DispatchError::ThreadMismatch {
                lease: lease.thread_id,
                execution: other
            })
        );
        // Scheduler lease is still valid because dispatch failed before finish.
        assert_eq!(sched.state(lease.thread_id).unwrap(), ThreadState::Running);
        let exec = GuestExecution::new(lease.thread_id, lease.context.clone());
        assert_eq!(
            disp.dispatch(&mut sched, lease.clone(), exec, &mut mem, &mut services),
            Err(DispatchError::MissingExitReason {
                thread_id: lease.thread_id
            })
        );
        // Now finish properly so scheduler isn't left with a running thread.
        let exec = execution_for(&lease, ExitReason::TimesliceExpired);
        assert_eq!(
            disp.dispatch(&mut sched, lease, exec, &mut mem, &mut services),
            Ok(DispatchOutcome::Ready {
                thread_id: GuestThreadId::from_raw(1)
            })
        );
    }
}
