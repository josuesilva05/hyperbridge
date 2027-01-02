//! Scheduler de threads guest.
//!
//! Decide qual thread `READY` executa em qual instância JIT e aplica
//! transições de estado validadas. Não executa syscalls, não bloqueia e não
//! conhece Dynarmic (apenas o contexto puro). Ver Seção 3.14.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::fmt;

use hyperbridge_core::{GuestCpuContext, GuestThreadId, JitInstanceId, PendingOpId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadState {
    Ready,
    Running,
    Blocked,
    Waiting,
    Stopped,
    Exited,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitReason {
    Futex { addr: u64 },
    Io(PendingOpId),
    Join(GuestThreadId),
    HostCall(PendingOpId),
    Signal,
    GcSafepoint,
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadInfo {
    pub id: GuestThreadId,
    pub state: ThreadState,
    pub running_on: Option<JitInstanceId>,
    pub wait_reason: Option<WaitReason>,
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunLease {
    pub thread_id: GuestThreadId,
    pub instance: JitInstanceId,
    pub context: GuestCpuContext,
}

/// Transição solicitada pelo dispatcher ao término de uma fatia.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transition {
    Ready,
    Blocked(WaitReason),
    Waiting(WaitReason),
    Stopped,
    Exited(i32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchedulerError {
    UnknownThread(GuestThreadId),
    InstanceBusy(JitInstanceId),
    LeaseMismatch {
        thread: GuestThreadId,
        expected_instance: Option<JitInstanceId>,
        got_instance: JitInstanceId,
    },
    InvalidTransition {
        thread: GuestThreadId,
        state: ThreadState,
        action: &'static str,
    },
    ThreadNotExited(GuestThreadId),
}

impl fmt::Display for SchedulerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SchedulerError::UnknownThread(id) => write!(f, "unknown guest thread {id}"),
            SchedulerError::InstanceBusy(instance) => {
                write!(f, "JIT instance {} already has a running thread", instance)
            }
            SchedulerError::LeaseMismatch {
                thread,
                expected_instance,
                got_instance,
            } => write!(
                f,
                "thread {thread} lease mismatch: expected {expected_instance:?}, got {got_instance}"
            ),
            SchedulerError::InvalidTransition {
                thread,
                state,
                action,
            } => write!(f, "thread {thread} cannot {action} from state {state:?}"),
            SchedulerError::ThreadNotExited(id) => {
                write!(f, "thread {id} has not exited yet")
            }
        }
    }
}

impl std::error::Error for SchedulerError {}

#[derive(Debug)]
struct Thread {
    context: GuestCpuContext,
    state: ThreadState,
    running_on: Option<JitInstanceId>,
    wait_reason: Option<WaitReason>,
    exit_code: Option<i32>,
    /// Espera salva enquanto a thread está parada (job control): `(was_waiting,
    /// reason)`; restaurada por `resume` (sem ela, a thread volta a `READY`).
    stopped_wait: Option<(bool, WaitReason)>,
}

impl Thread {
    fn info(&self, id: GuestThreadId) -> ThreadInfo {
        ThreadInfo {
            id,
            state: self.state,
            running_on: self.running_on,
            wait_reason: self.wait_reason.clone(),
            exit_code: self.exit_code,
        }
    }
}

#[derive(Debug)]
pub struct Scheduler {
    next_id: u64,
    threads: HashMap<GuestThreadId, Thread>,
    ready: VecDeque<GuestThreadId>,
    instances: HashMap<JitInstanceId, GuestThreadId>,
}

impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl Scheduler {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            threads: HashMap::new(),
            ready: VecDeque::new(),
            instances: HashMap::new(),
        }
    }

    pub fn spawn(&mut self, context: GuestCpuContext) -> GuestThreadId {
        let raw = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .expect("guest thread id space exhausted");
        let id = GuestThreadId::from_raw(raw);
        self.threads.insert(
            id,
            Thread {
                context,
                state: ThreadState::Ready,
                running_on: None,
                wait_reason: None,
                exit_code: None,
                stopped_wait: None,
            },
        );
        self.ready.push_back(id);
        id
    }

    pub fn len(&self) -> usize {
        self.threads.len()
    }

    pub fn is_empty(&self) -> bool {
        self.threads.is_empty()
    }

    pub fn ready_len(&self) -> usize {
        self.ready.len()
    }

    pub fn state(&self, id: GuestThreadId) -> Result<ThreadState, SchedulerError> {
        self.threads
            .get(&id)
            .map(|t| t.state)
            .ok_or(SchedulerError::UnknownThread(id))
    }

    pub fn info(&self, id: GuestThreadId) -> Result<ThreadInfo, SchedulerError> {
        self.threads
            .get(&id)
            .map(|t| t.info(id))
            .ok_or(SchedulerError::UnknownThread(id))
    }

    pub fn context(&self, id: GuestThreadId) -> Result<&GuestCpuContext, SchedulerError> {
        self.threads
            .get(&id)
            .map(|t| &t.context)
            .ok_or(SchedulerError::UnknownThread(id))
    }

    pub fn wait_reason(&self, id: GuestThreadId) -> Result<Option<WaitReason>, SchedulerError> {
        self.threads
            .get(&id)
            .map(|t| t.wait_reason.clone())
            .ok_or(SchedulerError::UnknownThread(id))
    }

    /// Retira a próxima thread `READY` para executar na instância informada.
    ///
    /// A instância fica reservada à thread até `finish_slice`; tentar usá-la
    /// para outra thread ao mesmo tempo retorna `InstanceBusy`.
    pub fn start_next(
        &mut self,
        instance: JitInstanceId,
    ) -> Result<Option<RunLease>, SchedulerError> {
        if self.instances.contains_key(&instance) {
            return Err(SchedulerError::InstanceBusy(instance));
        }
        while let Some(thread_id) = self.ready.pop_front() {
            let Some(thread) = self.threads.get_mut(&thread_id) else {
                continue;
            };
            if thread.state != ThreadState::Ready {
                continue;
            }
            thread.state = ThreadState::Running;
            thread.running_on = Some(instance);
            thread.wait_reason = None;
            let context = thread.context.clone();
            self.instances.insert(instance, thread_id);
            return Ok(Some(RunLease {
                thread_id,
                instance,
                context,
            }));
        }
        Ok(None)
    }

    /// Aplica o contexto salvo e a transição de saída da fatia.
    pub fn finish_slice(
        &mut self,
        lease: RunLease,
        transition: Transition,
    ) -> Result<(), SchedulerError> {
        let id = lease.thread_id;
        let (state, running_on) = {
            let thread = self
                .threads
                .get(&id)
                .ok_or(SchedulerError::UnknownThread(id))?;
            (thread.state, thread.running_on)
        };
        if state != ThreadState::Running {
            return Err(SchedulerError::InvalidTransition {
                thread: id,
                state,
                action: "finish_slice",
            });
        }
        if running_on != Some(lease.instance) {
            return Err(SchedulerError::LeaseMismatch {
                thread: id,
                expected_instance: running_on,
                got_instance: lease.instance,
            });
        }

        let mut enqueue = false;
        {
            let thread = self
                .threads
                .get_mut(&id)
                .ok_or(SchedulerError::UnknownThread(id))?;
            thread.context = lease.context;
            thread.running_on = None;
            thread.stopped_wait = None;
            match transition {
                Transition::Ready => {
                    thread.state = ThreadState::Ready;
                    thread.wait_reason = None;
                    enqueue = true;
                }
                Transition::Blocked(reason) => {
                    thread.state = ThreadState::Blocked;
                    thread.wait_reason = Some(reason);
                }
                Transition::Waiting(reason) => {
                    thread.state = ThreadState::Waiting;
                    thread.wait_reason = Some(reason);
                }
                Transition::Stopped => {
                    thread.state = ThreadState::Stopped;
                    thread.wait_reason = None;
                }
                Transition::Exited(code) => {
                    thread.state = ThreadState::Exited;
                    thread.exit_code = Some(code);
                    thread.wait_reason = None;
                }
            }
        }
        self.instances.remove(&lease.instance);
        if enqueue {
            self.ready.push_back(id);
        }
        Ok(())
    }

    /// Contexto mutável da thread (ex.: driver aplica frame de sinal pendente
    /// ou ajusta registradores antes de retomá-la). Não altera o estado.
    pub fn context_mut(
        &mut self,
        id: GuestThreadId,
    ) -> Result<&mut GuestCpuContext, SchedulerError> {
        let thread = self
            .threads
            .get_mut(&id)
            .ok_or(SchedulerError::UnknownThread(id))?;
        Ok(&mut thread.context)
    }

    /// Define `x0` do contexto salvo de uma thread (ex.: valor de retorno de
    /// um futex acordado por `FUTEX_WAKE` = 0 ou por timeout = `-ETIMEDOUT`,
    /// aplicado pelo driver antes de `wake`). Não altera o estado da thread.
    pub fn set_x0(&mut self, id: GuestThreadId, value: u64) -> Result<(), SchedulerError> {
        let thread = self
            .threads
            .get_mut(&id)
            .ok_or(SchedulerError::UnknownThread(id))?;
        thread.context.set_x0(value);
        Ok(())
    }

    /// Move uma thread `BLOCKED`/`WAITING` para `READY`, enfileirando-a.
    /// Retorna `false` se a thread não estava esperando (idempotente).
    pub fn wake(&mut self, id: GuestThreadId) -> Result<bool, SchedulerError> {
        let state = self.state(id)?;
        match state {
            ThreadState::Blocked | ThreadState::Waiting => {
                if let Some(thread) = self.threads.get_mut(&id) {
                    thread.state = ThreadState::Ready;
                    thread.wait_reason = None;
                }
                self.ready.push_back(id);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Marca uma thread como `EXITED` à força (ex.: término por sinal fatal
    /// entregue pelo driver): sai da fila de prontas e perde o lease, se houver.
    pub fn force_exit(&mut self, id: GuestThreadId, code: i32) -> Result<bool, SchedulerError> {
        let state = self.state(id)?;
        match state {
            ThreadState::Blocked
            | ThreadState::Waiting
            | ThreadState::Ready
            | ThreadState::Stopped => {
                self.ready.retain(|&ready| ready != id);
                if let Some(thread) = self.threads.get_mut(&id) {
                    thread.state = ThreadState::Exited;
                    thread.exit_code = Some(code);
                    thread.wait_reason = None;
                    thread.stopped_wait = None;
                    if let Some(inst) = thread.running_on.take() {
                        self.instances.remove(&inst);
                    }
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Move uma thread `READY`/`BLOCKED`/`WAITING` para `STOPPED` (job
    /// control: SIGSTOP/SIGTSTP). Se estava bloqueada/esperando, guarda o
    /// motivo para `resume` restaurá-lo. Retorna `false` se já estava parada.
    pub fn stop(&mut self, id: GuestThreadId) -> Result<bool, SchedulerError> {
        let state = self.state(id)?;
        match state {
            ThreadState::Stopped => Ok(false),
            ThreadState::Ready => {
                self.ready.retain(|&ready| ready != id);
                if let Some(thread) = self.threads.get_mut(&id) {
                    thread.state = ThreadState::Stopped;
                    thread.wait_reason = None;
                    thread.stopped_wait = None;
                }
                Ok(true)
            }
            ThreadState::Blocked | ThreadState::Waiting => {
                let waiting = state == ThreadState::Waiting;
                let thread = self
                    .threads
                    .get_mut(&id)
                    .ok_or(SchedulerError::UnknownThread(id))?;
                let reason = thread.wait_reason.take();
                thread.stopped_wait = reason.map(|r| (waiting, r));
                thread.state = ThreadState::Stopped;
                Ok(true)
            }
            ThreadState::Running | ThreadState::Exited => Err(SchedulerError::InvalidTransition {
                thread: id,
                state,
                action: "stop",
            }),
        }
    }

    /// Retoma uma thread `STOPPED` (ex.: após `SIGCONT`/`PTRACE_CONT`).
    pub fn resume(&mut self, id: GuestThreadId) -> Result<(), SchedulerError> {
        let state = self.state(id)?;
        if state != ThreadState::Stopped {
            return Err(SchedulerError::InvalidTransition {
                thread: id,
                state,
                action: "resume",
            });
        }
        let mut requeue = false;
        if let Some(thread) = self.threads.get_mut(&id) {
            if let Some((waiting, reason)) = thread.stopped_wait.take() {
                thread.state = if waiting {
                    ThreadState::Waiting
                } else {
                    ThreadState::Blocked
                };
                thread.wait_reason = Some(reason);
            } else {
                thread.state = ThreadState::Ready;
                requeue = true;
            }
        }
        if requeue {
            self.ready.push_back(id);
        }
        Ok(())
    }

    /// Coleta uma thread `EXITED` e devolve o código de saída.
    pub fn reap(&mut self, id: GuestThreadId) -> Result<i32, SchedulerError> {
        let state = self.state(id)?;
        if state != ThreadState::Exited {
            return Err(SchedulerError::ThreadNotExited(id));
        }
        let thread = self
            .threads
            .remove(&id)
            .ok_or(SchedulerError::UnknownThread(id))?;
        Ok(thread.exit_code.unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(pc: u64) -> GuestCpuContext {
        let mut c = GuestCpuContext::with_pc(pc);
        c.set_x(1, pc + 1);
        c
    }

    fn inst(raw: u32) -> JitInstanceId {
        JitInstanceId::from_raw(raw)
    }

    #[test]
    fn start_and_finish_preserve_saved_context() {
        let mut sched = Scheduler::new();
        let id = sched.spawn(ctx(0x1000));
        assert_eq!(sched.state(id), Ok(ThreadState::Ready));
        assert_eq!(sched.ready_len(), 1);

        let mut lease = sched.start_next(inst(1)).unwrap().unwrap();
        assert_eq!(lease.thread_id, id);
        assert_eq!(sched.state(id), Ok(ThreadState::Running));
        assert_eq!(lease.context.pc, 0x1000);
        lease.context.set_x0(99);
        lease.context.pc = 0x1004;
        sched.finish_slice(lease, Transition::Ready).unwrap();
        assert_eq!(sched.state(id), Ok(ThreadState::Ready));
        assert_eq!(sched.context(id).unwrap().x0(), 99);
        assert_eq!(sched.context(id).unwrap().pc, 0x1004);

        let lease2 = sched.start_next(inst(1)).unwrap().unwrap();
        assert_eq!(lease2.context.x0(), 99);
        assert_eq!(lease2.context.pc, 0x1004);
    }

    #[test]
    fn same_instance_cannot_run_two_threads_at_once() {
        let mut sched = Scheduler::new();
        let a = sched.spawn(ctx(0x1000));
        let b = sched.spawn(ctx(0x2000));
        let lease_a = sched.start_next(inst(1)).unwrap().unwrap();
        assert_eq!(lease_a.thread_id, a);
        assert_eq!(
            sched.start_next(inst(1)),
            Err(SchedulerError::InstanceBusy(inst(1)))
        );
        let lease_b = sched.start_next(inst(2)).unwrap().unwrap();
        assert_eq!(lease_b.thread_id, b);
        sched.finish_slice(lease_a, Transition::Ready).unwrap();
        let lease_a2 = sched.start_next(inst(1)).unwrap().unwrap();
        assert_eq!(lease_a2.thread_id, a);
    }

    #[test]
    fn lease_must_match_instance_and_running_state() {
        let mut sched = Scheduler::new();
        let id = sched.spawn(ctx(0x1000));
        let lease = sched.start_next(inst(1)).unwrap().unwrap();
        let forged = RunLease {
            thread_id: id,
            instance: inst(2),
            context: lease.context.clone(),
        };
        assert_eq!(
            sched.finish_slice(forged, Transition::Ready),
            Err(SchedulerError::LeaseMismatch {
                thread: id,
                expected_instance: Some(inst(1)),
                got_instance: inst(2)
            })
        );
        sched.finish_slice(lease, Transition::Ready).unwrap();
        let lease2 = sched.start_next(inst(1)).unwrap().unwrap();
        assert_eq!(sched.finish_slice(lease2, Transition::Ready), Ok(()));
    }

    #[test]
    fn block_wake_wait_exit_and_reap() {
        let mut sched = Scheduler::new();
        let id = sched.spawn(ctx(0x3000));
        let lease = sched.start_next(inst(1)).unwrap().unwrap();
        sched
            .finish_slice(
                lease,
                Transition::Blocked(WaitReason::Futex { addr: 0x7000 }),
            )
            .unwrap();
        assert_eq!(sched.state(id), Ok(ThreadState::Blocked));
        assert_eq!(
            sched.wait_reason(id),
            Ok(Some(WaitReason::Futex { addr: 0x7000 }))
        );
        assert!(sched.start_next(inst(1)).unwrap().is_none());
        assert_eq!(sched.wake(id), Ok(true));
        assert_eq!(sched.state(id), Ok(ThreadState::Ready));
        assert_eq!(sched.wake(id), Ok(false));

        let lease = sched.start_next(inst(1)).unwrap().unwrap();
        sched
            .finish_slice(
                lease,
                Transition::Waiting(WaitReason::Join(GuestThreadId::from_raw(42))),
            )
            .unwrap();
        assert_eq!(sched.state(id), Ok(ThreadState::Waiting));
        assert_eq!(sched.wake(id), Ok(true));

        let lease = sched.start_next(inst(1)).unwrap().unwrap();
        sched.finish_slice(lease, Transition::Exited(7)).unwrap();
        assert_eq!(sched.state(id), Ok(ThreadState::Exited));
        assert_eq!(sched.info(id).unwrap().exit_code, Some(7));
        assert_eq!(sched.reap(id), Ok(7));
        assert_eq!(sched.state(id), Err(SchedulerError::UnknownThread(id)));
    }

    #[test]
    fn ready_queue_is_fifo_on_yield() {
        let mut sched = Scheduler::new();
        let a = sched.spawn(ctx(0x1000));
        let b = sched.spawn(ctx(0x2000));
        let lease_a = sched.start_next(inst(1)).unwrap().unwrap();
        assert_eq!(lease_a.thread_id, a);
        sched.finish_slice(lease_a, Transition::Ready).unwrap();
        let lease_b = sched.start_next(inst(1)).unwrap().unwrap();
        assert_eq!(lease_b.thread_id, b);
        sched.finish_slice(lease_b, Transition::Ready).unwrap();
        let lease_a2 = sched.start_next(inst(1)).unwrap().unwrap();
        assert_eq!(lease_a2.thread_id, a);
    }

    #[test]
    fn stopped_resume_and_invalid_reap() {
        let mut sched = Scheduler::new();
        let id = sched.spawn(ctx(0x1000));
        assert_eq!(sched.reap(id), Err(SchedulerError::ThreadNotExited(id)));
        let lease = sched.start_next(inst(1)).unwrap().unwrap();
        sched.finish_slice(lease, Transition::Stopped).unwrap();
        assert_eq!(sched.state(id), Ok(ThreadState::Stopped));
        sched.resume(id).unwrap();
        assert_eq!(sched.state(id), Ok(ThreadState::Ready));
        assert_eq!(
            sched.resume(id),
            Err(SchedulerError::InvalidTransition {
                thread: id,
                state: ThreadState::Ready,
                action: "resume"
            })
        );
    }
    #[test]
    fn stop_and_resume_ready_blocked_and_force_exit() {
        let mut s = Scheduler::new();
        let a = s.spawn(GuestCpuContext::with_pc(0x1000));
        let b = s.spawn(GuestCpuContext::with_pc(0x2000));
        // Thread READY: stop tira da fila; resume volta a READY e re-enfileira.
        assert!(s.stop(a).unwrap());
        assert_eq!(s.state(a).unwrap(), ThreadState::Stopped);
        assert!(!s.stop(a).unwrap());
        assert_eq!(s.ready_len(), 1);
        s.resume(a).unwrap();
        assert_eq!(s.state(a).unwrap(), ThreadState::Ready);
        assert_eq!(s.ready_len(), 2);
        // Thread BLOCKED: stop guarda o motivo; resume restaura BLOCKED (não READY).
        let inst = JitInstanceId::from_raw(1);
        let lease = s.start_next(inst).unwrap().unwrap();
        assert_eq!(lease.thread_id, b);
        s.finish_slice(lease, Transition::Blocked(WaitReason::Signal))
            .unwrap();
        assert_eq!(s.state(b).unwrap(), ThreadState::Blocked);
        assert!(s.stop(b).unwrap());
        assert_eq!(s.state(b).unwrap(), ThreadState::Stopped);
        assert_eq!(s.ready_len(), 1);
        s.resume(b).unwrap();
        assert_eq!(s.state(b).unwrap(), ThreadState::Blocked);
        assert_eq!(s.ready_len(), 1);
        assert!(s.wake(b).unwrap());
        assert_eq!(s.state(b).unwrap(), ThreadState::Ready);
        // force_exit em thread STOPPED (ex.: SIGKILL em processo parado).
        let c = s.spawn(GuestCpuContext::with_pc(0x3000));
        assert!(s.stop(c).unwrap());
        assert!(s.force_exit(c, 137).unwrap());
        assert_eq!(s.state(c).unwrap(), ThreadState::Exited);
        assert_eq!(s.reap(c).unwrap(), 137);
    }
}
