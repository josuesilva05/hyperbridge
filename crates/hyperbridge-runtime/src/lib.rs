//! Composition root do runtime. No G0/G1 liga memória, scheduler, dispatcher
//! e diagnóstico; o backend Dynarmic real será plugado no G1.

#![forbid(unsafe_code)]

use std::fmt;

use hyperbridge_core::{
    GuestCpuContext, GuestExecution, GuestThreadId, HostCallRequest, HostError, JitInstanceId,
    SyscallRequest,
};
use hyperbridge_cpu::{CpuError, CpuExecutor, TimeSlice};
use hyperbridge_diagnostics::Diagnostics;
use hyperbridge_dispatcher::{
    DispatchError, DispatchOutcome, Dispatcher, ExitServices, HostCallDisposition,
    MemoryFaultAction, SyscallDisposition,
};
use hyperbridge_graphics::GfxHle;
use hyperbridge_host_win::HostCapabilities;
use hyperbridge_memory::GuestMemory;
use hyperbridge_scheduler::{Scheduler, SchedulerError, Transition};
use hyperbridge_syscall::MinimalKernel;

#[derive(Debug)]
pub enum RuntimeError {
    Scheduler(SchedulerError),
    Cpu(CpuError),
    Dispatch(DispatchError),
    Load(hyperbridge_elf::LoadError),
    SliceBudgetExceeded { max_slices: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BurstResult {
    pub slices: u64,
    pub last: Option<DispatchOutcome>,
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuntimeError::Scheduler(err) => write!(f, "scheduler: {err}"),
            RuntimeError::Cpu(err) => write!(f, "cpu: {err}"),
            RuntimeError::Dispatch(err) => write!(f, "dispatch: {err}"),
            RuntimeError::Load(err) => write!(f, "load: {err}"),
            RuntimeError::SliceBudgetExceeded { max_slices } => {
                write!(f, "slice budget exceeded ({max_slices} slices)")
            }
        }
    }
}

impl std::error::Error for RuntimeError {}

/// Compõe o `MinimalKernel` real com o HLE gráfico (`svc #1` EGL/GLES).
///
/// Host calls de gráficos (`0x200..=0x261`) são atendidos pelo `GfxHle`; os
/// demais ids (ex.: `HLE_HOST_LOG`) seguem para o kernel, preservando também
/// fork/wait/sinais/falhas de memória.
pub struct KernelGraphicsServices<'a> {
    pub kernel: &'a mut MinimalKernel,
    pub graphics: &'a mut GfxHle,
}

impl ExitServices for KernelGraphicsServices<'_> {
    fn syscall(
        &mut self,
        thread_id: GuestThreadId,
        request: SyscallRequest,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> Result<SyscallDisposition, HostError> {
        ExitServices::syscall(self.kernel, thread_id, request, context, memory)
    }

    fn host_call(
        &mut self,
        thread_id: GuestThreadId,
        request: HostCallRequest,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> Result<HostCallDisposition, HostError> {
        if let Some(return_value) = self
            .graphics
            .handle_host_call(request.id, request.args, memory)
        {
            return Ok(HostCallDisposition::Complete { return_value });
        }
        ExitServices::host_call(self.kernel, thread_id, request, context, memory)
    }

    fn guest_memory_key(&self, thread_id: GuestThreadId) -> u64 {
        ExitServices::guest_memory_key(self.kernel, thread_id)
    }

    fn take_fork_memory(&mut self, pid: u64) -> Option<GuestMemory> {
        ExitServices::take_fork_memory(self.kernel, pid)
    }

    fn take_pending_writes(&mut self, thread_id: GuestThreadId) -> Vec<(u64, Vec<u8>)> {
        ExitServices::take_pending_writes(self.kernel, thread_id)
    }

    fn take_forced_writes(&mut self, thread_id: GuestThreadId) -> Vec<(u64, Vec<u8>)> {
        ExitServices::take_forced_writes(self.kernel, thread_id)
    }

    fn memory_fault(
        &mut self,
        thread_id: GuestThreadId,
        addr: u64,
        write: bool,
        context: &mut GuestCpuContext,
        memory: &mut GuestMemory,
    ) -> MemoryFaultAction {
        ExitServices::memory_fault(self.kernel, thread_id, addr, write, context, memory)
    }
}

impl From<SchedulerError> for RuntimeError {
    fn from(value: SchedulerError) -> Self {
        RuntimeError::Scheduler(value)
    }
}

impl From<CpuError> for RuntimeError {
    fn from(value: CpuError) -> Self {
        RuntimeError::Cpu(value)
    }
}

impl From<DispatchError> for RuntimeError {
    fn from(value: DispatchError) -> Self {
        RuntimeError::Dispatch(value)
    }
}

impl From<hyperbridge_elf::LoadError> for RuntimeError {
    fn from(value: hyperbridge_elf::LoadError) -> Self {
        RuntimeError::Load(value)
    }
}

pub struct Runtime {
    pub memory: GuestMemory,
    /// Memórias de processos forkados (pid -> snapshot adotado no 1o slice).
    extra_memories: std::collections::HashMap<u64, Box<GuestMemory>>,
    pub scheduler: Scheduler,
    pub dispatcher: Dispatcher,
    host: HostCapabilities,
}

impl Runtime {
    pub fn new() -> Result<Self, HostError> {
        let host = hyperbridge_host_win::init()?;
        Ok(Self {
            memory: GuestMemory::new(),
            extra_memories: std::collections::HashMap::new(),
            scheduler: Scheduler::new(),
            dispatcher: Dispatcher::new(),
            host,
        })
    }

    pub fn host(&self) -> &HostCapabilities {
        &self.host
    }

    pub fn spawn_thread(&mut self, context: GuestCpuContext) -> GuestThreadId {
        let id = self.scheduler.spawn(context);
        self.dispatcher
            .diagnostics_mut()
            .record("thread", format!("created thread {id}"));
        id
    }

    pub fn diagnostics(&self) -> &Diagnostics {
        self.dispatcher.diagnostics()
    }

    /// Memória do processo dono da chave (0 = principal; pid = snapshot
    /// forkado). Usada pelo driver para entregar sinais/frames na memória
    /// certa de processos filhos.
    pub fn memory_mut_for_key(&mut self, key: u64) -> &mut GuestMemory {
        if key != 0 {
            if let Some(slot) = self.extra_memories.get_mut(&key) {
                return slot.as_mut();
            }
        }
        &mut self.memory
    }

    /// Executa uma fatia de UMA thread pronta no executor informado e
    /// despacha o `ExitReason` resultante (laço G1 completo sem Dynarmic
    /// quando `executor` é o `MiniStepExecutor` de spike).
    ///
    /// Retorna `Ok(None)` se não há thread `READY`. `ticks == 0` é erro
    /// antes de qualquer lease ser tomado. Se o backend falhar no meio da
    /// fatia, a thread é finalizada como `STOPPED` (nunca fica `RUNNING`
    /// órfã) e o erro é devolvido.
    pub fn run_one_slice(
        &mut self,
        executor: &mut dyn CpuExecutor,
        instance: JitInstanceId,
        ticks: u64,
        services: &mut dyn ExitServices,
    ) -> Result<Option<DispatchOutcome>, RuntimeError> {
        if ticks == 0 {
            return Err(RuntimeError::Cpu(CpuError::InvalidTimeSlice));
        }
        let Some(lease) = self.scheduler.start_next(instance)? else {
            return Ok(None);
        };
        let thread_id = lease.thread_id;
        let context = lease.context.clone();
        let mut execution = GuestExecution::new(thread_id, context);
        // Memoria do processo da thread (0 = principal; forkados adotam o
        // snapshot capturado pelo servico no clone).
        let mem_key = services.guest_memory_key(thread_id);
        if mem_key != 0 && !self.extra_memories.contains_key(&mem_key) {
            if let Some(snap) = services.take_fork_memory(mem_key) {
                self.extra_memories.insert(mem_key, Box::new(snap));
            }
        }
        let memory: &mut GuestMemory = if mem_key == 0 {
            &mut self.memory
        } else {
            match self.extra_memories.get_mut(&mem_key) {
                Some(b) => b.as_mut(),
                None => &mut self.memory,
            }
        };
        // Escritas adiadas de outros processos (status de wait4, dados de
        // pipes/recvmsg cross-process) entram antes de a thread rodar.
        for (addr, bytes) in services.take_pending_writes(thread_id) {
            let _ = memory.write_bytes(addr, &bytes);
        }
        for (addr, bytes) in services.take_forced_writes(thread_id) {
            let _ = memory.write_bytes_force(addr, &bytes);
        }
        match executor.run_slice(&mut execution, memory, TimeSlice::new(ticks)) {
            Ok(_) => {
                let outcome = self.dispatcher.dispatch(
                    &mut self.scheduler,
                    lease,
                    execution,
                    memory,
                    services,
                )?;
                Ok(Some(outcome))
            }
            Err(err) => {
                let _ = self.scheduler.finish_slice(
                    hyperbridge_scheduler::RunLease {
                        thread_id,
                        instance: lease.instance,
                        context: execution.context,
                    },
                    Transition::Stopped,
                );
                Err(RuntimeError::Cpu(err))
            }
        }
    }

    /// Define `x0` do contexto salvo de uma thread (ex.: retorno de um wake
    /// de futex: `0` acordado, `-ETIMEDOUT` no timeout). O driver aplica
    /// antes de chamar `scheduler.wake`.
    pub fn set_thread_x0(
        &mut self,
        thread_id: GuestThreadId,
        value: u64,
    ) -> Result<(), RuntimeError> {
        Ok(self.scheduler.set_x0(thread_id, value)?)
    }

    /// Carrega um ELF estático na memória guest e devolve o entry point.
    pub fn load_static_elf(&mut self, data: &[u8]) -> Result<u64, RuntimeError> {
        Ok(hyperbridge_elf::load_static(&mut self.memory, data)?)
    }

    /// Roda fatias até um outcome não-`Ready`, thread esgotar ou o
    /// orçamento `max_slices` estourar (`SliceBudgetExceeded` — proteção
    /// contra laço infinito de fatias `Ready`, ex.: `b .`).
    pub fn run_burst(
        &mut self,
        executor: &mut dyn CpuExecutor,
        instance: JitInstanceId,
        ticks_per_slice: u64,
        max_slices: u64,
        services: &mut dyn ExitServices,
    ) -> Result<BurstResult, RuntimeError> {
        if max_slices == 0 {
            return Err(RuntimeError::SliceBudgetExceeded { max_slices });
        }
        let mut slices = 0u64;
        loop {
            let Some(outcome) =
                self.run_one_slice(executor, instance, ticks_per_slice, services)?
            else {
                return Ok(BurstResult { slices, last: None });
            };
            slices += 1;
            if !matches!(outcome, DispatchOutcome::Ready { .. }) {
                return Ok(BurstResult {
                    slices,
                    last: Some(outcome),
                });
            }
            if slices >= max_slices {
                return Err(RuntimeError::SliceBudgetExceeded { max_slices });
            }
        }
    }

    /// Indica se o backend Dynarmic real já está ligado (ainda `false` no G0).
    pub fn cpu_backend_ready(&self) -> bool {
        hyperbridge_cpu::dynarmic::BACKEND_IMPLEMENTED
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(windows))]
    #[test]
    fn runtime_new_rejects_non_windows() {
        assert!(Runtime::new().is_err());
    }

    #[cfg(windows)]
    #[test]
    fn runtime_wires_memory_scheduler_and_diagnostics() {
        use hyperbridge_memory::PageProtection;

        let mut runtime = Runtime::new().unwrap();
        assert_eq!(runtime.cpu_backend_ready(), cfg!(feature = "dynarmic"));
        assert_eq!(runtime.host().page_size, 4096);

        runtime
            .memory
            .map_zeroed(0x1000, 4096, PageProtection::READ_WRITE)
            .unwrap();
        runtime.memory.write_u32(0x1000, 0xCAFE_BABE).unwrap();
        assert_eq!(runtime.memory.read_u32(0x1000).unwrap(), 0xCAFE_BABE);

        let tid = runtime.spawn_thread(GuestCpuContext::with_pc(0x4000));
        assert_eq!(
            runtime.scheduler.state(tid).unwrap(),
            hyperbridge_scheduler::ThreadState::Ready
        );
        assert!(runtime
            .diagnostics()
            .events()
            .iter()
            .any(|e| e.kind == "thread"));
    }

    #[cfg(windows)]
    #[test]
    fn run_one_slice_drives_scheduler_executor_dispatcher_loop() {
        use hyperbridge_core::{GuestThreadId, HostCallRequest, JitInstanceId, SyscallRequest};
        use hyperbridge_cpu::MiniStepExecutor;
        use hyperbridge_dispatcher::{DispatchOutcome, ExitServices, SyscallDisposition};
        use hyperbridge_memory::PageProtection;
        use hyperbridge_scheduler::ThreadState;

        // write(64) simulado -> Complete(len); exit(93) -> Exit(code)
        struct SimServices;
        impl ExitServices for SimServices {
            fn syscall(
                &mut self,
                _id: GuestThreadId,
                request: SyscallRequest,
                _ctx: &mut GuestCpuContext,
                _memory: &mut hyperbridge_memory::GuestMemory,
            ) -> Result<SyscallDisposition, HostError> {
                match request.number {
                    64 => Ok(SyscallDisposition::Complete {
                        return_value: request.args[2],
                    }),
                    93 => Ok(SyscallDisposition::Exit {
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
                _id: GuestThreadId,
                _request: HostCallRequest,
                _ctx: &mut GuestCpuContext,
                _memory: &mut hyperbridge_memory::GuestMemory,
            ) -> Result<hyperbridge_dispatcher::HostCallDisposition, HostError> {
                Err(HostError::new("test", "unsupported", "host call"))
            }
        }

        let mut runtime = Runtime::new().unwrap();
        runtime
            .memory
            .map_zeroed(0x1000, 4096, PageProtection::ALL)
            .unwrap();
        // movz x8,#64 ; movz x0,#1 ; movz x1,#0x2000 ; movz x2,#5 ; svc #0
        // movz x8,#93 ; movz x0,#7 ; svc #0
        for (i, word) in [
            0xD280_0808u32,
            0xD280_0020,
            0xD280_4001,
            0xD280_00A2,
            0xD400_0001,
            0xD280_0BA8,
            0xD280_00E0,
            0xD400_0001,
        ]
        .iter()
        .enumerate()
        {
            runtime
                .memory
                .write_u32(0x1000 + 4 * i as u64, *word)
                .unwrap();
        }
        let tid = runtime.spawn_thread(GuestCpuContext::with_pc(0x1000));
        let mut executor = MiniStepExecutor;
        let mut services = SimServices;
        let instance = JitInstanceId::from_raw(1);

        let first = runtime
            .run_one_slice(&mut executor, instance, 64, &mut services)
            .unwrap()
            .unwrap();
        assert_eq!(first, DispatchOutcome::Ready { thread_id: tid });
        assert_eq!(runtime.scheduler.context(tid).unwrap().x0(), 5);
        assert_eq!(runtime.scheduler.context(tid).unwrap().pc, 0x1014);

        let second = runtime
            .run_one_slice(&mut executor, instance, 64, &mut services)
            .unwrap()
            .unwrap();
        assert_eq!(
            second,
            DispatchOutcome::Exited {
                thread_id: tid,
                code: 7
            }
        );
        assert_eq!(runtime.scheduler.state(tid).unwrap(), ThreadState::Exited);
        assert_eq!(runtime.scheduler.reap(tid).unwrap(), 7);
        assert_eq!(
            runtime
                .run_one_slice(&mut executor, instance, 64, &mut services)
                .unwrap(),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn static_elf_loads_and_runs_to_exit_and_burst_respects_budget() {
        use hyperbridge_core::{GuestThreadId, HostCallRequest, JitInstanceId, SyscallRequest};
        use hyperbridge_cpu::MiniStepExecutor;
        use hyperbridge_dispatcher::{DispatchOutcome, ExitServices, SyscallDisposition};
        use hyperbridge_scheduler::ThreadState;

        struct ExitServices93;
        impl ExitServices for ExitServices93 {
            fn syscall(
                &mut self,
                _id: GuestThreadId,
                request: SyscallRequest,
                _ctx: &mut GuestCpuContext,
                _memory: &mut hyperbridge_memory::GuestMemory,
            ) -> Result<SyscallDisposition, HostError> {
                match request.number {
                    93 => Ok(SyscallDisposition::Exit {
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
                _id: GuestThreadId,
                _request: HostCallRequest,
                _ctx: &mut GuestCpuContext,
                _memory: &mut hyperbridge_memory::GuestMemory,
            ) -> Result<hyperbridge_dispatcher::HostCallDisposition, HostError> {
                Err(HostError::new("test", "unsupported", "host call"))
            }
        }

        fn elf_with_code(words: &[u32]) -> Vec<u8> {
            let mut buf = vec![0u8; 0x2000];
            buf[0..4].copy_from_slice(b"\x7fELF");
            buf[4] = 2;
            buf[5] = 1;
            buf[6] = 1;
            let p16 =
                |b: &mut [u8], o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
            let p32 =
                |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
            let p64 =
                |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
            p16(&mut buf, 16, 2);
            p16(&mut buf, 18, 183);
            p64(&mut buf, 24, 0x400000);
            p64(&mut buf, 32, 64);
            p16(&mut buf, 52, 64);
            p16(&mut buf, 54, 56);
            p16(&mut buf, 56, 1);
            // único PT_LOAD RX: vaddr 0x400000, arquivo em 0x1000
            p32(&mut buf, 64, 1);
            p32(&mut buf, 68, 5);
            p64(&mut buf, 72, 0x1000);
            p64(&mut buf, 80, 0x400000);
            p64(&mut buf, 88, 0x400000);
            p64(&mut buf, 96, (words.len() * 4) as u64);
            p64(&mut buf, 104, (words.len() * 4) as u64);
            p64(&mut buf, 112, 0x1000);
            for (i, w) in words.iter().enumerate() {
                p32(&mut buf, 0x1000 + i * 4, *w);
            }
            buf
        }

        let mut runtime = Runtime::new().unwrap();
        let mut executor = MiniStepExecutor;
        let mut services = ExitServices93;
        let instance = JitInstanceId::from_raw(1);

        // movz x8,#93 ; movz x0,#7 ; svc #0
        let elf = elf_with_code(&[0xD280_0BA8, 0xD280_00E0, 0xD400_0001]);
        let entry = runtime.load_static_elf(&elf).unwrap();
        assert_eq!(entry, 0x400000);
        let tid = runtime.spawn_thread(GuestCpuContext::with_pc(entry));
        let burst = runtime
            .run_burst(&mut executor, instance, 64, 16, &mut services)
            .unwrap();
        assert_eq!(burst.slices, 1);
        assert_eq!(
            burst.last,
            Some(DispatchOutcome::Exited {
                thread_id: tid,
                code: 7
            })
        );
        assert_eq!(runtime.scheduler.reap(tid).unwrap(), 7);

        // Laço infinito (b .) estoura o orçamento em vez de travar.
        let mut runtime2 = Runtime::new().unwrap();
        let elf2 = elf_with_code(&[0x1400_0000]);
        let entry2 = runtime2.load_static_elf(&elf2).unwrap();
        let tid2 = runtime2.spawn_thread(GuestCpuContext::with_pc(entry2));
        let err = runtime2
            .run_burst(&mut executor, instance, 2, 3, &mut services)
            .unwrap_err();
        assert!(matches!(
            err,
            RuntimeError::SliceBudgetExceeded { max_slices: 3 }
        ));
        assert_eq!(runtime2.scheduler.state(tid2).unwrap(), ThreadState::Ready);
    }

    #[cfg(windows)]
    #[test]
    fn stress_block_and_wake_across_instances() {
        use hyperbridge_core::{JitInstanceId, PendingOpId, SyscallRequest};
        use hyperbridge_cpu::MiniStepExecutor;
        use hyperbridge_dispatcher::{HostCallDisposition, SyscallDisposition};
        use hyperbridge_memory::PageProtection;
        use hyperbridge_scheduler::ThreadState;

        const NR_WAIT: u64 = 200;
        const NR_WAKE_ALL: u64 = 201;

        #[derive(Default)]
        struct FakeFutexKernel {
            next_token: u64,
            blocked: Vec<GuestThreadId>,
            wake_requests: u64,
        }

        impl ExitServices for FakeFutexKernel {
            fn syscall(
                &mut self,
                thread_id: GuestThreadId,
                request: SyscallRequest,
                _ctx: &mut GuestCpuContext,
                _memory: &mut GuestMemory,
            ) -> Result<SyscallDisposition, HostError> {
                match request.number {
                    NR_WAIT => {
                        self.next_token += 1;
                        self.blocked.push(thread_id);
                        Ok(SyscallDisposition::Block {
                            token: PendingOpId::from_raw(self.next_token),
                        })
                    }
                    NR_WAKE_ALL => {
                        self.wake_requests += 1;
                        Ok(SyscallDisposition::Complete { return_value: 0 })
                    }
                    93 => Ok(SyscallDisposition::Exit {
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
                _request: hyperbridge_core::HostCallRequest,
                _ctx: &mut GuestCpuContext,
                _memory: &mut GuestMemory,
            ) -> Result<HostCallDisposition, HostError> {
                Err(HostError::new("test", "unsupported", "host call"))
            }
        }

        let mut runtime = Runtime::new().unwrap();
        runtime
            .memory
            .map_zeroed(0x1000, 8192, PageProtection::ALL)
            .unwrap();
        // worker (0x1000): movz x8,#200 ; svc #0 ; movz x8,#93 ; svc #0
        // waker  (0x1040): movz x8,#201 ; svc #0 ; movz x8,#93 ; movz x0,#1000 ; svc #0
        for (addr, w) in [
            (0x1000u64, 0xD280_1908u32),
            (0x1004, 0xD400_0001),
            (0x1008, 0xD280_0BA8),
            (0x100C, 0xD400_0001),
            (0x1040, 0xD280_1928),
            (0x1044, 0xD400_0001),
            (0x1048, 0xD280_0BA8),
            (0x104C, 0xD280_7D00),
            (0x1050, 0xD400_0001),
        ] {
            runtime.memory.write_u32(addr, w).unwrap();
        }
        let workers = 16u64;
        for i in 0..workers {
            let mut ctx = GuestCpuContext::with_pc(0x1000);
            ctx.set_x0(i); // código de saída depois do wakeup
            runtime.spawn_thread(ctx);
        }
        let waker = runtime.spawn_thread(GuestCpuContext::with_pc(0x1040));

        let mut kernel = FakeFutexKernel::default();
        let mut executor = MiniStepExecutor;
        let mut exited: Vec<(GuestThreadId, i32)> = Vec::new();
        let mut waker_exited = false;
        let mut rounds = 0u32;
        while exited.len() < workers as usize || !waker_exited {
            for slot in 1..=4u32 {
                let inst = JitInstanceId::from_raw(slot);
                let outcome = runtime
                    .run_one_slice(&mut executor, inst, 8, &mut kernel)
                    .unwrap();
                if let Some(DispatchOutcome::Exited { thread_id, code }) = outcome {
                    if thread_id == waker {
                        assert_eq!(code, 1000);
                        waker_exited = true;
                    } else {
                        exited.push((thread_id, code));
                    }
                }
            }
            // O driver "acorda" quem estava bloqueado quando o waker pediu.
            if kernel.wake_requests > 0 && !kernel.blocked.is_empty() {
                let blocked = std::mem::take(&mut kernel.blocked);
                for tid in blocked {
                    assert_eq!(runtime.scheduler.state(tid).unwrap(), ThreadState::Blocked);
                    assert!(runtime.scheduler.wake(tid).unwrap());
                }
            }
            rounds += 1;
            assert!(rounds < 2000, "bloqueio/wakeup não convergiu");
        }
        assert_eq!(kernel.wake_requests, 1);
        assert_eq!(exited.len(), workers as usize);
        let mut codes: Vec<i32> = exited.iter().map(|(_, c)| *c).collect();
        codes.sort_unstable();
        assert_eq!(codes, (0..workers as i32).collect::<Vec<_>>());
        for (tid, code) in &exited {
            assert_eq!(runtime.scheduler.reap(*tid).unwrap(), *code);
        }
        assert_eq!(runtime.scheduler.reap(waker).unwrap(), 1000);
        assert_eq!(runtime.scheduler.ready_len(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn svc1_hle_log_through_runtime() {
        use hyperbridge_core::JitInstanceId;
        use hyperbridge_cpu::MiniStepExecutor;
        use hyperbridge_memory::PageProtection;
        use hyperbridge_syscall::MinimalKernel;

        let mut runtime = Runtime::new().unwrap();
        runtime
            .memory
            .map_zeroed(0x1000, 8192, PageProtection::ALL)
            .unwrap();
        runtime.memory.write_bytes(0x2000, b"hle!").unwrap();
        // movz x16,#1 ; movz x0,#0x2000 ; movz x1,#4 ; svc #1
        // movz x8,#93 ; movz x0,#0 ; svc #0
        for (i, w) in [
            0xD280_0030u32,
            0xD284_0000,
            0xD280_0081,
            0xD400_0021,
            0xD280_0BA8,
            0xD280_0000,
            0xD400_0001,
        ]
        .iter()
        .enumerate()
        {
            runtime.memory.write_u32(0x1000 + 4 * i as u64, *w).unwrap();
        }
        let tid = runtime.spawn_thread(GuestCpuContext::with_pc(0x1000));
        let mut kernel = MinimalKernel::new();
        let mut executor = MiniStepExecutor;
        let burst = runtime
            .run_burst(
                &mut executor,
                JitInstanceId::from_raw(1),
                64,
                16,
                &mut kernel,
            )
            .unwrap();
        assert_eq!(
            burst.last,
            Some(DispatchOutcome::Exited {
                thread_id: tid,
                code: 0
            })
        );
        assert_eq!(kernel.hle_logs, vec![b"hle!".to_vec()]);
        assert!(kernel.unsupported_host_calls.is_empty());
        // svc #1 devolveu o comprimento em x0 antes do exit(0).
        assert_eq!(runtime.scheduler.reap(tid).unwrap(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn minimal_kernel_write_and_exit_through_runtime() {
        use hyperbridge_core::JitInstanceId;
        use hyperbridge_cpu::MiniStepExecutor;
        use hyperbridge_memory::PageProtection;
        use hyperbridge_syscall::MinimalKernel;

        let mut runtime = Runtime::new().unwrap();
        runtime
            .memory
            .map_zeroed(0x1000, 8192, PageProtection::ALL)
            .unwrap();
        runtime.memory.write_bytes(0x2000, b"hello").unwrap();
        // movz x8,#64 ; movz x0,#1 ; movz x1,#0x2000 ; movz x2,#5 ; svc #0
        // movz x8,#93 ; movz x0,#0 ; svc #0
        for (i, w) in [
            0xD280_0808u32,
            0xD280_0020,
            0xD284_0001,
            0xD280_00A2,
            0xD400_0001,
            0xD280_0BA8,
            0xD280_0000,
            0xD400_0001,
        ]
        .iter()
        .enumerate()
        {
            runtime.memory.write_u32(0x1000 + 4 * i as u64, *w).unwrap();
        }
        let tid = runtime.spawn_thread(GuestCpuContext::with_pc(0x1000));
        let mut kernel = MinimalKernel::new();
        let mut executor = MiniStepExecutor;
        let burst = runtime
            .run_burst(
                &mut executor,
                JitInstanceId::from_raw(1),
                64,
                16,
                &mut kernel,
            )
            .unwrap();
        assert_eq!(
            burst.last,
            Some(DispatchOutcome::Exited {
                thread_id: tid,
                code: 0
            })
        );
        assert_eq!(kernel.stdout, b"hello");
        assert_eq!(runtime.scheduler.reap(tid).unwrap(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn scheduler_dispatcher_stress_many_threads_round_robin() {
        use hyperbridge_core::JitInstanceId;
        use hyperbridge_cpu::MiniStepExecutor;
        use hyperbridge_memory::PageProtection;
        use hyperbridge_syscall::MinimalKernel;

        let mut runtime = Runtime::new().unwrap();
        runtime
            .memory
            .map_zeroed(0x1000, 4096, PageProtection::ALL)
            .unwrap();
        // movz x9,#1 ; movz x10,#2 ; movz x8,#93 ; svc #0
        // (os dois primeiros forçam múltiplas fatias; nop não é decodificado pelo spike)
        for (i, w) in [0xD280_0029u32, 0xD280_004A, 0xD280_0BA8, 0xD400_0001]
            .iter()
            .enumerate()
        {
            runtime.memory.write_u32(0x1000 + 4 * i as u64, *w).unwrap();
        }
        let count = 24u64;
        for i in 0..count {
            let mut ctx = GuestCpuContext::with_pc(0x1000);
            ctx.set_x0(i);
            runtime.spawn_thread(ctx);
        }
        let mut kernel = MinimalKernel::new();
        let mut executor = MiniStepExecutor;
        let mut exited = 0u64;
        let mut results: Vec<(GuestThreadId, i32)> = Vec::new();
        // 4 instâncias em rodízio; ticks=2 garante TimesliceExpired antes do svc.
        let mut rounds = 0u64;
        while exited < count {
            for slot in 1..=4u32 {
                let inst = JitInstanceId::from_raw(slot);
                if let Some(DispatchOutcome::Exited { thread_id, code }) = runtime
                    .run_one_slice(&mut executor, inst, 2, &mut kernel)
                    .unwrap()
                {
                    results.push((thread_id, code));
                    exited += 1;
                }
            }
            rounds += 1;
            assert!(rounds < 1000, "threads não terminaram em 1000 rodadas");
        }
        // Cada thread saiu com o código = x0 inicial (0..count), sem duplicatas.
        let mut codes: Vec<i32> = results.iter().map(|(_, c)| *c).collect();
        codes.sort_unstable();
        assert_eq!(codes, (0..count as i32).collect::<Vec<_>>());
        for (thread_id, code) in &results {
            assert_eq!(runtime.scheduler.reap(*thread_id).unwrap(), *code);
        }
        assert!(runtime.scheduler.ready_len() == 0);
    }

    #[cfg(all(windows, feature = "dynarmic"))]
    #[test]
    fn compiled_aarch64_fixture_runs_on_dynarmic_with_minimal_kernel() {
        use hyperbridge_core::JitInstanceId;
        use hyperbridge_cpu::{DynarmicExecutor, DynarmicMonitor};
        use hyperbridge_syscall::MinimalKernel;

        // Binário real compilado por clang (aarch64-linux-gnu, freestanding,
        // sem libc): write(1, "hello aarch64\n", 14); exit(42).
        // Fonte e comando de build em tests/fixtures/src/hello_aarch64.c.
        let elf = include_bytes!("../../../tests/fixtures/hello_aarch64.elf");
        let mut runtime = Runtime::new().unwrap();
        let entry = runtime.load_static_elf(elf).unwrap();
        let tid = runtime.spawn_thread(GuestCpuContext::with_pc(entry));
        let monitor = DynarmicMonitor::new(2).unwrap();
        let mut executor = DynarmicExecutor::new(&runtime.memory, Some(&monitor)).unwrap();
        let mut kernel = MinimalKernel::new();
        let burst = runtime
            .run_burst(
                &mut executor,
                JitInstanceId::from_raw(1),
                1_000_000,
                16,
                &mut kernel,
            )
            .unwrap();
        assert_eq!(
            burst.last,
            Some(DispatchOutcome::Exited {
                thread_id: tid,
                code: 42
            })
        );
        assert_eq!(kernel.stdout, b"hello aarch64\n");
        assert!(kernel.unsupported.is_empty());
        assert_eq!(runtime.scheduler.reap(tid).unwrap(), 42);
    }

    #[cfg(all(windows, feature = "dynarmic"))]
    #[test]
    fn compiled_rw_memory_fixture_runs_on_dynarmic() {
        use hyperbridge_core::JitInstanceId;
        use hyperbridge_cpu::{DynarmicExecutor, DynarmicMonitor};
        use hyperbridge_memory::PageProtection;
        use hyperbridge_syscall::MinimalKernel;

        // Fixture com segmento .data RW (array volatile) e pilha: exercita
        // ldr/str pela page table (tabela de escrita) e o callback de
        // leitura no buffer da pilha. Fonte em tests/fixtures/src/mem_aarch64.c.
        let elf = include_bytes!("../../../tests/fixtures/mem_aarch64.elf");
        let mut runtime = Runtime::new().unwrap();
        let entry = runtime.load_static_elf(elf).unwrap();
        // Pilha dentro do espaço de 1 GiB coberto pela page table do executor.
        runtime
            .memory
            .map_zeroed(0x3FFF_0000, 4096, PageProtection::READ_WRITE)
            .unwrap();
        let mut ctx = GuestCpuContext::with_pc(entry);
        ctx.sp = 0x3FFF_0F00;
        let tid = runtime.spawn_thread(ctx);
        let monitor = DynarmicMonitor::new(2).unwrap();
        let mut executor = DynarmicExecutor::new(&runtime.memory, Some(&monitor)).unwrap();
        let mut kernel = MinimalKernel::new();
        let burst = runtime
            .run_burst(
                &mut executor,
                JitInstanceId::from_raw(1),
                1_000_000,
                16,
                &mut kernel,
            )
            .unwrap();
        assert_eq!(
            burst.last,
            Some(DispatchOutcome::Exited {
                thread_id: tid,
                code: 16
            })
        );
        assert_eq!(kernel.stdout, b"ok\n");
        assert!(kernel.unsupported.is_empty());
        assert_eq!(runtime.scheduler.reap(tid).unwrap(), 16);
    }

    #[cfg(all(windows, feature = "dynarmic"))]
    #[test]
    fn static_elf_runs_on_real_dynarmic_to_exit() {
        use hyperbridge_core::{GuestThreadId, HostCallRequest, JitInstanceId, SyscallRequest};
        use hyperbridge_cpu::{DynarmicExecutor, DynarmicMonitor};
        use hyperbridge_dispatcher::{DispatchOutcome, ExitServices, SyscallDisposition};
        use hyperbridge_memory::PageProtection;
        use hyperbridge_scheduler::ThreadState;

        struct Exit93;
        impl ExitServices for Exit93 {
            fn syscall(
                &mut self,
                _id: GuestThreadId,
                request: SyscallRequest,
                _ctx: &mut GuestCpuContext,
                _memory: &mut hyperbridge_memory::GuestMemory,
            ) -> Result<SyscallDisposition, HostError> {
                match request.number {
                    93 => Ok(SyscallDisposition::Exit {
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
                _id: GuestThreadId,
                _request: HostCallRequest,
                _ctx: &mut GuestCpuContext,
                _memory: &mut hyperbridge_memory::GuestMemory,
            ) -> Result<hyperbridge_dispatcher::HostCallDisposition, HostError> {
                Err(HostError::new("test", "unsupported", "host call"))
            }
        }

        let mut runtime = Runtime::new().unwrap();
        runtime
            .memory
            .map_zeroed(0x400000, 4096, PageProtection::ALL)
            .unwrap();
        // movz x8,#93 ; movz x0,#7 ; svc #0
        for (i, w) in [0xD280_0BA8u32, 0xD280_00E0, 0xD400_0001]
            .iter()
            .enumerate()
        {
            runtime
                .memory
                .write_u32(0x400000 + 4 * i as u64, *w)
                .unwrap();
        }
        let tid = runtime.spawn_thread(GuestCpuContext::with_pc(0x400000));
        let monitor = DynarmicMonitor::new(2).unwrap();
        let mut executor = DynarmicExecutor::new(&runtime.memory, Some(&monitor)).unwrap();
        let mut services = Exit93;
        let burst = runtime
            .run_burst(
                &mut executor,
                JitInstanceId::from_raw(1),
                10_000,
                8,
                &mut services,
            )
            .unwrap();
        assert_eq!(
            burst.last,
            Some(DispatchOutcome::Exited {
                thread_id: tid,
                code: 7
            })
        );
        assert_eq!(runtime.scheduler.state(tid).unwrap(), ThreadState::Exited);
        assert_eq!(runtime.scheduler.reap(tid).unwrap(), 7);
    }
}
