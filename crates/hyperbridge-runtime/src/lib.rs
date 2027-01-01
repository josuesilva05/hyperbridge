//! Composition root do runtime. No G0/G1 liga memória, scheduler, dispatcher
//! e diagnóstico; o backend Dynarmic real será plugado no G1.

#![forbid(unsafe_code)]

use hyperbridge_core::{GuestCpuContext, GuestThreadId, HostError};
use hyperbridge_diagnostics::Diagnostics;
use hyperbridge_dispatcher::Dispatcher;
use hyperbridge_host_win::HostCapabilities;
use hyperbridge_memory::GuestMemory;
use hyperbridge_scheduler::Scheduler;

pub struct Runtime {
    pub memory: GuestMemory,
    pub scheduler: Scheduler,
    pub dispatcher: Dispatcher,
    host: HostCapabilities,
}

impl Runtime {
    pub fn new() -> Result<Self, HostError> {
        let host = hyperbridge_host_win::init()?;
        Ok(Self {
            memory: GuestMemory::new(),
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
        assert!(!runtime.cpu_backend_ready());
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
}
