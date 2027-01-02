//! Fronteira de CPU. O contexto arquitetural é puro; o backend Dynarmic é
//! ligado via `native/dynarmic-bridge` (feature `dynarmic`).
//!
//! Todo o código é seguro, exceto o módulo `dynarmic_ffi` (feature
//! `dynarmic`), a única ilha `unsafe` deste crate.

pub mod context;
pub mod dynarmic;
pub mod step;

#[cfg(feature = "dynarmic")]
pub mod dynarmic_ffi;

pub use step::MiniStepExecutor;

#[cfg(feature = "dynarmic")]
pub use dynarmic_ffi::{DynarmicExecutor, DynarmicMonitor};

use std::fmt;

use hyperbridge_core::{ExitReason, GuestExecution, HostError};
use hyperbridge_memory::GuestMemory;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSlice {
    pub ticks: u64,
}

impl TimeSlice {
    pub const fn new(ticks: u64) -> Self {
        Self { ticks }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpuError {
    BackendUnavailable,
    InvalidTimeSlice,
    Host(HostError),
}

impl fmt::Display for CpuError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CpuError::BackendUnavailable => write!(f, "CPU backend is not available yet"),
            CpuError::InvalidTimeSlice => write!(f, "time slice must have at least one tick"),
            CpuError::Host(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for CpuError {}

/// Contrato de um executor de fatias de CPU.
///
/// O backend executa no máximo `slice.ticks` e retorna o `ExitReason` que
/// motivou a saída (`svc`, host call, tick expirado, sinal, SMC, exceção,
/// `exit`). Nunca executa syscall/JNI bloqueante e nunca chama o kernel.
pub trait CpuExecutor {
    fn run_slice(
        &mut self,
        execution: &mut GuestExecution,
        memory: &mut GuestMemory,
        slice: TimeSlice,
    ) -> Result<ExitReason, CpuError>;
}
