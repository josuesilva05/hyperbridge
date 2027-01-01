//! Core contracts shared by every HyperBridge crate.
//!
//! This crate is a leaf: it must not depend on CPU backends, kernel services,
//! graphics, or Windows APIs. See `docs/PROPOSTA_NUCLEO.md` sections 3.13-3.14.

#![forbid(unsafe_code)]

pub mod context;
pub mod errors;
pub mod exit;
pub mod ids;

pub use context::GuestCpuContext;
pub use errors::{HostError, HostResult};
pub use exit::{
    AccessType, CodeRange, ExitReason, GuestException, GuestExecution, HostCallRequest, SignalInfo,
    SyscallRequest,
};
pub use ids::{
    GuestFd, GuestThreadId, Handle, HandleTable, JitInstanceId, JniRef, PendingOpId, ProcessId,
};
