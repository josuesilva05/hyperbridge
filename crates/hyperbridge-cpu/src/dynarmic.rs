//! Adaptador Dynarmic (G0/G1).
//!
//! O backend nativo ainda não está ligado. Quando `native/dynarmic-bridge`
//! for compilado com o fork pinado, este módulo implementará `CpuExecutor`
//! chamando `Run`/`SaveContext`/`LoadContext`/`HaltExecution` e convertendo
//! `CallSVC`/exceções em `ExitReason`.

use crate::CpuError;

pub const BACKEND_NAME: &str = "dynarmic";
pub const BACKEND_IMPLEMENTED: bool = false;

#[derive(Debug, Default)]
pub struct DynarmicBackend;

impl DynarmicBackend {
    pub fn new() -> Result<Self, CpuError> {
        Err(CpuError::BackendUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_is_explicitly_unavailable_until_spike_lands() {
        assert!(matches!(
            DynarmicBackend::new(),
            Err(CpuError::BackendUnavailable)
        ));
    }
}
