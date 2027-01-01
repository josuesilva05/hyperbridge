//! Contexto arquitetural puro, sem dependência de Dynarmic/C++.
//!
//! Pode ser usado pelo scheduler e pelos testes de transferência de contexto
//! sem compilar o backend nativo.

pub use hyperbridge_core::GuestCpuContext;

/// Verifica se dois contextos têm o mesmo estado arquitetural observável.
/// Útil nos testes de `SaveContext`/`LoadContext` cross-instance do G1.
pub fn contexts_equal(a: &GuestCpuContext, b: &GuestCpuContext) -> bool {
    a == b
}
