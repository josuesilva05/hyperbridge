/// Estado arquitetural de uma thread guest ARM64 (AArch64).
///
/// É um tipo de dados puro, sem dependência de Dynarmic ou Win32. O `hb-cpu`
/// empresta este contexto com exclusividade enquanto a thread está `RUNNING`;
/// o dispatcher só o substitui em ponto de saída (após `SaveContext`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GuestCpuContext {
    /// Registradores gerais `x0..x30`.
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    /// Flags de condição (N, Z, C, V) no layout AArch64.
    pub nzcv: u32,
    pub fpcr: u32,
    pub fpsr: u32,
    /// Registradores vetoriais/FP `v0..v31` (128 bits cada).
    pub v: [u128; 32],
    /// Thread pointer (`TPIDR_EL0`), usado pelo TLS do bionic.
    pub tpidr_el0: u64,
}

impl GuestCpuContext {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_pc(pc: u64) -> Self {
        Self {
            pc,
            ..Self::default()
        }
    }

    pub fn x0(&self) -> u64 {
        self.x[0]
    }

    pub fn set_x0(&mut self, value: u64) {
        self.x[0] = value;
    }

    /// Lê `xN`; entra em pânico se `index > 30`.
    pub fn x(&self, index: usize) -> u64 {
        self.x[index]
    }

    /// Escreve `xN`; entra em pânico se `index > 30`.
    pub fn set_x(&mut self, index: usize, value: u64) {
        self.x[index] = value;
    }

    /// Zera os registradores que não devem vazar entre threads.
    pub fn reset_for_thread(&mut self) {
        *self = Self::with_pc(self.pc);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_context_is_zeroed_with_pc_helper() {
        let ctx = GuestCpuContext::with_pc(0x4000);
        assert_eq!(ctx.pc, 0x4000);
        assert_eq!(ctx.sp, 0);
        assert_eq!(ctx.x0(), 0);
        assert_eq!(ctx.v, [0u128; 32]);
        assert_eq!(ctx.tpidr_el0, 0);
    }

    #[test]
    fn x_accessors_and_x0_alias() {
        let mut ctx = GuestCpuContext::new();
        ctx.set_x0(0x1122_3344_5566_7788);
        assert_eq!(ctx.x(0), 0x1122_3344_5566_7788);
        ctx.set_x(30, 0xAA);
        assert_eq!(ctx.x[30], 0xAA);
    }
}
