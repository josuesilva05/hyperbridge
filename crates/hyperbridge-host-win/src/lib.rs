//! Fronteira do host Windows.
//!
//! Expõe constantes/capacidades do host e, no módulo `fastmem`, a única
//! ilha `unsafe` do workspace até aqui: região VA reservada + VEH de
//! commit sob demanda (fundação G1). DXGI/janela/timers entram aqui depois.

pub mod angle;
pub mod fastmem;
pub mod window;

use hyperbridge_core::HostError;

pub const HOST_PAGE_SIZE: usize = 4096;
/// Granularidade de reserva/mapeamento do Windows (64 KB).
pub const ALLOCATION_GRANULARITY: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCapabilities {
    pub os: &'static str,
    pub page_size: usize,
    pub allocation_granularity: usize,
}

pub fn init() -> Result<HostCapabilities, HostError> {
    #[cfg(not(windows))]
    {
        Err(HostError::new(
            "host-win",
            "unsupported_os",
            "HyperBridge host-win requires Windows",
        ))
    }
    #[cfg(windows)]
    {
        Ok(HostCapabilities {
            os: "windows",
            page_size: HOST_PAGE_SIZE,
            allocation_granularity: ALLOCATION_GRANULARITY,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn capabilities_are_initialized_on_windows() {
        let caps = init().unwrap();
        assert_eq!(caps.os, "windows");
        assert_eq!(caps.page_size, 4096);
        assert_eq!(caps.allocation_granularity, 65536);
    }

    #[cfg(not(windows))]
    #[test]
    fn init_rejects_non_windows() {
        assert!(init().is_err());
    }
}
