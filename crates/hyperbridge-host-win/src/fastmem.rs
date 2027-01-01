//! Fastmem sobre VEH (Windows) — fundação do G1 (proposta §3.1).
//!
//! Modelo: uma região VA grande é reservada com `MEM_RESERVE` +
//! `PAGE_NOACCESS`. Acessos do JIT a `base + guest_offset` que tocam uma
//! página ainda não commitada disparam `STATUS_ACCESS_VIOLATION`; o
//! vectored handler commita a página (ponto de entrada do mapeamento
//! sob demanda a partir da page table de `hyperbridge-memory`) e deixa a
//! instrução que falhou tentar de novo. Falha em página já commitada
//! (violação real de proteção) ou fora da região **não** é mascarada:
//! o handler devolve `EXCEPTION_CONTINUE_SEARCH`.
//!
//! Este módulo é a única ilha `unsafe` do crate host — todo o resto da
//! fronteira continua seguro. Nada aqui conhece Dynarmic ou a page
//! table: ele só expõe a região e as primitivas de commit/protect para
//! o `hb-cpu`/`hb-mem` ligarem depois.

#![allow(unsafe_code)]

use std::sync::Mutex;

use hyperbridge_core::HostError;

use crate::{ALLOCATION_GRANULARITY, HOST_PAGE_SIZE};

#[cfg(windows)]
mod win {
    use std::ffi::c_void;

    pub const MEM_COMMIT: u32 = 0x1000;
    pub const MEM_RESERVE: u32 = 0x2000;
    pub const MEM_RELEASE: u32 = 0x8000;

    pub const PAGE_NOACCESS: u32 = 0x01;
    pub const PAGE_READONLY: u32 = 0x02;
    pub const PAGE_READWRITE: u32 = 0x04;
    pub const PAGE_EXECUTE_READ: u32 = 0x20;
    pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;

    pub const STATUS_ACCESS_VIOLATION: i32 = 0xC000_0005u32 as i32;
    pub const EXCEPTION_CONTINUE_EXECUTION: i32 = -1; // 0xFFFFFFFF
    pub const EXCEPTION_CONTINUE_SEARCH: i32 = 0;

    #[repr(C)]
    pub struct ExceptionRecord {
        pub code: i32,
        pub flags: u32,
        pub next: *mut ExceptionRecord,
        pub address: *mut c_void,
        pub number_parameters: u32,
        pub information: [usize; 15],
    }

    #[repr(C)]
    pub struct ExceptionPointers {
        pub exception_record: *mut ExceptionRecord,
        pub context: *mut c_void,
    }

    #[repr(C)]
    pub struct MemoryBasicInformation {
        pub base: *mut c_void,
        pub allocation_base: *mut c_void,
        pub allocation_protect: u32,
        pub partition_id: u16,
        pub region_size: usize,
        pub state: u32,
        pub protect: u32,
        pub kind: u32,
    }

    pub type VehHandler = unsafe extern "system" fn(*mut ExceptionPointers) -> i32;

    #[link(name = "kernel32")]
    extern "system" {
        pub fn VirtualAlloc(
            address: *mut u8,
            size: usize,
            allocation_type: u32,
            protect: u32,
        ) -> *mut u8;
        pub fn VirtualFree(address: *mut u8, size: usize, free_type: u32) -> i32;
        pub fn VirtualProtect(
            address: *mut u8,
            size: usize,
            new_protect: u32,
            old_protect: *mut u32,
        ) -> i32;
        pub fn VirtualQuery(
            address: *const u8,
            info: *mut MemoryBasicInformation,
            length: usize,
        ) -> usize;
        pub fn AddVectoredExceptionHandler(first: u32, handler: VehHandler) -> *mut c_void;
        pub fn RemoveVectoredExceptionHandler(handle: *mut c_void) -> u64;
        pub fn GetLastError() -> u32;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostProtection {
    NoAccess,
    ReadOnly,
    ReadWrite,
    ExecuteRead,
    ExecuteReadWrite,
}

impl HostProtection {
    #[cfg(windows)]
    const fn to_windows(self) -> u32 {
        match self {
            HostProtection::NoAccess => win::PAGE_NOACCESS,
            HostProtection::ReadOnly => win::PAGE_READONLY,
            HostProtection::ReadWrite => win::PAGE_READWRITE,
            HostProtection::ExecuteRead => win::PAGE_EXECUTE_READ,
            HostProtection::ExecuteReadWrite => win::PAGE_EXECUTE_READWRITE,
        }
    }
}

#[cfg(windows)]
fn page_chunk(addr: u64, remaining: usize) -> usize {
    let page_end = (addr | !(HOST_PAGE_SIZE as u64 - 1)).saturating_add(1);
    ((page_end - addr) as usize).min(remaining)
}

#[cfg(windows)]
fn host_protection_of(prot: hyperbridge_memory::PageProtection) -> HostProtection {
    match (prot.read, prot.write, prot.exec) {
        (true, true, true) => HostProtection::ExecuteReadWrite,
        (true, false, true) => HostProtection::ExecuteRead,
        (true, true, false) => HostProtection::ReadWrite,
        (true, false, false) => HostProtection::ReadOnly,
        _ => HostProtection::NoAccess,
    }
}

#[cfg(windows)]
struct RegionEntry {
    base: usize,
    len: usize,
}

#[cfg(windows)]
static REGIONS: Mutex<Vec<RegionEntry>> = Mutex::new(Vec::new());

fn host_err(code: &'static str, message: String) -> HostError {
    HostError::new("host-win", code, message)
}

#[cfg(windows)]
fn last_error_message(action: &str) -> HostError {
    let code = unsafe { win::GetLastError() };
    host_err(
        "win32_error",
        format!("{action} failed with GetLastError={code}"),
    )
}

#[cfg(windows)]
unsafe extern "system" fn veh_handler(pointers: *mut win::ExceptionPointers) -> i32 {
    if pointers.is_null() {
        return win::EXCEPTION_CONTINUE_SEARCH;
    }
    let record = unsafe { (*pointers).exception_record };
    if record.is_null() {
        return win::EXCEPTION_CONTINUE_SEARCH;
    }
    let (code, num_params, fault_addr) = unsafe {
        (
            (*record).code,
            (*record).number_parameters,
            (*record).information.get(1).copied().unwrap_or(0),
        )
    };
    if code != win::STATUS_ACCESS_VIOLATION || num_params < 2 || fault_addr == 0 {
        return win::EXCEPTION_CONTINUE_SEARCH;
    }
    let Ok(regions) = REGIONS.lock() else {
        return win::EXCEPTION_CONTINUE_SEARCH;
    };
    let Some(entry) = regions
        .iter()
        .find(|r| fault_addr >= r.base && fault_addr < r.base + r.len)
    else {
        return win::EXCEPTION_CONTINUE_SEARCH;
    };
    let _ = entry;
    let page = fault_addr & !(HOST_PAGE_SIZE - 1);
    let mut info = win::MemoryBasicInformation {
        base: std::ptr::null_mut(),
        allocation_base: std::ptr::null_mut(),
        allocation_protect: 0,
        partition_id: 0,
        region_size: 0,
        state: 0,
        protect: 0,
        kind: 0,
    };
    let queried = unsafe {
        win::VirtualQuery(
            page as *const u8,
            &mut info,
            std::mem::size_of::<win::MemoryBasicInformation>(),
        )
    };
    if queried == 0 || info.state == win::MEM_COMMIT {
        // Página já commitada: é uma violação real, não um miss de fastmem.
        return win::EXCEPTION_CONTINUE_SEARCH;
    }
    let committed = unsafe {
        win::VirtualAlloc(
            page as *mut u8,
            HOST_PAGE_SIZE,
            win::MEM_COMMIT,
            win::PAGE_READWRITE,
        )
    };
    if committed.is_null() {
        win::EXCEPTION_CONTINUE_SEARCH
    } else {
        win::EXCEPTION_CONTINUE_EXECUTION
    }
}

#[cfg(windows)]
struct RegionInner {
    base: *mut u8,
    handler: *mut std::ffi::c_void,
}

// SAFETY: a região é só`VirtualAlloc`d; o `base` é um endereço host
// comum. O tipo não é `Sync` porque `write_bytes` usa `&self` (o modelo
// fastmem pressupõe acessos concorrentes, mas o commit sob demanda via
// VEH é thread-safe no kernel; quem coordena é o dono da região).
pub struct FastMemRegion {
    #[cfg(windows)]
    inner: RegionInner,
    len: usize,
}

impl FastMemRegion {
    /// Reserva `size` bytes (arredondado p/ a granularidade de alocação)
    /// como `MEM_RESERVE`/`PAGE_NOACCESS` e registra o VEH de commit.
    pub fn reserve(size: usize) -> Result<Self, HostError> {
        #[cfg(not(windows))]
        {
            let _ = size;
            Err(host_err(
                "unsupported_os",
                "fastmem VEH requires Windows".to_string(),
            ))
        }
        #[cfg(windows)]
        {
            if size == 0 {
                return Err(host_err(
                    "invalid_size",
                    "fastmem region size must be non-zero".to_string(),
                ));
            }
            let rounded = size
                .checked_add(ALLOCATION_GRANULARITY - 1)
                .ok_or_else(|| host_err("invalid_size", "fastmem size overflow".to_string()))?
                & !(ALLOCATION_GRANULARITY - 1);
            let base = unsafe {
                win::VirtualAlloc(
                    std::ptr::null_mut(),
                    rounded,
                    win::MEM_RESERVE,
                    win::PAGE_NOACCESS,
                )
            };
            if base.is_null() {
                return Err(last_error_message("VirtualAlloc(MEM_RESERVE)"));
            }
            let handler = unsafe { win::AddVectoredExceptionHandler(1, veh_handler) };
            if handler.is_null() {
                unsafe { win::VirtualFree(base, 0, win::MEM_RELEASE) };
                return Err(last_error_message("AddVectoredExceptionHandler"));
            }
            REGIONS
                .lock()
                .map_err(|_| host_err("lock_poisoned", "fastmem registry poisoned".to_string()))?
                .push(RegionEntry {
                    base: base as usize,
                    len: rounded,
                });
            Ok(FastMemRegion {
                inner: RegionInner { base, handler },
                len: rounded,
            })
        }
    }

    /// Base VA host da região (válida enquanto a região viver). É o
    /// ponteiro que o backend JIT soma ao endereço guest virtual.
    pub fn base(&self) -> *mut u8 {
        #[cfg(windows)]
        {
            self.inner.base
        }
        #[cfg(not(windows))]
        {
            std::ptr::null_mut()
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Ponteiro host para `offset` dentro da região.
    ///
    /// # Safety
    /// `offset` deve estar dentro da região e o chamador é responsável
    /// por sincronizar acessos concorrentes ao mesmo endereço.
    pub unsafe fn ptr_at(&self, offset: usize) -> *mut u8 {
        debug_assert!(offset < self.len);
        unsafe { self.base().add(offset) }
    }

    /// Escreve `data` em `offset`; páginas ainda em `MEM_RESERVE` são
    /// commitadas pelo VEH no primeiro toque.
    pub fn write_bytes(&self, offset: usize, data: &[u8]) -> Result<(), HostError> {
        #[cfg(not(windows))]
        {
            let _ = (offset, data);
            Err(host_err(
                "unsupported_os",
                "fastmem requires Windows".to_string(),
            ))
        }
        #[cfg(windows)]
        {
            let end = offset.checked_add(data.len()).ok_or_else(|| {
                host_err("invalid_range", "fastmem write range overflows".to_string())
            })?;
            if end > self.len {
                return Err(host_err(
                    "invalid_range",
                    format!(
                        "fastmem write [{offset}, {end}) exceeds region {} bytes",
                        self.len
                    ),
                ));
            }
            unsafe {
                std::ptr::copy_nonoverlapping(data.as_ptr(), self.base().add(offset), data.len());
            }
            Ok(())
        }
    }

    /// Lê para `out` a partir de `offset` (commitando via VEH se preciso).
    pub fn read_bytes(&self, offset: usize, out: &mut [u8]) -> Result<(), HostError> {
        #[cfg(not(windows))]
        {
            let _ = (offset, out);
            Err(host_err(
                "unsupported_os",
                "fastmem requires Windows".to_string(),
            ))
        }
        #[cfg(windows)]
        {
            let end = offset.checked_add(out.len()).ok_or_else(|| {
                host_err("invalid_range", "fastmem read range overflows".to_string())
            })?;
            if end > self.len {
                return Err(host_err(
                    "invalid_range",
                    format!(
                        "fastmem read [{offset}, {end}) exceeds region {} bytes",
                        self.len
                    ),
                ));
            }
            unsafe {
                std::ptr::copy_nonoverlapping(self.base().add(offset), out.as_mut_ptr(), out.len());
            }
            Ok(())
        }
    }

    /// Muda a proteção de páginas **já commitadas** em `[offset, offset+len)`.
    pub fn protect_range(
        &self,
        offset: usize,
        len: usize,
        protection: HostProtection,
    ) -> Result<(), HostError> {
        #[cfg(not(windows))]
        {
            let _ = (offset, len, protection);
            Err(host_err(
                "unsupported_os",
                "fastmem requires Windows".to_string(),
            ))
        }
        #[cfg(windows)]
        {
            if offset >= self.len || offset + len > self.len {
                return Err(host_err(
                    "invalid_range",
                    "fastmem protect range outside region".to_string(),
                ));
            }
            let mut old: u32 = 0;
            let ok = unsafe {
                win::VirtualProtect(
                    self.base().add(offset),
                    len,
                    protection.to_windows(),
                    &mut old,
                )
            };
            if ok == 0 {
                Err(last_error_message("VirtualProtect"))
            } else {
                Ok(())
            }
        }
    }

    /// Espelha `[guest_addr, guest_addr+len)` da page table para a região
    /// fastmem no mesmo **offset** (`host_base + guest_vaddr`, o modelo da
    /// proposta §3.1), commitando as páginas por VEH e reaplicando a
    /// proteção guest de cada página ao final. A page table continua
    /// fonte da verdade; endereço não mapeado na page table é erro,
    /// nunca commit cego.
    pub fn sync_in(
        &self,
        memory: &hyperbridge_memory::GuestMemory,
        guest_addr: u64,
        len: usize,
    ) -> Result<(), HostError> {
        #[cfg(not(windows))]
        {
            let _ = (memory, guest_addr, len);
            Err(host_err(
                "unsupported_os",
                "fastmem requires Windows".to_string(),
            ))
        }
        #[cfg(windows)]
        {
            self.sync_in_inner(memory, guest_addr, len)
        }
    }

    /// Espelha de volta ao `GuestMemory` (caminho inverso do `sync_in`):
    /// drena o que um JIT escreveu na região durante uma fatia.
    pub fn sync_out(
        &self,
        memory: &mut hyperbridge_memory::GuestMemory,
        guest_addr: u64,
        len: usize,
    ) -> Result<(), HostError> {
        #[cfg(not(windows))]
        {
            let _ = (memory, guest_addr, len);
            Err(host_err(
                "unsupported_os",
                "fastmem requires Windows".to_string(),
            ))
        }
        #[cfg(windows)]
        {
            self.sync_out_inner(memory, guest_addr, len)
        }
    }

    #[cfg(windows)]
    fn sync_offset(&self, guest_addr: u64, len: usize) -> Result<usize, HostError> {
        let offset = guest_addr as usize;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| host_err("invalid_range", "fastmem sync range overflows".to_string()))?;
        if end > self.len {
            return Err(host_err(
                "invalid_range",
                format!(
                    "fastmem sync [{offset}, {end}) exceeds region {} bytes",
                    self.len
                ),
            ));
        }
        Ok(offset)
    }

    #[cfg(windows)]
    fn sync_in_inner(
        &self,
        memory: &hyperbridge_memory::GuestMemory,
        guest_addr: u64,
        len: usize,
    ) -> Result<(), HostError> {
        let offset = self.sync_offset(guest_addr, len)?;
        let mut done = 0usize;
        while done < len {
            let cur_addr = guest_addr + done as u64;
            let chunk = page_chunk(cur_addr, len - done);
            let chunk_offset = offset + done;
            let prot = memory.protection(cur_addr).ok_or_else(|| {
                host_err(
                    "guest_unmapped",
                    format!("guest address {cur_addr:#x} is not mapped in page table"),
                )
            })?;
            let mut buf = vec![0u8; chunk];
            memory.read_bytes(cur_addr, &mut buf).map_err(|e| {
                host_err("guest_unmapped", format!("sync_in at {cur_addr:#x}: {e}"))
            })?;
            // RW temporário p/ escrever mesmo se a página já estiver com
            // a proteção guest aplicada (ex.: RX de um sync anterior).
            let page_start = chunk_offset & !(HOST_PAGE_SIZE - 1);
            let _ = self.protect_range(page_start, HOST_PAGE_SIZE, HostProtection::ReadWrite);
            self.write_bytes(chunk_offset, &buf)?;
            self.protect_range(page_start, HOST_PAGE_SIZE, host_protection_of(prot))?;
            done += chunk;
        }
        Ok(())
    }

    #[cfg(windows)]
    fn sync_out_inner(
        &self,
        memory: &mut hyperbridge_memory::GuestMemory,
        guest_addr: u64,
        len: usize,
    ) -> Result<(), HostError> {
        let offset = self.sync_offset(guest_addr, len)?;
        let mut done = 0usize;
        while done < len {
            let cur_addr = guest_addr + done as u64;
            let chunk = page_chunk(cur_addr, len - done);
            if memory.protection(cur_addr).is_none() {
                return Err(host_err(
                    "guest_unmapped",
                    format!("guest address {cur_addr:#x} is not mapped in page table"),
                ));
            }
            let mut buf = vec![0u8; chunk];
            self.read_bytes(offset + done, &mut buf)?;
            memory.write_bytes(cur_addr, &buf).map_err(|e| {
                host_err(
                    "guest_write_denied",
                    format!("sync_out at {cur_addr:#x}: {e}"),
                )
            })?;
            done += chunk;
        }
        Ok(())
    }

    /// Bytes atualmente commitados (diagnóstico/teste).
    pub fn committed_bytes(&self) -> usize {
        #[cfg(not(windows))]
        {
            0
        }
        #[cfg(windows)]
        {
            let mut total = 0usize;
            let mut addr = self.inner.base as usize;
            let end = addr + self.len;
            while addr < end {
                let mut info = win::MemoryBasicInformation {
                    base: std::ptr::null_mut(),
                    allocation_base: std::ptr::null_mut(),
                    allocation_protect: 0,
                    partition_id: 0,
                    region_size: 0,
                    state: 0,
                    protect: 0,
                    kind: 0,
                };
                let queried = unsafe {
                    win::VirtualQuery(
                        addr as *const u8,
                        &mut info,
                        std::mem::size_of::<win::MemoryBasicInformation>(),
                    )
                };
                if queried == 0 {
                    break;
                }
                if info.state == win::MEM_COMMIT {
                    total += info.region_size;
                }
                addr += info.region_size.max(HOST_PAGE_SIZE);
            }
            total
        }
    }
}

#[cfg(windows)]
impl Drop for FastMemRegion {
    fn drop(&mut self) {
        if let Ok(mut regions) = REGIONS.lock() {
            regions.retain(|r| r.base != self.inner.base as usize);
        }
        unsafe {
            win::RemoveVectoredExceptionHandler(self.inner.handler);
            win::VirtualFree(self.inner.base, 0, win::MEM_RELEASE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn write_then_read_commits_pages_on_demand() {
        let region = FastMemRegion::reserve(1 << 20).unwrap();
        assert!(!region.base().is_null());
        assert_eq!(region.committed_bytes(), 0);

        region.write_bytes(0, b"hello fastmem").unwrap();
        assert!(region.committed_bytes() >= HOST_PAGE_SIZE);

        let mut buf = [0u8; 13];
        region.read_bytes(0, &mut buf).unwrap();
        assert_eq!(&buf, b"hello fastmem");

        // Página distante, ainda reservada: o VEH commita no toque.
        region.write_bytes(0x1_0000, b"far").unwrap();
        let mut far = [0u8; 3];
        region.read_bytes(0x1_0000, &mut far).unwrap();
        assert_eq!(&far, b"far");
        assert!(region.committed_bytes() >= 2 * HOST_PAGE_SIZE);
    }

    #[cfg(windows)]
    #[test]
    fn protect_range_and_bounds() {
        let region = FastMemRegion::reserve(1 << 20).unwrap();
        region.write_bytes(0x2000, b"data").unwrap();
        region
            .protect_range(0x2000, HOST_PAGE_SIZE, HostProtection::ReadOnly)
            .unwrap();
        let mut buf = [0u8; 4];
        region.read_bytes(0x2000, &mut buf).unwrap();
        assert_eq!(&buf, b"data");
        region
            .protect_range(0x2000, HOST_PAGE_SIZE, HostProtection::ReadWrite)
            .unwrap();

        assert!(region.write_bytes(region.len() - 2, b"toolong").is_err());
        assert!(region.read_bytes(region.len() - 2, &mut [0u8; 8]).is_err());
        assert!(FastMemRegion::reserve(0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn sync_mirrors_page_table_in_and_out() {
        use hyperbridge_memory::{GuestMemory, PageProtection};

        let region = FastMemRegion::reserve(8 << 20).unwrap();
        let mut mem = GuestMemory::new();
        mem.map_zeroed(0x400000, 4096, PageProtection::ALL).unwrap();
        mem.write_bytes(0x400000, &[1, 2, 3, 4]).unwrap();
        mem.protect(0x400000, 4096, PageProtection::READ_EXEC)
            .unwrap();
        mem.map_zeroed(0x401000, 4096, PageProtection::READ_WRITE)
            .unwrap();
        mem.write_bytes(0x401000, b"data").unwrap();

        assert_eq!(region.committed_bytes(), 0);
        region.sync_in(&mem, 0x400000, 0x2000).unwrap();
        let mut code = [0u8; 4];
        region.read_bytes(0x400000, &mut code).unwrap();
        assert_eq!(code, [1, 2, 3, 4]);
        let mut data = [0u8; 4];
        region.read_bytes(0x401000, &mut data).unwrap();
        assert_eq!(&data, b"data");

        // JIT escreve na região (página RW); sync_out drena p/ page table.
        region.write_bytes(0x401000, b"JIT!").unwrap();
        region.sync_out(&mut mem, 0x401000, 4).unwrap();
        let mut back = [0u8; 4];
        mem.read_bytes(0x401000, &mut back).unwrap();
        assert_eq!(&back, b"JIT!");

        // Endereço fora da page table: erro, nunca commit cego.
        assert!(region.sync_in(&mem, 0x500000, 16).is_err());
    }

    #[cfg(not(windows))]
    #[test]
    fn reserve_is_unsupported_off_windows() {
        assert!(FastMemRegion::reserve(4096).is_err());
    }
}
