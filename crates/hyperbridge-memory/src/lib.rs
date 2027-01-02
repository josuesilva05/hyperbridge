//! Espaço de endereços guest paginado em 4 KB.
//!
//! Esta é a implementação inicial (page table em software) usada para provar
//! contratos e testes do G1. O fastmem/VEH do Windows entra como otimização
//! posterior, atrás da mesma API de `GuestMemory`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use hyperbridge_core::AccessType;

pub const PAGE_SIZE: u64 = 4096;
pub const PAGE_MASK: u64 = PAGE_SIZE - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageProtection {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl PageProtection {
    pub const NONE: Self = Self::new(false, false, false);
    pub const READ: Self = Self::new(true, false, false);
    pub const WRITE: Self = Self::new(false, true, false);
    pub const EXEC: Self = Self::new(false, false, true);
    pub const READ_WRITE: Self = Self::new(true, true, false);
    pub const READ_EXEC: Self = Self::new(true, false, true);
    pub const ALL: Self = Self::new(true, true, true);

    pub const fn new(read: bool, write: bool, exec: bool) -> Self {
        Self { read, write, exec }
    }

    pub const fn allows(&self, access: AccessType) -> bool {
        match access {
            AccessType::Read => self.read,
            AccessType::Write => self.write,
            AccessType::Execute => self.exec,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryError {
    Unmapped { addr: u64, access: AccessType },
    PermissionDenied { addr: u64, access: AccessType },
    AlreadyMapped { addr: u64 },
    RegionNotFound { addr: u64 },
    InvalidAlignment { addr: u64, align: u64 },
    InvalidSize,
    AddressOverflow { addr: u64, size: u64 },
}

impl fmt::Display for MemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemoryError::Unmapped { addr, access } => {
                write!(f, "unmapped guest address {addr:#x} on {access:?}")
            }
            MemoryError::PermissionDenied { addr, access } => {
                write!(f, "permission denied at {addr:#x} on {access:?}")
            }
            MemoryError::AlreadyMapped { addr } => {
                write!(f, "guest address {addr:#x} already mapped")
            }
            MemoryError::RegionNotFound { addr } => {
                write!(f, "guest region containing {addr:#x} not fully mapped")
            }
            MemoryError::InvalidAlignment { addr, align } => {
                write!(f, "guest address {addr:#x} is not aligned to {align:#x}")
            }
            MemoryError::InvalidSize => write!(f, "guest mapping size must be non-zero"),
            MemoryError::AddressOverflow { addr, size } => {
                write!(f, "guest range {addr:#x}+{size:#x} overflows")
            }
        }
    }
}

impl std::error::Error for MemoryError {}

#[derive(Debug, Clone)]
struct Page {
    data: Box<[u8; PAGE_SIZE as usize]>,
    protection: PageProtection,
}

impl Page {
    fn zeroed(protection: PageProtection) -> Self {
        Self {
            data: Box::new([0u8; PAGE_SIZE as usize]),
            protection,
        }
    }
}

/// Memória guest com mapa de páginas de 4 KB.
#[derive(Debug, Clone, Default)]
pub struct GuestMemory {
    pages: BTreeMap<u64, Page>,
    generation: u64,
    /// Faixas de páginas alteradas desde a última drenagem: mapeamentos,
    /// desmapeamentos, mudanças de proteção e escritas em páginas executáveis.
    /// O executor usa para invalidar traduções do JIT nessas faixas.
    dirty: Vec<(u64, u64)>,
}

impl GuestMemory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Contador incrementado a cada mudança de mapa/permissões
    /// (`map_zeroed`, `unmap`, `protect`). Consumidores que derivam
    /// estruturas do mapa (ex.: page table do JIT) usam para saber
    /// quando reconstruir. `write_bytes` não altera a geração.
    /// Cópia independente das páginas (snapshot de fork; conteúdo copiado
    /// página a página — COW fino ficaria para uma versão futura).
    pub fn snapshot(&self) -> GuestMemory {
        self.clone()
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Marca `[start, end)` (alinhado a página) como alterado.
    fn mark_dirty(&mut self, start: u64, end: u64) {
        if start < end {
            self.dirty.push((start, end));
        }
    }

    /// Drena as faixas alteradas desde a última chamada, ordenadas e
    /// coalescidas (intervalos `[início, fim)` alinhados a página).
    pub fn take_dirty_ranges(&mut self) -> Vec<(u64, u64)> {
        if self.dirty.is_empty() {
            return Vec::new();
        }
        let mut ranges = std::mem::take(&mut self.dirty);
        ranges.sort_unstable();
        let mut out: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            match out.last_mut() {
                Some(last) if start <= last.1 => {
                    if end > last.1 {
                        last.1 = end;
                    }
                }
                _ => out.push((start, end)),
            }
        }
        out
    }

    /// Descarta as faixas alteradas sem processá-las (ex.: troca de
    /// espaço de endereços, quando o cache do JIT é limpo por inteiro).
    pub fn clear_dirty(&mut self) {
        self.dirty.clear();
    }

    fn validate_region(addr: u64, size: u64) -> Result<u64, MemoryError> {
        if size == 0 {
            return Err(MemoryError::InvalidSize);
        }
        if addr & PAGE_MASK != 0 {
            return Err(MemoryError::InvalidAlignment {
                addr,
                align: PAGE_SIZE,
            });
        }
        if size & PAGE_MASK != 0 {
            return Err(MemoryError::InvalidAlignment {
                addr: size,
                align: PAGE_SIZE,
            });
        }
        addr.checked_add(size)
            .ok_or(MemoryError::AddressOverflow { addr, size })
    }

    /// Mapeia `[addr, addr + size)` com páginas zeradas e as permissões dadas.
    pub fn map_zeroed(
        &mut self,
        addr: u64,
        size: u64,
        protection: PageProtection,
    ) -> Result<(), MemoryError> {
        let end = Self::validate_region(addr, size)?;
        if let Some((&existing, _)) = self.pages.range(addr..end).next() {
            return Err(MemoryError::AlreadyMapped { addr: existing });
        }
        let mut cursor = addr;
        while cursor < end {
            self.pages.insert(cursor, Page::zeroed(protection));
            cursor += PAGE_SIZE;
        }
        self.mark_dirty(addr, end);
        self.generation = self.generation.wrapping_add(1);
        Ok(())
    }

    /// Remove o mapeamento de `[addr, addr + size)`. Páginas já ausentes são ignoradas.
    pub fn unmap(&mut self, addr: u64, size: u64) -> Result<(), MemoryError> {
        let end = Self::validate_region(addr, size)?;
        let keys: Vec<u64> = self.pages.range(addr..end).map(|(&k, _)| k).collect();
        if let (Some(first), Some(last)) = (keys.first(), keys.last()) {
            self.mark_dirty(*first, last + PAGE_SIZE);
        }
        for key in keys {
            self.pages.remove(&key);
        }
        self.generation = self.generation.wrapping_add(1);
        Ok(())
    }

    /// Altera a proteção de uma região que precisa estar inteiramente mapeada.
    pub fn protect(
        &mut self,
        addr: u64,
        size: u64,
        protection: PageProtection,
    ) -> Result<(), MemoryError> {
        let end = Self::validate_region(addr, size)?;
        let mut cursor = addr;
        while cursor < end {
            if !self.pages.contains_key(&cursor) {
                return Err(MemoryError::RegionNotFound { addr: cursor });
            }
            cursor += PAGE_SIZE;
        }
        for (_, page) in self.pages.range_mut(addr..end) {
            page.protection = protection;
        }
        self.mark_dirty(addr, end);
        self.generation = self.generation.wrapping_add(1);
        Ok(())
    }

    pub fn is_mapped(&self, addr: u64) -> bool {
        self.pages.contains_key(&(addr & !PAGE_MASK))
    }

    pub fn protection(&self, addr: u64) -> Option<PageProtection> {
        self.pages.get(&(addr & !PAGE_MASK)).map(|p| p.protection)
    }

    /// Intervalo `[início, fim)` de páginas mapeadas (menor/maior página),
    /// ou `None` se nada está mapeado. Buracos internos são ignorados —
    /// quem consome deve checar `is_mapped` por página.
    pub fn mapped_range(&self) -> Option<(u64, u64)> {
        let first = *self.pages.keys().next()?;
        let last = *self.pages.keys().next_back()?;
        Some((first, last + PAGE_SIZE))
    }

    /// Ponteiro host para os 4 KB da página mapeada que contém `addr`,
    /// ou `None` se a página não está mapeada.
    ///
    /// O ponteiro permanece válido enquanto a página existir no mapa
    /// (não é invalidado por `write_bytes`/`protect`; é invalidado por
    /// `unmap` e por remapeamento via `map_zeroed` no mesmo endereço).
    /// Serve p/ montar `page_table` de JIT (fastmem por página).
    pub fn page_host_ptr(&self, addr: u64) -> Option<*const u8> {
        self.pages
            .get(&(addr & !PAGE_MASK))
            .map(|page| page.data.as_ptr())
    }

    /// Itera páginas mapeadas: `(endereço da página, ponteiro host, proteção)`.
    /// Ordem crescente de endereço. O ponteiro vale enquanto a página existir.
    pub fn iter_pages(&self) -> impl Iterator<Item = (u64, *const u8, PageProtection)> + '_ {
        self.pages
            .iter()
            .map(|(&addr, page)| (addr, page.data.as_ptr(), page.protection))
    }

    pub fn mapped_pages(&self) -> usize {
        self.pages.len()
    }

    pub fn mapped_bytes(&self) -> u64 {
        self.pages.len() as u64 * PAGE_SIZE
    }

    /// Valida que todas as páginas de `[addr, addr + len)` estão mapeadas e permitem o acesso.
    pub fn validate_access(
        &self,
        addr: u64,
        len: u64,
        access: AccessType,
    ) -> Result<(), MemoryError> {
        if len == 0 {
            return Ok(());
        }
        let end = addr
            .checked_add(len)
            .ok_or(MemoryError::AddressOverflow { addr, size: len })?;
        let mut page = addr & !PAGE_MASK;
        while page < end {
            let entry = self
                .pages
                .get(&page)
                .ok_or(MemoryError::Unmapped { addr: page, access })?;
            if !entry.protection.allows(access) {
                return Err(MemoryError::PermissionDenied { addr: page, access });
            }
            page = page
                .checked_add(PAGE_SIZE)
                .ok_or(MemoryError::AddressOverflow { addr, size: len })?;
        }
        Ok(())
    }

    pub fn read_bytes(&self, addr: u64, out: &mut [u8]) -> Result<(), MemoryError> {
        if out.is_empty() {
            return Ok(());
        }
        let len = out.len() as u64;
        addr.checked_add(len)
            .ok_or(MemoryError::AddressOverflow { addr, size: len })?;
        let mut offset = 0usize;
        let mut cursor = addr;
        while offset < out.len() {
            let page_base = cursor & !PAGE_MASK;
            let page_offset = (cursor - page_base) as usize;
            let page = self.pages.get(&page_base).ok_or(MemoryError::Unmapped {
                addr: cursor,
                access: AccessType::Read,
            })?;
            if !page.protection.read {
                return Err(MemoryError::PermissionDenied {
                    addr: cursor,
                    access: AccessType::Read,
                });
            }
            let take = (page.data.len() - page_offset).min(out.len() - offset);
            out[offset..offset + take].copy_from_slice(&page.data[page_offset..page_offset + take]);
            offset += take;
            if offset < out.len() {
                cursor = cursor
                    .checked_add(take as u64)
                    .ok_or(MemoryError::AddressOverflow { addr, size: len })?;
            }
        }
        Ok(())
    }

    pub fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
        if data.is_empty() {
            return Ok(());
        }
        let len = data.len() as u64;
        addr.checked_add(len)
            .ok_or(MemoryError::AddressOverflow { addr, size: len })?;
        let mut offset = 0usize;
        let mut cursor = addr;
        while offset < data.len() {
            let page_base = cursor & !PAGE_MASK;
            let page_offset = (cursor - page_base) as usize;
            let page = self
                .pages
                .get_mut(&page_base)
                .ok_or(MemoryError::Unmapped {
                    addr: cursor,
                    access: AccessType::Write,
                })?;
            if !page.protection.write {
                return Err(MemoryError::PermissionDenied {
                    addr: cursor,
                    access: AccessType::Write,
                });
            }
            let take = (page.data.len() - page_offset).min(data.len() - offset);
            page.data[page_offset..page_offset + take]
                .copy_from_slice(&data[offset..offset + take]);
            let executable = page.protection.exec;
            offset += take;
            if executable {
                self.dirty.push((page_base, page_base + PAGE_SIZE));
            }
            if offset < data.len() {
                cursor = cursor
                    .checked_add(take as u64)
                    .ok_or(MemoryError::AddressOverflow { addr, size: len })?;
            }
        }
        Ok(())
    }

    pub fn read_u32(&self, addr: u64) -> Result<u32, MemoryError> {
        let mut bytes = [0u8; 4];
        self.read_bytes(addr, &mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    pub fn write_u32(&mut self, addr: u64, value: u32) -> Result<(), MemoryError> {
        self.write_bytes(addr, &value.to_le_bytes())
    }

    pub fn read_u64(&self, addr: u64) -> Result<u64, MemoryError> {
        let mut bytes = [0u8; 8];
        self.read_bytes(addr, &mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    pub fn write_u64(&mut self, addr: u64, value: u64) -> Result<(), MemoryError> {
        self.write_bytes(addr, &value.to_le_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_write_read_and_cross_page() {
        let mut mem = GuestMemory::new();
        mem.map_zeroed(0x1000, PAGE_SIZE * 2, PageProtection::READ_WRITE)
            .unwrap();
        assert_eq!(mem.mapped_pages(), 2);

        mem.write_u64(0x1FFC, 0x1122_3344_5566_7788).unwrap();
        assert_eq!(mem.read_u64(0x1FFC).unwrap(), 0x1122_3344_5566_7788);

        mem.write_bytes(0x1FFE, &[0xAA, 0xBB, 0xCC, 0xDD]).unwrap();
        let mut out = [0u8; 4];
        mem.read_bytes(0x1FFE, &mut out).unwrap();
        assert_eq!(out, [0xAA, 0xBB, 0xCC, 0xDD]);
    }

    #[test]
    fn permissions_are_enforced() {
        let mut mem = GuestMemory::new();
        mem.map_zeroed(0x2000, PAGE_SIZE, PageProtection::READ)
            .unwrap();
        assert_eq!(
            mem.write_bytes(0x2000, &[1]),
            Err(MemoryError::PermissionDenied {
                addr: 0x2000,
                access: AccessType::Write
            })
        );
        mem.protect(0x2000, PAGE_SIZE, PageProtection::READ_WRITE)
            .unwrap();
        mem.write_bytes(0x2000, &[1]).unwrap();
        assert_eq!(mem.read_bytes(0x2000, &mut [0u8; 1]).unwrap(), ());
    }

    #[test]
    fn unmapped_and_alignment_errors() {
        let mut mem = GuestMemory::new();
        assert_eq!(
            mem.read_u32(0x3000),
            Err(MemoryError::Unmapped {
                addr: 0x3000,
                access: AccessType::Read
            })
        );
        assert_eq!(
            mem.map_zeroed(0x3001, PAGE_SIZE, PageProtection::READ),
            Err(MemoryError::InvalidAlignment {
                addr: 0x3001,
                align: PAGE_SIZE
            })
        );
        assert_eq!(
            mem.map_zeroed(0x3000, 0, PageProtection::READ),
            Err(MemoryError::InvalidSize)
        );
    }

    #[test]
    fn overlaps_and_protect_require_full_region() {
        let mut mem = GuestMemory::new();
        mem.map_zeroed(0x4000, PAGE_SIZE, PageProtection::READ)
            .unwrap();
        assert_eq!(
            mem.map_zeroed(0x4000, PAGE_SIZE, PageProtection::READ_WRITE),
            Err(MemoryError::AlreadyMapped { addr: 0x4000 })
        );
        assert_eq!(
            mem.protect(0x4000, PAGE_SIZE * 2, PageProtection::ALL),
            Err(MemoryError::RegionNotFound { addr: 0x5000 })
        );
        mem.unmap(0x4000, PAGE_SIZE).unwrap();
        assert!(!mem.is_mapped(0x4000));
        assert_eq!(mem.mapped_bytes(), 0);
    }
    #[test]
    fn dirty_ranges_track_map_protect_unmap_and_exec_writes() {
        let mut mem = GuestMemory::new();
        assert!(mem.take_dirty_ranges().is_empty());
        mem.map_zeroed(0x10000, PAGE_SIZE * 2, PageProtection::READ_WRITE)
            .unwrap();
        assert_eq!(mem.take_dirty_ranges(), vec![(0x10000, 0x12000)]);
        assert!(mem.take_dirty_ranges().is_empty());
        // Escrita em página não executável não marca (não invalida JIT).
        mem.write_bytes(0x10000, &[1, 2, 3]).unwrap();
        assert!(mem.take_dirty_ranges().is_empty());
        // Mudança de proteção marca a faixa.
        mem.protect(0x11000, PAGE_SIZE, PageProtection::READ_WRITE)
            .unwrap();
        assert_eq!(mem.take_dirty_ranges(), vec![(0x11000, 0x12000)]);
        // Escrita em página executável marca (código modificado).
        mem.protect(0x10000, PAGE_SIZE, PageProtection::ALL)
            .unwrap();
        assert_eq!(mem.take_dirty_ranges(), vec![(0x10000, 0x11000)]);
        mem.write_bytes(0x10008, &[0xC0, 0x03]).unwrap();
        assert_eq!(mem.take_dirty_ranges(), vec![(0x10000, 0x11000)]);
        // Unmap marca só as páginas presentes e coalesce adjacentes.
        mem.unmap(0x10000, PAGE_SIZE * 4).unwrap();
        assert_eq!(mem.take_dirty_ranges(), vec![(0x10000, 0x12000)]);
        assert!(mem.take_dirty_ranges().is_empty());
    }
}
