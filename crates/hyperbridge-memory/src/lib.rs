//! Espaço de endereços guest paginado em 4 KB.
//!
//! Esta é a implementação inicial (page table em software) usada para provar
//! contratos e testes do G1. O fastmem/VEH do Windows entra como otimização
//! posterior, atrás da mesma API de `GuestMemory`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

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

type PageBuf = [AtomicU8; PAGE_SIZE as usize];

fn zero_page_buf() -> Arc<PageBuf> {
    Arc::new(std::array::from_fn(|_| AtomicU8::new(0)))
}

fn copy_page_buf(src: &PageBuf) -> Arc<PageBuf> {
    Arc::new(std::array::from_fn(|i| {
        AtomicU8::new(src[i].load(Ordering::Relaxed))
    }))
}

fn read_page_buf(buf: &PageBuf, offset: usize, out: &mut [u8]) {
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = buf[offset + i].load(Ordering::Relaxed);
    }
}

fn write_page_buf(buf: &PageBuf, offset: usize, data: &[u8]) {
    for (i, byte) in data.iter().enumerate() {
        buf[offset + i].store(*byte, Ordering::Relaxed);
    }
}

/// Página física compartilhável entre mapeamentos `MAP_SHARED` (inclusive
/// entre processos snapshotados no fork) e o estado do memfd. Os bytes usam
/// `AtomicU8` para permitir leitura/escrita segura por aliases; o fastmem do
/// JIT continua usando o ponteiro host direto (mesmo layout de `u8`).
#[derive(Clone)]
pub struct SharedPage {
    data: Arc<PageBuf>,
}

impl fmt::Debug for SharedPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedPage").finish_non_exhaustive()
    }
}

impl Default for SharedPage {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl SharedPage {
    pub fn zeroed() -> Self {
        Self {
            data: zero_page_buf(),
        }
    }

    pub fn read_bytes(&self, offset: usize, out: &mut [u8]) {
        for (i, slot) in out.iter_mut().enumerate() {
            let pos = offset + i;
            *slot = if pos < PAGE_SIZE as usize {
                self.data[pos].load(Ordering::Relaxed)
            } else {
                0
            };
        }
    }

    pub fn write_bytes(&self, offset: usize, data: &[u8]) {
        let limit = (PAGE_SIZE as usize).saturating_sub(offset);
        let n = limit.min(data.len());
        write_page_buf(&self.data, offset, &data[..n]);
    }

    pub fn fill(&self, value: u8) {
        for slot in self.data.iter() {
            slot.store(value, Ordering::Relaxed);
        }
    }

    pub fn fill_range(&self, start: usize, end: usize, value: u8) {
        let end = end.min(PAGE_SIZE as usize);
        for slot in self.data.iter().take(end).skip(start.min(end)) {
            slot.store(value, Ordering::Relaxed);
        }
    }
}

#[derive(Clone)]
struct Page {
    /// Buffer da página: compartilhado por fork (COW) ou por arquivo
    /// (`shared == true`, `MAP_SHARED`). Em COW, `Arc::strong_count > 1`
    /// dispara cópia no primeiro store; páginas `shared` escrevem direto no
    /// buffer comum e nunca fazem COW.
    data: Arc<PageBuf>,
    protection: PageProtection,
    shared: bool,
}

impl fmt::Debug for Page {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Page")
            .field("protection", &self.protection)
            .field("shared", &self.shared)
            .finish_non_exhaustive()
    }
}

impl Page {
    fn zeroed(protection: PageProtection) -> Self {
        Self {
            data: zero_page_buf(),
            protection,
            shared: false,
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
    /// Snapshot de fork com **COW por página**: os buffers são `Arc`
    /// compartilhados; a primeira escrita de cada lado (via JIT ou
    /// `write_bytes`) copia só aquela página. Incrementa a geração do pai
    /// para que o executor refaça a page table (retirando as entradas de
    /// escrita das páginas compartilhadas).
    pub fn snapshot(&mut self) -> GuestMemory {
        let mut copy = self.clone();
        // O filho começa sem faixas sujas: seu executor limpa o cache inteiro
        // ao trocar de espaço e vai reconstruir a page table do zero.
        copy.dirty.clear();
        if !self.pages.is_empty() {
            self.generation = self.generation.wrapping_add(1);
        }
        copy
    }

    /// Se a página em `addr` é um mapeamento compartilhado (`MAP_SHARED`),
    /// devolve o handle para a mesma página física (para preservar a
    /// identidade em `mremap`).
    pub fn shared_page_handle(&self, addr: u64) -> Option<SharedPage> {
        let page = self.pages.get(&(addr & !PAGE_MASK))?;
        page.shared.then(|| SharedPage {
            data: Arc::clone(&page.data),
        })
    }

    /// `true` se a página que contém `addr` é um buffer COW compartilhado
    /// (pai e filho após fork).
    pub fn is_cow_shared(&self, addr: u64) -> bool {
        self.pages
            .get(&(addr & !PAGE_MASK))
            .is_some_and(|page| !page.shared && Arc::strong_count(&page.data) > 1)
    }

    /// Resolve o COW de escrita da página que contém `addr`: copia o buffer
    /// se ainda compartilhado, marca a faixa como suja (invalida JIT) e
    /// incrementa a geração. Devolve `true` se copiou (o kernel repete a
    /// instrução que faltou); `false` se a página não é gravável ou já é
    /// privada (vira SIGSEGV normal).
    pub fn cow_resolve(&mut self, addr: u64) -> bool {
        let key = addr & !PAGE_MASK;
        let Some(page) = self.pages.get(&key) else {
            return false;
        };
        if !page.protection.write || page.shared || Arc::strong_count(&page.data) <= 1 {
            return false;
        }
        let page = self.pages.get_mut(&key).expect("página existe");
        let copied = copy_page_buf(&page.data);
        page.data = copied;
        self.mark_dirty(key, key + PAGE_SIZE);
        self.generation = self.generation.wrapping_add(1);
        true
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

    /// Mapeia `[addr, addr + size)` usando páginas físicas compartilhadas
    /// (`MAP_SHARED`): todos os mapeamentos e o arquivo apontam para os
    /// mesmos buffers, então escritas são visíveis ao vivo. `pages` precisa
    /// cobrir `size / PAGE_SIZE`.
    pub fn map_shared_pages(
        &mut self,
        addr: u64,
        size: u64,
        protection: PageProtection,
        pages: &[SharedPage],
    ) -> Result<(), MemoryError> {
        let end = Self::validate_region(addr, size)?;
        if pages.len() < (size / PAGE_SIZE) as usize {
            return Err(MemoryError::InvalidSize);
        }
        if let Some((&existing, _)) = self.pages.range(addr..end).next() {
            return Err(MemoryError::AlreadyMapped { addr: existing });
        }
        for (i, page) in pages.iter().take((size / PAGE_SIZE) as usize).enumerate() {
            let cursor = addr + i as u64 * PAGE_SIZE;
            self.pages.insert(
                cursor,
                Page {
                    data: Arc::clone(&page.data),
                    protection,
                    shared: true,
                },
            );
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
            .map(|page| page.data.as_ptr() as *const u8)
    }

    /// Itera páginas mapeadas: `(endereço da página, ponteiro host, proteção)`.
    /// Ordem crescente de endereço. O ponteiro vale enquanto a página existir.
    pub fn iter_pages(&self) -> impl Iterator<Item = (u64, *const u8, PageProtection)> + '_ {
        self.pages
            .iter()
            .map(|(&addr, page)| (addr, page.data.as_ptr() as *const u8, page.protection))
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
            let take = (PAGE_SIZE as usize - page_offset).min(out.len() - offset);
            read_page_buf(&page.data, page_offset, &mut out[offset..offset + take]);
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
        self.write_bytes_inner(addr, data, false)
    }

    /// Escrita do kernel que ignora a proteção de escrita do guest (mas não
    /// a existência da página), como atualizações de áreas compartilhadas
    /// mapeadas somente-leitura (`/dev/__properties__`). Copia páginas COW
    /// e invalida código executável como `write_bytes`.
    pub fn write_bytes_force(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
        self.write_bytes_inner(addr, data, true)
    }

    fn write_bytes_inner(
        &mut self,
        addr: u64,
        data: &[u8],
        force: bool,
    ) -> Result<(), MemoryError> {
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
            let take = (PAGE_SIZE as usize - page_offset).min(data.len() - offset);
            let (copied, executable) = {
                let page = self
                    .pages
                    .get_mut(&page_base)
                    .ok_or(MemoryError::Unmapped {
                        addr: cursor,
                        access: AccessType::Write,
                    })?;
                if !force && !page.protection.write {
                    return Err(MemoryError::PermissionDenied {
                        addr: cursor,
                        access: AccessType::Write,
                    });
                }
                let copied = !page.shared && Arc::strong_count(&page.data) > 1;
                if copied {
                    let new_buf = copy_page_buf(&page.data);
                    page.data = new_buf;
                }
                write_page_buf(&page.data, page_offset, &data[offset..offset + take]);
                (copied, page.protection.exec)
            };
            offset += take;
            if copied {
                // O ponteiro host da página mudou: page table/JIT refreshed.
                self.mark_dirty(page_base, page_base + PAGE_SIZE);
                self.generation = self.generation.wrapping_add(1);
            } else if executable {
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

    #[test]
    fn snapshot_shares_pages_cow_and_write_copies_only_touched_page() {
        let mut parent = GuestMemory::new();
        parent
            .map_zeroed(0x10000, PAGE_SIZE * 2, PageProtection::READ_WRITE)
            .unwrap();
        parent.write_bytes(0x10000, b"AAAA").unwrap();
        parent.write_bytes(0x11000, b"BBBB").unwrap();
        let ptr0 = parent.page_host_ptr(0x10000).unwrap();
        let mut child = parent.snapshot();
        // Snapshot compartilha os buffers (sem copiar páginas).
        assert_eq!(child.page_host_ptr(0x10000).unwrap(), ptr0);
        assert!(parent.is_cow_shared(0x10000));
        assert!(child.is_cow_shared(0x11000));
        assert!(parent.generation() > 0);
        // Escrita do filho copia só a primeira página; pai não vê.
        child.write_bytes(0x10000, b"CCCC").unwrap();
        assert!(!child.is_cow_shared(0x10000));
        assert_ne!(child.page_host_ptr(0x10000).unwrap(), ptr0);
        assert_eq!(parent.page_host_ptr(0x10000).unwrap(), ptr0);
        // O filho soltou o Arc antigo: o pai agora é dono único e não copia.
        assert!(!parent.is_cow_shared(0x10000));
        let mut out = [0u8; 4];
        parent.read_bytes(0x10000, &mut out).unwrap();
        assert_eq!(&out, b"AAAA");
        child.read_bytes(0x10000, &mut out).unwrap();
        assert_eq!(&out, b"CCCC");
        parent.write_bytes(0x10000, b"DDDD").unwrap();
        assert_eq!(parent.page_host_ptr(0x10000).unwrap(), ptr0);
        child.read_bytes(0x10000, &mut out).unwrap();
        assert_eq!(&out, b"CCCC");
        // Segunda página continua compartilhada e é resolvida por cow_resolve.
        assert!(child.is_cow_shared(0x11000));
        assert_eq!(child.take_dirty_ranges(), vec![(0x10000, 0x11000)]);
        assert!(child.cow_resolve(0x11000));
        assert!(!child.is_cow_shared(0x11000));
        assert!(!child.cow_resolve(0x11000));
        assert_eq!(child.take_dirty_ranges(), vec![(0x11000, 0x12000)]);
        child.read_bytes(0x11000, &mut out).unwrap();
        assert_eq!(&out, b"BBBB");
        // Página somente-leitura compartilhada não resolve COW (segue RO).
        let mut ro = GuestMemory::new();
        ro.map_zeroed(0x20000, PAGE_SIZE, PageProtection::READ_WRITE)
            .unwrap();
        ro.write_bytes(0x20000, b"R").unwrap();
        ro.protect(0x20000, PAGE_SIZE, PageProtection::READ)
            .unwrap();
        let mut ro2 = ro.clone();
        assert!(ro.is_cow_shared(0x20000));
        assert!(!ro.cow_resolve(0x20000));
        ro2 = ro2.snapshot();
        assert!(ro2.is_cow_shared(0x20000));
    }

    #[test]
    fn shared_pages_are_live_across_mappings_and_snapshot() {
        let page = SharedPage::zeroed();
        page.write_bytes(0, b"Hi");
        let mut a = GuestMemory::new();
        a.map_shared_pages(
            0x1000,
            PAGE_SIZE,
            PageProtection::READ_WRITE,
            std::slice::from_ref(&page),
        )
        .unwrap();
        let mut b = GuestMemory::new();
        b.map_shared_pages(
            0x2000,
            PAGE_SIZE,
            PageProtection::READ_WRITE,
            std::slice::from_ref(&page),
        )
        .unwrap();
        assert_eq!(a.page_host_ptr(0x1000), b.page_host_ptr(0x2000));
        // Escrita via um mapeamento é imediatamente visível no outro.
        a.write_bytes(0x1000, b"live").unwrap();
        let mut out = [0u8; 4];
        b.read_bytes(0x2000, &mut out).unwrap();
        assert_eq!(&out, b"live");
        // Snapshot (fork) mantém a página compartilhada sem COW.
        let mut c = a.snapshot();
        assert!(!c.is_cow_shared(0x1000));
        assert_eq!(c.page_host_ptr(0x1000), a.page_host_ptr(0x1000));
        c.write_bytes(0x1000, b"snap").unwrap();
        assert_eq!(c.page_host_ptr(0x1000), a.page_host_ptr(0x1000));
        b.read_bytes(0x2000, &mut out).unwrap();
        assert_eq!(&out, b"snap");
        a.read_bytes(0x1000, &mut out).unwrap();
        assert_eq!(&out, b"snap");
        // Mesmo compartilhada, a proteção continua sendo aplicada ao guest.
        b.protect(0x2000, PAGE_SIZE, PageProtection::READ).unwrap();
        assert!(matches!(
            b.write_bytes(0x2000, &[0]),
            Err(MemoryError::PermissionDenied { .. })
        ));
        b.write_bytes_force(0x2000, b"FORC").unwrap();
        a.read_bytes(0x1000, &mut out).unwrap();
        assert_eq!(&out, b"FORC");
    }
}
