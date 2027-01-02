//! Loader de ELF estático (G1): mapeia cada `PT_LOAD` em `GuestMemory`,
//! copia `p_filesz` bytes do arquivo e zera o restante (`p_memsz` — BSS).
//!
//! Limitações assumidas nesta fase (documentadas, nunca silenciosas):
//! - só `PT_LOAD`; `PT_INTERP`/`PT_DYNAMIC` são ignorados aqui (G3 usa o
//!   linker64 de verdade para dinâmicos);
//! - segmentos que compartilham a mesma página recebem a proteção do
//!   último `protect` aplicado — ELF típico do NDK separa por página, e
//!   o refinamento por sub-página entra com o G3;
//! - a reserva é feita com proteção total e relaxada por segmento ao
//!   final, para a cópia inicial não esbarrar na proteção final (RX).

use std::fmt;

use hyperbridge_memory::{GuestMemory, MemoryError, PageProtection, PAGE_SIZE};

use crate::{ElfError, ElfInfo, PF_R, PF_W, PF_X, PT_LOAD};

#[derive(Debug)]
pub enum LoadError {
    Elf(ElfError),
    Memory(MemoryError),
    InvalidSegment {
        vaddr: u64,
        filesz: u64,
        memsz: u64,
    },
    SegmentOutOfFile {
        vaddr: u64,
        offset: u64,
        filesz: u64,
    },
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::Elf(err) => write!(f, "elf: {err}"),
            LoadError::Memory(err) => write!(f, "guest memory: {err}"),
            LoadError::InvalidSegment {
                vaddr,
                filesz,
                memsz,
            } => write!(
                f,
                "segment at {vaddr:#x} has filesz {filesz:#x} > memsz {memsz:#x}"
            ),
            LoadError::SegmentOutOfFile {
                vaddr,
                offset,
                filesz,
            } => write!(
                f,
                "segment at {vaddr:#x} (file off {offset:#x}, {filesz:#x} bytes) outside file"
            ),
        }
    }
}

impl std::error::Error for LoadError {}

impl From<ElfError> for LoadError {
    fn from(value: ElfError) -> Self {
        LoadError::Elf(value)
    }
}

impl From<MemoryError> for LoadError {
    fn from(value: MemoryError) -> Self {
        LoadError::Memory(value)
    }
}

fn align_down(addr: u64) -> u64 {
    addr & !(PAGE_SIZE - 1)
}

fn align_up(addr: u64) -> Option<u64> {
    addr.checked_add(PAGE_SIZE - 1)
        .map(|v| v & !(PAGE_SIZE - 1))
}

fn protection_of(flags: u32) -> PageProtection {
    PageProtection::new(flags & PF_R != 0, flags & PF_W != 0, flags & PF_X != 0)
}

/// Carrega o ELF de `data` em `memory` (load bias 0 = endereços do arquivo)
/// e devolve o endereço de entrada.
pub fn load_static(memory: &mut GuestMemory, data: &[u8]) -> Result<u64, LoadError> {
    load_at(memory, data, 0)
}

/// Carrega o ELF de `data` com um *load bias* (base para PIE/DYN: cada
/// `p_vaddr` vira `bias + p_vaddr`) e devolve a entrada efetiva.
/// `bias` deve ser múltiplo de página; 0 equivale a `load_static`.
pub fn load_at(memory: &mut GuestMemory, data: &[u8], bias: u64) -> Result<u64, LoadError> {
    let elf = ElfInfo::parse(data)?;
    load_parsed_at(memory, data, &elf, bias)
}

pub fn load_parsed(memory: &mut GuestMemory, data: &[u8], elf: &ElfInfo) -> Result<u64, LoadError> {
    load_parsed_at(memory, data, elf, 0)
}

pub fn load_parsed_at(
    memory: &mut GuestMemory,
    data: &[u8],
    elf: &ElfInfo,
    bias: u64,
) -> Result<u64, LoadError> {
    struct Segment {
        vaddr: u64,
        offset: u64,
        filesz: u64,
        memsz: u64,
        flags: u32,
    }
    let mut segments: Vec<Segment> = Vec::new();
    for seg in elf.segments.iter().filter(|s| s.p_type == PT_LOAD) {
        if seg.filesz > seg.memsz {
            return Err(LoadError::InvalidSegment {
                vaddr: seg.vaddr,
                filesz: seg.filesz,
                memsz: seg.memsz,
            });
        }
        let start = seg.offset as usize;
        let end = start
            .checked_add(seg.filesz as usize)
            .ok_or(LoadError::SegmentOutOfFile {
                vaddr: seg.vaddr,
                offset: seg.offset,
                filesz: seg.filesz,
            })?;
        if end > data.len() {
            return Err(LoadError::SegmentOutOfFile {
                vaddr: seg.vaddr,
                offset: seg.offset,
                filesz: seg.filesz,
            });
        }
        let vaddr = bias
            .checked_add(seg.vaddr)
            .ok_or(LoadError::InvalidSegment {
                vaddr: seg.vaddr,
                filesz: seg.filesz,
                memsz: seg.memsz,
            })?;
        segments.push(Segment {
            vaddr,
            offset: seg.offset,
            filesz: seg.filesz,
            memsz: seg.memsz,
            flags: seg.flags,
        });
    }

    // 1) Mapeia todas as páginas tocadas (já mapeadas são reaproveitadas).
    for seg in &segments {
        if seg.memsz == 0 {
            continue;
        }
        let first = align_down(seg.vaddr);
        let last_exclusive = align_up(seg.vaddr + seg.memsz).ok_or(LoadError::InvalidSegment {
            vaddr: seg.vaddr,
            filesz: seg.filesz,
            memsz: seg.memsz,
        })?;
        let mut page = first;
        while page < last_exclusive {
            if !memory.is_mapped(page) {
                memory.map_zeroed(page, PAGE_SIZE, PageProtection::ALL)?;
            }
            page += PAGE_SIZE;
        }
    }

    // 2) Copia o conteúdo do arquivo (páginas ainda RWX neste ponto).
    for seg in &segments {
        if seg.filesz == 0 {
            continue;
        }
        let start = seg.offset as usize;
        let bytes = &data[start..start + seg.filesz as usize];
        memory.write_bytes(seg.vaddr, bytes)?;
    }

    // 3) Aplica a proteção final de cada segmento.
    for seg in &segments {
        if seg.memsz == 0 {
            continue;
        }
        let first = align_down(seg.vaddr);
        let len = align_up(seg.vaddr + seg.memsz).ok_or(LoadError::InvalidSegment {
            vaddr: seg.vaddr,
            filesz: seg.filesz,
            memsz: seg.memsz,
        })? - first;
        memory.protect(first, len, protection_of(seg.flags))?;
    }

    bias.checked_add(elf.entry)
        .ok_or(LoadError::InvalidSegment {
            vaddr: elf.entry,
            filesz: 0,
            memsz: 0,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EM_AARCH64, PF_R as R, PF_W as W, PF_X as X, PT_LOAD as LOAD};
    use hyperbridge_core::AccessType;

    /// ELF mínimo com apenas PT_LOADs (sem seções/dinâmico — o loader não precisa).
    fn elf_with_loads(entry: u64, loads: &[(u64, u32, &[u8], u64)]) -> Vec<u8> {
        let mut buf = vec![0u8; 0x4000];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        let put16 = |b: &mut [u8], o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
        let put32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
        let put64 = |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
        put16(&mut buf, 16, 2); // ET_EXEC
        put16(&mut buf, 18, EM_AARCH64);
        put64(&mut buf, 24, entry);
        put64(&mut buf, 32, 64);
        put16(&mut buf, 52, 64);
        put16(&mut buf, 54, 56);
        put16(&mut buf, 56, loads.len() as u16);

        for (i, (vaddr, flags, data_bytes, memsz)) in loads.iter().enumerate() {
            let p = 64 + i * 56;
            let off = 0x1000 + i * 0x1000;
            put32(&mut buf, p, LOAD);
            put32(&mut buf, p + 4, *flags);
            put64(&mut buf, p + 8, off as u64);
            put64(&mut buf, p + 16, *vaddr);
            put64(&mut buf, p + 24, *vaddr);
            put64(&mut buf, p + 32, data_bytes.len() as u64);
            put64(&mut buf, p + 40, *memsz);
            put64(&mut buf, p + 48, 0x1000);
            buf[off..off + data_bytes.len()].copy_from_slice(data_bytes);
        }
        buf
    }

    #[test]
    fn loads_segments_bss_and_protections() {
        let code: &[u8] = &[0x08, 0x08, 0x80, 0xD2, 0x01, 0x00, 0x00, 0xD4]; // movz/svc bytes (conteúdo opaco p/ loader)
        let elf_bytes = elf_with_loads(
            0x400000,
            &[
                (0x400000, R | X, code, code.len() as u64),
                (0x401000, R | W, b"hi", 8192), // BSS de 8190 bytes
            ],
        );
        let mut mem = GuestMemory::new();
        let entry = load_static(&mut mem, &elf_bytes).unwrap();
        assert_eq!(entry, 0x400000);

        let mut got = [0u8; 8];
        mem.read_bytes(0x400000, &mut got).unwrap();
        assert_eq!(&got, code);
        // Segmento RX: escrita negada, execução permitida.
        assert!(mem.write_bytes(0x400000, b"x").is_err());
        assert!(mem
            .validate_access(0x400000, 4, AccessType::Execute)
            .is_ok());

        // Dados + BSS zerada.
        let mut word = [0u8; 4];
        mem.read_bytes(0x401000, &mut word).unwrap();
        assert_eq!(&word[..2], b"hi");
        assert_eq!(&word[2..], &[0, 0]);
        let mut bss_tail = [1u8; 4];
        mem.read_bytes(0x401000 + 8192 - 4, &mut bss_tail).unwrap();
        assert_eq!(bss_tail, [0, 0, 0, 0]);
        // Segmento RW: escrita permitida.
        mem.write_bytes(0x401800, b"ok").unwrap();
    }

    #[test]
    fn rejects_bad_elf_and_filesz_beyond_memsz() {
        let mut mem = GuestMemory::new();
        assert!(matches!(
            load_static(&mut mem, b"nope"),
            Err(LoadError::Elf(ElfError::NotElf))
        ));
        let bad = elf_with_loads(0x400000, &[(0x400000, R | X, b"12345678", 4)]);
        assert!(matches!(
            load_static(&mut mem, &bad),
            Err(LoadError::InvalidSegment { .. })
        ));
    }
}
