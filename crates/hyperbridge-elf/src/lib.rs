//! Leitura de ELF64 (little-endian) — base G0 para `elf-inspector` e
//! `opcode-scanner`; o loader real (G3) reaproveita estes contratos.
//!
//! Escopo atual, deliberadamente mínimo: cabeçalho ELF64, program headers,
//! section headers (com nomes via `.shstrtab`) e `DT_NEEDED` do segmento
//! dinâmico. Classe 32 bits, big-endian e numeração estendida
//! (`PN_XNUM`/seção 0) são rejeitados com erro explícito, nunca ignorados.

#![forbid(unsafe_code)]

pub mod loader;

pub use loader::{load_at, load_static, LoadError};

use std::fmt;

pub const PT_NULL: u32 = 0;
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_PHDR: u32 = 6;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

pub const DT_NULL: i64 = 0;
pub const DT_NEEDED: i64 = 1;
pub const DT_STRTAB: i64 = 5;
pub const DT_STRSZ: i64 = 10;

pub const EM_AARCH64: u16 = 183;

const PROGRAM_HEADER_SIZE: usize = 56;
const SECTION_HEADER_SIZE: usize = 64;
const DYNAMIC_ENTRY_SIZE: usize = 16;
const SHN_UNDEF: u16 = 0;
const PN_XNUM: u16 = 0xffff;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfError {
    NotElf,
    UnsupportedClass(u8),
    UnsupportedEndian(u8),
    UnsupportedExtendedNumbering,
    Truncated {
        offset: usize,
        needed: usize,
        len: usize,
    },
    StringTableOutOfRange {
        offset: usize,
        len: usize,
    },
    InvalidUtf8InStringTable,
    AddressNotMapped(u64),
}

impl fmt::Display for ElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ElfError::NotElf => write!(f, "not an ELF file (bad magic)"),
            ElfError::UnsupportedClass(c) => {
                write!(f, "unsupported ELF class {c} (only ELF64 is supported)")
            }
            ElfError::UnsupportedEndian(d) => {
                write!(f, "unsupported ELF data encoding {d} (only little-endian)")
            }
            ElfError::UnsupportedExtendedNumbering => {
                write!(f, "extended ELF numbering is not supported")
            }
            ElfError::Truncated {
                offset,
                needed,
                len,
            } => write!(
                f,
                "truncated ELF: need {needed} bytes at offset {offset}, file has {len} bytes"
            ),
            ElfError::StringTableOutOfRange { offset, len } => write!(
                f,
                "string-table reference out of range (offset {offset}, table {len} bytes)"
            ),
            ElfError::InvalidUtf8InStringTable => write!(f, "invalid UTF-8 in string table"),
            ElfError::AddressNotMapped(addr) => {
                write!(f, "virtual address {addr:#x} is not covered by any PT_LOAD")
            }
        }
    }
}

impl std::error::Error for ElfError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramHeader {
    pub p_type: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
}

impl ProgramHeader {
    pub const fn is_load(&self) -> bool {
        self.p_type == PT_LOAD
    }

    pub const fn is_executable_load(&self) -> bool {
        self.p_type == PT_LOAD && self.flags & PF_X != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionHeader {
    pub name: String,
    pub sh_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfInfo {
    pub elf_type: u16,
    pub machine: u16,
    pub entry: u64,
    pub segments: Vec<ProgramHeader>,
    pub sections: Vec<SectionHeader>,
    /// Bibliotecas de `DT_NEEDED`, na ordem do segmento dinâmico.
    pub needed: Vec<String>,
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, ElfError> {
    let end = offset.checked_add(2).ok_or(ElfError::Truncated {
        offset,
        needed: 2,
        len: data.len(),
    })?;
    let bytes = data.get(offset..end).ok_or(ElfError::Truncated {
        offset,
        needed: 2,
        len: data.len(),
    })?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, ElfError> {
    let end = offset.checked_add(4).ok_or(ElfError::Truncated {
        offset,
        needed: 4,
        len: data.len(),
    })?;
    let bytes = data.get(offset..end).ok_or(ElfError::Truncated {
        offset,
        needed: 4,
        len: data.len(),
    })?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64, ElfError> {
    let end = offset.checked_add(8).ok_or(ElfError::Truncated {
        offset,
        needed: 8,
        len: data.len(),
    })?;
    let bytes = data.get(offset..end).ok_or(ElfError::Truncated {
        offset,
        needed: 8,
        len: data.len(),
    })?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(bytes);
    Ok(u64::from_le_bytes(buf))
}

fn read_i64(data: &[u8], offset: usize) -> Result<i64, ElfError> {
    Ok(read_u64(data, offset)? as i64)
}

fn read_u32_at(data: &[u8], base: usize, rel: usize) -> Result<u32, ElfError> {
    read_u32(data, base + rel)
}

fn read_u64_at(data: &[u8], base: usize, rel: usize) -> Result<u64, ElfError> {
    read_u64(data, base + rel)
}

fn read_string(
    data: &[u8],
    table_offset: usize,
    table_len: usize,
    name_offset: u64,
) -> Result<String, ElfError> {
    let start = usize::try_from(name_offset).map_err(|_| ElfError::StringTableOutOfRange {
        offset: name_offset as usize,
        len: table_len,
    })?;
    if start >= table_len {
        return Err(ElfError::StringTableOutOfRange {
            offset: start,
            len: table_len,
        });
    }
    let end = table_offset + start;
    let limit = table_offset + table_len;
    let slice_end = data
        .get(end..limit)
        .ok_or(ElfError::StringTableOutOfRange {
            offset: start,
            len: table_len,
        })?
        .iter()
        .position(|&b| b == 0)
        .map(|p| end + p)
        .ok_or(ElfError::StringTableOutOfRange {
            offset: start,
            len: table_len,
        })?;
    let bytes = &data[end..slice_end];
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| ElfError::InvalidUtf8InStringTable)
}

impl ElfInfo {
    pub fn parse(data: &[u8]) -> Result<Self, ElfError> {
        if data.len() < 16 || &data[0..4] != b"\x7fELF" {
            return Err(ElfError::NotElf);
        }
        match data[4] {
            2 => {}
            class => return Err(ElfError::UnsupportedClass(class)),
        }
        match data[5] {
            1 => {}
            enc => return Err(ElfError::UnsupportedEndian(enc)),
        }

        let elf_type = read_u16(data, 16)?;
        let machine = read_u16(data, 18)?;
        let entry = read_u64(data, 24)?;
        let phoff = read_u64(data, 32)? as usize;
        let shoff = read_u64(data, 40)? as usize;
        let phentsize = read_u16(data, 54)? as usize;
        let phnum = read_u16(data, 56)?;
        let shentsize = read_u16(data, 58)? as usize;
        let shnum = read_u16(data, 60)?;
        let shstrndx = read_u16(data, 62)?;

        if phnum == PN_XNUM || (shnum == 0 && shoff != 0) {
            return Err(ElfError::UnsupportedExtendedNumbering);
        }
        if phnum > 0 && phentsize < PROGRAM_HEADER_SIZE {
            return Err(ElfError::Truncated {
                offset: phoff,
                needed: PROGRAM_HEADER_SIZE,
                len: data.len(),
            });
        }
        if shnum > 0 && shentsize < SECTION_HEADER_SIZE {
            return Err(ElfError::Truncated {
                offset: shoff,
                needed: SECTION_HEADER_SIZE,
                len: data.len(),
            });
        }

        let mut segments = Vec::with_capacity(phnum as usize);
        for i in 0..phnum as usize {
            let base = phoff + i * phentsize;
            segments.push(ProgramHeader {
                p_type: read_u32_at(data, base, 0)?,
                flags: read_u32_at(data, base, 4)?,
                offset: read_u64_at(data, base, 8)?,
                vaddr: read_u64_at(data, base, 16)?,
                filesz: read_u64_at(data, base, 32)?,
                memsz: read_u64_at(data, base, 40)?,
                align: read_u64_at(data, base, 48)?,
            });
        }

        // Nomes de seção a partir da shstrtab (se presente).
        let raw_sections = if shnum > 0 && shoff != 0 {
            let mut raw = Vec::with_capacity(shnum as usize);
            for i in 0..shnum as usize {
                let base = shoff + i * shentsize;
                raw.push((
                    read_u32_at(data, base, 0)? as u64,
                    read_u32_at(data, base, 4)?,
                    read_u64_at(data, base, 8)?,
                    read_u64_at(data, base, 16)?,
                    read_u64_at(data, base, 24)?,
                    read_u64_at(data, base, 32)?,
                ));
            }
            raw
        } else {
            Vec::new()
        };

        let shstrtab = if shstrndx != SHN_UNDEF {
            raw_sections
                .get(shstrndx as usize)
                .map(|s| (s.4 as usize, s.5 as usize))
        } else {
            None
        };

        let mut sections = Vec::with_capacity(raw_sections.len());
        for (name_off, sh_type, flags, addr, offset, size) in raw_sections {
            let name = match shstrtab {
                Some((table_off, table_len)) => read_string(data, table_off, table_len, name_off)?,
                None => String::new(),
            };
            sections.push(SectionHeader {
                name,
                sh_type,
                flags,
                addr,
                offset,
                size,
            });
        }

        let mut info = ElfInfo {
            elf_type,
            machine,
            entry,
            segments,
            sections,
            needed: Vec::new(),
        };
        info.needed = info.parse_needed(data)?;
        Ok(info)
    }

    /// Traduz endereço virtual para offset no arquivo via `PT_LOAD`.
    pub fn vaddr_to_offset(&self, vaddr: u64) -> Result<u64, ElfError> {
        for seg in &self.segments {
            if !seg.is_load() {
                continue;
            }
            if vaddr >= seg.vaddr && vaddr < seg.vaddr + seg.filesz {
                return Ok(seg.offset + (vaddr - seg.vaddr));
            }
        }
        Err(ElfError::AddressNotMapped(vaddr))
    }

    fn parse_needed(&self, data: &[u8]) -> Result<Vec<String>, ElfError> {
        let Some(dynamic) = self.segments.iter().find(|s| s.p_type == PT_DYNAMIC) else {
            return Ok(Vec::new());
        };
        let count = (dynamic.filesz as usize) / DYNAMIC_ENTRY_SIZE;
        let mut strtab_addr: Option<u64> = None;
        let mut strsz: usize = 0;
        let mut needed_offsets: Vec<u64> = Vec::new();
        for i in 0..count {
            let base = dynamic.offset as usize + i * DYNAMIC_ENTRY_SIZE;
            let tag = read_i64(data, base)?;
            let val = read_u64(data, base + 8)?;
            match tag {
                DT_NEEDED => needed_offsets.push(val),
                DT_STRTAB => strtab_addr = Some(val),
                DT_STRSZ => strsz = val as usize,
                DT_NULL => break,
                _ => {}
            }
        }
        let (Some(strtab), needed) = (strtab_addr, needed_offsets) else {
            return Ok(Vec::new());
        };
        if needed.is_empty() {
            return Ok(Vec::new());
        }
        let table_offset = self.vaddr_to_offset(strtab)? as usize;
        let mut out = Vec::with_capacity(needed.len());
        for off in needed {
            out.push(read_string(data, table_offset, strsz, off)?);
        }
        Ok(out)
    }

    /// Segmentos `PT_LOAD` executáveis: `(vaddr, offset_no_arquivo, filesz)`.
    pub fn executable_load_segments(&self) -> impl Iterator<Item = (u64, u64, u64)> + '_ {
        self.segments
            .iter()
            .filter(|s| s.is_executable_load())
            .map(|s| (s.vaddr, s.offset, s.filesz))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHOFF: usize = 64;
    const LOAD_OFF: usize = 0x200;
    const CODE_OFF: usize = LOAD_OFF;
    const DYNSTR_OFF: usize = 0x220;
    const DYNAMIC_OFF: usize = 0x240;
    const SHSTRTAB_OFF: usize = 0x2C0;
    const SHOFF: usize = 0x300;
    const BASE: u64 = 0x400000;

    fn put_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn put_i64(buf: &mut [u8], off: usize, v: i64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// ELF64 mínimo: 1 PT_LOAD (R+X) + 1 PT_DYNAMIC, seções
    /// `.text`/`.dynstr`/`.shstrtab`, `DT_NEEDED` para duas bibliotecas.
    fn synthetic_elf() -> Vec<u8> {
        let mut buf = vec![0u8; 0x400];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELF64
        buf[5] = 1; // little-endian
        buf[6] = 1;
        put_u16(&mut buf, 16, 3); // ET_DYN
        put_u16(&mut buf, 18, EM_AARCH64);
        put_u64(&mut buf, 24, BASE + CODE_OFF as u64); // entry
        put_u64(&mut buf, 32, PHOFF as u64);
        put_u64(&mut buf, 40, SHOFF as u64);
        put_u16(&mut buf, 52, 64); // ehsize
        put_u16(&mut buf, 54, 56); // phentsize
        put_u16(&mut buf, 56, 2); // phnum
        put_u16(&mut buf, 58, 64); // shentsize
        put_u16(&mut buf, 60, 4); // shnum
        put_u16(&mut buf, 62, 3); // shstrndx

        // PT_LOAD (phdr 0)
        let p = PHOFF;
        put_u32(&mut buf, p, PT_LOAD);
        put_u32(&mut buf, p + 4, PF_R | PF_X);
        put_u64(&mut buf, p + 8, 0);
        put_u64(&mut buf, p + 16, BASE);
        put_u64(&mut buf, p + 24, BASE);
        put_u64(&mut buf, p + 32, 0x300);
        put_u64(&mut buf, p + 40, 0x300);
        put_u64(&mut buf, p + 48, 0x1000);
        // PT_DYNAMIC (phdr 1)
        let p = PHOFF + 56;
        put_u32(&mut buf, p, PT_DYNAMIC);
        put_u32(&mut buf, p + 4, PF_R | PF_W);
        put_u64(&mut buf, p + 8, DYNAMIC_OFF as u64);
        put_u64(&mut buf, p + 16, BASE + DYNAMIC_OFF as u64);
        put_u64(&mut buf, p + 24, BASE + DYNAMIC_OFF as u64);
        put_u64(&mut buf, p + 32, 80);
        put_u64(&mut buf, p + 40, 80);
        put_u64(&mut buf, p + 48, 8);

        // Código: svc #0; ret
        put_u32(&mut buf, CODE_OFF, 0xD400_0001);
        put_u32(&mut buf, CODE_OFF + 4, 0xD65F_03C0);

        // dynstr: "\0libfoo.so\0libc.so\0" (libfoo em 1, libc em 11)
        let dynstr = b"\0libfoo.so\0libc.so\0";
        buf[DYNSTR_OFF..DYNSTR_OFF + dynstr.len()].copy_from_slice(dynstr);

        // dynamic entries
        let dyn_entries: [(i64, u64); 5] = [
            (DT_NEEDED, 1),
            (DT_NEEDED, 11),
            (DT_STRTAB, BASE + DYNSTR_OFF as u64),
            (DT_STRSZ, dynstr.len() as u64),
            (DT_NULL, 0),
        ];
        for (i, (tag, val)) in dyn_entries.iter().enumerate() {
            put_i64(&mut buf, DYNAMIC_OFF + i * 16, *tag);
            put_u64(&mut buf, DYNAMIC_OFF + i * 16 + 8, *val);
        }

        // shstrtab: "\0.text\0.dynstr\0.shstrtab\0"
        let shstr = b"\0.text\0.dynstr\0.shstrtab\0";
        buf[SHSTRTAB_OFF..SHSTRTAB_OFF + shstr.len()].copy_from_slice(shstr);

        // Seções: 0=nula, 1=.text, 2=.dynstr, 3=.shstrtab
        let sections: [(u32, u32, u64, u64, u64, u64); 4] = [
            (0, 0, 0, 0, 0, 0),
            (1, 1, 0x6, BASE + CODE_OFF as u64, CODE_OFF as u64, 8),
            (
                7,
                3,
                0x2,
                BASE + DYNSTR_OFF as u64,
                DYNSTR_OFF as u64,
                dynstr.len() as u64,
            ),
            (15, 3, 0, 0, SHSTRTAB_OFF as u64, shstr.len() as u64),
        ];
        for (i, (name, ty, flags, addr, off, size)) in sections.iter().enumerate() {
            let b = SHOFF + i * 64;
            put_u32(&mut buf, b, *name);
            put_u32(&mut buf, b + 4, *ty);
            put_u64(&mut buf, b + 8, *flags);
            put_u64(&mut buf, b + 16, *addr);
            put_u64(&mut buf, b + 24, *off);
            put_u64(&mut buf, b + 32, *size);
        }
        buf
    }

    #[test]
    fn parses_header_segments_sections_and_needed() {
        let data = synthetic_elf();
        let elf = ElfInfo::parse(&data).unwrap();
        assert_eq!(elf.elf_type, 3);
        assert_eq!(elf.machine, EM_AARCH64);
        assert_eq!(elf.entry, BASE + CODE_OFF as u64);
        assert_eq!(elf.segments.len(), 2);
        assert!(elf.segments[0].is_executable_load());
        assert_eq!(elf.sections[1].name, ".text");
        assert_eq!(elf.sections[2].name, ".dynstr");
        assert_eq!(
            elf.needed,
            vec!["libfoo.so".to_string(), "libc.so".to_string()]
        );
        assert_eq!(
            elf.vaddr_to_offset(BASE + DYNSTR_OFF as u64).unwrap(),
            DYNSTR_OFF as u64
        );
        let exec: Vec<_> = elf.executable_load_segments().collect();
        assert_eq!(exec, vec![(BASE, 0, 0x300)]);
    }

    #[test]
    fn rejects_non_elf_truncated_and_32bit() {
        assert_eq!(ElfInfo::parse(b"nope"), Err(ElfError::NotElf));
        let mut data = synthetic_elf();
        data.truncate(40);
        assert!(matches!(
            ElfInfo::parse(&data),
            Err(ElfError::Truncated { .. })
        ));
        let mut data = synthetic_elf();
        data[4] = 1; // ELF32
        assert_eq!(ElfInfo::parse(&data), Err(ElfError::UnsupportedClass(1)));
        let mut data = synthetic_elf();
        data[5] = 2; // big-endian
        assert_eq!(ElfInfo::parse(&data), Err(ElfError::UnsupportedEndian(2)));
    }
}
