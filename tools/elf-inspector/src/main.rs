//! `elf-inspector <elf>` — relatório legível de um ELF64: tipo/máquina/
//! entrada, segmentos, seções e bibliotecas `DT_NEEDED`.

use std::process::ExitCode;

use hyperbridge_elf::{ElfInfo, PF_R, PF_W, PF_X, PT_DYNAMIC, PT_LOAD, PT_NULL, PT_PHDR};

fn segment_name(p_type: u32) -> String {
    match p_type {
        PT_NULL => "NULL".to_string(),
        PT_LOAD => "LOAD".to_string(),
        PT_DYNAMIC => "DYNAMIC".to_string(),
        3 => "INTERP".to_string(),
        PT_PHDR => "PHDR".to_string(),
        other => format!("TYPE({other})"),
    }
}

fn section_type_name(sh_type: u32) -> String {
    match sh_type {
        0 => "NULL".to_string(),
        1 => "PROGBITS".to_string(),
        2 => "SYMTAB".to_string(),
        3 => "STRTAB".to_string(),
        6 => "DYNAMIC".to_string(),
        11 => "DYNSYM".to_string(),
        other => format!("TYPE({other})"),
    }
}

fn flags_str(flags: u32) -> String {
    let mut s = String::new();
    if flags & PF_R != 0 {
        s.push('R');
    } else {
        s.push('-');
    }
    if flags & PF_W != 0 {
        s.push('W');
    } else {
        s.push('-');
    }
    if flags & PF_X != 0 {
        s.push('X');
    } else {
        s.push('-');
    }
    s
}

fn type_name(elf_type: u16) -> String {
    match elf_type {
        2 => "EXEC".to_string(),
        3 => "DYN".to_string(),
        other => format!("TYPE({other})"),
    }
}

fn machine_name(machine: u16) -> String {
    match machine {
        183 => "AArch64".to_string(),
        other => format!("machine({other})"),
    }
}

fn format_report(path: &str, elf: &ElfInfo) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{}: type={} machine={} entry={:#x}\n",
        path,
        type_name(elf.elf_type),
        machine_name(elf.machine),
        elf.entry
    ));
    out.push_str("segmentos:\n");
    for seg in &elf.segments {
        out.push_str(&format!(
            "  {:8} off={:#x} vaddr={:#x} filesz={:#x} memsz={:#x} flags={}\n",
            segment_name(seg.p_type),
            seg.offset,
            seg.vaddr,
            seg.filesz,
            seg.memsz,
            flags_str(seg.flags)
        ));
    }
    if elf.sections.is_empty() {
        out.push_str("seções: (nenhuma)\n");
    } else {
        out.push_str("seções:\n");
        for sec in &elf.sections {
            out.push_str(&format!(
                "  {:20} {:10} addr={:#x} off={:#x} size={:#x}\n",
                if sec.name.is_empty() {
                    "<unnamed>"
                } else {
                    &sec.name
                },
                section_type_name(sec.sh_type),
                sec.addr,
                sec.offset,
                sec.size
            ));
        }
    }
    if elf.needed.is_empty() {
        out.push_str("needed: (nenhuma)\n");
    } else {
        out.push_str("needed:\n");
        for lib in &elf.needed {
            out.push_str(&format!("  {lib}\n"));
        }
    }
    out
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 1 {
        eprintln!("uso: elf-inspector <elf>");
        return ExitCode::from(2);
    }
    let path = &args[0];
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("erro: {path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    match ElfInfo::parse(&data) {
        Ok(elf) => {
            print!("{}", format_report(path, &elf));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("erro: {path}: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyperbridge_elf::{ProgramHeader, SectionHeader};

    #[test]
    fn report_lists_segments_sections_and_needed() {
        let elf = ElfInfo {
            elf_type: 3,
            machine: 183,
            entry: 0x400200,
            segments: vec![ProgramHeader {
                p_type: PT_LOAD,
                flags: PF_R | PF_X,
                offset: 0,
                vaddr: 0x400000,
                filesz: 0x300,
                memsz: 0x300,
                align: 0x1000,
            }],
            sections: vec![SectionHeader {
                name: ".text".to_string(),
                sh_type: 1,
                flags: 0x6,
                addr: 0x400200,
                offset: 0x200,
                size: 8,
            }],
            needed: vec!["libfoo.so".to_string()],
        };
        let report = format_report("libtest.so", &elf);
        assert!(report.contains("type=DYN"));
        assert!(report.contains("machine=AArch64"));
        assert!(report.contains("LOAD"));
        assert!(report.contains(".text"));
        assert!(report.contains("libfoo.so"));
    }
}
