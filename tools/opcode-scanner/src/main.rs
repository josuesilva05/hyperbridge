//! `opcode-scanner <elf>...` — escaneia os segmentos `PT_LOAD` executáveis
//! de cada ELF e imprime contagens por feature + `HWCAP_*` implicados.
//! Código de saída 1 se qualquer arquivo falhar ao ler/parsear.

use std::process::ExitCode;

use hyperbridge_elf::ElfInfo;
use opcode_scanner::{scan_bytes, Feature, ScanResult};

fn scan_file(path: &str) -> Result<ScanResult, String> {
    let data = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let elf = ElfInfo::parse(&data).map_err(|e| format!("{path}: {e}"))?;
    let mut result = ScanResult::default();
    for (vaddr, offset, filesz) in elf.executable_load_segments() {
        let start = offset as usize;
        let end = start + filesz as usize;
        let bytes = data
            .get(start..end)
            .ok_or_else(|| format!("{path}: segmento executável fora do arquivo"))?;
        scan_bytes(bytes, vaddr, &mut result);
    }
    Ok(result)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("uso: opcode-scanner <elf> [elf...]");
        return ExitCode::from(2);
    }
    let mut status = ExitCode::SUCCESS;
    for path in &args {
        match scan_file(path) {
            Ok(result) => {
                println!(
                    "{path}: {} palavras, {} svc",
                    result.words_scanned, result.svc_count
                );
                for feature in Feature::all() {
                    let count = result.count(feature);
                    if count == 0 {
                        continue;
                    }
                    let first = result
                        .first_addr(feature)
                        .map(|a| format!("{a:#x}"))
                        .unwrap_or_else(|| "-".to_string());
                    println!("  {:8} {:>8} (primeiro em {first})", feature.name(), count);
                }
                let hwcap: Vec<&str> = result
                    .present_features()
                    .filter_map(Feature::hwcap)
                    .collect();
                if hwcap.is_empty() {
                    println!("  HWCAP implicado: (nenhum)");
                } else {
                    println!("  HWCAP implicado: {}", hwcap.join(" "));
                }
            }
            Err(err) => {
                eprintln!("erro: {err}");
                status = ExitCode::FAILURE;
            }
        }
    }
    status
}
