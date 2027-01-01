//! Scanner de opcodes AArch64 por máscaras de encoding (G0).
//!
//! Objetivo (docs/PROPOSTA_NUCLEO.md §2.1): inventariar, nos `.so` guest,
//! o uso de extensões pós-ARMv8.0 que o fork Dynarmic pode não cobrir
//! (LSE, RCpc, dotprod, fp16) para derivar uma matriz HWCAP honesta.
//!
//! Limitações conhecidas (heurística G0, não é um disassembler):
//! - só reconhece as famílias em [`classify`]; todo o resto conta apenas
//!   como palavra escaneada;
//! - FP16 cobre somente o grupo escalar de 2 fontes (`type == 0b11`);
//! - vetorial fp16, SVE2 e SME não são refinados (SVE é detectado como
//!   espaço de encoding inteiro).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Feature {
    /// LSE (ARMv8.1): CAS/CASP e LD*/ST*/SWP atômicos de memória.
    Lse,
    /// RCpc (ARMv8.3): `LDAPR`.
    Rcpc,
    /// DotProd (ARMv8.2, opcional): `SDOT`/`UDOT` vetoriais.
    DotProd,
    /// FP16 escalar: grupo FP de 2 fontes com `type == 0b11`.
    Fp16,
    /// CRC32 (ARMv8.0, baseline): `CRC32B/H/W/X`.
    Crc32,
    /// JSCVT (ARMv8.3): `FJCVTZS`.
    Jscvt,
    /// Pointer Authentication: `LDRAA`/`LDRAB`.
    Pac,
    /// Espaço de encoding SVE (`op0 == 0010`).
    Sve,
}

impl Feature {
    pub const fn name(self) -> &'static str {
        match self {
            Feature::Lse => "LSE",
            Feature::Rcpc => "RCpc",
            Feature::DotProd => "DotProd",
            Feature::Fp16 => "FP16",
            Feature::Crc32 => "CRC32",
            Feature::Jscvt => "JSCVT",
            Feature::Pac => "PAC",
            Feature::Sve => "SVE",
        }
    }

    /// Nome do `HWCAP_*` correspondente, quando houver um mapeamento direto.
    pub const fn hwcap(self) -> Option<&'static str> {
        match self {
            Feature::Lse => Some("HWCAP_LSE"),
            Feature::Rcpc => Some("HWCAP_LRCPC"),
            Feature::DotProd => Some("HWCAP_DOTPROD"),
            Feature::Fp16 => Some("HWCAP_FP16"),
            Feature::Crc32 => Some("HWCAP_CRC32"),
            Feature::Jscvt => Some("HWCAP_JSCVT"),
            Feature::Pac => None,
            Feature::Sve => Some("HWCAP_SVE"),
        }
    }

    pub const fn all() -> [Feature; 8] {
        [
            Feature::Lse,
            Feature::Rcpc,
            Feature::DotProd,
            Feature::Fp16,
            Feature::Crc32,
            Feature::Jscvt,
            Feature::Pac,
            Feature::Sve,
        ]
    }
}

/// `svc #imm`: `1101 0100 000 imm16 00001`.
pub const fn is_svc(word: u32) -> bool {
    word & 0xFFE0_001F == 0xD400_0001
}

/// Classifica uma palavra AArch64 (32 bits, já em ordem little-endian
/// hospedeira) numa família pós-v8.0, se os bits fixos do encoding casarem.
///
/// Exemplos usados nos testes foram conferidos contra disassembly
/// (capstone) na data de escrita; ver `tests` abaixo.
pub const fn classify(word: u32) -> Option<Feature> {
    // CAS/CASP: size sz 001000 1 L o0 Rs 11111 1 0 Rn Rt (bit 23 fixo em CAS;
    // em CASP bit23 é o L e o bit15 é 0 — as duas máscaras abaixo distinguem
    // dos pares exclusivos v8.0 STXP/LDXP, que têm bit23=0 e bits15-10 livres).
    if word & 0x3FA0_7C00 == 0x08A0_7C00 {
        return Some(Feature::Lse); // CAS, CASA, CASL, CASAL
    }
    if word & 0xBFA0_7C00 == 0x0820_7C00 {
        return Some(Feature::Lse); // CASP e variantes
    }
    // Atômicos de memória LSE: size 111000 A R 1 Rs o3 opc Rn Rt, bits11-10=00.
    // O canto o3=1, opc=100, Rs=11111 é LDAPR (RCpc), subconjunto do grupo.
    if word & 0x3F00_0000 == 0x3800_0000 && word & 0x0020_0000 != 0 && word & 0x0000_0C00 == 0 {
        if word & 0x001F_FC00 == 0x001F_C000 {
            return Some(Feature::Rcpc);
        }
        return Some(Feature::Lse);
    }
    // DotProd vetorial: 0 Q U 01110 10 0 Rm 100101 Rn Rd.
    if word & 0x1FE0_FC00 == 0x0E80_9400 {
        return Some(Feature::DotProd);
    }
    // FP16 escalar de 2 fontes: 00011110 11 1 Rm ... Rn Rd (ex.: FADD H).
    if word & 0xFF00_0000 == 0x1E00_0000 && (word >> 22) & 0b11 == 0b11 && word & 0x0020_0000 != 0 {
        return Some(Feature::Fp16);
    }
    // CRC32*: sf 0011010 101 Rm 010 sz sz Rn Rd (bits15-13 fixos em 010).
    if word & 0x7FE0_E000 == 0x1AC0_4000 {
        return Some(Feature::Crc32);
    }
    // FJCVTZS: 0001 1110 0111 1110 0000 00 Rn Rd.
    if word & 0xFFFF_FC00 == 0x1E7E_0000 {
        return Some(Feature::Jscvt);
    }
    // LDRAA/LDRAB: 11111 00 0 M S 1 imm9 W 11 0 Rn Rt (bit10=1 exclui LSE).
    if word & 0xFF20_0400 == 0xF820_0400 {
        return Some(Feature::Pac);
    }
    // Espaço SVE: bits28-25 == 0010 (nada de v8.0 ocupa esse espaço).
    if word & 0x1E00_0000 == 0x0400_0000 {
        return Some(Feature::Sve);
    }
    None
}

#[derive(Debug, Default)]
pub struct ScanResult {
    pub words_scanned: u64,
    pub svc_count: u64,
    counts: BTreeMap<Feature, u64>,
    first_addr: BTreeMap<Feature, u64>,
}

impl ScanResult {
    pub fn count(&self, feature: Feature) -> u64 {
        self.counts.get(&feature).copied().unwrap_or(0)
    }

    pub fn first_addr(&self, feature: Feature) -> Option<u64> {
        self.first_addr.get(&feature).copied()
    }

    pub fn present_features(&self) -> impl Iterator<Item = Feature> + '_ {
        Feature::all()
            .into_iter()
            .filter(move |f| self.count(*f) > 0)
    }
}

/// Varre palavras de 4 bytes a partir de `bytes`, assumindo alinhamento de
/// instrução a partir de `base_vaddr` (segmento executável do ELF).
pub fn scan_bytes(bytes: &[u8], base_vaddr: u64, result: &mut ScanResult) {
    for (i, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let addr = base_vaddr + (i as u64) * 4;
        result.words_scanned += 1;
        if is_svc(word) {
            result.svc_count += 1;
        }
        if let Some(feature) = classify(word) {
            *result.counts.entry(feature).or_default() += 1;
            result.first_addr.entry(feature).or_insert(addr);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vetores conferidos com capstone (disasm AArch64) em 2027-01-01:
    // cada palavra abaixo desmonta para o mnemônico indicado.

    #[test]
    fn detects_svc() {
        assert!(is_svc(0xD400_0001)); // svc #0
        assert!(!is_svc(0xD65F_03C0)); // ret
    }

    #[test]
    fn detects_lse_cas_family() {
        assert_eq!(classify(0xC8A0_7C41), Some(Feature::Lse)); // cas x0,x1,[x2]
        assert_eq!(classify(0x88E0_FC41), Some(Feature::Lse)); // casal w0,w1,[x2]
        assert_eq!(classify(0x4820_7C82), Some(Feature::Lse)); // casp x0,x1,x2,x3,[x4]
    }

    #[test]
    fn detects_lse_memory_atomics_and_rcpc() {
        assert_eq!(classify(0xF820_0041), Some(Feature::Lse)); // ldadd x0,x1,[x2]
        assert_eq!(classify(0xF820_8041), Some(Feature::Lse)); // swp x0,x1,[x2]
        assert_eq!(classify(0xF820_003F), Some(Feature::Lse)); // stadd x0,[x1]
        assert_eq!(classify(0xF8BF_C020), Some(Feature::Rcpc)); // ldapr x0,[x1]
        assert_eq!(classify(0x38BF_C020), Some(Feature::Rcpc)); // ldaprb w0,[x1]
    }

    #[test]
    fn detects_dotprod_fp16_crc_jscvt_pac() {
        assert_eq!(classify(0x4E82_9420), Some(Feature::DotProd)); // sdot
        assert_eq!(classify(0x6E82_9420), Some(Feature::DotProd)); // udot
        assert_eq!(classify(0x1EE2_2820), Some(Feature::Fp16)); // fadd h0,h1,h2
        assert_eq!(classify(0x1AC2_4020), Some(Feature::Crc32)); // crc32b w0,w1,w2
        assert_eq!(classify(0x1E7E_0020), Some(Feature::Jscvt)); // fjcvtzs w0,d1
        assert_eq!(classify(0xF820_0420), Some(Feature::Pac)); // ldraa x0,[x1]
    }

    #[test]
    fn v80_instructions_are_not_flagged_as_extensions() {
        assert_eq!(classify(0xC85F_7C41), None); // ldxr x1,[x2]
        assert_eq!(classify(0x9100_0420), None); // add x0,x1,#1
        assert_eq!(classify(0xF940_0000), None); // ldr x0,[x0]
        assert_eq!(classify(0xA900_07E0), None); // stp x0,x1,[sp]
        assert_eq!(classify(0x1E22_2820), None); // fadd s0,s1,s2
        assert_eq!(classify(0x1E62_2820), None); // fadd d0,d1,d2
        assert_eq!(classify(0xD400_0001), None); // svc não é Feature
    }

    #[test]
    fn scan_bytes_counts_and_remembers_first_address() {
        let mut bytes = Vec::new();
        for w in [0x9100_0420u32, 0xC8A0_7C41, 0xD400_0001, 0xF8BF_C020] {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let mut result = ScanResult::default();
        scan_bytes(&bytes, 0x400200, &mut result);
        assert_eq!(result.words_scanned, 4);
        assert_eq!(result.svc_count, 1);
        assert_eq!(result.count(Feature::Lse), 1);
        assert_eq!(result.first_addr(Feature::Lse), Some(0x400204));
        assert_eq!(result.count(Feature::Rcpc), 1);
        assert_eq!(result.first_addr(Feature::Rcpc), Some(0x40020C));
        let present: Vec<Feature> = result.present_features().collect();
        assert_eq!(present, vec![Feature::Lse, Feature::Rcpc]);
    }
}
