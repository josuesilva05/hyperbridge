# tools/elf-inspector

Inspeção G0 de ELF64 guest: tipo/máquina/entrada, segmentos, seções
(nomes via `.shstrtab`) e bibliotecas `DT_NEEDED`. O parser mora em
`crates/hyperbridge-elf` e será reaproveitado pelo loader (G3); classe
32 bits, big-endian e numeração estendida são rejeitados explicitamente.

```powershell
cargo run -p elf-inspector --release -- libunity.so
```
