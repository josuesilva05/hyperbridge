# tools/opcode-scanner

Inventário G0 de opcodes/features AArch64 em ELFs guest (seção 2.1 da
proposta): escaneia os segmentos `PT_LOAD` executáveis por máscaras de
encoding e reporta contagem + primeiro endereço de cada ocorrência de
**LSE** (CAS/CASP/`LD*`/`ST*`/`SWP`), **RCpc** (`LDAPR`), **DotProd**
(`SDOT`/`UDOT`), **FP16** escalar, CRC32, JSCVT, PAC (`LDRAA/B`) e SVE,
além de `svc` e dos `HWCAP_*` implicados.

```powershell
cargo run -p opcode-scanner --release -- libil2cpp.so libunity.so
```

Limitações (heurística de máscaras, não disassembler): FP16 vetorial e
refinos SVE2/SME ficam de fora; encoding ambíguo não é resolvido por
contexto. Vetores de teste conferidos contra capstone (AArch64) ao escrever.
