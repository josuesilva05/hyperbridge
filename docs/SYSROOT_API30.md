# Sysroot AOSP API 30 (G3) — extração e auditoria

Registro da obtenção do sysroot arm64 da imagem oficial **API 30** (alvo do
G3) em 01/01/2027. Binários ficam **fora do repositório** (ex.:
`%LOCALAPPDATA%\hyperbridge\aosp-30\sysroot`); no repo entram só manifesto e
esta nota.

## 1. Origem e verificação
- Pacote: `system-images;android-30;default;arm64-v8a`
- ZIP: `arm64-v8a-30_r02.zip` — 548.363.615 bytes, SHA-1
  `e96298145a5e0bfd6da4816f51b06c520d8dba72` (pinado em
  `assets/aosp-image/manifest.toml`)
- `tools/aosp-image-prep/verify.ps1 -Api 30` confere tamanho e SHA-1 (OK).
- Dica: o `verify.ps1` usa `curl.exe`/`$ProgressPreference=SilentlyContinue`
  — `Invoke-WebRequest` do PowerShell 5.1 com barra de progresso cai para
  ~180 KB/s (o `curl` deu ~30 MB/s).

## 2. Estrutura do `system.img` (API 30)
O ZIP traz `arm64-v8a/system.img` = **GPT** com:
- `0.vbmeta.img` (1 MiB)
- `1.super.img` (3.229.614.080 bytes) — partições dinâmicas (LP metadata,
  magic `0x616c4467` em 4096; geometria 1 MiB).

`tools/aosp-image-prep/sysroot_from_super.py` localiza os ext4 do super
(magic `0xEF53` em fronteiras de 1 MiB):

| Rótulo ext4 | Offset | Tamanho |
|---|---|---|
| `/` (system) | `0x100000` (1 MiB) | 777.146.368 B (741,1 MiB) |
| `system_ext` | `0x2f300000` (755 MiB) | 104.968.192 B (100,1 MiB) |
| `product` | `0x35900000` (857 MiB) | 234.782.720 B (223,9 MiB) |
| `vendor` | `0x43d00000` (1085 MiB) | 48.103.424 B (45,9 MiB) |

Só a partição `system` é usada no G3 inicial (741 MiB). Extração com 7-Zip
26.06 (`>= 24` abre ext4).

## 3. Layout bionic da API 30 ("bootstrap")
`system/bin/linker64` e `system/lib64/{libc,libm,libdl,libdl_android}.so` são
**symlinks** para `bootstrap/`:
- `system/bin/bootstrap/linker64` — 1.441.632 B (loader real; o
  `/system/bin/linker64` é link para ele)
- `system/lib64/bootstrap/libc.so` — 977.992 B
- `system/lib64/bootstrap/libm.so` — 222.512 B
- `system/lib64/bootstrap/libdl.so` — 14.176 B
- `system/lib64/bootstrap/libdl_android.so` — 10.320 B

O 7z no Windows (sem privilégio de symlink) não cria os links; o script
copia o arquivo real do `bootstrap/` para o caminho canônico, espelhando o
que o Android vê. O manifesto `assets/aosp-image/sysroot-api30.toml` lista
tamanho + SHA-256 dos 21 arquivos núcleo (5,18 MiB), incluindo
`liblog`, `libz`, `libstdc++`, `libc++`, `libandroid`, `libbase`,
`libutils`, `libcutils`, `libnativewindow`, `libnativebridge_lazy`,
`libnativeloader_lazy` e `system/build.prop`.

## 4. Auditoria de opcodes (G0) — `opcode-scanner` nos .so reais

| Biblioteca | Palavras | `svc` | Features pós-v8.0 detectadas |
|---|---|---|---|
| `bin/linker64` | 183.932 | 215 | nenhuma |
| `lib64/bootstrap/libc.so` | 125.200 | 216 | `CRC32` ×32 (baseline v8.0) |
| `lib64/bootstrap/libm.so` | 36.492 | 0 | nenhuma |
| `lib64/bootstrap/libdl.so` | 168 | 0 | nenhuma |
| `lib64/liblog.so` | 10.856 | 0 | nenhuma |
| `lib64/libz.so` | 14.336 | 0 | nenhuma |
| `lib64/libstdc++.so` | 1.144 | 0 | nenhuma |
| `lib64/libc++.so` | 90.952 | 0 | nenhuma |
| `lib64/libandroid.so` | 13.332 | 0 | nenhuma |
| `lib64/libbase.so` | 44.876 | 0 | nenhuma |
| `lib64/libutils.so` | 13.080 | 0 | nenhuma |
| `lib64/libcutils.so` | 7.904 | 0 | nenhuma |
| `lib64/libnativewindow.so` | 1.940 | 0 | nenhuma |

Conclusão (bate com a proposta §2.1): bionic/linker da API 30 usam
**outline atomics (`ldxr/stxr`)** e nenhum LSE/RCpc/dotprod/FP16; o único
recurso além do v8.0 é `CRC32` (obrigatório no v8.0, HWCAP_CRC32). HWCAP
honesto do baseline: `CRC32` (demais bits 0) até aparecer algum `.so` real
do workload usando extensões.

## 5. Próximos passos do G3
1. Carregar `linker64` no Dynarmic (ELF DYN/PIE, entry `0x4cd40`) com um
   sysroot virtual `/system/...` apontando para a pasta extraída; o `PT_INTERP`
   de um binário dinâmico NDK é `/system/bin/linker64`.
2. Primeiras syscalls que o linker usa (ler o syscall log com o scanner de
   tracing): `openat/read/fstat/mmap/mprotect/close/...`.
3. `/proc/self/maps` dinâmico e `DT_NEEDED` recursivo (`libc.so`, `libm.so`,
   `libdl.so`).
