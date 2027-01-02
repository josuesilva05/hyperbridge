# tools/aosp-image-prep

Validação/obtenção da imagem AOSP arm64 de referência (G3+), sem versionar a
imagem. Metadados pinados em [`assets/aosp-image/manifest.toml`](../../assets/aosp-image/manifest.toml).

## Verificar/baixar

```powershell
pwsh tools/aosp-image-prep/verify.ps1 -Api 30 -Dest "$env:LOCALAPPDATA\hyperbridge\aosp-30"
```

Confere tamanho e SHA-1 contra o manifesto e falha em divergência
(`-NoDownload` só valida um arquivo já presente).

## O que o G3 vai extrair (planejado)
Do `system.img` (ext4) da imagem `android-30` default arm64-v8a:
- `system/bin/linker64`
- `system/lib64/`: `libc.so`, `libm.so`, `libdl.so`, `liblog.so`, `libz.so`,
  `libstdc++.so`, `libc++.so`, `libandroid.so`, `libnativebridge.so`,
  `libnativeloader.so`, `libbase.so`, `libutils.so`, `libcutils.so`
- `system/etc/` (configuração), `system/build.prop`, APEXs em `system/apex/`
  (confirmar o layout real na extração)

Ferramenta de extração de `system.img` fica a critério do operador (debugfs,
7-Zip recente, etc.) e fora do repositório. Nada extraído vai para o git.
