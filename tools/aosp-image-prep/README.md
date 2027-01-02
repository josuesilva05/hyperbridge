# tools/aosp-image-prep

Validação/obtenção da imagem AOSP arm64 de referência (G3+), sem versionar a
imagem. Metadados pinados em [`assets/aosp-image/manifest.toml`](../../assets/aosp-image/manifest.toml).

## Verificar/baixar

```powershell
pwsh tools/aosp-image-prep/verify.ps1 -Api 30 -Dest "$env:LOCALAPPDATA\hyperbridge\aosp-30"
```

Confere tamanho e SHA-1 contra o manifesto e falha em divergência
(`-NoDownload` só valida um arquivo já presente).

## Montar o sysroot (G3) — script reproduzível

O `system.img` da imagem API 30 é um GPT com `1.super.img` (partições
dinâmicas; `system` em 1 MiB, ext4 741 MiB). Fluxo:

```powershell
# 1) baixar/verificar o ZIP e extrair (7z >= 24 abre ext4)
pwsh tools/aosp-image-prep/verify.ps1 -Api 30 -Dest "$env:LOCALAPPDATA\hyperbridge\aosp-30"
7z x "$env:LOCALAPPDATA\hyperbridge\aosp-30\arm64-v8a-30_r02.zip" -o"$env:LOCALAPPDATA\hyperbridge\aosp-30\zip"
7z x "$env:LOCALAPPDATA\hyperbridge\aosp-30\zip\arm64-v8a\system.img" -o"$env:LOCALAPPDATA\hyperbridge\aosp-30\gpt"

# 2) fatiar a partição system, extrair o subconjunto do sysroot e gerar manifesto
python tools/aosp-image-prep/sysroot_from_super.py `
  --super "$env:LOCALAPPDATA\hyperbridge\aosp-30\gpt\1.super.img" `
  --out   "$env:LOCALAPPDATA\hyperbridge\aosp-30\sysroot" `
  --sevenzip "C:\Program Files\7-Zip\7z.exe"
```

O script localiza os ext4 do super, extrai `bin/linker64`,
`lib64/bootstrap/*`, `lib64/*.so`, `build.prop` e `etc/`, conserta os
symlinks do layout "bootstrap" da API 30 (o 7z no Windows não cria symlinks)
e escreve `sysroot-manifest.toml` (tamanho + SHA-256 dos 21 arquivos núcleo).
O resultado fica **fora do repositório**; o manifesto resumido é versionado em
`assets/aosp-image/sysroot-api30.toml` e a auditoria em
`docs/SYSROOT_API30.md`.

Requisitos: Python 3 + 7-Zip >= 24. Nada extraído vai para o git.
