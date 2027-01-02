# assets/aosp-image

Manifesto e checksums das imagens AOSP arm64 de referência (`manifest.toml`).
As imagens **não** são versionadas aqui (ver `assets/README.md`).

- **android-30** — `system-images;android-30;default;arm64-v8a`
  (`arm64-v8a-30_r02.zip`, 548.363.615 bytes, SHA-1
  `e96298145a5e0bfd6da4816f51b06c520d8dba72`). Alvo do **G3** (linker64 +
  bionic reais, `hb-elf-test` x AOSP API 30).
- **android-36** — `system-images;android-36;default;arm64-v8a`
  (`arm64-v8a-36_r02.zip`, 810.736.863 bytes, SHA-1
  `62ad6714df790f89c8a8ad32552ffe20bb16fe87`). Referência para **G5**
  (mesma imagem usada pelo AXRB direct mode p/ ART no Windows).

Metadados copiados do XML oficial do SDK em 01/01/2027:
`https://dl.google.com/android/repository/sys-img/android/sys-img2-3.xml`.

## Baixar e verificar

```powershell
pwsh tools/aosp-image-prep/verify.ps1 -Api 30 -Dest "$env:LOCALAPPDATA\hyperbridge\aosp-30"
```

O script baixa o ZIP (se ausente), confere tamanho e SHA-1 contra o
`manifest.toml` e interrompe em caso de divergência. A extração do
`system.img` (ext4) fica fora do script por depender de ferramenta de
montagem; o README de `tools/aosp-image-prep` lista o que será extraído
no G3.

## Regras
- Nunca commitar imagem, `system.img` ou bibliotecas extraídas.
- Não usar imagens com Google APIs/GMS para os testes de referência do G3.
- Registrar qualquer troca de build/SHA-1 neste manifesto (histórico no git).
