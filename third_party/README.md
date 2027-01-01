# third_party

Manifestos/checksums de dependências nativas fixadas (sem binários proprietários).

- `dynarmic`: fixar fork + commit escolhido no G0/G1 (licença 0BSD). O checkout
  fica fora do versionamento (`/third_party/dynarmic` no `.gitignore`); registrar
  URL, commit e patchset neste diretório antes do build C++.
- Imagem AOSP arm64 API 30: apenas manifesto/checksums em `assets/`; não versionar
  a imagem inteira.
- ANGLE/AOSP/OpenJDK/Tinydroid/Free Fire: ver inventário de licenças na Seção
  3.19.2 da proposta; Tinydroid é referência de estudo (PolyForm Noncommercial),
  não dependência de runtime.
