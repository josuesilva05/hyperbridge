# third_party

Manifestos/checksums de dependências nativas fixadas (sem binários proprietários).

- `dynarmic`: **pinado** em `zhkl0228/yuzu-dynarmic` @
  `6cccfa538434825d11c43f2a7c23b8bc48af5cf1` (2027-01-01, licença 0BSD).
  O checkout fica fora do versionamento (`/third_party/dynarmic` no
  `.gitignore`) e é reproduzível com:
  `git clone https://github.com/zhkl0228/yuzu-dynarmic third_party/dynarmic && git -C third_party/dynarmic checkout 6cccfa5`
  Sem patchset por enquanto (0 patches sobre o fork). Build do spike:
  CMake 3.31 + Boost 1.86 (headers) + Ninja; comando completo em
  `native/dynarmic-bridge/CMakeLists.txt`. Frontend limitado a A64.
- Imagem AOSP arm64 API 30: apenas manifesto/checksums em `assets/`; não versionar
  a imagem inteira.
- ANGLE/AOSP/OpenJDK/Tinydroid/Free Fire: ver inventário de licenças na Seção
  3.19.2 da proposta; Tinydroid é referência de estudo (PolyForm Noncommercial),
  não dependência de runtime.
