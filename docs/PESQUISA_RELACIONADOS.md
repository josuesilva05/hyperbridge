# Pesquisa: projetos relacionados e o que reaproveitar

Levantamento feito em **01/01/2027** via busca web + API do GitHub/crates.io.
Critério: projetos que rodam apps/binários Android ARM64 fora do Android (ou
em x86-64), wrappers Rust do Dynarmic, e referências de bionic/linker/ART.

Licenças compatíveis com o nosso MIT (podem ser reaproveitadas com aviso):
**0BSD, MIT, Apache-2.0, BSD**. Licenças **GPL/source-available** servem só
como referência arquitetural — não copiar código.

## 1. Tabela resumo

| Projeto | Licença | Stack | Por que importa |
|---|---|---|---|
| [`Android-XR-Bridge/AXRB`](https://github.com/Android-XR-Bridge/AXRB) (branch `windows-android16`) | MIT | C++/Python/JS | **Mais próximo do nosso alvo**: "direct mode" roda app Android ARM64 em `axrb-direct.exe` no Windows com **Dynarmic + ART AOSP real**, sem emulador/kernel; boundary de syscalls Linux + Binder; imagem AOSP arm64 pinada por SHA-1 |
| [`tiwe0/runidbg`](https://github.com/tiwe0/runidbg) | MIT (+Zlib) | Rust | Emulador Android ARM64 `.so` em Rust puro: linker ELF dinâmico, **110+ HLE**, JNI 1.6, heap, loader de APK em memória; backends Unicorn/Dynarmic/KVM; usa os crates `dynarmic`, `goblin`, `bad64` |
| [`fuqiuluo/rnidbg`](https://github.com/fuqiuluo/rnidbg) | Apache-2.0 | Rust | Rewrite do unidbg em Rust; Android-ARM64 kernel emulator; `emulator/` + `dynarmic/` + `unicorn/` + `sparse_list/` |
| [`zhkl0228/unidbg`](https://github.com/zhkl0228/unidbg) | Apache-2.0 | Java | Referência clássica de HLE/JNI/syscalls para .so Android |
| [`dima-xd/armbat`](https://github.com/dima-xd/armbat) | **GPL-3.0** | C++/Kotlin | A32→ARM64 via Dynarmic com bionic real extraído de imagem AOSP; layout `src/kernel` (syscalls), `src/hle`, `src/cpu`; fork `dima-xd/dynarmic` com fixes de JIT (FPSR em fim de run, VLD1/VST1, VADDHN) — **referência, não copiar** |
| [`exverge-0/dynarmic-rs`](https://github.com/exverge-0/dynarmic-rs) (crate `dynarmic` 0.1.3) | 0BSD | Rust | Wrapper Rust do Dynarmic (usado pelo runidbg); candidato a substituir nossa bridge própria ou fonte de API |
| crate `dynarmic-sys` 0.2.0 ([`wyourname/dynarmic-sys`](https://github.com/wyourname/dynarmic-sys)) | 0BSD | Rust+C++ | Bindings Dynarmic **com build MSVC no Windows** (resolve nosso atrito GNU/MSVC) |
| crate `dynarmic-sys-mythrax` 0.3.7 | 0BSD | Rust+C++ | Fork do anterior com fixes MSVC (mman shim, diretivas de link) e correções `TPIDRRO_EL0`/overflow de `emu_start` (repo GitHub 404 em 01/01/2027; crate existe) |
| [`touchHLE/touchHLE`](https://github.com/touchHLE/touchHLE) | MPL-2.0 | Rust/C++ | Emulador iOS com Dynarmic; `build.rs` usa crate `cmake` + `DYNARMIC_USE_BUNDLED_EXTERNALS=ON` (template de build reproduzível) |
| [`strato-emu/strato`](https://github.com/strato-emu/strato) / [`strato-emu/dynarmic`](https://github.com/strato-emu/dynarmic) | GPL-3.0 / 0BSD | C++ | Emulador Switch no Android; fork Dynarmic (só referência) |
| [`suyu-emu/suyu-main`](https://github.com/suyu-emu/suyu-main) / [`suyu-emu/dynarmic`](https://github.com/suyu-emu/dynarmic) | GPL / 0BSD | C++ | Notas úteis: JIT+AOT híbrido, monitor exclusivo próprio, `-DSUYU_NO_JIT`; fork Dynarmic |
| Android Translation Layer (ATL, Mis012/Julian Winkler) + `bionic_translation` + `art_standalone` | **GPL-3.0+** | C/C++ | Rodar APK no Linux sem container: `art_standalone` (ART real fora do Android) e framework reimplementado; **referência** para G5 |
| [`reveny/Android-Compatibility-Layer`](https://github.com/reveny/Android-Compatibility-Layer) | ver repo | C++/Java | APK nativo no Linux: ART real + AOT/AArch64 LLVM; alternativa de abordagem |
| [`Comzvy/tinydroid32`](https://github.com/Comzvy/tinydroid32) | ver repo | C++ | ARM32-on-ARM64 com Dynarmic + HLE bionic32/NDK; ideias de shim |
| [`WindySha/WinDroid`](https://github.com/WindySha/WinDroid) | GPL-3.0 | C++/Kotlin/Rust | Windows 10M ARM64 em Android; `svc` via sinal respondido pelo kernel do processo — **referência** p/ despacho de syscalls |
| [`google/angle`](https://github.com/google/angle) | BSD-3-Clause | C++ | GLES→D3D11 (G4) |
| [`ZettaBridge`](https://github.com/ZailoxTT/ZettaBridge) | source-available | C++ | A32→ARM64 com Dynarmic, extração de sysroot de GSI AOSP (`tools/extract_sysroot.sh`); **licença não-OSS: só leitura** |

## 2. O que reaproveitar, por gate

### G1 (agora)
- **Build Dynarmic no MSVC**: ~~bloqueado~~ resolvido (ver §4): o erro era
  `DYNARMIC_USE_PRECOMPILED_HEADERS=OFF`; com PCH no MSVC nosso fork compila
  e roda no target MSVC padrão. `dynarmic-sys`/`dynarmic-sys-mythrax` (0BSD)
  serviram de referência/patch (mman shim, diretivas de link, PCH) e foram
  avaliados como alternativa — mantida a bridge própria (page table
  zero-copy sobre `GuestMemory`).
- **`build.rs` modelo**: touchHLE mostra `cmake::Config` + externals
  vendorizados (dispensa Boost/CMake instalados à mão). Podemos adotar para
  remover a dependência de `HB_DYNARMIC_LIBDIR`/`HB_BOOST_INCLUDE_DIR`.
- **Fixes de JIT do fork `dima-xd/dynarmic`** (FPSR em fronteira de run,
  VLD1/VST1 de registro inteiro, VADDHN): são em A32, mas o mesmo padrão de
  bug pode existir em A64 — entrar na matriz de auditoria do G1/G2 (fuzz
  diferencial). Código é GPL: só reproduzir o teste/fix, não copiar.

### G2 (binários ARM64 reais)
- **Compilar fixtures freestanding com clang** já funciona (ver
  `tests/fixtures/src/*.c`); armbat e ZettaBridge confirmam o padrão de
  extrair bionic/linker de **imagem oficial AOSP arm64** em vez de HLE.
- **Differential com `qemu-aarch64`** segue sem binário user-mode no Windows
  (o instalador oficial só traz `qemu-system-aarch64`). Alternativas a avaliar:
  build MSYS2/QEMU linux-user, Unicorn 2.1 (crate `unicorn-engine`, usado pelo
  runidbg) como oráculo secundário.
- `bad64` (decoder ARM64 em Rust) e `goblin` (ELF) — candidatos para
  differential de decode e para o `opcode-scanner` refinar máscaras.

### G3 (linker64 + bionic reais)
- **Imagem AOSP**: AXRB fixa `arm64-v8a-36_r02.zip` (SHA-1
  `62ad6714df790f89c8a8ad32552ffe20bb16fe87`, ~810 MB) e extrai o sysroot;
  armbat tem `runtime/sysroot/tools/fetch-sysroot.ps1` (Windows). Padrão a
  seguir: baixar oficial, verificar checksum, registrar em `assets/`.
- **`runidbg` (MIT)**: linker ELF dinâmico em Rust, heap, JNI 1.6 e 110+ HLE
  — referência direta (ou dependência parcial) para o caminho de HLE de libs
  de vendor (`svc #1`) sem transformar HLE em fronteira de libc.
- `unidbg` (Apache-2.0) e `rnidbg` (Apache-2.0): padrões de HLE por import
  (`dlsym`/`dlopen`), `JNIEnv` fake, `/proc` sintético.

### G4/G5 (Unity/Java/ART)
- **AXRB direct mode** é o único projeto público que coloca **ART AOSP real
  no Windows** com Dynarmic: layout `direct/{art,guest,vm,x64,digitalis,
  patches,tools}`, boundary de syscalls Linux + Binder implementado no host,
  sessão preparada por `prepare_art_session.py`, testes
  `direct/tools/test_art.py` (regressão de ART/JNI/framework). MIT —
  podemos estudar e adaptar o boundary (não o OpenXR).
- **ATL/`art_standalone`** (GPL) mostra como iniciar o ART fora do Android
  (host de Binder/looper sem system_server); mesma ideia do G5, em Linux.

### Transversal
- **Dynarmic**: manter o fork pinado (`zhkl0228/yuzu-dynarmic` @ `6cccfa5`);
  acompanhar `suyu-emu/dynarmic` e `strato-emu/dynarmic` (0BSD) para
  correções de backend x64/ARM64 e para o monitor exclusivo.
- **ANGLE** (BSD-3-Clause) continua o plano do G4 para GLES sobre D3D11.

## 3. Não reaproveitar
- Código de `armbat`, ATL, WinDroid, ZettaBridge, suyu e strato: licenças
  GPL/source-available contaminariam o projeto MIT. Usar só como leitura.
- HLE de libc como fronteira (unidbg/runidbg fazem isso para fins de
  análise): contradiz a proposta §5 — bionic/linker reais no G3.

## 4. Resultado da avaliação — ação 1 (`dynarmic-sys-mythrax` 0.3.7)

Teste feito em 01/01/2027 num projeto descartável (target MSVC padrão,
CMake 3.31 + Ninja + `BOOST_ROOT`):

- **Compila e linka limpo em ~2min** (MSVC 14.44, Boost 1.86); binário de
  probe roda (`dynarmic_version()` ok).
- API cobre: `global_monitor` compartilhado, `page_table`/`fastmem_base`,
  `context_save`/`context_restore` completos (x0..x30, sp, pc, pstate,
  `vectors`, `fpcr`, `fpsr`, `tpidr_el0`), `emu_start_bounded(ticks)`,
  `emu_stop`, `invalidate_cache_range`, callbacks de SVC e de memória não
  mapeada.
- **Porém** o modelo de memória é o do wrapper (gerenciador mmap/khash
  próprio, `mem_map`/`mem_map_ptr`), não dá acesso à page table por página
  do nosso `GuestMemory`; adotá-lo exigiria trocar `GuestMemory` por um
  arena plano e perder a page table zero-copy sobre páginas do guest.
- **Decisão: manter nossa bridge** (0BSD sobre o mesmo fork; page table
  zero-copy, monitor global, callbacks próprios). Ganho tirado da
  investigação: o erro MSVC do nosso build era só o PCH desligado —
  com `DYNARMIC_USE_PRECOMPILED_HEADERS=ON` no MSVC o nosso fork compila
  e o spike passa no **target MSVC padrão** (não precisamos mais do
  `x86_64-pc-windows-gnu`; ver `native/dynarmic-bridge/README.md`).
- `dynarmic-sys`/`dynarmic-sys-mythrax` continuam boa referência para
  patches MSVC e para a API de fastmem (mman shim, link directives).

## 5. Ações sugeridas (ordem)
1. Testar `dynarmic-sys-mythrax` 0.3.7 (0BSD) num branch descartável e
   comparar com nossa bridge (page table zero-copy, monitor global,
   `tpidr_el0`); se cobrir, trocar o build MinGW por MSVC.
2. Portar o modelo de `build.rs` do touchHLE (`cmake` crate + externals
   vendorizados) para eliminar CMake/Boost manuais.
3. Registrar em `assets/` o manifesto/checksum da imagem AOSP arm64
   (referência AXRB/armbat) para o G3.
4. Adotar `runidbg` (MIT) como referência de HLE/JNI para `svc #1` e como
   segundo oráculo (Unicorn) de differential testing no G2.
5. Estudar `AXRB direct/` para o desenho do G5 (ART no Windows) antes de
   escrever a camada Java.
