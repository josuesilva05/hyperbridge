# G4: doador Unity real (externo) e harness JNI mínimo

Este marco valida a primeira etapa do critério do G4 com um
`libmain.so`/`libunity.so`/`libil2cpp.so` **reais** (Unity 6000.5.10f1, IL2CPP
arm64-v8a) carregados pelo `linker64` real sobre Dynarmic + `MinimalKernel`.
Nenhum binário proprietário é versionado no repositório: o doador fica fora do
repo, em `%LOCALAPPDATA%\hyperbridge\donors\turing` (ou em `HB_UNITY_DONOR`).

## Doador usado (proveniência externa)

- Projeto: [`corishdev/turing-project`](https://github.com/corishdev/turing-project),
  release `v1.1`, asset `MD225-Turing-v1.1.apk`.
- SHA-256 do APK baixado:
  `5E7AB42682EDAC260EF1702770CAD224B948824316C349900CE3C67B43A87F01`.
- O código do projeto é MIT; a mídia/terceiros do APK não são MIT e as
  bibliotecas Unity continuam proprietárias — use apenas como doador local de
  teste, sem redistribuir nem commitar.
- O APK traz `lib/arm64-v8a/{libmain.so,libunity.so,libil2cpp.so,lib_burst_generated.so}`
  e `assets/bin/Data/...` (metadata IL2CPP, cenas, etc.).
- Como o sysroot AOSP API 30 do G3 não inclui os APEX, o teste também usa
  quatro bibliotecas extraídas do `system/apex/com.android.art.debug.apex` da
  mesma imagem AOSP (`apex_payload.img` -> `lib64/`): `libandroidicu.so`,
  `libicui18n.so`, `libicuuc.so` e `libnativehelper.so`. Elas ficam em
  `<doador>/apex-libs/` (fora do repo).

Layout externo esperado:

```text
%LOCALAPPDATA%\hyperbridge\donors\turing\
  lib\arm64-v8a\libmain.so
  lib\arm64-v8a\libunity.so
  lib\arm64-v8a\libil2cpp.so
  lib\arm64-v8a\lib_burst_generated.so
  assets\...
  apex-libs\libandroidicu.so
  apex-libs\libicui18n.so
  apex-libs\libicuuc.so
  apex-libs\libnativehelper.so
```

## O que foi adicionado

- **VFS overlays no kernel** (`MinimalKernel::with_overlay`): mapeia um prefixo
  de caminho guest para arquivo/diretório host, com prefixo mais longo
  vencendo, aplicado antes do sysroot e mantendo a rejeição de `..`/`\`.
  Permite expor `/system/lib64/libunity.so`, etc. sem copiar o sysroot.
- **Stub `libandroid.so`** (`tests/fixtures/libandroid_stub_aarch64.elf`):
  exporta o subconjunto usado pelo `libunity.so` real (`ALooper_*`,
  `ANativeWindow_*`, `ASensor*`, `AChoreographer_*`) com retornos neutros,
  evitando arrastar `libandroid_runtime`/hwui/binder/harfbuzz/ICU do sistema.
- **Fallback `libnativehelper.so`** (`libnativehelper_stub_aarch64.elf`) para
  `libmediandk.so`; quando `apex-libs/libnativehelper.so` existe, o real é
  usado.
- **Harness JNI mínimo** (`tests/fixtures/unity_jni_probe_aarch64.elf`,
  fonte `tests/fixtures/src/unity_jni_probe_aarch64.c` + 240 thunks em
  `jni_thunks_aarch64.S`):
  - JavaVM/JNIEnv falsos com tabela de 233 funções JNI (thunks `x16` -> dispatcher C);
  - implementa `GetVersion`, `FindClass` (cópia estável do nome), `RegisterNatives`
    (captura os métodos registrados), `GetJavaVM`/`AttachCurrentThread`/`GetEnv`,
    strings UTF (`NewStringUTF`/`GetStringUTFChars`/...), IDs de métodos/campos,
    refs locais/globais, exceções e monitores;
  - chama `JNI_OnLoad` do `libmain.so`, registra `NativeLoader`, e invoca
    `NativeLoader.load("/system/lib64")`, que faz `dlopen("libunity.so")` +
    `JNI_OnLoad` e `dlopen("libil2cpp.so")` + `JNI_OnLoad` reais;
  - loga classes/métodos registrados e qualquer índice JNI não tratado.
- **Correção no kernel (`madvise`)**: `MADV_NORMAL` em faixa `PROT_NONE`
  reservada (sem páginas materiais) agora retorna 0 em vez de `-ENOMEM`; o
  `MemoryManager` do Unity chama isso no boot e o `-ENOMEM` fazia a primeira
  alocação (double de timestamp) retornar nulo, derrubando o `JNI_OnLoad` de
  `libunity.so` num store em `NULL`.

## Evidência atual (`g4_unity_donor_probe`)

Comando:

```powershell
$env:HB_AOSP_SYSROOT = "$env:LOCALAPPDATA\hyperbridge\aosp-30\sysroot"
$env:HB_DYNARMIC_LIBDIR = "$PWD\native\dynarmic-bridge\build-msvc"
$env:HB_BOOST_INCLUDE_DIR = "$env:LOCALAPPDATA\Temp\boost-src\boost_1_86_0"
cargo test -p hyperbridge-runtime --features dynarmic --test g4_unity_donor_probe -- --nocapture
```

Resultado:

- `slices=13537`, `exit=Some(79)` (sucesso), `unsupported=[]`,
  `unsupported_host_calls=[]`;
- stdout `unity load ok`;
- stderr: `NativeLoader.load -> 1 fatal=0 unhandled=0`;
- `libil2cpp.so` loga via logd `IL2CPP 4: JNI_OnLoad`;
- `libunity.so` registra **13 classes Java** e **67 métodos nativos** via JNI:
  `NativeLoader`, `UnityPlayer`, `UnityPlayerForActivityOrService`,
  `UnityPlayerForGameActivity`, `AudioDeviceObserver`, `GoogleARCoreApi`,
  `Camera2Wrapper`, `HFPStatus`, `AudioVolumeHandler`,
  `UnityAccessibilityDelegate`, `UnityCoreAssetPacksStatusCallbacks`,
  `OrientationLockListener`, `SoftInputProvider`;
- sem `HB_AOSP_SYSROOT`/doador/`apex-libs` o teste imprime `skip:` e passa.

## Limitações e próximos passos

Isto prova **carregamento real + resolução ELF/relocações + JNI_OnLoad** das
três bibliotecas proprietárias no runtime; ainda **não** inicializa o player
(`UnityPlayerActivity`/`nativeInit`) nem renderiza frames. Para fechar o G4:

1. chamar os métodos nativos registrados do `UnityPlayer` a partir do harness
   (com objetos/contexto/Activity Java falsos e retornos JNI mais ricos) até
   chegar ao loop de render;
2. fornecer assets/cenas (`assets/bin/Data/...`) via VFS/JNI AssetManager e
   `global-metadata.dat` ao `libil2cpp.so`;
3. trocar o `libEGL.so`/`libGLESv2.so` AOSP pelo seam HLE/ANGLE (ampliando
   cobertura GLES) para o engine criar superfície/contexto e desenhar;
4. threads/workers/sinais/SMC do engine, input e crash dump completo;
5. medir baseline p50/p99/p99.9 e capturar screenshot/contador da cena.
