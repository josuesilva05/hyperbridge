# Gates e estado da implementação

Resumo operacional da Seção 4 de [`PROPOSTA_NUCLEO.md`](PROPOSTA_NUCLEO.md).
Não se avança um gate sem o critério de saída do anterior; em especial, a
camada Java só começa depois do G4 e 120 fps é meta pós-viabilidade (G7).

| Gate | Objetivo | Critério de saída | Estado |
|---|---|---|---|
| **G0** | Congelar legado, baseline, escolher fork/commit Dynarmic, scanner de opcodes/HWCAP, esqueleto modular | branch congelado; relatório fork/opcodes; esqueleto compila | Em andamento: workspace/crates criados; `elf-inspector` + `opcode-scanner` implementados e rodados no bionic API 30 real (linker64/libc/libm/...: só CRC32 baseline); fork Dynarmic pinado (`zhkl0228/yuzu-dynarmic` @ 6cccfa5); branch congelado pendente |
| **G1** | Núcleo Dynarmic + saída-e-despacho + scheduler/dispatcher/workers + memória/fastmem inicial + `svc #0`/`#1` mínimo + diagnóstico básico | **Transferência de contexto cross-instance** preserva semântica; binário ELF estático ARM64 roda; scheduler/dispatcher passam estresse com syscalls simuladas; host→guest sem pilha de instâncias | Em andamento: contratos core, memória page-table, scheduler/dispatcher, executor de fatias spike + kernel mínimo (`write`/`exit`/`brk`/`uname`/...), loader ELF estático, fastmem/VEH (fundação + sync c/ page table) testados; spike Dynarmic cross-instance PASS (inclusive `ldxr/stxr` migrando); FFI Rust (`feature dynarmic`) roda ELF estático no Dynarmic real no target MSVC padrão (PCH ligado; `x86_64-pc-windows-gnu` também). JIT usa page table zero-copy direto nas páginas do `GuestMemory`; binários ARM64 reais compilados (clang freestanding): `hello_aarch64.elf` (`write`/`exit(42)`) e `mem_aarch64.elf` (.data RW + pilha, exit 16) rodam no Dynarmic + `MinimalKernel`; estresse de 24 threads em 4 instâncias e block/wakeup com 16 threads verdes; `svc #1` HLE mínimo (host call id 1 = log) testado. Faltam: fastmem VEH ligado ao JIT, pool de instâncias e crash dump completo (differential de referência coberto no G2/G3 via `kernel-ranchu`/`qemu-system-aarch64`) |
| **G2** | Binários ARM64 reais + testes de memória/ABI | binários compilados (TLS, malloc, threads, sinais) batem com `qemu-aarch64`; sem leaks/panics em estresse | **Concluído** (referência AOSP emulada): diferencial formal Dynarmic vs Unicorn em `tools/diff-runner` (3/3 estáticos: `hello`/`mem`/`diff_probe` — ALU 64-bit/mul/div/branches/switch/memória byte-half-word-dword); diferencial dinâmico contra o userland AOSP API 30 real (linker64/libc do sysroot) sobre o `kernel-ranchu` da mesma imagem no `qemu-system-aarch64` via `tools/aosp-ref-runner/ref_runner.py` — 9/9 probes batem exit/stdout/stderr (`dyn_probe`, `dyn_libc`, `dyn_multi`, `dyn_pthread`, `signal_probe`, `mutex_probe`, `cond_probe`, `elf_test`, `ndk_probe`); binários NDK r21e (TLS/malloc/threads/dlopen) e AOSP reais (toybox/logcat/sh) rodam; estresse existente verde. O `qemu-aarch64` user-mode oficial não é distribuído para Windows; a referência usa `qemu-system-aarch64` + kernel AOSP real (mais forte que user-mode para o ABI bionic). |
| **G3** | `linker64` + bionic reais + `hb-elf-test` | binário dinâmico NDK roda (`dlopen`, TLS, threads); `/proc/self/maps` coerente; `hb-elf-test` passa e bate com AOSP API 30 | **Concluído**: imagem AOSP API 30 verificada (SHA-1) e sysroot reproduzível (21 arquivos núcleo, 5,18 MiB; `docs/SYSROOT_API30.md`); `linker64`/bionic reais carregam PIE e bibliotecas reais (libc/libm/libdl/liblog/libz/libc++/BoringSSL/EGL/GLES/binder/HIDL…) e a sonda `g3_linker_probe` tem **64/64 testes verdes** com `HB_AOSP_SYSROOT` (`unsupported: []`; +54 testes unitários no kernel, +7 na memória, +7 no scheduler): TLS/malloc/stdio/pthread/futex/sinais/ucontext/segv/processos/fork/COW/execve dinâmico/`/proc`/logd/propriedades dinâmicas ao vivo/sockets AF_UNIX/AF_INET/AF_NETLINK (links, endereços, rotas e neigh)/epoll/poll/signalfd/timerfd/splice+tee+vmsplice bloqueantes/memfd seals+VFS/`hb-elf-test` (`elf_test_aarch64.elf`, saída e exit iguais à referência) e binários AOSP reais toybox/logcat/sh. **`/proc/self/maps`** agora traz nome e offset dos arquivos mapeados; **`mmap(MAP_SHARED)` de memfd** usa páginas físicas compartilhadas (`SharedPage`) com coerência viva entre mapeamentos/fork e read/write/pread/pwrite; **`SCM_RIGHTS`** clona e ref-conta os fds no envio, sobrevivendo ao fechamento do remetente e liberando no fechamento do receptor. **NDK oficial r21e**: `ndk_probe_aarch64.elf` compilado com toolchain/headers/CRT `aarch64-linux-android30` roda malloc/stdio, `__thread`, `pthread_create/join`, `dlopen(libz.so)`, `/proc/self/{maps,status,exe}` e `/system/build.prop` → `ndk ok\n`, exit 66. **Diferencial formal de referência AOSP API 30**: `tools/aosp-ref-runner/ref_runner.py` boota o `kernel-ranchu` da imagem com initramfs mínimo contendo o sysroot AOSP + probe e compara exit/stdout/stderr com o runtime; teste `g3_reference_differential_matches_aosp_api30_execution` cobre 9 probes (9/9 iguais). Simplificações não bloqueantes restantes: property service usa o protocolo antigo do bionic (sem `ro.property_service.version` novo); `AF_NETLINK` cobre dumps NETLINK_ROUTE de lo/rotas/neigh (sem filtros/rtnetlink completo); runtime cooperativo em um host thread. |
| **G4** | **Marco principal:** `libunity.so` + `libil2cpp.so` reais em cena controlada via ANGLE | engine inicializa e renderiza N frames; screenshot/contador; baseline p50/p99/p99.9; crash dump; inventário JNI/Java | **Em andamento** (fundação sem binários proprietários): `hyperbridge-host-win::angle` carrega `libEGL.dll`/`libGLESv2.dll` dinamicamente (`HB_ANGLE_DIR`/diretórios padrão/PATH); `hyperbridge-graphics` cria contexto EGL Pbuffer + GLES2, renderiza cena controlada (clear + triângulo com shaders/VBO) N frames, mede baseline via `FrameProfiler` (p50/p99/p99.9/jitter/budget) e lê screenshot sob demanda (RGBA8/PPM/FNV-1a); **HLE `svc #1` EGL/GLES** (`GfxHle`, ids `0x200..0x20A`/`0x240..0x261`) com handles opacos validados, buffers/strings/pixels via memória guest e composição `KernelGraphicsServices`; fixtures guest `libEGL_stub_aarch64.elf`/`libGLESv2_stub_aarch64.elf` (SONAME `libEGL.so`/`libGLESv2.so`, stubs que emitem `svc #1`) + `gfx_probe_aarch64.elf`; sonda `g4_graphics_probe` roda o probe no `linker64` real sob Dynarmic, desenha triângulo via ANGLE, lê pixels e sai 77 (`gfx ok`; 222 fatias, 51 host calls, 1 draw/readback); segundo probe `gfx_textured_probe_aarch64.elf` cobre textura RGBA, `glDrawElements` com EBO, `glUniformMatrix4fv` e estados de depth/blend/scissor, valida os 4 quadrantes e sai 78 (`gfx3d ok`; 244 fatias, 73 host calls, 1 textura, 1 draw/readback). `glVertexAttribPointer` exige VBO (client arrays rejeitados com `GL_INVALID_OPERATION`). **Superfície de janela**: `hyperbridge-host-win::window::HiddenWindow` (Win32 `STATIC` oculta) + `WindowedContext` (EGL window surface, `eglSwapInterval(0)`, `eglSwapBuffers` sem readback/`glFinish` por frame; teste `window_angle` e exemplo `window_baseline`). Testes `offscreen_angle`, `window_angle`, `hle_validation`, `g4_graphics_probe` e exemplos `offscreen_baseline`/`window_baseline` (`docs/GRAPHICS_ANGLE.md`). **Bloqueado para o critério de saída** pela ausência de `libunity.so`/`libil2cpp.so` reais no repositório/ambiente (proprietários, não redistribuíveis). Faltam ainda cobertura GLES maior para o engine real, superfície DXGI/zero-copy, crash dump completo, fastmem VEH no JIT e inventário JNI/Java. |
| **G5** | Camada Java/VM (J1) — só após G4 | `UnityPlayerActivity` + Java reais; Activity/looper/contexto; GC/safepoints | Não iniciado |
| **G6** | Anti-cheat e processos (`fork`/`exec`/`wait`/`ptrace`) | libs executam sem lacunas de runtime; cenário fork+ptrace+waitpid; sem patch | Não iniciado |
| **G7** | 120 fps e in-game (pós-viabilidade) | ≥120 fps, p99.9 ≤ 8,33 ms, zero dropped em 60 s, in-game | Não iniciado |

## Fechamento do G3 (registro)

G3 concluído; evidências reproduzíveis:

- Sonda `g3_linker_probe`: **64/64 testes verdes** com `HB_AOSP_SYSROOT`
  (`unsupported: []`), incluindo 63 probes dinâmicos/estáticos e o
  diferencial de referência.
- **NDK oficial r21e** (fora do repo, `aarch64-linux-android30`):
  `ndk_probe_aarch64.elf` roda TLS (`__thread`), `pthread`, `dlopen(libz)`,
  stdio/malloc, `/proc/self/*` e VFS (`/system/build.prop`).
- **Diferencial de referência AOSP API 30**: `tools/aosp-ref-runner`
  executa o mesmo probe no `qemu-system-aarch64` com o `kernel-ranchu` da
  imagem AOSP e o sysroot real; 9/9 probes dinâmicos batem exit/stdout/stderr
  com `Dynarmic + MinimalKernel`.
- **Lacunas fechadas**: `mmap(MAP_SHARED)` de memfd com coerência viva
  (`SharedPage`); `splice`/`tee`/`vmsplice` bloqueantes (fonte vazia/destino
  cheio); `AF_NETLINK` com dumps de links, endereços, rotas e neigh;
  `/proc/self/maps` com nome/offset dos arquivos; `SCM_RIGHTS` com refs
  próprias na fila; `/dev/__properties__` atualizado ao vivo em mapeamentos
  existentes.

Simplificações não bloqueantes do G3 (fora do critério de saída): property
service no protocolo antigo do bionic (sem `ro.property_service.version`
novo); `AF_NETLINK` cobre apenas dumps `NETLINK_ROUTE` do loopback (sem
filtros/rtnetlink completo); scheduler/runtime cooperativos em um host thread.

## Prioridades imediatas (G0/G1)

1. ~~Fixar fork/commit do Dynarmic e montar `native/dynarmic-bridge`.~~ Feito: pinado @ 6cccfa5, bridge C++ + spike cross-instance PASS.
2. Provar o **bloqueador de G1**: `SaveContext`/`LoadContext` entre instâncias,
   monitores exclusivos, `HaltExecution`, `InvalidateCacheRange` (checklist em
   `native/dynarmic-bridge/README.md`).
3. ~~Implementar fastmem/VEH sobre a API de `hyperbridge-memory` mantendo a page
   table como fallback.~~ Fundação feita em `hyperbridge-host-win/src/fastmem.rs`
   (reserva VA + VEH commit-on-fault, testada); falta ligar a page table de
   `hyperbridge-memory` (permissões/mapeamento sob demanda) e o Dynarmic.
4. ~~Ligar `svc #0`/`#1` mínimos e o executor de fatias ao dispatcher.~~ Feito via `MiniStepExecutor` (spike em `hyperbridge-cpu`) + `Runtime::run_one_slice`; religar ao Dynarmic quando o spike nativo pousar.
5. ~~Implementar `tools/opcode-scanner` e `tools/elf-inspector`.~~ Feito (heurística de máscaras; refinar com capstone/differential no G2).
