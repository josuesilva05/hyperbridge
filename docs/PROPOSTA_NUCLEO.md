# Proposta de arquitetura do núcleo e runtime do HyperBridge

**Versão 3.4 — estrutura de workspace/crates e mapa de dependências (01/01/2027)**

**Objetivo:** construir um **runtime ARM64/Android modular para Windows x86-64**, capaz de executar bibliotecas e aplicações Android reais — começando por `libunity.so` + `libil2cpp.so` em uma cena controlada —, com o Free Fire como **carga de prova** (meta de aceitação: **120 fps estáveis / 8,33 ms** após a viabilidade do runtime) e com **port fiel dos libs de anti-cheat do jogo** (`libanogs.so`, `libanort.so`, `libGGP.so`), executando o software real do jogo e do sistema — sem burlar/patchar checagens.

---

## 0. Mudanças das revisões (v3 → v3.4)

| # | Crítica da v2 | Correção nesta versão |
|---|---|---|
| 1 | Fases 2 (bionic/syscalls) e 3 (VM DEX) vêm antes da integração do Dynarmic: sobre qual CPU rodam? O legado roda a ~3 fps, usa HLE e não carrega linker64; seriam anos sem nada ponta a ponta | **Fatias verticais/gates com Dynarmic desde o G1** (Seção 4): binário estático ARM64 com `svc #0` → binário dinâmico com `linker64`+bionic → app NDK mínimo → `libunity`/`libil2cpp` sem Java → Java/framework → anti-cheat/processos → in-game 120 fps. Cada gate entrega algo executável e testável |
| 2 | Pool de M JITs + syscall bloqueante = deadlock: se o thread bloqueia em `futex/read/epoll_pwait` dentro do `CallSVC`, a instância fica presa dentro do `Run`; M < N esgota o pool | **Modelo único de saída-e-despacho** (Seções 3.5 e 3.14): `CallSVC` só **registra o pedido e chama `HaltExecution`**; `Run` retorna; `SaveContext` libera a instância; o dispatcher interpreta o evento e encaminha a syscall ao kernel/I/O worker (bloqueio nunca dentro do dispatcher) ou agenda a chamada host→guest; o scheduler escolhe a próxima thread e o executor pega **qualquer instância livre**, faz `LoadContext` e continua. Elimina pilha de instâncias/limite de profundidade/fallback em legado; dá ponto seguro natural para sinais e safepoints de GC; compatível com 1:1 threads host |
| 3 | J1 ("VM DEX + framework AOSP real") subdimensionado: `framework.jar` depende de milhares de nativos em `libandroid_runtime.so` (Skia/hwui/binder) e de serviços do `system_server` via Binder; o Tinydroid não roda "framework AOSP real", reimplementa serviços em Java/Rust. Falta GMS/Play Services (proprietário, não distribuível) e impacto no login; GC stop-the-world exige safepoints | Seção 3.3 reescrita: J1 = **VM DEX + `libcore` + subconjunto do framework + serviços e nativos reimplementados** (modelo Tinydroid), explicitamente **anos-pessoa**, não meses; J2 ART e J3 mocks com escopo real; seção sobre **GMS/Play Services** (não distribuível; impacto em login Google/billing/Play Games; guest/Garena/Facebook provavelmente não dependem, confirmar); **GC com safepoints** no modelo saída-e-despacho (`HaltExecution`/orçamento de ticks; GC só para o mundo em safepoint) |
| 4 | Reescrita implícita não assumida: bionic real + VFS por syscalls + VM DEX substituem quase todo o `jni_runner.rs`/runtime HLE; `HYPERBRIDGE_CPU=legacy|dynarmic` não existe, pois os dois não compartilham runtime | Seção 3.11: **o legado congela** (branch/tag congelado, não é runtime alternativo nem oráculo); o novo runtime é um componente novo (loader ELF/linker, kernel ABI, scheduler/dispatcher, CPU Dynarmic, Java VM/serviços, VFS/syscalls, GL/áudio, etc.); o que é reaproveitado do legado é listado (ideias/loader XAPK/GL/ANGLE/alguns thunks) e reescrito conforme a nova fronteira. **Oráculo diferencial é `qemu-aarch64` (linux-user) / Unicorn**, não o interpretador atual |

**Revisão v3.1 (verificação de fatos e limpeza editorial):** arquivamento do upstream confirmado na página do GitHub como **12/03/2024** (último commit em 05/03/2024; o `pushed_at` da API é enganoso para data de arquivamento); URL atual confirmada como `https://github.com/lioncash/dynarmic` (badges do README apontam para `MerryMage`/`merryhime`, que retornam 404); forks citados verificados via API do GitHub em 01/01/2027 (`zhkl0228/yuzu-dynarmic` e `martin-beck/dynarmic` ativos, `touchHLE/dynarmic` ativo; maturidade/estrelas anotadas na Seção 2.1); afirmação sobre o Tinydroid corrigida na Seção 1.2/3.2/6 (roda linker/libc AOSP sobre ~100 syscalls, mas reescreve funções quentes de libc em Rust). Corrigidos os erros editoriais apontados (sigla da variável de CPU, `memtrack`, nome do IR `Splatter`, termos em inglês/português e acentuação); Seções 3.8 e 3.9 desduplicadas (3.8 só apresentação zero-copy/cache; 3.9 só pacing/cap 120 Hz). A referência "Seção 4" na tabela de mudanças aponta para o plano de fases (correto); métricas ficam na Seção 3.10.

**Revisão v3.2 (escopo de produto e gates de viabilidade):** o HyperBridge deixa de ser desenhado como “emulador específico de Free Fire” e passa a ser um **runtime ARM64/Android modular para Windows**, com o Free Fire como primeira carga de prova. O plano vira uma sequência de **gates**: congelar o legado → núcleo Dynarmic → validar saída-e-despacho → executar binários ARM64 reais → validar `linker64`/bionic → **provar que `libunity.so` + `libil2cpp.so` reais executam e renderizam uma cena controlada** → só então assumir o compromisso com a camada Java. **120 fps deixa de ser premissa arquitetural** e passa a meta de aceitação pós-viabilidade; o desenho continua consciente de desempenho (fastmem, pool, zero-copy), mas sem travar decisões antes de medir o runtime funcionando. Nova Seção 3.12 lista as fronteiras modulares.

**Revisão v3.3 (especificação de implementação — contratos, concorrência, validação e diagnóstico):** mantém a direção arquitetural da v3.2 e acrescenta o que faltava para implementar em larga escala com segurança: **contratos entre módulos** (propriedade de recursos, quem altera estado de thread, erros, ciclo de vida, handles, sync/async e `ExitReason` — Seção 3.13), **scheduler/dispatcher/I-O workers** separados com máquina de estados e regras de futex/sinais/cancelamento/deadlock (3.14), **plano de conformidade/regressão** com oráculos QEMU + AOSP real (3.15), **especificação ELF/linker** e `hb-elf-test` (3.16), **`hb-diagnostics`** com crash dump/tracing/profiler/replay (3.17), **matriz formal de compatibilidade** Android 11/API 30 (3.18) e **segurança/isolamento/licenciamento** (3.19). O **G1 fica explicitamente bloqueado** até provar a transferência correta de contexto entre instâncias Dynarmic (estado arquitetural, caches de tradução, monitores exclusivos e interrupções). A VM Java, o anti-cheat e a meta de 120 fps continuam fora do início da implementação.

**Revisão v3.4 (workspace e crates):** adiciona a Seção 3.20 com a árvore de workspace proposta, o mapa `hb-*` (módulo conceitual) → `hyperbridge-*` (crate), os ajustes recomendados (crates de host Windows, VFS, input, network, runtime/composition root, workload do Free Fire fora do núcleo, diagnostics) e as regras de dependência sem ciclos. O núcleo inicial (G0/G1) usa apenas `core`, `host-win`, `memory`, `cpu`, `scheduler`, `dispatcher`, `diagnostics` e `runtime`; os demais crates podem existir como stubs/feature-gated e amadurecem nos gates seguintes.

A tese central permanece: **não escrever um JIT próprio agora; usar Dynarmic de um fork mantido como CPU e investir no runtime fiel.** O que mudou nesta v3 foi o **modelo de execução** (saída-e-despacho, com Dynarmic desde a primeira fatia vertical), o **escopo honesto do Java** (anos-pessoa, serviços/nativos reimplementados, GMS não distribuível) e o **reconhecimento de que é uma reescrita de runtime**, não uma evolução incremental do `jni_runner.rs`. A v3.2 acrescenta o **escopo de produto** (runtime geral), os **gates de viabilidade** e a **modularidade**; a v3.3 acrescenta **contratos, concorrência, validação, diagnóstico, ELF, segurança e licenciamento**; a v3.4 fixa a **estrutura de crates/dependências** do workspace.

---

## 1. Contexto e números que motivam a decisão

### 1.1 Estado atual do emulador

O `hyperbridge` carrega `libmain/libanogs/libanort/libunity/libil2cpp` do XAPK, implementa JNI estilizado, VFS, rede real (TLS), GLES via ANGLE e um interpretador + JIT básico em `crates/hyperbridge-elf/src/jni_runner.rs` (~12 mil linhas).

Perfil medido com `HYPERBRIDGE_PERF=1` / `HYPERBRIDGE_PROFILE_OPS=1`:

| Métrica | Valor medido |
|---|---|
| 757 frames (boot + loading + menu) | **222 s** ≈ 293 ms/frame (~3,4 fps) |
| Instruções guest executadas | **6,17 bilhões** |
| JIT atual | 5,27 bi de instruções em **1,245 bi de chamadas de bloco** (média de **4,2 instruções/bloco**), **63 s** (~50 ns por chamada) |
| Interpretador | 907 mi de instruções (~15%), **~140 s** (~150 ns/inst) |
| Chamadas POSIX | 10 mi, 13,5 s (com `memmove`/`memcpy`/`strlen`/`memset` ainda copiando byte a byte na época) |
| Gfx/ANGLE | só ~3,3 s (1,5%) — o gargalo não é GPU |

Causas raiz:

1. **JIT cobre só operações inteiras básicas.** NEON/FP (maioria dos loops do Unity/IL2CPP: `ldr/str q`, `ld1/st1`, `add/sub/mul/mla v.4s`, `cmhi/cmgt/cmeq`, `ushl/shl`, `bsl/bit/bic/and`, `ushll/xtn/fcvtl`, `frintn`, `fminnm`, `tbl`, `movi`, `addv`, `scvtf/fcvtzs`, `fmul v.4s`, `fmov/fcmp`) cai no interpretador.
2. **Dispatch caro no interpretador:** cadeia `if/else if` com ~227 condições; `ldarb` 4,8%, `sdiv` 3%, `lsl` por registrador, `add extended` pagam ~150 ns.
3. **Blocos de 4,2 instruções + trampolins Rust por LDR/STR**; qualquer FP/SIMD quebra o bloco.
4. **GPU/apresentação:** ANGLE Pbuffer → `glReadPixels` → cópia → `StretchDIBits` (GDI) por frame.
5. **Pacing 60 Hz:** `16_666_667 ns` fixo no vsync/`nanoTime`.
6. **Threads cooperativas num único thread host** (~6% em 16 processadores lógicos = 1 núcleo).

### 1.2 Referência medida: Tinydroid

Tinydroid v0.11.5 (camada Android 11 em Rust, PolyForm Noncommercial) com o mesmo Free Fire XAPK:

- `--fps 300 --gl gpu --game --net`, loading/menu Termos de Uso: **117,6 → 119,9 fps a 8,3–8,5 ms/frame**:
  - ARM ~4,3–4,5 ms somados nas threads (`UnityMain` ~2,3–2,5 ms, `UnityGfxDeviceWorker` ~0,6 ms, `Job.Worker`s ~0,4 ms cada, `FMODAudioDevice` ~0,1 ms);
  - OpenGL ~0,2 ms (AMD RX 5700 XT, OpenGL ES 3.2, “straight to the window”); desenho ~0,5–0,7 ms; Java ~0,3 ms; idle ~6,4 ms.
- `--fps 120` ficou em 60 fps (possivelmente `Prefs.hz()` = 60 para Unity quando display >60, quantização Swappy/Choreographer/vsync, ou whitelist de modelo do Free Fire — investigar, Seção 3.9).
- Conta criada → crash no menu → ban da conta convidada; limpeza local (`guest100067.dat`, `data/user`, `user_de`, `app`, `app-lib`, external) não remove ban server-side/device-bound. Sem medição in-game por segurança.
- Arquitetura de referência (`docs/architecture.md`, `core/src/a64/jit/`, `hands.rs`, `fw/pulse.rs`, `gl/`, `host/src/win/gl.rs`): JIT Rust A64→x86-64 com regalloc, multiblock, block linking, NEON completo, cache RW/RX e anel; **linker64 e libc do AOSP rodam quase sem mudanças sobre ~100 syscalls próprios (`proc.rs`)**, mas as funções de libc mais usadas (`malloc`, `memcpy`, `strlen`, locks de pthread) são reescritas em Rust (`hle.rs`); VM DEX + framework/serviços reimplementados; threads “hands”; apresentação direta na janela; `--fps` arbitrário.

### 1.3 Anti-cheat do Free Fire

Extraídos em `D:\Temp\opencode\libs`:

- **`libanogs.so`** (5,5 MB, 217 imports): `ptrace`, `fork`, `popen/pclose`, `exec*`, `waitpid`, `kill`, `sigaction/signal/sigemptyset`, `prctl`, `syscall`, `sysconf`, `uname`, `open/openat`, `stat/fstat/fstatat`, `readlink`, `symlink`, `opendir/readdir`, `inotify_init/add_watch`, `mincore`, `mmap/mprotect/madvise`, `socket/connect/recvmsg/sendmsg`, `getaddrinfo`, `dlopen/dlsym/dl_iterate_phdr/dladdr`, `__system_property_*`, `getauxval`, `__android_log_print`, pthreads/mutex/rwlock/cond/sem + JNI para `ActivityThread`, `ContentResolver`, etc.
- **`libanort.so`** (1,9 MB, 148 imports): `ptrace`, `fork`, `execv`, `prctl`, `sigaction`, `pthread_create`, `sem_*`, `dlopen/dlsym`, sockets, arquivos/proc.
- **`libGGP.so`** (9,6 MB): sem imports no dynsym (ofuscado/empacotado); strings indicam `dlopen`/C++ runtime.

Não é Play Integrity; é anti-cheat nativo/estado de ambiente. Portar os libs como libs normais sobre Android real (bionic/linker, syscalls, Java real, processos/sinais) é compatibilidade legítima; não se patcham os libs nem se falsificam checagens.

---

## 2. Decisão de núcleo de CPU: Dynarmic (fork mantido) vs. JIT Rust próprio

### 2.1 Opção A — Dynarmic de um fork mantido (recomendada)

- `lioncash/dynarmic` está **arquivado pelo dono em 12/03/2024** (último commit em 05/03/2024; a página do GitHub informa “archived by the owner on Mar 12, 2024”). URL atual: https://github.com/lioncash/dynarmic (os caminhos `MerryMage/dynarmic` e `merryhime/dynarmic` citados nos badges do README retornam 404). Usar **fork mantido da comunidade**, **pinado por commit**, com build x86-64 Windows MSVC. Candidatos ativos verificados em 01/01/2027: `zhkl0228/yuzu-dynarmic` (fork de `yuzu-mirror/dynarmic`; último commit 01/01/2027; 3 estrelas), `martin-beck/dynarmic` (fork de `yuzu-mirror/dynarmic`; criado em 31/12/2026; último commit 01/01/2027; 0 estrelas — ainda imaturo) e `touchHLE/dynarmic` (fork de `lioncash/dynarmic`; último commit 15/07/2025). Avaliar atividade, maturidade e cobertura de features no spike antes de escolher. Bindings: `dynarmic-sys`/`dynarmic-sys-mythrax` ou binding próprio.
- **Não afirmar “A64 completo”.** Dynarmic nasceu para ARMv8.0; LSE (`CAS/CASP/SWP/LDADD/...`), RCpc (`LDAPR`), dotprod, fp16 podem faltar. Ações obrigatórias no spike (G0/G1):
  - **scanner de opcodes** em `libil2cpp.so`, `libunity.so`, `libanogs.so`, `libanort.so`, `libGGP.so` + bionic; frequência e presença de features v8.1+;
  - **matriz de features do fork** vs. opcodes encontrados;
  - **HWCAP e `/proc/cpuinfo` derivados do que o JIT realmente suporta** (se não implementa LSE, não anunciar; bionic/NDK usa outline-atomics `ldxr/stxr`, que o Dynarmic suporta); idem RCpc/dotprod/fp16;
  - opcode não traduzido → callback de fallback/interpretação (definir via API do fork), nunca travar silenciosamente.
- Capacidades exigidas do fork: `SaveContext/LoadContext`, `HaltExecution` (invocável de outro thread ou via orçamento de ticks), `InvalidateCacheRange`, `ExclusiveMonitor` global, fastmem (`base + vaddr` + VEH no Windows; page table/callbacks como fallback), semântica ARM de barreiras/release/acquire.
- O **Dynarmic é usado desde o G1** no núcleo novo; não fica para depois do runtime.

### 2.2 Opção B — JIT próprio v2 em Rust (modelo Tinydroid/QEMU/ARMeilleure/FEX)

- Encoder x86-64, regalloc 10 GPR + 12 XMM, flags preguiçosas, multiblock ~384 instr, jumps diretos + tabela “near” 512, NEON/FP completo, replay de NaN, RW/RX, anel 3/64 MB, tiering, invalidação SMC, testes diferenciais; opcionalmente “hands”/`pulse`.
- Prós: Rust puro, encaixa no modelo de memória/traps, controle total; Tinydroid prova ~120 fps.
- Contras: projeto grande e de alto risco (regalloc/NEON/FP/flags/atômicos/SMC/cache); leva muito mais tempo; não resolve runtime/anti-cheat. Licença Tinydroid **PolyForm Noncommercial** (referência/estudo; produto/empresa exige licença).
- **Fallback** se o spike mostrar que o fork mantido não cobre recursos críticos do Free Fire/Windows sem custo aceitável.

### 2.3 Comparação

| Critério | A: Dynarmic (fork mantido) | B: JIT Rust v2 |
|---|---|---|
| A64 + NEON/FP | AArch64 v8.0 + NEON/FP maduro; features v8.1+ auditadas/estendidas | a construir |
| Block linking | pronto no fork | a construir |
| Fastmem (Windows) | pronto no fork (VEH + page table), verificar A64/Windows | a construir |
| Tempo até CPU rápida | curto/médio | longo |
| Risco de bug de CPU | médio-baixo (auditar fork/opcodes) | alto |
| Cache persistente de JIT | não (ponteiros absolutos); só pré-aquecimento | possível |
| Licença | 0BSD | próprio; referência Tinydroid não comercial |
| Resolve anti-cheat/JNI/threads? | não (runtime) | não (runtime) |

**Decisão:** Opção A, fork mantido, auditoria de opcodes/HWCAP, integrada desde o G1; Opção B como fallback.

---

## 3. Arquitetura-alvo detalhada

### 3.1 Memória, base VA deslocada e fastmem

- **Base deslocada:** fastmem acessa `fastmem_pointer + guest_vaddr`; **não** VA guest = VA host (colide com ASLR/DLLs; desnecessário). Reservar janela VA alta com `VirtualAlloc2(MEM_RESERVE|MEM_PLACEHOLDER)` (Win10 1803+) longe de código/stack/heap/DLLs; endereço host = `base + guest_vaddr`.
- **64 KB (Windows) vs. 4 KB (Android):** placeholders alinhados a 64 KB para regiões grandes/estáveis; `mmap/munmap/mprotect` parciais de 4 KB atendidos por **page table/software TLB** do Dynarmic ou callbacks daquelas páginas; nunca alterar proteção de 64 KB para uma página de 4 KB. Mapa guest 4 KB mantido pelo emulador e espelhado na page table/placeholders.
- **VEH/traps:** handler único por thread classifica falha de fastmem (→ Dynarmic), página de código/SMC (→ invalidação), trap nosso (→ despacho), senão propaga. Linux/WSL: `sigaction(SIGSEGV/SIGBUS)` + `sigaltstack`.
- **Fallback:** se placeholders/VEH falharem (versão de Windows, conflito), rodar com **page table** completa (mais lento, correto).

### 3.2 Fronteira de emulação: ABI do kernel Linux/Android + bionic real

**Não usar stubs de libc.** Anti-cheat usa syscalls inline (`svc #0`), compara `dlsym` com `/proc/self/maps`, lê prólogos/bytes de libc e compara `/system/lib64/libc.so` do disco com a memória. Stubs de 4 instruções parecem libc hookada.

- **Bionic/linker reais** de imagem AOSP arm64 (API 30 / Android 11, ou compatível): `linker64`, `libc.so`, `libm.so`, `libdl.so`, `liblog.so`, etc.; imagem `/system`, `/apex`, `/vendor`, `/proc`, `/dev`, `/data`.
- **Syscalls `svc #0`** (ABI Linux/Android): número em `x8`, args `x0..x5`, retorno `x0`, erro em `[-4095,-1]` + `errno` via TLS; ~150–200 syscalls para começar (memória, arquivos, threads/clone, sinais, futex/cond, epoll/eventfd/pipe, sockets, uname/sysinfo/clock/getrandom/prctl/readlink/statfs...). Testes diferenciais contra `qemu-aarch64`/kernel.
- **`svc #1`** (`x16` = id): reservado a **HLE legítimo de libs de vendor** — EGL/GLES/ANGLE, OpenSL/AAudio, mediandk, sensores, câmera, partes de `libandroid`; o HLE pode ler/escrever memória guest e retornar handles mapeados coerentes.
- **Otimizações opcionais:** funções quentes (ex.: `memcpy/memmove/memset/strlen`) só podem ser aceleradas se mantiverem exatamente semântica, identidade e endereços esperados (incluindo prólogos/bytes visíveis); na dúvida, deixar a bionic real rodar. `malloc/free` são os da bionic real. O Tinydroid segue nessa linha: mantém linker/libc AOSP sobre ~100 syscalls, mas reescreve `malloc`, `memcpy`, `strlen` e locks de pthread em Rust (`hle.rs`); aqui a libc real é o padrão de fidelidade, e qualquer substituição de função quente entra só como otimização validada contra o anti-cheat.
- **VFS:** os arquivos do guest são servidos pelos syscalls de arquivo; o `VFS_DISK` vira apenas o backing de persistência/import-export de depuração atrás dessa camada.

#### 3.2.1 Tabela de ABI dos `svc` e modelo de despacho

- `svc #0`: syscall. **O handler NÃO executa a syscall dentro do `Run`**: conforme 3.5/3.14, `CallSVC` registra `Syscall{num,args}` e chama `HaltExecution`; o `Run` retorna, o contexto é salvo, o dispatcher encaminha o pedido ao `hb-kernel` (syscall não bloqueante) ou a um I/O worker (bloqueante), sem bloquear o dispatcher; a conclusão recoloca a thread na fila.
- `svc #1`: thunk HLE (mesmo mecanismo de saída-e-despacho).
- `brk #imm`/`udf`: traps/debug.
- Retomada com `LoadContext` em qualquer instância livre; syscalls reiniciáveis respeitam `SA_RESTART`; clobber de registradores conforme ABI.

### 3.3 Runtime Java/DEX — escopo honesto

O Free Fire tem Java real (`UnityPlayerActivity`, SDK de login da Garena, Firebase/Play Services onde usado, camada Java do anti-cheat). Mocks JNI não reproduzem isso.

| Opção | O que realmente significa | Prós | Contras / esforço |
|---|---|---|---|
| **J1 (recomendada): VM DEX própria + `libcore` + subconjunto do framework + serviços/nativos reimplementados** | Não é “rodar `framework.jar`”! `framework.jar` depende de milhares de métodos nativos em `libandroid_runtime.so` (Skia/hwui/binder/OpenGL) e dos serviços do `system_server` via Binder. É preciso: VM DEX (interpretador/JIT, class loading, links, exceções, reflection), `libcore` (java.*, nio, etc. em Java/DEX), um **subconjunto do framework** (`ActivityThread`, `Activity`, `Context`, `Resources`/`AssetManager`, `PackageManager`, `ContentResolver`/providers, `WindowManager`, `View`/Canvas o suficiente, `Looper`/`Handler`, `Display`/`Choreographer`, `Audio`, `Sensor`, `Connectivity`, `Settings`, `Build`, `Intent`, `Binder`), **serviços reimplementados em Java/Rust** (PackageManager, ActivityManager, WindowManager, Input, Connectivity, etc. — modelo Tinydroid), e **nativos reimplementados** (`libandroid`/Skia/Bitmap/Canvas/GL bridge, ICU, SQLite, crypto, etc.) | Executa o Java real do jogo/SDKs/anti-cheat; framework AOSP (Apache 2.0) e OpenJDK (GPLv2+CE) podem ser adaptados; controla GC/handles/threads; abordagem já provada pelo Tinydroid (que **não** roda o framework AOSP real: reimplementa serviços/nativos em Java/Rust) | **Anos-pessoa** (não “meses”); VM DEX completa + `libcore` + subset de framework + serviços + nativos + GC/thread-safety; cada SDK (Garena/Firebase) puxa mais classes/serviços; manutenção |
| **J2: Portar ART + runtime Android** | ART (interpretador/JIT/AOT, heap, GC, JNI, libnativehelper) + framework/serviços | Fidelidade máxima de execução Java; ART real | Também enorme e acoplado a Linux/Android/bionic/memtrack/ashmem/signals/init; portar para Windows/MSVC é frágil; ART pressupõe host POSIX/Android; não elimina a necessidade de framework/serviços/nativos. Só faria sentido como trilha separada (ex.: ambiente Linux/WSL) |
| **J3: Mocks JNI em Rust** | Implementar à mão cada `FindClass/GetMethodID/Call*` | Rápido para protótipos/unit tests | Não executa Java real; cada classe/SDK/reflexão/thread/`ActivityThread`/provider exige novo mock; detectável por comportamento; **rejeitado como arquitetura de produção**; só andaime temporário de testes isolados |

**Decisão:** **J1**, com escopo mínimo dirigido pelos traces (começa com `libcore` + classes usadas pelo `UnityPlayerActivity` e SDK; cresce conforme necessário). O gate G5 (Java/VM) é grande e deve ser tratado como projeto dentro do projeto; os gates G1–G4 já entregam CPU/render/engine/`libunity` sem esperar Java.

#### 3.3.1 Google Mobile Services / Play Services

- GMS/Play Store são **proprietários** e não podem ser distribuídos/redistribuídos no projeto. Não há “reimplementar GMS” legalmente como cópia.
- Impacto no Free Fire:
  - login **convidado/Garena** e **Facebook** (SDK nativo/WebView) tendem a funcionar sem GMS (confirmar em teste);
  - **login Google** (Google Sign-In), compras (billing), Play Games, parte do Firebase, e verificações de integridade que dependem do GMS/Play Integrity **não funcionarão** sem o GMS real presente e certificado;
  - o jogo pode exibir avisos (“requires Google Play Store”) e alguns fluxos podem degradar/recusar.
- Legítimo: permitir que o usuário instale o GMS oficialmente licenciado no ambiente (se aplicável) ou aceitar que fluxos Google ficam fora do escopo; não redistribuir GMS nem falsificar respostas de Play Integrity.

#### 3.3.2 GC, handles e safepoints com threads dentro do JIT

- O heap Java é separado do heap nativo (como Tinydroid), com referências JNI/handles/roots registradas; objetos Java passam ao nativo via handles/ponteiros gerenciados.
- **Stop-the-world exige safepoints:** threads guest não podem ser congeladas no meio de código JIT (registradores/ponteiros não mapeados, locks nativos). Com o modelo de saída-e-despacho (3.5):
  - GC pede parada global → para cada instância/thread ativa sinaliza `HaltExecution`/limite de ticks (orçamento de ticks do Dynarmic ou flag atômica + callback de tick);
  - cada thread retorna ao dispatcher no próximo ponto seguro (syscall/thunk/limite de ticks); o dispatcher salva contexto/marca “parked at safepoint”;
  - quando todas as threads estão em safepoint (ou em syscalls bloqueantes seguras), GC roda; depois todas retomam;
  - threads que só rodam código nativo fora do Java também precisam de ponto seguro para GC se tiverem handles; workers “puros” sem referências Java podem continuar, mas operações que retornam ao Java são safepoints.
- Deadlines: limite de ticks pequeno (ex.: ~1–5 ms) garante latência de safepoint para GC/sinais.

### 3.4 Layout de instalação, sistema de arquivos e `/proc`

- Instalar XAPK no layout Android real: `/data/app/com.dts.freefireth-1/base.apk`, splits, `lib/arm64/*.so`; `/data/user/0/com.dts.freefireth`; `/data/user_de/0/com.dts.freefireth`; `/sdcard/Android/data/com.dts.freefireth`, `/sdcard/Android/obb/...`; `/system`, `/apex`, `/vendor`, `/data/system`, `/data/misc`, `/data/local/tmp`.
- `/proc` gerado dinamicamente do estado real: `/proc/self/maps` (libs reais: linker64, libc, libanogs, libunity, libil2cpp...), `status` (TracerPid, Threads, Uid...), `task/*`, `cmdline`, `stat/statm`, `fd`, `environ`, `cpuinfo`, `version`; `__system_property_*` lendo `build.prop`/imagem coerentes com HWCAP/features.
- `/proc/<pid>` para processos virtuais (Seção 3.7) e `TracerPid` coerente.

### 3.5 Execução, pool de JITs, bloqueio, reentrância, sinais e GC: modelo saída-e-despacho

#### 3.5.1 O problema do modelo anterior

- Se um `CallSVC` executa uma syscall bloqueante (`futex`, `read`, `epoll_pwait`, `sleep`, socket) dentro do `Jit::Run`, a instância fica presa no `Run`; com pool M < N threads, esgota e trava.
- JNI é reentrante (`CallObjectMethod` → Java → `RegisterNatives` → guest) e `Jit::Run` não é reentrante na mesma instância.
- Sinais assíncronos e GC stop-the-world precisam de ponto seguro.

#### 3.5.2 Desenho único (saída-e-despacho)

Cada instância do pool é executada em **fatias curtas** pelo executor do `hb-cpu`; nenhuma chamada de sistema/bloqueio ou callback aninhado roda dentro do `Run`. O `hb-cpu` não chama `hb-kernel` diretamente: ele apenas produz um `ExitReason` e o `GuestCpuContext` salvo (Seção 3.13).

1. Thread guest executa no `Jit::Run` (instância A) até:
   - `svc #0` (syscall) ou `svc #1` (thunk HLE): o handler `CallSVC` apenas **registra o pedido** `{tipo, num/id, args}` e chama `HaltExecution(SVC)`;
   - ou limite de ticks/orçamento de fatia (`HaltExecution(TICKS)`) — para preempção/safepoint;
   - ou sinal pendente/`HaltExecution(SIGNAL)`;
   - ou SMC/página de código alterada;
   - ou exceção/conclusão do guest.
2. `Run` retorna imediatamente; `SaveContext` guarda o estado arquitetural no descritor da thread guest (não na instância) e **libera a instância A** de volta ao pool.
3. O **dispatcher** interpreta o `ExitReason` e encaminha a transição ao **scheduler** (`hb-scheduler`):
   - `Syscall`: entrega o pedido ao `hb-kernel`; syscall não bloqueante resolve inline e devolve a thread para `READY`; syscall potencialmente bloqueante (`futex`, `read`, `epoll_pwait`, `sleep`, socket) é entregue a um **I/O worker** e a thread vai para `BLOCKED`/`WAITING`; a conclusão chega como evento assíncrono e o dispatcher grava o retorno/errno no contexto salvo;
   - `HostCall`/chamada host→guest (ex.: Java chama método nativo via `RegisterNatives`, ou callback nativo): agenda a thread guest destino (ou a mesma thread em nova execução) em **qualquer instância livre**; quando o guest retorna (via `svc`/sentinel), o dispatcher publica o resultado à thread host que esperava;
   - `SignalPending`/GC: coordena safepoints (3.3.2/3.5.4) via scheduler;
   - `GuestException`/`GuestExited`/`CodeInvalidated`: registra diagnóstico e faz a transição correspondente.
4. O **scheduler** escolhe a próxima thread `READY`; o dispatcher/executor pega **qualquer instância livre** (não necessariamente a mesma), faz `LoadContext` do contexto salvo da thread e chama `Run`. Invariante: uma thread guest nunca está em duas instâncias ao mesmo tempo (Seção 3.13).

**Consequências:**
- **Sem pilha de instâncias/reentrância aninhada** dentro do `Run`, sem limite de profundidade, sem fallback no legado; reentrância JNI vira apenas agendamento de execuções independentes no dispatcher;
- **Sem deadlock do pool nem do dispatcher com syscalls bloqueantes**: a thread guest em `BLOCKED`/`WAITING` não segura instância JIT nem a thread do dispatcher; um I/O worker aguarda a operação e notifica a conclusão; instâncias ficam livres para outras threads;
- **Pool M** pode ser pequeno (1–8 instâncias/hands) enquanto houver N threads guest; instâncias são multiplexadas como “CPUs” (Save/LoadContext) — cada execução é uma fatia;
- **Safepoints naturais** para sinais e GC: todo retorno ao dispatcher é ponto seguro; limite de ticks garante que até loops puros cheguem ao dispatcher em ms;
- **Compatível com 1:1 threads host** (cada thread guest tem thread host que pode ficar bloqueada em I/O) **ou** com modelo “hands” (poucas threads host); scheduler, dispatcher e pool de JITs são os mesmos.

**Bloqueador de G1 (transferência de contexto):** o desenho acima **pressupõe** que `SaveContext` numa instância e `LoadContext` em outra instância (ou na mesma, após outras threads) preserva a semântica completa — não só os registradores visíveis. O spike do G1 precisa provar, no fork escolhido, que o estado arquitetural é portátil, que caches de tradução não carregam estado obrigatório da thread, que monitores exclusivos (`ldxr/stxr`/atômicos) são globais ou corretamente compartilhados entre instâncias, e que `HaltExecution`/interrupções funcionam com a migração. Se isso falhar, o G1 para e decidimos: patch no fork, afinidade temporária de thread a instância (com perda de multiplexação) ou Opção B — não se constrói o runtime em cima de uma suposição.

**Custo:** sair e reentrar no `Run` custa ~100 ns (alegação a medir no spike; ~100 ns × 2 por syscall/thunk é irrelevante frente a syscalls reais e thunks de GL; para thunks muito frequentes, medir se vale otimizar handles inline depois, sem quebrar o modelo). O orçamento de ticks/limite de fatia deve ser calibrado (~1–5 ms ou N instruções) para não custar throughput.

**Pool de JITs e cache:**
- M instâncias com caches próprios; cache de tradução compartilhado no nível do fork se disponível; se não, limitar M e pré-aquecer.
- **SMC/IFix:** `InvalidateCacheRange` em **todas** as instâncias do pool; páginas de código protegidas/COW para detectar escrita e invalidar.
- Troca de contexto: sempre fora do `Run`; nunca salvar/carregar com callback C++/Rust ativo.

#### 3.5.3 Atômicos, barreiras e modelo de memória

- x86-64 é TSO (mais forte que ARM guest), então não emulamos TSO do x86. **Mas** `STLR`→`LDAR` do ARM é RCsc; x86 permite store→load reordered — o JIT precisa emitir `xchg`/`mfence`/locks em release/acquire e atômicos; verificar no fork/spike. `DMB/DSB/ISB` mapeadas conforme; `ldxr/stxr`→`lock cmpxchg`/`ExclusiveMonitor`; atômicos LSE idem; nossos thunks/futex usam `Acquire/Release/SeqCst` corretos.

#### 3.5.4 Sinais e GC

- Sinais para threads/processos: entregues no dispatcher (ponto seguro); handlers do guest executados como chamadas guest agendadas com stack/contexto de sinal próprios; `sigprocmask`/`sigaltstack` respeitados; `SIGSEGV` de fastmem/guest distinguido.
- GC: ver 3.3.2; limite de ticks + coordenação no dispatcher; heap/roots/handles.

#### 3.5.5 Threads host

- Escolher entre **1:1 (pthread host por thread guest)** e **hands** (pool pequeno de threads host + threads guest multiplexadas no dispatcher). O modelo saída-e-despacho e o pool de JITs suportam ambos.
- 1:1 facilita `ptrace`/sinais por thread e syscalls bloqueantes; exige locks finos em VFS/alocador/GL/JNI/GC.
- “Hands” (Tinydroid) reduz contenção: lock grande para Java/GL/janela/som; threads que só computam código nativo rodam em hands extras; atômicos/ordenação recompilados em modo multi-hand (`lone`).
- Recomendação: começar 1:1 simples no dispatcher (G2/G3), evoluir para hands quando o lock global do Java/GL limitar; VFS/mmap/JIT cache/IDs JNI/ANGLE devem ser thread-safe desde o início.

### 3.6 Anti-cheat: port fiel, sem burlar

1. **Inventário:** imports (já extraídos), strings JNI/`/proc`/paths, scanner de opcodes; rodar `libanogs/libanort/libGGP` com tracing de syscalls/JNI/imports.
2. **Implementar com semântica real:** kernel ABI, bionic/linker, pthread/sinais, `/proc`, properties, layout `/data/app`, PackageManager/assinaturas reais do APK, Build/Settings/ContentResolver, Java real (J1).
3. **Syscalls inline/`dl_iterate_phdr`:** cobertos pela ABI real; `dlsym`/`maps`/prólogos/libc em disco coerentes.
4. **Validar** em teste isolado e no boot do Free Fire; comparar com aparelho real quando possível; nunca patch nos libs.
5. **Limite:** atestação certificada/segurança de hardware não será simulada.

### 3.7 `fork`/`exec`/`ptrace` — fase própria (peça mais difícil)

Anti-cheat usa fork + `ptrace(ATTACH)` no pai, `waitpid`, paradas, leitura de `/proc/<pid>/status`, `PTRACE_PEEKDATA/GETREGS/CONT`, etc. No Windows não há `fork`; modelo de **processos virtuais**:

- tabela global de PIDs/PPIDs/TGIDs e estados (running/stopped/zombie/exited); tabela de fds/arquivos por processo;
- **memória COW** por páginas de 4 KB: após fork, páginas read-only; escrita dispara VEH/COW no emulador (copiar página para o lado que escreveu); fastmem/page table aponta para backing de cada processo;
- `waitpid/wait4/waitid` + paradas/sinais + `WIFSTOPPED/WSTOPSIG/WIFEXITED` + `SIGCHLD`;
- `execv/execve` substitui imagem do processo virtual (novo ELF/linker), preserva PID/fds quando aplicável;
- `ptrace`: máquina de estados por (tracer, tracee): `TRACEME/ATTACH/SEIZE/DETACH/CONT/SINGLESTEP/GETREGS/SETREGS/GETREGSET/PEEKDATA/POKEDATA/GETSIGINFO/SYSCALL`; eventos `TRAP/SYSCALL/EXIT`; tracer acessa memória/registradores do tracee; `TracerPid` em `/proc`.
- **Critério:** teste `fork`+`ptrace(ATTACH)` no pai+`PEEKDATA/GETREGS`+`waitpid`; `ptrace` não autorizado `EPERM`.
- Se inviável, documentar limitação; não simular “tudo ok”.

### 3.8 Apresentação zero-copy e cache

- **Sem `glReadPixels`/cópia/`StretchDIBits` por frame:** ANGLE com window surface real (EGL+HWND) ou swapchain DXGI `FLIP_DISCARD`, `eglSwapInterval(0)`, “straight to the window”; fallback CPU por retângulos alterados (DIB/BitBlt); readback só sob demanda.
- **Cache de JIT:** Dynarmic não serializa código (ponteiros absolutos); só pré-aquecimento no loading. Cache persistente só na Opção B/AOT.
- **Hot path:** sem logs/`format!`/alocações/`std::env::var`/debug no caminho crítico.

### 3.9 Pacing, cap de FPS do Free Fire e 120 Hz

- Cap nativo do Free Fire: 120 fps (240 era força de expressão); orçamento 8,33 ms/frame.
- **Pacing:** trocar o vsync fixo de `16_666_667 ns` por 8,333 ms/tempo real; `pulse` alinhado ao vsync; reportar display 120 Hz e timestamps de `Choreographer`/vsync coerentes às APIs Android/Unity.
- `--fps 120` no Tinydroid deu 60 fps; hipóteses: `Prefs.hz()` (60 para Unity quando display >60), quantização Unity/Swappy/Choreographer vsync, `vSyncCount`, whitelist de modelo do Free Fire.
- Plano: matriz `--fps 120/240/300`, refresh/timestamps de vsync/Choreographer, logs/configs do jogo (`SharedPreferences`, `gameResConfig`, configs de qualidade); emular display 120 Hz coerente; testar o modo 120 sem falsificar checagens de segurança.

### 3.10 Métricas de aceite de desempenho (pós-viabilidade)

Estas métricas são a **meta de aceitação do Free Fire depois que os gates de viabilidade passarem**, não uma premissa para começar. O primeiro marco de desempenho é o **baseline medido no Gate 4** (Unity em cena controlada); só com runtime funcional se decide onde otimizar.

- **p99.9 ≤ 8,33 ms**, **max ≤ 12 ms** em regime, **zero frames perdidos em 60 s**, jitter baixo; `p99` secundário.
- **In-game obrigatório** (menu é smoke): proxy Unity 3D sem anti-cheat (UI+3D+física+partículas) e depois Free Fire em ambiente controlado/conta descartável quando seguro; perfil por thread, GPU, GC/JIT/IO, memória.
- Instrumentação: `HYPERBRIDGE_PERF`, timers por thread, contadores de safepoint/GC/JIT/dropped.

### 3.11 O que é reescrito, o que congela e qual é o oráculo

**Isto é uma reescrita de runtime, não uma evolução do `jni_runner.rs`.**

| Camada | Legado (`jni_runner.rs`/HLE atual) | Novo runtime |
|---|---|---|
| CPU | interpretador + JIT de blocos 4,2 + trampolins Rust | Dynarmic (fork mantido) + saída-e-despacho + pool de instâncias |
| Memória | endereços sintéticos, fake heap/stack/TLS, `host_base/min_vaddr` | espaço VA guest com base deslocada, mapeador 4 KB, fastmem/VEH/page table |
| Libc/loader | HLE de libc/posix/syscalls em Rust | bionic + `linker64` reais sobre `svc #0` (~150–200 syscalls) |
| JNI/Java | handles fake/0, classes inventadas | VM DEX + `libcore` + subset framework + serviços/nativos (J1) |
| Threads | green threads cooperativas, scheduler único | dispatcher saída-e-despacho, threads host 1:1/hands, pool de JITs, sinais/GC safepoints |
| Processos | in-process fake fork/limits | processos virtuais PIDs/fds/COW/ptrace/fork/exec |
| VFS | ReadOnlyVfs/written/disk_root chamados por thunks | backing de syscalls de arquivo (persistência/import-export de VFS adaptados) |
| GL/APIs | ANGLE Pbuffer+glReadPixels+GDI | ANGLE window/DXGI flip zero-copy, parte HLE `svc #1` |
| Anti-cheat | não roda | libs reais (libanogs/libanort/libGGP) sobre bionic/syscalls/Java/processos |

- **Legado:** congela num branch/tag (ex.: `legacy/jni_runner`) só como referência de estudo; **não** é runtime alternativo nem oráculo. `HYPERBRIDGE_CPU=legacy|dynarmic` não existe como comparação no novo runtime.
- **Reaproveitamento real do legado (reescrito para a nova fronteira):** ideias/parsers do loader XAPK, ponte GLES/ANGLE, native window/touch/injeção de entrada, lógica de VFS em disco/import-export, descobertas de compat (ANORT XOR-0x51 etc.), ferramentas de perfil/log.
- **Oráculo diferencial:** **`qemu-aarch64` (linux-user)** para CPU/syscalls ABI Linux/Android e **Unicorn** para testes unitários de instrução/bloco (ambos baseados em QEMU TCG, A64+NEON comprovados); traços de aparelho real quando disponíveis. O interpretador legado não tem o mesmo modelo de memória/syscalls e não serve como referência.

### 3.12 Modularidade: HyperBridge como runtime ARM64 para Windows

O HyperBridge não deve ser um emulador acoplado ao Free Fire. O jogo é a **primeira carga de prova**; o produto é um runtime ARM64/Android para Windows, com fronteiras explícitas e componentes substituíveis:

| Componente | Responsabilidade | Não conhece |
|---|---|---|
| `hb-mem` | espaço VA guest, mapa 4 KB, fastmem/page table/VEH, placeholders 64 KB, COW | Free Fire, Unity |
| `hb-cpu` | adaptador Dynarmic, pool de instâncias, `SaveContext/LoadContext`, `HaltExecution`, produção de eventos `ExitReason`/`GuestCpuContext` (não chama `hb-kernel`), SMC, matriz de features/HWCAP | syscalls, scheduler, Java, GPU |
| `hb-scheduler` | estados das threads guest, filas de prontos/bloqueados, wakeups de futex, safepoints, preempção por fatia | detalhes de syscall, Dynarmic, Java |
| `hb-dispatcher` | interpreta `ExitReason`, encaminha para kernel/I-O worker/scheduler/`hb-android`, coordena transições e conclusões assíncronas; **nunca bloqueia** | detalhes de CPU, syscalls específicas, jogo |
| `hb-kernel` | ABI de syscalls `svc #0`, fds, VFS por trás dos syscalls, futex/sinais, processos virtuais/`ptrace` (gate futuro); operações bloqueantes delegadas a I/O workers | classes Android, jogo, JIT |
| `hb-diagnostics` | crash dump, stack unwind, tracing (guest/syscall/scheduler), profiler (CPU/frame/memória), event log e replay determinístico (3.17) | regras de negócio do jogo |
| `hb-linker` | loader ELF, imagem AOSP (`linker64`/bionic), relocações, `/proc` dinâmico, properties, layout `/system`,`/apex`,`/data` | Java framework |
| `hb-android` | contrato JNI, VM DEX/`libcore`/subconjunto de framework/serviços (plugável; no Gate 4 só harness JNI mínimo de teste) | CPU, memória, GPU |
| `hb-gfx` | EGL/GLES via ANGLE, superfície zero-copy/DXGI flip, leitura sob demanda, pacing/frame timing | jogo, Java |
| `hb-audio`, `hb-input`, `hb-net` | OpenSL/AAudio, toque/teclado, sockets/TLS/DNS do guest | CPU, jogo |
| `hb-host-win` | detalhes do Windows (VEH, placeholders, DXGI, timers, janela) | regras Android |
| `hb-workload-ff` | instalação XAPK, layout do Free Fire, glue de anti-cheat/Android específico do jogo | núcleo do runtime |

Regras: (1) o núcleo não importa código do jogo; (2) Free Fire é um workload/teste de integração, não a API do runtime; (3) cada componente tem testes próprios e um contrato estável; (4) qualquer aplicativo/jogo Android que use o mesmo subconjunto de Android/GLES/syscalls deve rodar sem mudanças no núcleo; (5) metas de desempenho são por workload, não premissas do núcleo. O mapeamento desses módulos para crates Rust está na Seção 3.20.

### 3.13 Contratos entre módulos

Além de responsabilidades, cada fronteira tem **contrato técnico explícito**. O `hb-cpu` **não conhece** `hb-kernel`, `hb-android` ou `hb-gfx`: sua saída é um evento com motivo e contexto (`ExitReason` + `GuestCpuContext`), interpretado pelo dispatcher. Isso permite trocar o backend de CPU (ou o kernel virtual) sem reescrever o outro lado.

#### 3.13.1 Propriedade de recursos

| Recurso | Dono | Quem pode modificar | Regra |
|---|---|---|---|
| Espaço de endereços guest, páginas, mapa 4 KB | `hb-mem` | `hb-mem` (via APIs de mapa/proteção); `hb-linker` solicita mapeamentos; `hb-kernel` solicita `mmap/mprotect/munmap/brk`; `hb-cpu` só acessa via fastmem/page table e reporta falhas | Nenhum módulo escreve metadados de página diretamente; endereços guest sempre validados |
| Contexto de CPU da thread (`GuestCpuContext`) | descritor da thread (`hb-scheduler`) | `hb-cpu` enquanto a thread está `RUNNING`; `hb-dispatcher`/`hb-scheduler` apenas em ponto de saída (após `SaveContext`) | Nenhum outro módulo altera registradores; resultados de syscall/sinal são aplicados como evento pelo dispatcher |
| Handles de instâncias JIT | pool de `hb-cpu` | `hb-cpu` (lease/devolução); scheduler/executor solicita execução | Uma instância tem no máximo um dono/thread `RUNNING` por vez; nunca é segurada durante syscall, bloqueio ou callback |
| Tabela de fds, VFS, processos virtuais | `hb-kernel` | `hb-kernel` | `hb-net`/`hb-linker` usam fds via APIs; PID/TID/fd visíveis são mapeados para handles internos |
| Heap Java, referências locais/globais JNI, classes | `hb-android` | `hb-android` (GC/VM) | Demais módulos só veem handles opacos; nunca ponteiros crus do host |
| Contextos e objetos GL/EGL/ANGLE | `hb-gfx` | `hb-gfx` | Guest recebe nomes/ids opacos; superfícies e sincronização pertencem ao `hb-gfx` |
| Buffers de trace/profiling/replay | `hb-diagnostics` | `hb-diagnostics` | Módulos emitem eventos por API/canal limitado; emissão não bloqueia o hot path quando desligada |
| Buffers de áudio/entrada/rede | `hb-audio`/`hb-input`/`hb-net` | respectivos donos | Contratos de stream/evento; sem compartilhar memória mutável sem cópia/sincronização explícita |

#### 3.13.2 Quem pode modificar o estado de uma thread guest

- Enquanto a thread está `RUNNING`, **somente o `hb-cpu`** modifica registradores e memória de código (via execução); o `GuestCpuContext` está emprestado com exclusividade à instância JIT ativa.
- Em ponto de saída (após `HaltExecution` + `SaveContext`), **somente o dispatcher** aplica o resultado do evento (retorno/errno de syscall, exceção, sinal pendente, conclusão de callback) ao contexto salvo da thread, e **somente o scheduler** muda o estado da thread.
- Nenhum I/O worker, módulo JNI/Java, GC ou `hb-gfx` escreve diretamente no `GuestCpuContext`. Eles produzem eventos/completions endereçados a `(thread_id, geração)`; o dispatcher aplica no ponto seguro. `ptrace`/debug (gate futuro) entra pelo contrato do `hb-kernel`, não por escrita lateral.
- Injeção de sinal é modelada como `SignalPending(SignalInfo)`; o dispatcher decide entre entregar antes de retomar, montar frame de sinal ou devolver `EINTR` à syscall.

#### 3.13.3 Propagação de erros

- Nada de `panic!` atravessando FFI, callback Dynarmic, C++ ou fronteira de módulo; `catch_unwind`/conversão para erro tipado nas fronteiras externas.
- Falha do guest (endereço inválido, instrução ilegal, exceção) vira `ExitReason::GuestException`/`GuestExited`, com diagnóstico em `hb-diagnostics`; não derruba o host.
- Syscall retorna `-errno` no registrador de retorno (`x0`) conforme ABI Linux; erro de host/kernel virtual é `Result<T, KernelError>` interno com código e contexto.
- Erro interno/fatal de módulo (OOM, inconsistência, falha de inicialização) é `HostError { module, code, context }`, registrado em diagnóstico e seguido de **encerramento controlado**; nunca “retornar 0 para fingir sucesso”.
- `hb-diagnostics` pode falhar sem impedir o runtime de continuar (best-effort), exceto se o próprio diagnóstico for o subsistema em teste.

#### 3.13.4 Inicialização e encerramento

- **Ordem determinística de init:** `hb-host-win` → `hb-mem` → `hb-diagnostics` → `hb-cpu` (pool/JIT) → `hb-scheduler` + `hb-dispatcher` → `hb-kernel` → `hb-linker` (imagem AOSP) → `hb-android` (quando existir) → `hb-gfx`/`hb-audio`/`hb-input`/`hb-net` → workload.
- Nenhuma thread guest é criada antes de scheduler/dispatcher/kernel/memória prontos; cada módulo expõe `init(config) -> Result<Handle, HostError>` e só aceita operações após init.
- **Shutdown:** parar de aceitar novos trabalhos → cancelar/acordar operações bloqueantes → levar threads a safepoint → parar executor/workers → drenar eventos e flush de diagnóstico/replay → teardown em ordem reversa; idempotente, com timeouts e relatório de threads/recursos vazados.

#### 3.13.5 Handles e identificadores

- Tipos novos (`GuestThreadId`, `ProcessId`, `GuestFd`, `JniRef`, `GuestAddr`, `HostVaddr`, `JitInstanceId`, `Handle<T>`/geração) em vez de inteiros/ponteiros soltos; `GuestAddr` ≠ ponteiro host.
- Tabelas por dono com **gerações** (índice + geração) para impedir ABA/uso após liberação; handle inválido/expirado retorna erro explícito, nunca acesso aleatório.
- Nada de ponteiros crus do host atravessando APIs de módulo; objetos compartilhados usam `Arc`/handle opaco com ciclo de vida definido. IDs visíveis ao guest (PID/TID/fd) são traduzidos pelo `hb-kernel` para handles internos; reciclagem de fd/PID só após todas as referências pendentes concluírem.

#### 3.13.6 Operações síncronas e assíncronas

| Classe | Exemplos | Regra |
|---|---|---|
| **Síncronas** | execução de fatia no JIT, `SaveContext`/`LoadContext`, resolução de fastmem/page fault, decisão do scheduler, syscall não bloqueante, emissão de evento de diagnóstico (buffer limitado) | Curtas, sem bloquear em I/O ou esperar outra thread/GC; podem adquirir locks de escopo curto com ordenação definida |
| **Assíncronas** | syscalls bloqueantes (`futex`, `read`, `epoll_pwait`, `sleep`, socket), conclusão de I/O, chamada host→guest/JNI, entrega de sinal, safepoint de GC, swap/apresentação de frame | Rodam em worker/thread própria ou fila do dispatcher; conclusão chega como evento com `(thread_id, geração)`; nunca mutam contexto diretamente |

#### 3.13.7 Interface conceitual do contrato de saída

```rust
// Ilustrativo: o contrato estável é "evento de saída + contexto + thread".
pub enum ExitReason {
    Syscall(SyscallRequest),
    HostCall(HostCallRequest),
    TimesliceExpired,
    SignalPending(SignalInfo),
    CodeInvalidated(CodeRange),
    GuestException(GuestException),
    GuestExited(i32),
}

pub struct GuestExecution {
    pub thread_id: GuestThreadId,
    pub context: GuestCpuContext,
    pub exit_reason: Option<ExitReason>,
}
```

`hb-cpu` produz `GuestExecution`; `hb-dispatcher` interpreta `exit_reason` e encaminha ao scheduler/kernel/`hb-android`/diagnóstico. O enum pode ganhar variantes, mas o princípio “CPU não chama kernel/JNI diretamente” é invariante.

---

### 3.14 Scheduler, dispatcher e I/O workers

**Problema:** o dispatcher central não pode executar `futex`, `read` ou `epoll_pwait` bloqueantes; senão uma thread bloqueada impede o progresso das demais. Três papéis separados:

1. **Scheduler (`hb-scheduler`):** decide qual thread guest executa e em que estado está; mantém filas de prontos, esperas de futex/condição, prioridades/fairness e safepoints.
2. **Dispatcher (`hb-dispatcher`):** interpreta eventos de saída do `hb-cpu`, aplica resultados no contexto salvo e coordena transições de estado; **nunca bloqueia** em syscall, I/O ou espera de guest.
3. **I/O workers:** executam operações potencialmente bloqueantes (arquivos/rede/futex/sleep/eventfd/pipe) e notificam conclusão/cancelamento ao dispatcher; podem ser um pool de threads host ou polling assíncrono no `hb-host-win`.

#### 3.14.1 Máquina de estados da thread guest

| Estado | Significado |
|---|---|
| `READY` | runnable; contexto salvo válido; aguardando instância JIT |
| `RUNNING` | executando em exatamente uma instância JIT (lease exclusivo) |
| `BLOCKED` | aguardando operação de kernel/I-O entregue a worker (futex, read, epoll, sleep, socket…) |
| `WAITING` | aguardando condição/outra thread/evento (join, condvar, host→guest, safepoint de GC, frame) |
| `STOPPED` | parada por sinal/`ptrace`/job control (gate futuro), fora do JIT |
| `EXITED` | terminou; contexto/status retidos até `wait`/reap |

| Transição | Gatilho |
|---|---|
| `READY → RUNNING` | scheduler escolhe a thread e o executor adquire lease de instância JIT + `LoadContext` |
| `RUNNING → READY` | `TimesliceExpired`, syscall não bloqueante concluída, preempção em ponto seguro (após `SaveContext`) |
| `RUNNING → BLOCKED` | syscall bloqueante ou operação de I/O; pedido entregue a worker |
| `RUNNING → WAITING` | espera por outra thread/condição, safepoint de GC, chamada host→guest pendente |
| `BLOCKED/WAITING → READY` | conclusão de I/O, wakeup de futex/condvar, timeout, sinal com `SA_RESTART`, callback pronto |
| `* → STOPPED` | `SIGSTOP`/parada de `ptrace`/job control em ponto seguro |
| `STOPPED → READY` | `SIGCONT`/retomada do tracer |
| `* → EXITED` | `exit/exit_group`, cancelamento fatal, exceção não tratada; status retido até o pai coletar |

Toda transição é feita pelo dispatcher/scheduler sob o estado protegido do scheduler; `RUNNING` implica exatamente um lease de instância JIT.

#### 3.14.2 Regras explícitas

- **Wakeup de futex:** filas de espera no `hb-kernel` indexadas por endereço guest; `FUTEX_WAKE` move até N threads de `BLOCKED` para `READY`; `FUTEX_REQUEUE`/`WAKE_OP` quando suportados; condição verificada sob o lock da fila para evitar lost wakeup; sem thundering herd desnecessário; timeouts e `FUTEX_CLOCK_REALTIME` respeitados.
- **Cancelamento de operações pendentes:** cada operação bloqueada tem `CancelToken` + geração; fechamento de fd, `exit`, `pthread_cancel`/`kill` ou shutdown cancela/aborta a espera; worker pode concluir tarde — a completion é descartada se a geração não confere.
- **Sinais durante syscall:** sinal pendente é checado na saída para o dispatcher e acorda esperas interrompíveis; syscall bloqueante retorna `-EINTR` (com `SA_RESTART` decidido pelo kernel conforme handler/flag); handler do guest vira uma execução guest agendada com frame de sinal próprio; `SIGKILL` não é bloqueável; sinais de thread vs. processo resolvidos pelo `hb-kernel`.
- **Deadlocks entre JNI, GC e callbacks:** hierarquia de locks documentada e verificada em debug; nenhum lock global de Java/GL/alocador/scheduler é mantido ao entrar em código guest ou bloquear; chamadas host→guest passam pelo dispatcher; GC só para o mundo em safepoint; workers nunca executam código guest; watchdog/timeout de diagnóstico em debug.
- **Exclusividade de execução:** uma thread guest nunca é executada simultaneamente por duas instâncias JIT; `LoadContext` só a partir de `READY`; `SaveContext` sempre antes de devolver o lease; asserts em debug + geração de contexto para detectar dupla carga/gravação.
- **Justiça/preempção:** fatias por ticks (orçamento do Dynarmic) com round-robin/prioridade configurável; threads bloqueadas não consomem CPU; nenhuma thread pronta fica indefinidamente sem executar sem motivo documentado.
- **Implementação inicial recomendada:** construir scheduler + dispatcher + workers primeiro com **syscalls simuladas** (operações falsas com atraso/cancelamento/timeout) e testes concorrentes de estresse, antes de ligar syscalls reais do kernel (G1 com simulação; G2 liga syscalls reais).

---

### 3.15 Estratégia de testes de conformidade, diferenciais e regressão

**Princípio:** cada camada tem suíte independente; conformidade é comparada a oráculos, não a “achismo”. QEMU/Unicorn são referência de CPU/Linux ABI, **não** de Android; bionic/linker/serviços Android também precisam ser comparados com um **ambiente AOSP real (API 30, emulador ou aparelho)**.

| Camada | Testes essenciais | Oráculo de referência |
|---|---|---|
| CPU | instruções ARM64, NEON, FP, exceções, flags/NZCV, barreiras, atômicos (incl. features anunciadas em HWCAP) | `qemu-aarch64` (linux-user) e Unicorn em blocos; fuzzing diferencial aleatório |
| Memória | `mmap/mprotect/munmap/brk`, COW, alinhamento, guard pages, RELRO, fault de fastmem/page table | ABI Linux + `qemu-aarch64`; invariantes do `hb-mem`; testes de 64K→4K |
| Syscalls | argumentos, retornos, errno, flags, `EFAULT`, sinais/reinício (`SA_RESTART`), `clone/threads` | `qemu-aarch64` para ABI Linux; AOSP para comportamento Android |
| Linker | relocações, TLS, dependências, símbolos/versões, `dlopen/dlsym`, IFUNC, `.eh_frame`, namespaces | `linker64`/bionic AOSP API 30 reais + `hb-elf-test` |
| Threads | futex, mutex, condvar, join, cancelamento, sinais, concorrência/estresse | testes modelo + estresse + replay; comparação semântica com Linux/AOSP |
| JNI | handles locais/globais, exceções, callbacks, `RegisterNatives`, attachment de threads | especificação JNI + ART/AOSP real (testes Java pequenos no emulador/aparelho) |
| Gráficos | EGL/GLES, shaders, texturas, sincronização, swap, zero-copy | ANGLE/driver real + AOSP API 30 (imagens golden/traces de chamadas) |
| Android | Activity, Looper, Context, ciclo de vida, permissões, PackageManager | AOSP API 30 emulador/aparelho + instrumentation tests |

**Práticas obrigatórias:**
- **Diferencial automatizado:** o mesmo binário de teste roda em `qemu-aarch64` e no HyperBridge; comparar stdout/exit/errno/traps/registradores; falhas viram regressão. Testes de CPU/NEON com geração aleatória de programas (estilo Tinydroid) e seed reproduzível.
- **Referência AOSP real:** manter uma imagem/emulador Android 11 API 30 como oráculo de linker/bionic/Android; registrar versão/build e diferenças conhecidas.
- **Estresse:** centenas de threads guest, enxurrada de futex/wakeups, cancelamentos, sinais, OOM controlado, disputa de locks, falhas de I/O; random scheduler injection.
- **Longa duração:** execuções de **30 minutos e 2 horas** (vazamento de memória, fds, handles, degradação de JIT/fragmentação, races raras).
- **Regressão:** toda falha corrigida ganha teste automatizado; crash reproduzível vira caso determinístico via evento/replay (3.17); bug de anti-cheat/compat vira teste de runtime, não workaround escondido.
- **Organização:** `tests/conformance/{cpu,mem,syscall,linker,threads,jni,gfx,android}`, `hb-elf-test` (pequenos binários NDK por feature), `tests/differential`, `tests/stress`, `tests/long`; cada gate (Seção 4) exige a suíte relevante passando.
- **Segurança de testes:** testes de syscall/memória incluem endereços inválidos, overflow de tamanho, ponteiros para regiões não mapeadas e códigos malformados (fuzzing de ELF/syscalls).

---

### 3.16 Especificação do loader ELF e linker (`hb-linker`)

O `hb-linker` carrega a imagem AOSP real (`linker64`, bionic) e hospeda o carregamento dinâmico; o comportamento precisa cobrir o que Unity/IL2CPP e libs Android usam de fato. Requisitos obrigatórios (validados por `hb-elf-test`):

- **Formato ELF64 AArch64:** `PT_LOAD` (respeitando `p_align`, mapeamento em páginas de 4 KB), `PT_TLS`, `PT_GNU_RELRO` (proteção após relocação), `PT_DYNAMIC`, `PT_GNU_STACK`, `PT_NOTE`/build-id; BSS; W^X.
- **Relocações:** `RELA` e `RELR`; AArch64: `R_AARCH64_RELATIVE`, `ABS64`, `GLOB_DAT`, `JUMP_SLOT`, `COPY`, `IRELATIVE`, `TLS_TPREL64`/`TLS_TPOFF`/`TLSDESC` (e demais presentes nos binários), com erro diagnóstico para tipo não suportado.
- **Dinâmica/símbolos:** `DT_NEEDED`, `DT_SONAME`, `DT_RUNPATH`/`DT_RPATH`, `DT_INIT`/`DT_INIT_ARRAY`/`DT_FINI`/`DT_FINI_ARRAY`, `BIND_NOW`/`DF_1_NOW`, hash GNU/SysV, versionamento de símbolos (`verneed`/`verdef`/`versym`), visibilidade/interposição, símbolos fracos, IFUNC/`IRELATIVE`.
- **Binding:** lazy (PLT) e immediate (`BIND_NOW`), ordem de carga/init/fini, dependências circulares, namespaces do linker (quando expostos por `android_dlopen_ext`/`dlopen`), `RTLD_LOCAL/GLOBAL/NODELETE`.
- **TLS:** TLS estático e dinâmico (modelo bionic/arm64, `TPIDR_EL0`, bloco TLS por thread, surplus estático quando aplicável), `__tls_get_addr`, `TLSDESC`; validar com threads reais e dlopen de lib com TLS.
- **APIs de runtime:** `dlopen`/`dlclose`/`dlsym`/`dladdr`/`dl_iterate_phdr`; `dlsym` encontra símbolos nos módulos e versões corretas; `dl_iterate_phdr` reporta `PT_TLS`/bases coerentes.
- **Unwinding e `.eh_frame`:** `.eh_frame` acessível e registrado para backtrace/exceções através de código nativo e JNI; `dl_iterate_phdr`/diagnóstico usam esses dados; stack unwind correto em crash dump.
- **Coerência com `/proc/self/maps`:** cada mapeamento (base, offset, permissões, path do módulo) reflete o estado real do `hb-mem`/loader; `dladdr`/símbolos coerentes com os mapas.
- **`hb-elf-test`:** pequenos binários compilados pelo NDK, um por funcionalidade (relocações, TLS inicial-exec/dinâmico/TLSDESC, símbolos versionados/fracos, deps circulares, `dlopen` + `dlsym`, IFUNC, RELRO, `dl_iterate_phdr`, unwind com `.eh_frame`), executados no AOSP API 30 de referência e no HyperBridge com o mesmo resultado observável.

---

### 3.17 Observabilidade e diagnóstico (`hb-diagnostics`)

Diagnóstico é subsistema de primeira classe, não logs espalhados. Estrutura sugerida:

```
hb-diagnostics/
├── crash/
│   ├── guest_exception.rs
│   ├── crash_dump.rs
│   └── stack_unwind.rs
├── tracing/
│   ├── guest_trace.rs
│   ├── syscall_trace.rs
│   └── scheduler_trace.rs
├── profiler/
│   ├── cpu_profiler.rs
│   ├── frame_profiler.rs
│   └── memory_profiler.rs
└── replay/
    ├── event_log.rs
    └── deterministic_replay.rs
```

- **Crash/guest exception:** capturar thread, `PC`, `x0–x30`, `SP`, `NZCV`/`FPCR`/`FPSR`, vetores quando habilitado, bytes/decodificação da instrução, biblioteca+offset via mapa, `ExitReason`, syscall em voo, estado das threads e backtrace do guest via `.eh_frame`; gerar `crash_dump` legível e arquivo estruturado; falha do guest não derruba o host. Epilogo do host (SEH/VEH) separado.
- **Tracing:** `guest_trace` (instruções/blocos/hooks seletivos), `syscall_trace` (número, args, retorno/errno, duração, thread), `scheduler_trace` (transições de estado, wakeups, motivo de bloqueio, preempção, safepoint), `jni_trace` (quando `hb-android` existir). Buffers em anel limitados por thread; ligar/desligar em runtime; custo ~0 quando desligado (branch/flag).
- **Profiler:** `cpu_profiler` (tempo por thread guest, bloco JIT/ módulo, intérprete/fallback), `frame_profiler` (frame time, p50/p99/p99.9, dropped/missed vsync, jitter), `memory_profiler` (RSS, memória guest mapeada, cache JIT, heap Java quando houver, fds/handles). Integra/expande `HYPERBRIDGE_PERF` existente sem instrumentação no hot path por padrão.
- **Replay determinístico:** event log registra entradas não determinísticas (resultados de syscalls/IO, callbacks host, sinais, decisões de scheduling, conclusões de workers, tempo virtualizado/seed) e checkpoints; replay reproduz crashes/races e compara divergências (PC/registradores/estado de thread). Não é gravação de cada instrução; overhead opt-in e orçamento controlado.
- **Perguntas que o sistema deve responder:** qual instrução ARM64 causou o crash? qual era o estado dos registradores? qual biblioteca/offset executava? qual syscall falhou (e com que argumentos/errno)? qual thread estava bloqueada e por quê? quanto tempo em JIT, JNI, GPU, scheduler e I/O? qual sequência de eventos levou a uma condição de corrida?
- **Política de custo:** sempre-on apenas anel leve de eventos de crash/últimos eventos; tracing/profiling completos sob flags (`HYPERBRIDGE_DIAG=...`); replay opt-in; nenhuma formatação/alocação no caminho crítico quando desligado.

---

### 3.18 Política de compatibilidade Android

Matriz formal versionada; mudanças exigem registro (ADR) e testes de conformidade.

| Item | Decisão inicial |
|---|---|
| Arquitetura guest | ARM64 / AArch64 |
| ABI | Android arm64-v8a (32-bit `armeabi-v7a` não suportado; erro claro) |
| API de referência | Android 11 / API 30 |
| Bionic | Imagem AOSP correspondente (Android 11, arm64) |
| Linker | `linker64` da mesma imagem AOSP |
| Renderização | EGL + OpenGL ES via ANGLE |
| Host | Windows x86-64 |
| Backend de CPU | Dynarmic (fork pinado; matriz de features/HWCAP própria) |
| Instalação | APK/XAPK (layout Android real; splits; libs arm64) |
| Serviços Google (GMS/Play Store) | não distribuídos; fora do escopo inicial (ver 3.3.1) |

**Regra para API superior à suportada:** comportamento explícito e verificável, nunca fingir suporte. Se uma biblioteca/app exigir API > 30, símbolo ausente, ABI não suportada ou recurso fora da matriz, falhar com erro/diagnóstico claros (`ENOSYS`/símbolo não encontrado/mensagem de compatibilidade) e registrar a lacuna; não falsificar `ro.build.version.sdk` nem respostas de checagem. Extensões de compatibilidade só entram atualizando a matriz + testes; exceções específicas de app ficam isoladas no `hb-workload-*` e documentadas, nunca espalhadas no núcleo.

---

### 3.19 Segurança, isolamento e licenciamento

#### 3.19.1 Fronteira de segurança e isolamento

O runtime executa código nativo ARM64 **não confiável** (jogos/apps e libs proprietárias); antes de produto distribuível, precisa de fronteira clara — e controles básicos já desde os primeiros gates:

- **Memória:** guest só acessa o VA guest reservado; endereços/limites validados em `hb-mem`/`hb-kernel` (sem overflow); fastmem restrito à janela guest e falhas contidas/convertidas em sinal do guest; código JIT em W^X; nenhum ponteiro cru do host exposto ao guest; ASLR/CFG do host preservados.
- **Sistema de arquivos:** guest enclausurado no VFS/root virtual; resolução de caminho sem escape para o host (`..`, symlinks, caminhos absolutos do host); dados por app em diretórios próprios; acesso ao host só por configuração explícita (ex.: instalar XAPK fornecido pelo usuário).
- **Rede:** sockets/políticas controladas pelo `hb-net`; negação por padrão ou permissões por app quando aplicável; sem bypass para sockets do host; DNS e TLS do guest dentro do contrato; logs de diagnóstico.
- **Recursos:** limites de memória (guest/host), tempo de CPU por fatia, número de threads, fds, tamanho de disco/cache JIT; tratamento de OOM sem derrubar o host; watchdog; backpressure em filas/eventos.
- **Syscalls:** validação de argumentos/flags/tamanhos, `EFAULT` para ponteiros inválidos, sem panic; nenhuma syscall do guest vira syscall direta irrestrita no host; permissões Android aplicadas quando o framework existir.
- **Processos/isolamento:** processos guest são virtuais no mesmo host nos gates iniciais (modelo de processos/`ptrace` no G6); para execução de workloads não confiáveis em produto, isolar em processo Windows separado (Job Object/sandbox/AppContainer ou equivalente) e considerar mitigações de processo; separação clara entre estado guest e processos Windows.
- **Dispositivos/permissões:** câmera, microfone, localização, bluetooth, sensores etc. negados por padrão ou sob permissão explícita; documentar o que é emulado/exposto.
- **Cadeia de suprimentos:** pinar commits/tags e registrar URL, licença e patchset; build reproduzível; SBOM/`THIRD_PARTY_NOTICES`.

#### 3.19.2 Inventário de licenças e proveniência

| Componente | Licença/condição | Tratamento |
|---|---|---|
| Dynarmic (upstream e forks) | 0BSD (permissiva) | permitido; manter aviso de copyright; pinar commit e patchset |
| ANGLE | BSD-style (verificar arquivo a arquivo) | permitido; manter avisos |
| AOSP (bionic, linker, libcore, framework) | Apache 2.0 / BSD conforme arquivo | permitido com notices; verificar arquivos específicos |
| OpenJDK (se usado) | GPLv2 + Classpath Exception | permitido com obrigações de distribuição; revisar antes de produto |
| Tinydroid | PolyForm Noncommercial 1.0.0 | **referência/estudo**; não copiar código para produto sem licença; reimplementar ou consultar autor |
| Free Fire, XAPK, libs proprietárias e anti-cheat | proprietários / Termos de Uso | **não redistribuir**; usuário fornece o XAPK; avaliar autorização/ToS antes de produto; módulo `hb-workload-ff` separado |
| Ferramentas de build/SDK Windows, NDK | termos próprios | revisar notices de redistribuição |

**Compatibilidade técnica ≠ autorização:** portar os libs de anti-cheat sem patchar checagens é restrição técnica/ética; não substitui avaliação de licença, Termos de Uso e autorização da Garena/Tencent antes de distribuir ou oferecer o runtime como produto. O projeto mantém inventário de proveniência e revisão legal antes de qualquer release distribuível.

### 3.20 Estrutura do workspace e mapa de crates

Estrutura recomendada (ajustada à proposta, com crates que faltavam para não misturar responsabilidades):

```
hyperbridge/
├── Cargo.toml                     # workspace; default-members do G0/G1
├── crates/
│   ├── hyperbridge-core/          # tipos, handles, erros, ExitReason, GuestCpuContext, traits
│   ├── hyperbridge-host-win/      # VEH, VirtualAlloc2/placeholders, DXGI, janela, timers, SEH
│   ├── hyperbridge-memory/        # VA guest, mapa 4 KB, fastmem/page table, COW, validação
│   ├── hyperbridge-cpu/
│   │   ├── context/               # GuestCpuContext puro (sem Dynarmic/C++)
│   │   └── dynarmic/              # adaptador/feature Dynarmic; usa native/dynarmic-bridge
│   ├── hyperbridge-scheduler/     # estados/filas/safepoints, esperas de futex
│   ├── hyperbridge-dispatcher/    # interpreta ExitReason e transições; nunca bloqueia
│   ├── hyperbridge-syscall/       # ABI svc #0, kernel virtual, fds, I/O workers
│   ├── hyperbridge-vfs/           # VFS/sandbox de caminhos, persistência, backing de disco
│   ├── hyperbridge-elf/           # parser ELF64/relocações/RELA/RELR/TLS metadata
│   ├── hyperbridge-linker/        # loader dinâmico, integração com linker64 AOSP
│   ├── hyperbridge-bionic/        # imagem AOSP, bionic, TLS, properties, /proc
│   ├── hyperbridge-jni/           # JNIEnv, handles locais/globais, RegisterNatives
│   ├── hyperbridge-java/          # VM DEX, libcore, GC/safepoints (G5)
│   ├── hyperbridge-android/       # subset do framework/serviços Android (G5)
│   ├── hyperbridge-graphics/      # EGL/GLES via ANGLE, zero-copy, pacing
│   ├── hyperbridge-audio/         # OpenSL/AAudio
│   ├── hyperbridge-input/         # toque/teclado/janela
│   ├── hyperbridge-network/       # sockets/TLS/DNS do guest
│   ├── hyperbridge-diagnostics/   # crash, tracing, profiler, replay (hb-diagnostics)
│   ├── hyperbridge-runtime/       # composition root/API pública/CLI; liga os módulos
│   └── hyperbridge-workload-ff/   # XAPK/instalação/glue Free Fire (fora do núcleo)
├── native/
│   └── dynarmic-bridge/           # FFI C++/Rust mínimo, build CMake; sem lógica de runtime
├── third_party/                   # manifestos/checksums (Dynarmic pinado, imagem AOSP)
├── assets/                        # manifesto/checksums da imagem AOSP; sem GMS/APK proprietário
├── tests/
│   ├── common/                    # harness, geração de seeds, clientes dos oráculos
│   ├── arm64/                     # ISA/NEON/FP/flags/atômicos/exceções
│   ├── memory/                    # mmap/mprotect/COW/fastmem/RELRO
│   ├── syscalls/                  # ABI, errno, sinais, EFAULT, SA_RESTART
│   ├── threads/                   # futex/mutex/condvar/estresse concorrente
│   ├── linker/                    # hb-elf-test (binários NDK por feature)
│   ├── differential/              # HyperBridge vs qemu-aarch64/AOSP API 30
│   ├── jni/                       # handles, refs, exceções, callbacks (G5)
│   ├── graphics/                  # EGL/GLES/shaders/texturas/sync (G4+)
│   ├── android/                   # Activity/Looper/Context/ciclo de vida (G5+)
│   ├── stress/                    # centenas de threads, cancelamentos, sinais
│   ├── long/                      # 30 min / 2 h
│   └── regression/                # um teste por bug corrigido
└── tools/
    ├── opcode-scanner/            # scanner de opcodes/features HWCAP dos libs
    ├── elf-inspector/             # inspeção de ELF/relocações/TLS/segmentos
    ├── aosp-image-prep/           # monta/valida imagem AOSP API 30 + checksums
    ├── diff-runner/               # roda mesmo binário em qemu/AOSP e HyperBridge
    └── trace-viewer/              # lê crash dump/trace/replay do hb-diagnostics
```

**Mapa módulo conceitual (`hb-*`, Seções 3.12–3.19) → crate:**

| Módulo conceitual | Crate(s) |
|---|---|
| `hb-mem` | `hyperbridge-memory` (+ partes Win em `hyperbridge-host-win`) |
| `hb-cpu` | `hyperbridge-cpu` (`context/` puro + `dynarmic/`) + `native/dynarmic-bridge` |
| `hb-scheduler` | `hyperbridge-scheduler` |
| `hb-dispatcher` | `hyperbridge-dispatcher` |
| `hb-kernel` | `hyperbridge-syscall` + `hyperbridge-vfs` (+ workers de I/O) |
| `hb-linker` | `hyperbridge-linker` + `hyperbridge-elf` + `hyperbridge-bionic` |
| `hb-android` | `hyperbridge-android` + `hyperbridge-java` + `hyperbridge-jni` |
| `hb-gfx` | `hyperbridge-graphics` |
| `hb-audio`/`hb-input`/`hb-net` | `hyperbridge-audio`/`hyperbridge-input`/`hyperbridge-network` |
| `hb-diagnostics` | `hyperbridge-diagnostics` (substitui o nome `hyperbridge-debug`) |
| `hb-host-win` | `hyperbridge-host-win` |
| `hb-workload-ff` | `hyperbridge-workload-ff` |
| composição/API | `hyperbridge-core` (contratos) + `hyperbridge-runtime` (composition root) |

**Regras de dependência (sem ciclos):**
- `hyperbridge-core` é folha: tipos, handles geracionais, erros, `ExitReason`, `GuestCpuContext` e traits de contrato; não depende de CPU, kernel, GL nem Windows.
- `hyperbridge-host-win` isola `unsafe`/Win32 (VEH, placeholders, DXGI, janela, timers, SEH); o resto dos crates depende de traits, não de Win32 direto.
- `hyperbridge-cpu` depende de `core`, `memory` e `native/dynarmic-bridge`; `context/` compila sem C++/Dynarmic (feature `dynarmic` liga o backend nativo). `hb-cpu` **não** depende de scheduler/syscall/android.
- `hyperbridge-scheduler` depende de `core` (e tipos de contexto puros); não depende de Dynarmic nativo, syscall ou dispatcher.
- `hyperbridge-syscall` depende de `core`, `memory`, `vfs` e de interfaces do scheduler; **não** depende do dispatcher. Bloqueios ficam em workers/I/O.
- `hyperbridge-dispatcher` depende de `core`, `scheduler`, `syscall`, `memory` e `diagnostics`; não depende de Dynarmic nativo diretamente (só de `ExitReason`/contexto).
- `hyperbridge-elf` é independente; `hyperbridge-linker` depende de `elf`, `memory`, `bionic`; `hyperbridge-bionic` depende de `core`/`memory`/`syscall` por interfaces.
- `hyperbridge-jni` depende de `core`/`memory`; `hyperbridge-java` depende de `jni`; `hyperbridge-android` depende de `java`/`jni`; nada disso é dependência do núcleo G1–G4.
- `hyperbridge-graphics`/`audio`/`input`/`network` dependem de `core` (+ `host-win` quando necessário); não conhecem jogo nem Java.
- `hyperbridge-diagnostics` depende só de `core`; módulos emitem eventos via traits/API de diagnóstico (evita ciclo).
- `hyperbridge-runtime` é o único composition root; `hyperbridge-workload-ff` depende da API pública do runtime/loader, nunca é importado por crates do núcleo.

**Escopo de build por gate:** no G0/G1 ficam ativos `core`, `host-win`, `memory`, `cpu`, `scheduler`, `dispatcher`, `diagnostics` e um `runtime` mínimo. Os demais crates podem ser criados como stubs/feature-gated para evitar custo de build/CI e só ganham implementação nos gates correspondentes (G2: syscall/vfs; G3: elf/linker/bionic; G4: graphics/input; G5: jni/java/android; G6: processos/`ptrace`; G7: otimizações). `native/dynarmic-bridge` fixa o fork/commit em `third_party/`; a imagem AOSP é referenciada por manifesto+checksum em `assets/`, não versionada no repositório.

---

## 4. Marcos, gates e critérios de decisão

**Princípio:** cada capacidade é provada separadamente. Não se assume o compromisso da camada Java nem se otimiza para 120 fps antes de provar o runtime. O **primeiro grande marco** é executar `libunity.so` e `libil2cpp.so` reais com Dynarmic, memória guest e renderização nativa (ANGLE), em uma **cena controlada** — um resultado mais significativo do que apenas “abrir o Free Fire”.

| Gate / Marco | O que prova | Escopo técnico | Critério de saída | Se falhar |
|---|---|---|---|---|
| **G0. Congelamento e preparação** | ponto de partida controlado | congelar legado em branch/tag (`legacy/jni_runner`); baseline de perf; escolher fork Dynarmic/commit; scanner de opcodes/HWCAP nos 5 libs; esqueleto modular (Seção 3.12), contratos iniciais (3.13) e matriz de compatibilidade (3.18); scripts `qemu-aarch64`/Unicorn + ambiente AOSP API 30 de referência | branch congelado; relatório fork/opcodes/HWCAP; esqueleto compila; contratos/matriz registrados | reavaliar fork/Opção B antes de escrever runtime |
| **G1. Núcleo Dynarmic + saída-e-despacho + scheduler** | CPU nova, contexto portátil e modelo de concorrência | **Spike bloqueador:** `Run`/`SaveContext`/`LoadContext`/`HaltExecution`/`InvalidateCacheRange`, transferência de contexto **entre instâncias diferentes** (estado arquitetural, caches de tradução sem estado obrigatório da thread, monitores exclusivos globais, interrupção); `hb-cpu`/`hb-mem` (base deslocada + page table/fastmem + VEH); `hb-scheduler`/`hb-dispatcher`/I/O workers com **syscalls simuladas** (bloqueio, wakeup, cancelamento, timeout, sinais); `svc #0` mínimo (`write`/`exit`) e `svc #1`; chamada host→guest via dispatcher; crash dump/tracing básico | **transferência cross-instance preserva a semântica** (testes de `ldxr/stxr`, FP/SIMD, flags, migração repetida); binário ELF **estático** ARM64 roda; scheduler/dispatcher/workers passam estresse concorrente com syscalls simuladas; chamada aninhada funciona sem pilha de instâncias; benchmark MIPS/NEON | **se a transferência de contexto falhar, parar o G1** e decidir patch no fork, afinidade temporária de instância ou Opção B; se faltar opcode/VEH/64K→4K, patch/troca de fork ou Opção B |
| **G2. Binários ARM64 reais + testes de memória/ABI** | execução de código real além do hello world | compilador NDK/freestanding; ELF estático com syscalls; TLS, `set_tid_address`, futex/pthreads, sinais, `mmap/mprotect/brk`, `getauxval`/HWCAP coerente; suíte de conformidade/diferencial de CPU/memória/syscalls/threads (3.15) contra `qemu-aarch64`; estresse com muitas threads | binários ARM64 compilados de verdade (TLS, malloc simples, 2 threads, `write/exit`) executam e batem com `qemu-aarch64`; testes de memória/ABI passam; sem panics/leaks em estresse | corrigir ABI/memória/concorrência antes de tentar linker ou Unity; não avançar |
| **G3. `linker64` + bionic reais** | carregamento dinâmico fiel | imagem AOSP arm64 mínima (`/system`,`/apex`,`/data`); `linker64`, `libc/libm/libdl` reais; syscalls de arquivos/memória/TLS/futex/properties; `/proc/self/maps` dinâmico; `dlopen/dlsym/dl_iterate_phdr/dladdr`; `svc #1` básico; especificação ELF/TLS/unwind (3.16) e `hb-elf-test`; comparação com AOSP API 30 real | binário dinâmico ARM64 NDK roda (`puts`, `malloc`, TLS, 2 threads, `dlopen`); `hb-elf-test` passa (relocações/TLS/versões/`dlopen`/unwind); `/proc/self/maps` coerente; resultados iguais aos do AOSP de referência | corrigir syscalls/loader/ELF; Unity não é tentado ainda |
| **G4. MARCO PRINCIPAL — Unity real em cena controlada** | `libunity.so` + `libil2cpp.so` reais executam e renderizam | `hb-gfx` (EGL/GLES → ANGLE, janela/zero-copy, sem readback por frame); `hb-input`; carregar `libunity`/`libil2cpp` reais via linker/bionic; harness nativo mínimo (JNI de teste, não J3 de produção); workers/pthreads; SMC; fastmem completo; cena controlada (clear/triângulo/cena 3D simples) com o engine real; medir baseline por thread/GPU; `hb-diagnostics` com crash dump/profiler baseline; inventariar chamadas JNI/Java exigidas | **libunity.so + libil2cpp.so reais inicializam o engine e renderizam N frames de uma cena controlada via ANGLE**; screenshot/contador; baseline de frame time (p50/p99/p99.9); crash dump funcional; lista de lacunas JNI/Java | corrigir lacunas de runtime/GL/threads; **não iniciar a camada Java** enquanto este gate não passar |
| **G5. DECISÃO — camada Java/VM (J1)** | só agora assumir o maior custo | VM DEX + `libcore` + subconjunto do framework + serviços/nativos reimplementados; JNI real/`RegisterNatives`, exceções, reflection; GC + handles + safepoints; `UnityPlayerActivity`, `ActivityThread`, Activity/Context/Looper/Display/Choreographer 120 Hz; PackageManager/assinaturas reais; GMS fora do escopo | `UnityPlayerActivity` + Java real do jogo/SDK executam; Activity/contexto/loops/main thread; jogo chega ao launcher; GC/safepoints funcionam com threads no JIT | se G4 não passou, não iniciar; se G4 passou, tratar como projeto de anos-pessoa com escopo guiado pelos traces |
| **G6. Anti-cheat e processos** | libs de anti-cheat sobre runtime real | completar syscalls (~150–200), `/proc/<pid>`, processos virtuais, COW, `fork/exec/wait/sinais/ptrace`; `libanogs/libanort/libGGP`; rede/TLS do guest; inventário/tracing | libs executam no boot sem lacunas de runtime; cenário fork+ptrace+waitpid passa; launcher funcional; sem patch | se `ptrace`/fork forem inviáveis, documentar limitação sem simular checagens |
| **G7. 120 fps e in-game** | desempenho e estabilidade **após** viabilidade | pacing/display 120 Hz (cap Free Fire), pré-aquecimento de JIT, remoção de stalls, otimizações seguras, perfil in-game (proxy Unity 3D sem anti-cheat + Free Fire quando seguro), p99.9/dropped/GC/IO/GPU | ≥120 fps, p99.9 ≤8,33 ms, zero dropped em 60 s, in-game nos critérios da Seção 3.10; relatório de limitações (GMS/ambiente) | otimizar com dados; não usar “120 fps” como desculpa para pular gates anteriores |

**Prioridades iniciais (antes de expandir):**

1. **Spike real do Dynarmic (G0/G1):** API, contexto, interrupção, invalidação e **transferência de contexto entre instâncias** (bloqueador do G1); validar caches, monitores exclusivos e semântica de atômicos/barreiras.
2. **Scheduler + dispatcher + I/O workers (G1):** com syscalls simuladas e testes concorrentes de estresse; nenhuma operação bloqueante no dispatcher.
3. **Testes de memória e ABI (G1/G2):** suíte de conformidade/diferencial contra `qemu-aarch64`/Unicorn; base confiável para o runtime.
4. **Loader ELF + bionic (G3):** especificação 3.16 e `hb-elf-test`; começar a executar software Android real.
5. **Diagnostics + testes diferenciais (G1–G4):** crash dump, tracing, profiler, replay e regressão desde cedo, para tornar os gates verificáveis.

**Não começar por:** VM Java (G5), anti-cheat/processos (G6) ou tentativa de 120 fps (G7). O primeiro resultado que demonstra futuro é executar código ARM64 real com Dynarmic, carregar bibliotecas ELF dinâmicas e depois fazer Unity/IL2CPP renderizar uma cena controlada.

**Observações:**
- **G0–G3** são o caminho crítico de viabilidade do núcleo. Se Dynarmic + fastmem/VEH/64K→4K + saída-e-despacho + transferência de contexto não passarem, reavaliar Opção B ou patchset antes de avançar.
- **G4 é o primeiro grande marco de produto.** Prova que o runtime executa um engine real e renderiza — sem ainda prometer Java, anti-cheat, Free Fire completo ou 120 fps.
- **G5 (Java)** só começa depois de G4; é o maior custo isolado (anos-pessoa, não meses), com escopo mínimo guiado pelos traces do Unity/Free Fire/SDK. Pode ser trilha paralela apenas se G4 estiver concluído.
- GMS/Play Store não são distribuídos; login Google/billing/Play Integrity ficam fora ou dependem do GMS oficial instalado pelo usuário (se viável), sem falsificação.
- A meta de 120 fps é **meta de aceitação do workload Free Fire** (G7), não premissa arquitetural; o desenho já evita gargalos conhecidos (fastmem, pool, zero-copy), mas a decisão de otimização vem do baseline de G4/G7.

---

## 5. Riscos e mitigação (atualizado)

| Risco | Mitigação |
|---|---|
| Fork Dynarmic não cobre LSE/RCpc/dotprod/fp16 usados pelo jogo/bionic | scanner de opcodes no G0/G1; HWCAP coerente; fallback de opcode; estender fork ou reavaliar Opção B |
| **Contexto Dynarmic não transferível entre instâncias** (estado oculto/cache/monitor exclusivo por instância) | **bloqueador do G1** com spike dedicado (`SaveContext`→`LoadContext` cross-instance + `ldxr/stxr`/FP/flags/interrupção); se falhar: patch no fork, afinidade temporária de instância ou Opção B — não construir runtime sobre suposição |
| Dispatcher central bloqueia em syscall/I/O e trava outras threads | scheduler/dispatcher/I-O workers separados (3.14); dispatcher nunca bloqueia; workers assíncronos; testes de estresse com syscalls simuladas |
| Oráculos insuficientes (QEMU não é referência Android) | suíte 3.15: QEMU/Unicorn para CPU/Linux ABI + ambiente AOSP API 30 real para bionic/linker/Android; testes diferenciais e regressão obrigatórios |
| Segurança/isolamento de código guest não confiável | fronteira 3.19: validação de memória/syscalls, VFS sandbox, limites de recursos, permissões; isolamento em processo host antes de produto distribuível |
| Licenciamento/proveniência (Dynarmic/ANGLE/AOSP/OpenJDK/Tinydroid/Free Fire) | inventário e notices (3.19.2); Tinydroid só referência; Free Fire/anti-cheat não redistribuídos; revisão legal/ToS antes de release |
| Fork mantido abandonado/fragmentado | pinar commit, manter patchset mínimo próprio, testes de regressão |
| Saída-e-despacho custar throughput em thunks frequentes | medir overhead no spike; acelerar thunks triviais inline depois; manter syscalls/GL no dispatcher |
| Deadlocks/condições de corrida no dispatcher/pool/GC | modelo único de execução; ticks/limites; testes de estresse; locks claros em VFS/alocador/GL/JNI |
| Reentrância JNI/Java complexa | saída-e-despacho elimina `Run` aninhado; testar RegisterNatives/exceções/GC cedo |
| Escopo da VM Java/framework ser subestimado | só iniciar no G5 após G4; tratar como projeto de anos-pessoa; escopo mínimo dirigido por traces; referência Tinydroid; possibilidade de trilha paralela/parceria |
| GMS proprietário e indisponível | não redistribuir; documentar limitações de login Google/billing/Play Games; focar guest/Garena/Facebook |
| `fork`/`ptrace` no Windows | gate próprio (G6) com processos virtuais/COW/ptrace; teste clássico; se inviável, documentar limitação (não simular checagens) |
| Fastmem 64 KB vs 4 KB/VEH conflitos | page table fallback; spike obrigatório de mmap/munmap/proteção parcial |
| Rewrite risk (perder funcionalidades já conquistadas) | branch legado congelado; gates verticais executáveis; reaproveitar só ideias/código compatível; nunca depender do legado como runtime |
| Anti-cheat detectar ambiente por política/certificação | fidelidade máxima (bionic/syscalls/JNI/Java real); não burlar; documentar limites |
| p99.9/estabilidade | 120 fps é meta pós-viabilidade (G7); medir baseline em G4; pré-aquecimento, cache de classes, remover alocações/logs, medir in-game |
| Licença Tinydroid (PolyForm Noncommercial) | referência/estudo; reimplementar ou consultar autor antes de reutilizar em produto |

---

## 6. Referências

- **Dynarmic upstream (arquivado pelo dono em 12/03/2024; último commit em 05/03/2024):** https://github.com/lioncash/dynarmic — URL atual; `MerryMage/dynarmic` e `merryhime/dynarmic` (badges do README) retornam 404. Escolher fork mantido e pinar commit; candidatos ativos verificados em 01/01/2027: `zhkl0228/yuzu-dynarmic`, `martin-beck/dynarmic`, `touchHLE/dynarmic` (ver Seção 2.1). Bindings Rust: `dynarmic-sys` (https://github.com/wyourname/dynarmic-sys), `dynarmic-sys-mythrax`.
- **QEMU:** TCG https://www.qemu.org/docs/master/devel/tcg.html (block chaining); MTTCG https://qemu-project.gitlab.io/qemu/devel/multi-thread-tcg.html; SoftMMU https://wiki.qemu.org/Features/SoftMMU; `qemu-aarch64` linux-user (oráculo de CPU/syscalls).
- **Unicorn Engine:** https://github.com/unicorn-engine/unicorn — oráculo de instruções/blocos (QEMU TCG).
- **FEX-Emu:** https://github.com/FEX-Emu/FEX — IR SSA, Multiblock, ThunkLibs, Splatter, threaded/TSO.
- **Box64:** https://github.com/ptitSeb/box64 — wrapped native libs/bridges, dynarec multi-pass, threads.
- **Ryujinx ARMeilleure / LightningJit:** IR SSA, register allocator, backends x86-64/ARM64.
- **Tinydroid:** https://github.com/zhinea/tinydroid — `docs/architecture.md` (linker/libc AOSP sobre ~100 syscalls; funções quentes de libc como `malloc`, `memcpy`, `strlen` e locks de pthread reescritas em Rust em `hle.rs`; serviços/framework reimplementados; JIT `core/src/a64/jit/`; `hands.rs`; `fw/pulse.rs`; `gl/`). Licença PolyForm Noncommercial.
- **yuzu fastmem:** https://yuzu-testing.netlify.app/entry/yuzu-fastmem — placeholders Win10 1803+, fastmem.
- **AOSP/bionic/ART/framework:** `linker64`, `libc.so`, `libandroid_runtime.so`, `framework.jar`, `system_server`, AOSP (Apache 2.0; OpenJDK GPLv2+CE).
- **Conformidade e ELF:** especificações ELF64/AAELF64 (relocações AArch64, `RELR`, TLS); Android 11/API 30 AOSP em emulador/aparelho como referência Android (bionic/linker/serviços); `qemu-aarch64`/Unicorn como referência de CPU/Linux ABI; `hb-elf-test` (Seção 3.16).
- **Anti-cheat:** libs extraídos em `D:\Temp\opencode\libs` (`libanogs.so`, `libanort.so`, `libGGP.so`); imports no dynsym (Seção 1.3).

---

## 7. Decisão proposta (resumo v3.4)

1. **Escopo de produto:** runtime ARM64/Android **modular para Windows** (Seção 3.12), com o Free Fire como primeira carga de prova — não um emulador acoplado a um único jogo.
2. **Sequência por gates:** congelar legado (G0) → núcleo Dynarmic + saída-e-despacho (G1) → binários ARM64 reais (G2) → `linker64`/bionic (G3) → **`libunity.so` + `libil2cpp.so` reais renderizando cena controlada (G4, primeiro grande marco)** → só então Java (G5) → anti-cheat/processos (G6) → 120 fps/in-game (G7).
3. **CPU:** Dynarmic de fork mantido, pinado, com auditoria de opcodes/HWCAP; fallback Opção B.
4. **Memória:** base VA deslocada, placeholders 64 KB + page table 4 KB, fastmem/VEH; nunca VA guest = host.
5. **Fronteira:** **ABI do kernel (`svc #0`) + bionic/linker reais** de imagem AOSP; HLE apenas libs de vendor/GPU/áudio/mídia/sensores; sem HLE de libc como fronteira.
6. **Execução:** **saída-e-despacho** — `CallSVC` registra pedido e chama `HaltExecution`; `Run` retorna; `SaveContext` libera a instância; dispatcher interpreta o evento e encaminha ao `hb-kernel`/I/O worker (bloqueio nunca no dispatcher) ou agenda host→guest; scheduler escolhe a próxima thread; `LoadContext` em qualquer instância livre **após provar portabilidade de contexto no G1**. Sem pilha de reentrância/limite; safepoints para sinais/GC; pool de M JITs; 1:1/hands compatíveis.
7. **Java:** **J1** (VM DEX + `libcore` + subset do framework + serviços/nativos reimplementados) — só após G4; **anos-pessoa**, prioridade própria; GMS/Play Store proprietários fora do escopo (limita login Google/billing/Play Games); GC com safepoints; J3 mocks só andaime de teste.
8. **Processos:** gate próprio (G6) para processos virtuais (`fork/exec/wait`) + COW + `ptrace`/sinais; sem simular checagens.
9. **Apresentação/pacing:** ANGLE zero-copy/DXGI flip, sem readback; pacing 120 Hz e investigação do cap (Swappy/Choreographer/whitelist) no G7.
10. **Legado congelado:** `jni_runner.rs`/HLE atual vira branch congelado, sem `legacy|dynarmic` compartilhado; oráculo diferencial é `qemu-aarch64`/Unicorn; só ideias/componentes compatíveis são reaproveitados na nova fronteira.
11. **Desempenho:** 120 fps (p99.9 ≤ 8,33 ms, zero dropped em 60 s, max/jitter limitados, in-game obrigatório) é **meta de aceitação do Free Fire após viabilidade**, não premissa arquitetural; baseline medido no G4.
12. **Anti-cheat:** portar `libanogs/libanort/libGGP` sobre bionic/syscalls/Java/processos reais; nunca patchá-los nem falsificar checagens; limites de ambiente documentados.
13. **Contratos e concorrência:** contratos explícitos entre módulos (3.13); scheduler, dispatcher e I/O workers separados (3.14); `hb-cpu` só emite `ExitReason`/contexto e não conhece o kernel; uma thread nunca em duas instâncias JIT; bloqueio só em workers.
14. **Validação:** suíte de conformidade por camada (3.15) com diferenciais contra `qemu-aarch64`/Unicorn e **AOSP API 30 real**, estresse (centenas de threads), longa duração (30 min/2 h) e regressão para cada correção; `hb-elf-test` para linker/ELF (3.16).
15. **Diagnóstico:** `hb-diagnostics` com crash dump (PC/registradores/instrução/módulo/syscall/thread), tracing, profiling e replay determinístico (3.17), sem custo no hot path quando desligado.
16. **Compatibilidade e segurança:** matriz formal Android 11/API 30 arm64 (3.18) com falha explícita para API/ABI não suportada (sem fingir suporte); fronteira de segurança para código guest não confiável e inventário de licenças/proveniência (3.19), com Free Fire/anti-cheat não redistribuídos e avaliação de ToS/licença antes de produto.
17. **Workspace (3.20):** crates `hyperbridge-*` com `core` folha, `host-win` isolando Win32, `cpu` com `context/` puro + backend Dynarmic nativo, `scheduler`/`dispatcher`/`syscall` separados, `vfs`, `input`, `network`, `runtime` (composition root) e `workload-ff` fora do núcleo; mapa `hb-*` → crates e dependências sem ciclos; G0/G1 compila só o subconjunto inicial.
