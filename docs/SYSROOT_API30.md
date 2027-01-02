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

## 5. Sonda G3 — `linker64` real no Dynarmic ✅

Teste: `crates/hyperbridge-runtime/tests/g3_linker_probe.rs` (pulado se
`HB_AOSP_SYSROOT` não estiver definido). Carrega `linker64` em bias
`0x3000_0000`, o fixture dinâmico `tests/fixtures/dyn_probe_aarch64.elf`
(`PT_INTERP=/system/bin/linker64`, `DT_NEEDED=libc.so`, `_start`: `exit(7)`)
em `0x1000_0000`, monta pilha estilo Linux em `0x3FFF_1F00` e executa:
**o linker64 real + libc.so real carregam, realocam e chegam ao `_start` do
probe, que sai com 7** (~344 fatias de `svc`, `unsupported: []`, stderr vazio).

Segundo teste no mesmo arquivo (`dyn_libc_probe_aarch64.elf`): o probe usa a
libc real via **PLT** — `malloc` → `memset` → `write(1)` → `free` →
`__errno` (lê TLS via `tpidr_el0`) → `exit(9)` da libc — e produz stdout
`"AAAAAAAAAAAAAAAA"` (~349 fatias, `unsupported: []`). Os ponteiros da heap
do scudo vêm com **tag TBI/MTE no top byte** (ex.: `0xb4000001711db210`):
o executor liga `ignore_top_byte` no Dynarmic (page table ignora o top byte,
como o hardware), os callbacks da bridge mascaram o endereço e o kernel aplica
`untag` nas syscalls.

Terceiro teste (`dyn_multi_probe_aarch64.elf`): **DT_NEEDED múltiplos**
(`libc.so`, `libm.so`, `libdl.so`, `liblog.so`) — chama `sin(0.0)` da libm,
`dlopen("libz.so", RTLD_NOW)` + `dlsym("zlibVersion")` da libdl (carrega a
`libz.so` em runtime, chama a função resolvida por `blr`), imprime a versão
(`"1.2.11"`) e sai com 11 (~412 fatias, `unsupported: []`).

Quarto teste (`dyn_pthread_probe_aarch64.elf`): **pthread real** —
`pthread_create` (bionic: futex `startup_handshake_lock` + `clone` com
`CLONE_VM|THREAD|SETTLS|PARENT_SETTID|CHILD_CLEARTID`) + `pthread_join`
(`FUTEX_WAIT` no `tid` do filho). Worker escreve `"B"` e retorna; o exit do
filho zera o `child_tidptr` e acorda o join; o main sai com 13 (~374 fatias,
`unsupported: []`). Lições: a **ABI do `clone` no arm64** é
`(flags, stack, parent_tidptr, tls, child_tidptr)` — x3=tls, x4=child_tidptr
(ver `__bionic_clone.S`); o kernel implementa `clone` (fila de `CloneRequest`
que o driver da sonda transforma em `spawn_thread` + `bind_clone` p/
`gettid` lógico) e `futex` (`WAIT`/`WAKE`/`*_BITSET`; waiters acordados via
`take_wake_requests()` → `Scheduler::wake`); `CLONE_CHILD_CLEARTID` zera o
endereço e acorda o futex no `exit(93)` do filho.

Quinto teste (`elf_test_aarch64.elf`, o "hb-elf-test" inicial): C freestanding
dinâmico (sem headers, declarações mínimas) que exercita **TLS initial-exec**
(`__thread` com `-ftls-model=initial-exec`; bionic exige `PT_TLS` alinhado a
≥ 64 — variável com `aligned(64)`), ponteiro global para função da libc
(relocação de dados + PLT), `malloc`/`free`, `dlopen` de biblioteca inexistente
→ `dlerror()` não nulo, `dlopen("libz.so")` + `dlsym("zlibVersion")`,
`dl_iterate_phdr` (conta módulos e acha `libc.so`), `/proc/self/maps` dinâmico
(abre, lê e confere permissões `r-xp`/`rw-p`), `dlsym(RTLD_DEFAULT, "malloc")`
+ `dladdr(&write)` (nome `write` e `libc.so`), `/proc/self/status` (`Name:`/
`Threads:`) e `/proc/self/cmdline`. Saída:
`"OK\n1.2.11\nmaps ok\ndladdr ok\nproc ok\nelf-test ok\n"`, exit 0 (~425
fatias, `unsupported: []`).
O `/proc/self/maps` é um arquivo sintético em memória gerado a partir das
páginas do `GuestMemory` agrupadas por proteção (o kernel ganhou `FileData::
Mem` além de `Host(File)`; `read`/`pread64`/`lseek`/`fstat`/dup funcionam nos
dois tipos).

Sexto teste (`crt_probe_aarch64.elf`): **construtor (`__attribute__((constructor))`
→ `.init_array` chamado pelo linker antes do `_start`), `__cxa_atexit` /
`atexit` (o bionic é inline em `__cxa_atexit`) e `printf` da libc (stdio com
flush no `exit`)** — saída `I\nD\nM:42\n`, exit 15. Achado: o
`__attribute__((destructor))` (`.fini_array` do executável) só é registrado se
o crt0 chamar `__libc_init(..., &structors)` (`libc_init_dynamic.cpp`); nossos
probes têm `_start` freestanding, então o destructor é registrado via
`__cxa_atexit` (que é o mesmo mecanismo do `__cxa_finalize` do exit).

Sétimo teste (`libc_io_probe_aarch64.elf`): `snprintf` (formatação), **stdio
de arquivo** (`fopen`/`fread`/`fclose` lendo `/system/build.prop` do sysroot)
e `qsort` com função de comparação chamada de volta pela libc — saída
`"io ok\n"`, exit 16 (~355 fatias, `unsupported: []`).

Oitavo teste (`signal_probe_aarch64.elf`): **sinais** — `signal(SIGUSR1, h)`
(`rt_sigaction` real com handler/flags/restorer) + `raise(SIGUSR1)` (`tgkill`).
O kernel entrega o sinal montando um frame na pilha do guest (salva
x0..x30/sp/pc/nzcv/fpcr/fpsr com x0=0, PC=handler, LR=restorer), o handler roda
e retorna; o restorer padrão faz `rt_sigreturn` (139) que restaura o contexto
e retoma o fluxo. Achado: no arm64 LP64 o `sigaction()` do bionic **não**
preenche `sa_restorer` (deixa o kernel suprir o restorer padrão do vDSO);
o kernel instala um stub `mov x8,#139; svc #0; nop` em `0x7FFF_0000`.
Saída `"sig ok\n"`, exit 17 (~352 fatias, `unsupported: []`).

Nono teste (`mutex_probe_aarch64.elf`): **contenção de `pthread_mutex`** entre
2 workers (cada um 50× `lock → counter++ → sched_yield → unlock`; o yield com o
lock preso força o outro a esperar no futex do mutex e o unlock a acordar —
`FUTEX_WAIT_BITSET`/`FUTEX_WAKE`), `sched_yield` (124) no kernel, contador
final 100 e join dos dois → `"mutex ok\n"`, exit 18 (~591 fatias,
`unsupported: []`).

Décimo teste (`dir_probe_aarch64.elf`): **diretórios** — `opendir`/`readdir`/
`closedir` sobre o sysroot via `getdents64` (61) + `openat` de diretório
(`O_DIRECTORY`, `FileData::Dir` com snapshot das entradas: `.`, `..` e nomes
ordenados, `d_type` DT_DIR/DT_REG/DT_LNK) e `fstat` de diretório (`S_IFDIR`).
Confere que `/system/lib64` tem `libc.so`/`libm.so`/`libz.so`, `/system/bin`
tem `linker64` e diretório inexistente devolve `NULL` → `"dir ok\n"`, exit 19
(~367 fatias, `unsupported: []`). Teste unitário do kernel para
`getdents64` (registros `linux_dirent64` alinhados a 8, fim do diretório = 0,
fd de arquivo comum → `-ENOTDIR`, `read` em diretório falha).

Décimo primeiro teste (`cond_probe_aarch64.elf`): **`pthread_cond`** — fase 1
`pthread_cond_wait`/`pthread_cond_signal` com 1 waiter (main cede a vez para o
waiter bloquear no futex do condvar), fase 2 `pthread_cond_broadcast` com 2
waiters; o retorno do `cond_wait` re-adquire o `pthread_mutex`. Saída
`"cond ok\n"`, exit 20 (~447 fatias, `unsupported: []`).

Décimo segundo teste (`cxx_probe_aarch64.elf`, C++ linkado contra `libc++.so`):
**exceções C++** — `throw`/`catch` de `int`, `double` e objeto (`Boom`),
unwind por 3 frames com destrutores de locais (`Tracker`) rodando na ordem
interna→externa, `throw;` (rethrow) e cópia/destruição do objeto lançado.
Usa o unwinder LLVM embutido na `libc.so` (`_Unwind_RaiseException`/`*@LIBC_R`)
e o `__gxx_personality_v0`/`__cxa_throw` da `libc++.so`. Saída `"cxx ok\n"`,
exit 21 (~345 fatias, `unsupported: []`). **Lição**: o `ld.lld` (ao contrário
do `ld.bfd`) não gera `PT_GNU_EH_FRAME` por padrão — é preciso linkar com
`--eh-frame-hdr`, senão o unwinder não acha as FDEs do executável e a exceção
termina como “uncaught exception”. (O `ld.lld` só passou a emitir o header por
padrão em versões mais novas.)

Décimo terceiro teste (`crypto_probe_aarch64.elf`): **biblioteca real pesada
via `dlopen`** — `libcrypto.so` da AOSP (na verdade **BoringSSL**, ~1.1 MiB,
API compatível OpenSSL) + `dlsym("SHA256")` sobre `"abc"` comparado ao digest
conhecido (`ba7816bf…15ad`) e `OpenSSL_version` não-vazia. Exercita dlopen de
uma `.so` grande (milhares de relocações, constructors, `getrandom`,
`getauxval`/`AT_HWCAP` só com CRC32, `mmap`/`mprotect` do secalloc/bss) e
código criptográfico pesado no JIT → `"crypto ok\n"`, exit 22 (~522 fatias,
`unsupported: []`). **Lição (JIT)**: o `populate_page_table` agora põe na
read page table também páginas **X-only** (`prot.read || prot.exec`): o
fetch de código do Dynarmic usa a read page table, e o `mprotect(PROT_EXEC)`
que o BoringSSL/linker faz em código deixava a página X-only → o JIT lia
zeros e caía em `InterpreterFallback` (opcode `0x00000000`).

Décimo quarto teste (`time_probe_aarch64.elf`): **relógio e timeouts**. O
kernel ganhou relógio monotônico real (`Instant` desde `new()` + offset
virtual), `clock_gettime` (MONOTONIC/REALTIME com época base 1,7e9 s),
`gettimeofday`, `clock_getres` (1 ns), `nanosleep`/`clock_nanosleep`
(virtuais: não dormem, adiantam o offset do relógio) e **timeout de futex**
(`FUTEX_WAIT` relativo, `FUTEX_WAIT_BITSET` absoluto com
`FUTEX_CLOCK_REALTIME`, `FUTEX_WAKE_BITSET` filtrando por bitset; deadline
vencido → `-ETIMEDOUT`; `wake` grava x0 pendente = 0/-ETIMEDOUT aplicado via
`Scheduler::set_x0`/`Runtime::set_thread_x0` antes de acordar; o pump da sonda
dorme até o próximo deadline quando não há thread READY). O probe verifica:
`nanosleep(50 ms)` adianta `CLOCK_MONOTONIC`; época `CLOCK_REALTIME`/
`gettimeofday`; `pthread_cond_timedwait` com `CLOCK_MONOTONIC` (via
`pthread_condattr_setclock`) e com `CLOCK_REALTIME` (default) retornando
`ETIMEDOUT` (110) — e o tempo real decorrido ≥ deadline; e `timedwait` com
deadline longo acordado por `pthread_cond_signal` de outra thread (retorna 0)
→ `"time ok\n"`, exit 23 (~408 fatias, `unsupported: []`). +2 testes
unitários no kernel (relógios/nanosleep; timeout e bitset de futex).

Décimo quinto teste (`expat_probe_aarch64.elf`): **callbacks de biblioteca
chamando código do probe** — `dlopen("libexpat.so")` (parser XML do sysroot)
+ `dlsym("XML_ParserCreate"/"XML_SetUserData"/"XML_SetElementHandler"/
"XML_Parse"/"XML_GetErrorCode"/"XML_ParserFree"/"XML_ExpatVersion")`. O XML é
parseado em 2 pedaços (`isFinal` 0/1); os handlers `start`/`end` passados pelo
probe são invocados de dentro do código JIT da biblioteca (contam elementos e
leem atributos `id="7"`/`id="9"` via `const char**`); XML malformado devolve
`Parse == 0` e `ErrorCode != 0` → `"expat ok\n"`, exit 24 (~408 fatias,
`unsupported: []`).

Décimo sexto teste (`pipe_probe_aarch64.elf`): **`pipe2` com bloqueio real**
— kernel ganhou pipes anônimos (`FileData::Pipe { pipe_id, write }`,
`PipeState` com buffer de 64 KiB, contagem de pontas e waiters FIFO,
`pending_pipe_ops` por tid lógico). Leitura em pipe vazio bloqueia a thread
(`Block { token = tid }`); o `write` de outra thread atende o leitor
bloqueado direto no buffer guest e o acorda com `x0 = n` (`pending_x0`).
Escrita maior que 64 KiB bloqueia e é drenada conforme o leitor consome
(`pipe_serve_writers`). Fechar a última ponta de escrita → EOF (0); fechar a
última de leitura → `EPIPE`; `O_NONBLOCK` no `pipe2`/`fcntl F_SETFL` →
`EAGAIN`; `F_GETFL` reflete `O_NONBLOCK`; `fstat` reporta `S_IFIFO`;
`dup`/`F_DUPFD` incrementam a contagem de pontas. O probe cobre: básico,
não-bloqueante/EAGAIN+F_GETFL, leitura bloqueante entre threads, escrita de
100 000 bytes bloqueante drenada por um worker (padrão byte a byte), EOF e
EPIPE → `"pipe ok\n"`, exit 25 (~482 fatias, `unsupported: []`). +1 teste
unitário no kernel.

Décimo sétimo teste (`event_probe_aarch64.elf`): **`eventfd2` + `poll`/`ppoll`**
— `eventfd2` (contador 64 bits, `EFD_NONBLOCK`/`EFD_SEMAPHORE`, leitura
bloqueante acordada por `write` de outra thread, escritores bloqueados se
estouraria `u64::MAX-1`); `poll`/`ppoll` com o mesmo modelo de timeout dos
futex (relativo em ns), `poll_revents` por fd (pipe com `POLLIN`/`POLLOUT`/
`POLLHUP`/`POLLERR`, eventfd com `POLLIN`/`POLLOUT`, arquivo sempre pronto,
fd inválido → `POLLNVAL`) e `notify_pollers` gravando `revents` no array do
guest quando `pipe2`/`eventfd`/`close` mudam o estado; timeout acorda o
poller com `x0 = 0`. O probe cobre: eventfd básico+poll, `O_NONBLOCK`/EAGAIN,
semáforo (3×1), `ppoll` com timeout de 30 ms em pipe vazio (tempo real ≥ 25 ms),
`ppoll` bloqueante acordado por worker que escreve no pipe, leitura bloqueante
de eventfd, `ppoll` em 2 fds (pipe+eventfd) e `POLLHUP`/`POLLNVAL` →
`"ev ok\n"`, exit 26 (~516 fatias, `unsupported: []`). +1 teste unitário no
kernel (eventfd/ppoll/expiração).

Décimo oitavo teste (`epoll_probe_aarch64.elf`): **`epoll`** —
`epoll_create1` (só aceita `EPOLL_CLOEXEC`), `epoll_ctl` (`ADD`/`DEL`/`MOD`,
interesse por fd com `(events, data)`; `struct epoll_event` no arm64 tem 16
bytes: `events` u32 em 0, `data` u64 em 8 — só é packed em x86_64) e
`epoll_pwait`/`epoll_wait` com o modelo de readiness (`epoll_collect` reusa
`poll_revents`; `notify_epollers` grava os eventos prontos no array do guest e
acorda com `x0 = nº de eventos`; timeout em ms compartilha os deadlines de
futex/poll; fechar um fd o remove dos interesses de todos os epolls e fechar o
epoll fd destrói a instância) → `EEXIST`/`EBADF`/`ENOENT`. O probe cobre:
pipe e eventfd prontos (1 e 2 eventos com data correto), `EPOLLOUT` imediato
com `ADD`/`MOD`/`DEL`, timeout de 30 ms, `epoll_wait(-1)` bloqueante acordado
por worker que escreve no pipe, `EPOLLHUP` ao fechar a escrita e os erros →
`"epoll ok\n"`, exit 27 (~466 fatias, `unsupported: []`). +1 teste unitário no
kernel.

Décimo nono teste (`png_probe_aarch64.elf`): **`dlopen` de biblioteca C++ com
cadeia de dependências** — `dlopen("libpng.so")` faz o linker carregar
`libc++.so` e `libz.so` (DT_NEEDED transitivos de uma `.so` C++ real do AOSP,
com constructors); `dlsym` no handle de libpng encontra `png_access_version_number`
(≥ 1.6) e `png_sig_cmp` (assinatura PNG vs lixo/JPEG) e, pelas dependências,
`crc32` (CRC-32 de `"123456789"` = `0xCBF43926`) e `zlibVersion` →
`"png ok\n"`, exit 28 (~418 fatias, `unsupported: []`).

Vigésimo teste (`socket_probe_aarch64.elf`): **sockets AF_UNIX (`socketpair`)**
— `socketpair(AF_UNIX, SOCK_STREAM|SOCK_DGRAM, 0, sv)` com
`SOCK_NONBLOCK`/`SOCK_CLOEXEC`; cada endpoint tem dois canais internos
(`rx_pipe`/`tx_pipe`) reutilizando o `PipeState` do pipe (bloqueio de
leitura/escrita, EOF/EPIPE, `pending_pipe_ops`) e o readiness de `poll`/`epoll`
(`poll_revents` do socket: `POLLIN`/`POLLHUP` do rx, `POLLOUT`/`POLLERR` do tx).
`SOCK_DGRAM` usa frames atômicos `[len u32][payload]` no canal tx (fronteiras
preservadas; `recvfrom` com buffer menor trunca e descarta o resto do
datagrama; `sendto` acima de 64 KiB → `EMSGSIZE`). Syscalls novas:
`socketpair` (199), `sendto` (206), `recvfrom` (207), `setsockopt` (208),
`getsockopt` (209: `SO_TYPE`/`SO_DOMAIN`/`SO_ERROR`), `shutdown` (210:
`SHUT_RD`/`SHUT_WR`/`SHUT_RDWR`); `getpeername`/`getsockname`/`bind`/`connect`
ainda não. `fstat` reporta `S_IFSOCK`; `dup` incrementa `refs` do endpoint e o
último `close` desmonta os canais. O probe cobre: stream bidirecional,
`shutdown(SHUT_WR)` → EOF + `EPIPE`, `close` do par → `EPIPE`, `recvfrom`
bloqueante acordado por `sendto` de outra thread, `poll`/`epoll` vendo o
socket, datagramas (3/6 bytes, truncamento), `SO_TYPE` e `SOCK_NONBLOCK`/
`EAGAIN` → `"sock ok\n"`, exit 29 (~441 fatias, `unsupported: []`). +1 teste
unitário no kernel.

Vigésimo primeiro teste (`unix_probe_aarch64.elf`): **AF_UNIX por caminho e
abstrato** — `socket()`/`bind`/`listen`/`connect`/`accept`/`accept4`/
`getsockname`/`getpeername` + `sendto` com endereço para dgram vinculado.
Modelo: `SocketState` agora tem `rx_owned`/`tx_owned` (dono das pontas dos
canais), `bound_path`, `listening`, `backlog`, `pending` (endpoints de
conexões prontas) e `accept_waiters`; `unix_bindings` mapeia caminho →
socket (pathname ou `"\0"`+abstrato; `bind` duplicado → `EADDRINUSE`);
`connect` stream cria dois canais (`p_cs`/`p_sc`) e enfileira o endpoint no
listener (acordando `accept` bloqueado via `pending_accept_ops`; backlog cheio
→ `ECONNREFUSED`); `connect` dgram aponta `tx_pipe` para o rx do peer
(`tx_owned=false`); `sendto` dgram resolve o caminho destino e deposita o
frame direto no rx do alvo; `listen` em dgram → `EINVAL`; listener aparece
como `POLLIN` no `poll`/`epoll` quando há conexão pendente; fechar o socket
remove o binding e descarta conexões não aceitas. O probe cobre stream com
`accept` bloqueante + worker conectando, `accept4(O_NONBLOCK)` → `EAGAIN`,
backlog + `poll(listener)`, dgram por caminho (`sendto` com endereço e
`connect`+`sendto` sem endereço), `ENOENT`/`EINVAL`/`EADDRINUSE` e namespace
abstrato → `"unix ok\n"`, exit 30 (~451 fatias, `unsupported: []`). +2 testes
unitários no kernel (sockets por caminho; reserva gigante + `mremap`).

**Lição (CFI do linker)**: o primeiro uso de `socket()`/`connect()`/`sendto()`
via bionic passa pelo `netdClientInit` (`pthread_once` → `dlopen("libnetd_client.so")`)
e o wrapper do netd faz uma chamada indireta validada por **CFI**
(`__cfi_slowpath`). O linker inicializa o **CFI shadow** com
`mmap(NULL, 2 GiB, PROT_NONE, MAP_PRIVATE|MAP_ANON|MAP_NORESERVE)` e escreve
cada página via `mmap(RW)` + `mprotect(R)+memcpy+mremap(MAYMOVE|FIXED)`.
Dois bugs do kernel apareceram: (1) o `mremap` mapeava o destino já com a
proteção final (ex.: `PROT_READ`) e o `write_guest` do conteúdo falhava
silenciosamente — as páginas do shadow ficavam zeradas (`kInvalidShadow`),
o `__cfi_slowpath` caía em `__loader_cfi_fail` e o `__cfi_check` do
libnetd_client abortava; agora o destino é mapeado `ALL`, copiado e depois
re-protegido; (2) reservas `PROT_NONE` gigantes (> 12 GiB da arena) ganharam
janela própria de 64 MiB em 2 GiB..4 GiB (`HUGE_START`/`HUGE_STRIDE`), de
modo que o prefixo ativo do shadow (offset = `addr >> 17`, ~6,4 MiB para as
libs em 12 GiB) cai dentro dos 16 GiB da page table do JIT. Com isso o CFI
shadow é populado corretamente (`0x1` unchecked para libs sem `__cfi_check`,
`0x1d` para libnetd_client) e `socket()`/`connect()` chegam ao kernel.

Vigésimo segundo teste (`proc_probe_aarch64.elf`): **`/proc` sintético
completo, nomes de thread, `sysinfo` e `getrusage`**. Kernel ganhou:
`/proc/self/stat` (52 campos no formato Linux: pid, `(comm)`, estado `R`,
ppid, pgrp, sessão, threads, vsize/rss de `GuestMemory`), `/proc/self/statm`,
`/proc/self/limits` (16 limites padrão), `/proc/self/status` ampliado
(Umask/State/Tgid/Ngid/Pid/PPid/FDSize/Groups/VmSize/VmRSS/VmData/VmStk/VmExe/
VmPTE/Threads/SigQ/SigPnd/…/CapInh..CapAmb/NoNewPrivs/Seccomp),
`/proc/self/comm`, `/proc/thread-self/comm`, `/proc/self/task/<tid>/comm|stat|status`
e `prctl(PR_SET_NAME/PR_GET_NAME)` por tid lógico (`thread_names`, padrão
"probe") — é o que `pthread_setname_np`/`pthread_getname_np` do bionic usam
(o get lê `/proc/self/task/<gettid>/comm`). Também `sysinfo` (layout arm64 de
112 bytes: uptime, totalram/freeram, procs, `mem_unit=1`) e `getrusage`
(zera 144 bytes). O probe verifica stat (pid 1000, `(probe)`, `R`, ≥52
campos), statm, limits, status, comm, worker com `pthread_setname_np("hbworker")`
lido por `pthread_getname_np` e por `/proc/self/task/<tid>/comm`, `prctl` na
main (`mainx`), `sysinfo` e `getrusage` → `"proc ok\n"`, exit 31 (~463
fatias, `unsupported: []`). +1 teste unitário no kernel.

Vigésimo terceiro teste (`sig2_probe_aarch64.elf`): **sinais completos**.
Kernel ganhou máscaras por tid lógico (`sig_masks`: `rt_sigprocmask` real com
`SIG_BLOCK`/`SIG_UNBLOCK`/`SIG_SETMASK`, `sigsetsize == 8`, SIGKILL/SIGSTOP
não bloqueáveis; devolve a máscara antiga; `set == NULL` só consulta),
pendências (`sig_pending`, `rt_sigpending`), `kill`/`tkill`/`tgkill` (self
entrega síncrona; outra thread só recebe o bit pendente; pid inexistente →
`ESRCH`), entrega que respeita a máscara (bloqueado vira pendente) e, no
desbloqueio dentro de `rt_sigprocmask`, entrega imediata do pendente (o frame
salva `x0=0` e a syscall devolve `x0=sig` para o handler) e `sigaltstack`
real (24 bytes: `ss_sp`, `ss_flags`, `ss_size`; `SS_ONSTACK` reportado quando
o SP está na altstack, `SS_DISABLE` desliga). Com `SA_ONSTACK` no
`rt_sigaction`, o frame de sinal vai para o topo da altstack. O probe cobre:
bloquear SIGUSR1 + `kill(getpid)` → handler não roda e `sigpending` mostra o
sinal; `SIG_UNBLOCK` entrega durante a syscall e o fluxo segue; `raise`,
`kill`, `tkill(SYS_tkill)`; `SIG_SETMASK`/consulta; `ESRCH`; `sigaltstack`
com handler `SA_ONSTACK` rodando na pilha alternativa (variável local dentro
do buffer e `SS_ONSTACK` visível no handler), volta para a pilha normal e
`SS_DISABLE` → `"sig2 ok\n"`, exit 32 (~386 fatias, `unsupported: []`).
+1 teste unitário no kernel (máscara/pendência/desbloqueio/altstack).
**Lições**: o `sigprocmask` do bionic filtra "reserved signals" (libsigchain
mantém alguns `SIGRTMIN+…` sempre bloqueados via `SIG_SETMASK`) — a máscara
lida de volta pode ter bits além dos pedidos; e o bionic já instala uma
pilha alternativa padrão na main thread no startup (logo `sigaltstack(NULL,
&old)` devolve `ss_flags = 0`, não `SS_DISABLE`).

Vigésimo quarto teste (`scm_probe_aarch64.elf`): **`sendmsg`/`recvmsg` com
`SCM_RIGHTS`** (passagem de file descriptors por sockets AF_UNIX). Kernel
ganhou `sendmsg` (211) e `recvmsg` (212): leitura de `struct msghdr` arm64 (56
bytes: `msg_name`, `msg_namelen`, `msg_iov`, `msg_iovlen`, `msg_control`,
`msg_controllen`, `msg_flags`), iovecs para envio e recepção (scatter/gather
até 1 MiB), parsing de `cmsghdr` (`SOL_SOCKET`/`SCM_RIGHTS`, vários fds por
cmsg) e uma fila `ancillary: channel(pipe_id) -> VecDeque<Vec<i32>>` com os
fds enviados por mensagem. No `recvmsg` cada fd enviado é duplicado
(`try_clone` + `note_dup`, como um `dup`) para um fd novo no receptor e o
`cmsghdr` é reconstruído no buffer de controle (sem espaço → `MSG_CTRUNC`);
`msg_controllen`/`msg_flags` são atualizados no `msghdr` do guest. Leituras
bloqueantes de `recvmsg` guardam o alvo (`RecvMsgTarget`: `msg_ptr`, iovecs,
canal) no `PendingPipeOp::Read` e o `pipe_serve_readers` faz a entrega
espalhada + controle ao acordar (mesmo caminho de datagramas framed). No
`sendmsg`, `msg_name` em dgram entrega direto no rx do socket vinculado
(`unix_bindings`). O probe cobre: stream com 1 fd (`/system/build.prop` lido
pelo fd recebido via `pread`, comparado ao original), stream sem controle
(`msg_controllen == 0`), dgram com fd da ponta de escrita de um pipe (escrita
no fd recebido chega na leitura) e mensagem seguinte sem herdar controle,
scatter/gather com 2 iovecs no envio e 2 na recepção, e 2 fds num único cmsg
→ `"scm ok\n"`, exit 33 (~379 fatias, `unsupported: []`). +1 teste unitário
no kernel (inclui `recvmsg` bloqueante acordado por `sendmsg`).

Vigésimo quinto teste (`sig3_probe_aarch64.elf`): **entrega de sinal para
outra thread**. `tkill`/`tgkill` mirando outra tid lógica marca o bit em
`sig_pending` e agenda um wake da thread real correspondente;
`Scheduler::context_mut` expõe o contexto salvo e
`MinimalKernel::try_deliver_pending(real, &mut ctx, memory)` entrega o
pendente desbloqueado montando o frame de sinal no contexto da thread alvo
(devolve `Some(sig)`; o driver põe `x0 = sig`). O pump da sonda, ao processar
`wake_requests`, chama `try_deliver_pending` antes de retomar a thread. O
probe cobre: worker bloqueado em `read(pipe)` é acordado por
`tkill(worker_tid, SIGUSR2)` — o handler roda na thread do worker
(`gettid` do handler == tid do worker) e o `read` retoma com 0; e worker que
bloqueia `SIGUSR1` e dorme em `read`: `tkill(SIGUSR1)` deixa pendente (handler
não roda), a thread acorda, e ao desbloquear o pendente é entregue na hora →
`"sig3 ok\n"`, exit 34 (~462 fatias, `unsupported: []`). +1 teste unitário no
kernel.

Vigésimo sexto teste (`sigwait_probe_aarch64.elf`): **espera síncrona de
sinais**. Kernel ganhou `rt_sigtimedwait` (137: set de sinais, `siginfo_t`
de 128 B, timeout opcional com o deadline compartilhado → expira `-EAGAIN`;
SIGKILL/SIGSTOP no set → `EINVAL`; pendente existente consome na hora;
`SigWaitWaiter` por tid lógico servido por `try_wake_sigwait` chamado pelo
pump quando o sinal chega por `tkill` cross-thread), `rt_sigsuspend` (133:
troca a máscara, bloqueia; ao interromper, o `try_deliver_pending` entrega
com a máscara nova ativa e só então restaura a máscara anterior em
`sig_suspend_old`), `rt_sigqueueinfo`/`rt_tgsigqueueinfo` (138/240: enfileira
o `siginfo_t` do usuário — `SI_QUEUE` + `si_value` — por (tid, sinal) em
`sig_queued`, consumido por `sigwaitinfo`/`sigtimedwait` e, para handlers
`SA_SIGINFO`, escrito em `frame+0x180`). O `sigwait`/`sigwaitinfo`/
`sigtimedwait`/`sigsuspend` do bionic passam por essas syscalls. O probe
cobre: `sigtimedwait` com timeout de 25 ms → `-1/EAGAIN` (tempo real ≥ 20 ms);
`sigtimedwait({SIGUSR1})` bloqueado e acordado por worker que faz
`tkill(gettid_main, SIGUSR1)` (handler não roda, `si_signo == SIGUSR1`);
`sigwait({SIGUSR2}, &sig)` → `0` e `sig == SIGUSR2`; `sigsuspend(vazio)` com
SIGUSR2 bloqueado antes — worker envia SIGUSR2, handler roda e a máscara
antiga é restaurada; `sigqueue(getpid, SIGUSR1, 42)` + `sigwaitinfo` →
`si_code == SI_QUEUE` e `si_value == 42`; `sigtimedwait` com `timespec` zero
consome pendente com `si_value == 7`; SIGKILL no set → `EINVAL` →
`"sigwait ok\n"`, exit 35 (~508 fatias, `unsupported: []`). +1 teste
unitário no kernel.

Vigésimo sétimo teste (`misc_probe_aarch64.elf`): **syscalls diversas** —
`umask` (padrão `022`, devolve o anterior), `getcwd`/`chdir`/`fchdir` (cwd
virtual, `ERANGE` para buffer pequeno), `getrlimit`/`setrlimit`/`prlimit64`
(tabela de 16 recursos com padrões do Linux: `NOFILE 32768/32768`, `STACK
8 MiB/unlimited`, …; `cur > max` ou recurso inválido → `EINVAL`),
`statx` (`struct statx` de 256 B com `STATX_BASIC_STATS`: tipo/modo, ino,
tamanho, blocos, timestamps; diretório → `S_IFDIR`), `sched_setscheduler`,
`sched_getparam`, `getpgid`, `setsid`; e dispositivos `/dev/zero`
(`FileData::Zero`: leituras devolvem zeros sem EOF, escritas descartadas),
`/dev/urandom` e `/dev/random` (64 KiB do xorshift do kernel por abertura,
sequências distintas). O probe cobre todos, incluindo `setrlimit` inválido,
`getrlimit(99)` → `EINVAL`, `statx` de arquivo/diretório/`ENOENT` e duas
aberturas de `/dev/urandom` diferentes → `"misc ok\n"`, exit 36 (~387
fatias, `unsupported: []`). +1 teste unitário no kernel.

Vigésimo oitavo teste (`pi_probe_aarch64.elf`): **futex PI + robust lists**.
Kernel ganhou `FUTEX_LOCK_PI`/`UNLOCK_PI`/`TRYLOCK_PI` (privados ou não;
palavra de 32 bits com `FUTEX_TID_MASK`/`FUTEX_WAITERS`/`FUTEX_OWNER_DIED` do
uapi: lock livre grava o tid lógico, contendido marca `WAITERS` e estaciona
em `pi_waiters` (FIFO, deadline absoluto REALTIME/MONOTONIC → `-ETIMEDOUT`),
unlock entrega ao primeiro waiter gravando seu tid e acordando com `x0=0`,
dono errado → `-EPERM`, relock do dono → `-EDEADLK`), `FUTEX_REQUEUE` e
`FUTEX_WAIT_REQUEUE_PI` (acorda N e move até M waiters para o destino — fila
normal ou PI), `set_robust_list`/`get_robust_list` reais (cabeça por tid,
`len == 24`; na morte da thread, `handle_thread_exit_robust` percorre
`list` + `list_op_pending`, marca `OWNER_DIED` nas palavras cujo dono é o
morto — transferindo ao próximo waiter com `-EOWNERDEAD` — e limpa a thread
das listas de espera). **Correção importante de identidade**: o bionic usa
o **pid como tid da thread principal**
(`__libc_init_main_thread: main_thread.tid = __getpid()`), enquanto
`gettid` das demais devolve o tid lógico do clone; por isso
`logical_tid` da thread inicial (raw 1) passou a ser o pid (1000) e
`real_of_logical` centraliza a resolução inversa (usada por
wake/futex/sinais). Sem isso, o hand-off do PI gravava tid=1 e o
`pthread_mutex_unlock(PRIO_INHERIT)` falhava com `EPERM`. (O bionic Android
11 não expõe `PTHREAD_MUTEX_ROBUST` via `pthread_mutexattr_settype` — só
NORMAL/ERRORCHECK/RECURSIVE/ADAPTIVE — mas `PRIO_INHERIT` usa PIMutex com
`LOCK_PI_PRIVATE`.) O probe cobre: mutex `PTHREAD_PRIO_INHERIT` com contenção
real (worker trava, main trava em `LOCK_PI`, worker destrava via
`UNLOCK_PI`), raw `TRYLOCK_PI` livre→0, de novo→`EDEADLK`, `UNLOCK_PI`→0,
worker com `LOCK_PI`: `TRYLOCK_PI` da main→`EAGAIN`, `LOCK_PI` com timeout
absoluto de 20 ms→`ETIMEDOUT`, e morte do dono via robust list
(`set_robust_list` + lock + `_exit`): `LOCK_PI` seguinte→`-EOWNERDEAD` com a
palavra já da main→`"pi ok\n"`, exit 37 (~523 fatias, `unsupported: []`).
+1 teste unitário no kernel.

Vigésimo nono teste (`inet_probe_aarch64.elf`): **AF_INET loopback em
memória** — `socket(AF_INET, SOCK_STREAM|SOCK_DGRAM, IPPROTO_TCP|UDP)`,
`bind` (porta 0 → efêmera a partir de 49152, só `127.0.0.1`/`0.0.0.0`),
`listen`/`connect`/`accept` TCP reusando o modelo de canais do AF_UNIX
(backlog, `pending`, `accept` bloqueante), UDP com `sendto`/`recvfrom`
(frame `[len][payload]`, remetente registrado por canal rx em
`udp_senders` e devolvido no `sockaddr_in` do `recvfrom`), `connect` UDP
(autobind efêmero no primeiro envio/connect), `getsockname`/`getpeername`
com `sockaddr_in` (porta em ordem de rede; `SO_DOMAIN` no `getsockopt`
devolve o domínio real — o wrapper de netd do bionic consulta isso antes do
`connect`). Erros: bind duplicado → `EADDRINUSE`, IP não-local no bind →
`EADDRNOTAVAIL`, connect sem listener → `ECONNREFUSED`, `AF_INET6` →
`EAFNOSUPPORT`. O probe cobre TCP completo (bind porta 0 → `getsockname`
> 0, `getpeername`, `accept` com endereço do cliente, troca bidirecional,
recusa após fechar o listener), UDP (bind+`getsockname`, bind duplicado,
`sendto`/`recvfrom` com remetente `127.0.0.1:porta_efêmera` conferido,
`connect`+`sendto` sem endereço) e os erros → `"inet ok\n"`, exit 38 (~432
fatias, `unsupported: []`). +1 teste unitário no kernel. **Lições**: porta
em `sockaddr_in` é big-endian na leitura e na escrita; e o `connect` do
bionic (via libnetd_client) chama `getsockopt(SO_DOMAIN=39)` antes — com o
domínio errado (1 p/ um socket INET), o wrapper se comportava mal.

Trigésimo teste (`proc2_probe_aarch64.elf` + `exec_static_aarch64.elf`):
**processos: fork-like, `wait4`, `execve`**. Kernel ganhou: `clone` sem
`CLONE_THREAD` como fork (filho com pid próprio = seu tid lógico, `SP` herdado
quando `stack == 0`, `CLONE_CHILD_SETTID`/`CLEARTID` compartilhados,
`thread_pid` por tid — `getpid`/`getppid` corretos por processo; espaço de
endereços e tabela de fds ainda compartilhados, COW fora de escopo),
`wait4` (bloqueante com `WaitWaiter` acordado na saída do filho com
`x0 = pid` e o `status` escrito no guest — `exit<<8`; `WNOHANG` → 0;
sem filhos/pid errado → `ECHILD`) e `execve` para ELF **estático** (`ET_EXEC`
do sysroot: valida segmentos antes de tocar na memória, desmapeia tudo,
remapeia `PT_LOAD` com as proteções, pilha nova de 1 MiB com
argc/argv/envp/auxv completos — `AT_PHDR/PHENT/PHNUM/PAGESZ/ENTRY/RANDOM/
EXECFN/HWCAP`). O probe cobre: fork via clone cru (o `fork()` da libc falha
o stack-protector com stack compartilhada; o filho confere a identidade via
`gettid` cru — o `getpid` cacheado no TLS seria o do pai — escreve `kid` e
sai 7), `wait4` bloqueante colhendo `WEXITSTATUS == 7`, segundo `wait4` →
`ECHILD`, `wait4(WNOHANG)` sem filhos → `ECHILD`, e `execve` na thread
principal para o binário estático (escreve `exec ok`, sai 39) →
`"kid\nexec ok\n"`, exit 39 (~357 fatias, `unsupported: []`). +1 teste
unitário no kernel (fork/wait4). Limitações da época (superadas depois):
memória e fds compartilhados entre pai e filho (COW por página no 42º, fds
por processo no 41º), `execve` de `ET_DYN` no kernel (34º/43º) e troca de
imagem do pai (superada pelo snapshot por processo no 33º).

Trigésimo primeiro teste (`sig4_probe_aarch64.elf`): **SIGPIPE real e
disposições `SIG_DFL` terminais**. `sig_deliver` agora devolve um enum
`SigDelivery { Frame(sig), Terminate(sig), Ignored }` com `resume_x0`
personalizável no frame salvo: sinais fatais por default no Linux
(1/2/3/4/6/7/8/11/13/15/24/25/31) sem handler **encerram** a thread —
self-delivery vira `Exit{128+sig}`, filho fork-like registra
`ChildExit::Signaled` para o `wait4` do pai, e cross-thread o pump do driver
entrega via `try_deliver_pending` → `Terminate(sig)` +
`MinimalKernel::handle_signal_termination` (robust death + saída do processo
+ `CLEARTID`, que acorda o `pthread_join`) + `Scheduler::force_exit`.
SIGKILL/SIGSTOP ignoram a máscara. **SIGPIPE**: escrita em pipe/stream sem
leitores levanta SIGPIPE antes de devolver `-EPIPE` — com handler, o frame
salva `x0 = -EPIPE` e o `write` retorna `-1` após o `rt_sigreturn`; com
`SIG_IGN`, só `-EPIPE`; com `SIG_DFL`, o processo morre por SIGPIPE.
Escritores bloqueados acordados por `pipe_serve_writers` com `-EPIPE` também
recebem o bit 13 pendente. Consequência: fixtures antigos que esperavam
`-EPIPE` puro (`pipe_probe`, `socket_probe`) passaram a instalar
`signal(SIGPIPE, SIG_IGN)` antes dessas fases. O probe cobre: handler de
SIGPIPE (conta 1, `write` → `-1/EPIPE`), `SIG_IGN` (sem handler), filho que
morre por `kill(self, SIGTERM)` (pai coleta `WIFSIGNALED` com status 15),
worker bloqueado em `read` morto por `tkill(worker, SIGTERM)` cross-thread
(`pthread_join` retorna) e, por fim, SIGPIPE default na main → processo
morre com exit 141 → `"p1\np2\np3\np4\n"`, exit 141 (~419 fatias,
`unsupported: []`). +1 teste unitário no kernel.

Trigésimo segundo teste (`sig5_probe_aarch64.elf`): **`siginfo_t` completo
por origem de entrega**. `sig_deliver` agora recebe `(si_code, si_errno,
si_pid)` da origem e — para handlers `SA_SIGINFO` — sintetiza o `siginfo_t`
de 128 bytes no frame (`frame+0x180`: signo/errno/code + `_kill` pid/uid),
com precedência para o siginfo enfileirado por `sigqueueinfo`
(`SI_QUEUE` + `si_value`). Origens: `kill` → `SI_USER(0)` com `si_pid` do
chamador; `tkill`/`tgkill` → `SI_TKILL(-6)`; SIGPIPE de escrita →
`SI_KERNEL(0x80)` com `si_errno = EPIPE`. Sinais bloqueados guardam a origem
em `sig_pending_info` por (tid, sinal) — inclusive os `tkill` cross-thread,
que só marcam pendência — e o desbloqueio entrega com a origem preservada;
o mesmo vale para o `siginfo_t` sintetizado pelo `sigtimedwait`. O probe
cobre: `kill(self, SIGUSR1)` → `SI_USER` + pid; `tkill(self, SIGUSR2)` →
`SI_TKILL`; SIGPIPE de `write` → `SI_KERNEL`/`EPIPE` com o `write`
devolvendo `-1`; `sigqueue(self, SIGUSR1, 42)` entregue ao handler →
`SI_QUEUE` + `si_value == 42`; e worker com SIGUSR1 bloqueado recebendo
`tkill` da main — pendente até desbloquear, então o handler `SA_SIGINFO`
roda nele com `SI_TKILL` e `si_pid` da main → `"siginfo ok\n"`, exit 40
(~426 fatias, `unsupported: []`). +1 teste unitário no kernel.

Trigésimo terceiro teste (`proc3_probe_aarch64.elf`): **fork de verdade
(snapshot COW por processo)**. O `clone` fork-like agora captura um snapshot
da `GuestMemory` do pai no instante do fork (`fork_snapshots` no kernel;
`GuestMemory::snapshot` = clone página a página — COW fino, sem copy-on-write
real de páginas, fica para depois). O `Runtime` guarda memórias extras por
pid (`extra_memories`), adota o snapshot na primeira fatia do filho via
`ExitServices::take_fork_memory` e seleciona a memória por
`guest_memory_key` (pid do processo da thread; 0 = principal). Como
processos distintos têm memórias distintas, escritas cruzadas do kernel
(status do `wait4` no pai, dados de leitores bloqueados em pipe/`recvmsg` em
outro processo) viram **escritas adiadas** (`pending_writes` por tid lógico,
aplicadas pelo `Runtime` no início da fatia do destino via
`take_pending_writes`); o executor Dynarmic passou a rastrear a identidade
da memória (ponteiro) além da geração, já que snapshots podem ter a mesma
geração. Com isso o `fork()` da libc funciona (o filho atualiza o próprio
TLS na sua cópia — canary e `cached_pid` corretos, sem bater no
stack-protector) e o `execve` no filho não troca mais a imagem do pai. O
probe cobre: `fork()` → filho grava 42 num global, escreve `kid`, sai 7;
pai coleta no `wait4` e confirma o global ainda 0 (COW); segundo `fork()` →
filho faz `execve` do ELF estático (`exec ok`, sai 39); pai coleta 39, a
memória do pai segue intacta e imprime `proc3 ok` → `"kid\nexec ok\nproc3
ok\n"`, exit 42 (~362 fatias, `unsupported: []`). +1 teste unitário no kernel
ajustado (status do `wait4` pela fila de escritas). Limitações restantes:
tabela de fds global (compartilhada), arenas de mm globais (corrigido no 34º
teste) e snapshot como cópia integral (sem COW fino de páginas).

Trigésimo quarto teste (`proc4_probe_aarch64.elf`): **`execve` de binário
dinâmico no kernel** (PIE + `PT_INTERP` → `linker64`) + **arenas de mm por
processo** + invalidação do cache do JIT. O `execve` do kernel agora aceita
`ET_DYN`: carrega o PIE em `EXEC_MAIN_BIAS` (`0x1000_0000`), lê o `PT_INTERP`
(ex.: `/system/bin/linker64`), carrega-o em `EXEC_LINKER_BIAS`
(`0x3000_0000`), monta o `auxv` completo (`AT_PHDR`/`AT_PHENT`/`AT_PHNUM`/
`AT_PAGESZ`/`AT_BASE`/`AT_ENTRY`/`AT_UID`/`AT_EUID`/`AT_GID`/`AT_EGID`/
`AT_HWCAP`/`AT_CLKTCK`/`AT_SECURE`/`AT_RANDOM`/`AT_HWCAP2`/`AT_EXECFN`/`AT_NULL`)
e começa no entry do interpretador — o linker real faz `DT_NEEDED`/relocações/
CFI shadow/constructores. As arenas de `mmap`/`mremap`/`brk` e as reservas
`PROT_NONE` saíram do kernel global para `proc_mm: BTreeMap<pid, ProcMm>`: o
fork clona o estado do pai (cada processo aloca no seu espaço), o `execve`
reinicia o do processo e a saída remove. O probe: `mmap` anônimo 4 KiB com
padrão `0x5A` → `fork()` → filho faz `execve("/system/bin/hb_exec_dyn_test.elf")`
(o `dyn_libc_probe_aarch64.elf` instalado no sysroot, que imprime `A`×16 e sai
9) → pai coleta 9 no `wait4`, confere a página `0x5A` intacta (COW), faz novo
`mmap` (precisa funcionar depois do execve do filho — com arena global zerada
pelo exec colidiria com a página já mapeada e falharia), preenche/confere
`0xA5` nas duas páginas e imprime `proc4 ok` → `"A"×16 + "proc4 ok\n"`, exit
43 (~710 fatias, `unsupported: []`; +1 teste unitário no kernel e +1 na
memória).

Trigésimo quinto teste (`log_probe_aarch64.elf`): **`liblog.so` real +
`logd` virtual**. O kernel ganhou o endpoint `/dev/socket/logdw` (AF_UNIX
`SOCK_DGRAM`): `connect`/`sendto` para esse caminho enfileiram o datagrama em
`MinimalKernel::android_log_raw` e o parseiam em `android_logs`
(`AndroidLog { id, priority, pid, sec, nsec, tag, message }`; layout do
datagrama na API 30, little-endian: `id u8`, `pid u16`, `sec u32`, `nsec u32`,
`priority u8`, `tag NUL`, `mensagem NUL`). A sonda faz `dlopen("liblog.so")`
e chama `__android_log_write`, `__android_log_print` (formatação `printf` do
liblog) e `__android_log_buf_write` (buffer SYSTEM=3); o teste confere
`"log ok\n"`, exit 44 (~403 fatias, `unsupported: []`) e as três mensagens
parseadas (`hbtag`/`hello log`, `hbtag`/`value=42`, `hbbuf`/`system msg` com
buffer 3 e prioridades 4/5/6) e `+1 teste unitário` no kernel. As chamadas
`__system_property_*` do liblog continuam vindo de um `/dev/__properties__`
indisponível (libc degrada para defaults sem erro).

Trigésimo sexto teste (`syslibs_probe_aarch64.elf`): **bibliotecas reais do
sistema via `dlopen`**. Carrega 12 `.so` reais da imagem API 30 e chama APIs
C exportadas: `liblog.so`, `libcutils.so` (`str_parms_create_str` com
separador `;`/`str_parms_get_int` (0 = ok)/`str_parms_to_str`/`property_get`
com default sem `/dev/__properties__`), `libutils.so` (`androidSetThreadName`
→ `prctl(PR_SET_NAME)`), `libbase.so`, `libziparchive.so`, `libssl.so`
(`OPENSSL_init_ssl` + `TLS_client_method` + `SSL_CTX_new`/`free` sobre o
`libcrypto.so` real), `libvulkan.so` (`vkEnumerateInstanceVersion`),
`libnativewindow.so`, `libEGL.so`/`libGLESv2.so` (dlopen + `dlsym` de
`eglGetDisplay`; sem inicializar o driver gráfico) e `libbinder.so`; imprime
`nome:ok` para cada um + `syslibs ok`, exit 45 (~3428 fatias, 0,87 s,
`unsupported: []`). Toda a carga (realocações, TLS, CFI shadow, constructores
C++ estáticos, `libc++`/`libc++abi`) roda sem falhas e sem syscalls faltando.

Trigésimo sétimo teste (`sig6_probe_aarch64.elf`): **job control** —
`SIGSTOP`/`SIGTSTP`/`SIGCONT`, `wait4` com `WUNTRACED`/`WCONTINUED` e `kill`
entre processos. O kernel ganhou parada por processo (`proc_stops`) e pedidos
de job control (`JobRequest::Stop/Resume`) que o pump traduz em
`Scheduler::stop/resume` para todas as threads do pid (`threads_of_pid`); o
scheduler agora guarda o motivo de espera de threads bloqueadas/esperando que
são paradas (ao retomar, voltam a `BLOCKED`/`WAITING`, não a `READY`) e
`force_exit` aceita threads `STOPPED` (SIGKILL em processo parado). `SIGSTOP`
para sempre (não bloqueável); `SIGTSTP`/`SIGTTIN`/`SIGTTOU` param no default
(`SIG_IGN`/handler próprio seguem o caminho normal); `SIGCONT` retoma o
processo, descarta sinais de parada pendentes e notifica `WCONTINUED`.
`wait4` virou fila de eventos por filho (`ChildExit::{Exited, Signaled,
Stopped, Continued}`) filtrada por `options`; `kill` agora resolve o processo
alvo (próprio, filho ou pai) e, para outro processo, aplica job control na
hora e enfileira o restante como pendente + wake. O probe cobre: filho para
com SIGSTOP → pai `wait4(WUNTRACED)` vê `WSTOPSIG=19` → `kill(SIGCONT)` →
`wait4(WCONTINUED)` vê `0xffff` → filho escreve `cont` e sai 5; filho parado
morto por `SIGKILL` → `wait4` sinalizado 9; SIGTSTP default para (20),
`SIGCONT` retoma → filho escreve `tstp` e sai 6; filho com `signal(SIGTSTP,
SIG_IGN)` não para e sai 7 → `"cont\ntstp\nign\nsig6 ok\n"`, exit 46
(~382 fatias, `unsupported: []`). +1 teste no kernel e +1 no scheduler; de
quebra `clone` de thread dentro de processo forkado passou a gravar
`thread_pid` do pid do chamador (antes caía no pid principal) e
`default_terminates` incluiu SIGKILL (9), que antes não matava via `kill`.

Trigésimo oitavo teste (`segv_probe_aarch64.elf`): **faults de memória
síncronos (SIGSEGV) precisos**. A bridge C++ liga
`precise_memory_callbacks`: nos callbacks de dados (`MemoryRead*`/`MemoryWrite*`)
a page table é validada antes de qualquer efeito (leitura na tabela de leitura,
escrita na de escrita); página ausente ou sem permissão registra o primeiro
byte inválido (`fault_addr`/`fault_write`) e chama
`HaltExecution(HaltReason::MemoryAbort)`, que aborta a instrução com o PC nela
(`hb_jit_memory_fault_addr/write` expõem o fault). O `DynarmicExecutor`
converte `HALT_MEMORY_ABORT` em `ExitReason::GuestException(MemoryFault { addr,
access })`; o dispatcher pergunta ao serviço (`ExitServices::memory_fault` →
`MemoryFaultAction::{Handled, Terminated, Unhandled}`): o kernel entrega
SIGSEGV com frame forçado (ignora a máscara, preserva `x0` no frame e põe
`x0=11` no handler), `siginfo_t` com `si_code` (`SEGV_MAPERR=1` se a página
não está mapeada nem reservada; `SEGV_ACCERR=2` se mapeada/reservada sem
permissão) e `si_addr` em u64 no offset 16; sem handler (SIG_DFL/SIG_IGN)
termina o processo pelo sinal (robust death + `wait4` sinalizado 11). O probe
cobre: escrita em NULL e em página `PROT_READ` (SIG_DFL → filho morto com
sinal 11; o `linker64` instala um handler de crash do bionic, então os filhos
resetam `signal(SIGSEGV, SIG_DFL)`), leitura em NULL (`MAPERR`, `si_addr=0`),
leitura em página `PROT_NONE` (`ACCERR`, `si_addr=p+0x10`), escrita em página
`PROT_READ` (`ACCERR`, `si_addr=p+0x30`) e leitura em `0x50000000` não
mapeado (`MAPERR`), com handler `SA_SIGINFO` conferindo `sig`/`si_code`/
`si_addr` e saindo 77 → `"segv ok\n"`, exit 47 (~391 fatias,
`unsupported: []`; +1 teste unitário no kernel). De quebra, `wait4` passou a
truncar o `pid_t` para 32 bits (o ABI manda `-1` zero-estendido em `w0`; sem
isso `wait4(-1)` virava `4294967295` e retornava `ECHILD`). O mesmo
teste cobre **faults de busca de instrução**: `MemoryReadCode` devolve
`std::nullopt` quando alguma página dos 4 bytes da instrução está ausente da
page table (não mapeada/PROT_NONE); o tradutor emite
`Exception::NoExecuteFault`, o callback `ExceptionRaised` marca
`fetch_fault` e o executor converte o `HALT_USER3` em
`MemoryFault { addr: pc, access: Execute }` (demais `ExceptionRaised` seguem
`Unhandled`). O kernel entrega SIGSEGV com `si_code` MAPERR/ACCERR e
`si_addr=pc` (inclusive `fault_address` no mcontext). Casos 7-9: salto para
NULL com SIG_DFL (filho morto por sinal 11), salto para `0x50000000` não
mapeado e salto para página `PROT_NONE` com handler `SA_SIGINFO` que confere
`si_code`/`si_addr`/`fault_address` e redireciona `uc_mcontext.pc` para uma
função `on_recover` (que sai 77 se tudo bater). O ponteiro de função é
`volatile` no probe porque `fn()` com função nula constante é UB e o clang
`-O2` pode eliminar a chamada. (~412 fatias; o frame `SA_SIGINFO` passou a
ter `ucontext` real no 39º teste). A page table do JIT passou a ter **três tabelas**:
leitura de dados (`prot.read`), escrita (`prot.write`) e **execução**
(`prot.exec`); `MemoryReadCode` consulta a de execução, então executar uma
página mapeada **sem X** (ex.: `PROT_READ|PROT_WRITE`) devolve `nullopt` como
uma página ausente → `NoExecuteFault` → SIGSEGV com `si_code=ACCERR` e
`si_addr=pc` (caso 10 do probe: `mmap` RW com `ret` gravado dentro, salto e
handler redirecionando o `pc` para `on_recover` → exit 77; ~420 fatias).
Páginas X-only (o linker bionic faz `mprotect(PROT_EXEC)`) continuam
traduzíveis porque entram na tabela de execução; executar em página R sem X
não é mais confundido com executável.

Trigésimo nono teste (`ucontext_probe_aarch64.elf`): **`ucontext_t` real
no frame `SA_SIGINFO`**. O frame de sinal cresceu para `0x1400` bytes
(`0x000..0x200` continua o contexto compacto do kernel + `siginfo_t` em
`0x180`; `0x200..0x13D0` é o `ucontext_t` do bionic/Linux arm64:
`uc_flags`/`uc_link`/`uc_stack` (`ss_sp`/`ss_flags`/`ss_size`)/`uc_sigmask`
128 B/`uc_mcontext` em +176; mcontext: `fault_address` +0, `regs[31]` +8,
`sp` +256, `pc` +264, `pstate` +272, `__reserved` +288 com o registro
`fpsimd_context` (magic `0x46508001`, size `0x210`, fpsr/fpcr e v0..v31)).
`sig_deliver` preenche tudo (inclusive `x2 = frame + 0x200` para handlers
`SA_SIGINFO` e `uc_stack`/máscara atuais; `regs[0]` preserva o `x0` real em
fault síncrono) e `rt_sigreturn` passou a restaurar `regs/sp/pc/pstate` (e
v0..v31/fpsr/fpcr) do `uc_mcontext` — alterações feitas pelo handler valem.
O probe instala handler `SA_SIGINFO` que confere `fault_address`/`si_addr`,
`uc_mcontext.pc` = endereço da instrução que faltou, `uc_stack`/sp != 0 e o
magic do `fpsimd_context`, depois altera `regs[0]=0x1234`, `regs[1]=0xBEEF`
e `pc += 4` para pular o `ldr` que faltou; as funções asm `fault_ldr_x0`/
`fault_ldr_x1` retornam os valores injetados (provando o retorno pelo
`rt_sigreturn` com registradores modificados) → `"ucontext ok\n"`, exit 48
(~356 fatias, `unsupported: []`; teste unitário do kernel ampliado cobrindo
o layout, `fpsimd_context` e `rt_sigreturn` após editar `regs[0]`/`pc`).

Quadragésimo teste (`vfs_probe_aarch64.elf`): **VFS de escrita**.
Novas syscalls no kernel: `mkdirat` (34), `unlinkat` (35, com
`AT_REMOVEDIR=0x200`), `renameat` (38) / `renameat2` (276, flags=0),
`truncate` (45), `ftruncate` (46), `fchmod` (52) / `fchmodat` (53) sem
permissões reais, `fsync` (82) / `fdatasync` (83) / `sync` (81) — arquivos
host fazem `sync_all`, virtuais são no-op. `openat` passou a tratar
`O_TRUNC`/`O_EXCL`, `O_APPEND` (seek ao fim antes de escrever) e a gravar os
flags de status (`O_NONBLOCK`/`O_APPEND`/modo de acesso) no `OpenFile`;
`resolve_guest_path` agora resolve caminhos relativos com `AT_FDCWD` contra o
`cwd` virtual (`chdir`/`getcwd`) — antes só absolutos ou dirfd aberto. O
probe (com wrapper `svc #0` cru no lugar de `syscall()` da libc, que converte
erro negativo em `-1`+`errno`) usa `/data/local/tmp/hb_vfs_dir` no sysroot
(criado/limpo pelo teste): `mkdirat` (+`EEXIST`), `chdir`/`getcwd`,
`openat(O_CREAT|O_TRUNC)`, `write`/`lseek`/`read`, `ftruncate(3)`,
`fsync`, `fchmod`, `O_APPEND`, `renameat`, `fstat` (`st_size=4`),
`fchmodat`, `O_EXCL` em existente (`EEXIST`), `unlinkat` de arquivo
(+`ENOENT`), subdiretório relativo com arquivo e `AT_REMOVEDIR`, volta para
`/` e remoção do diretório → `"vfs ok\n"`, exit 49 (~390 fatias,
`unsupported: []`; +1 teste unitário no kernel, 35 no total). Limitação
conhecida: a tabela de fds segue global entre processos forkados (sem
tabela por processo/CLOEXEC ainda).

Quadragésimo primeiro teste (`fd_probe_aarch64.elf` + helper estático
`fd_exec_helper_aarch64.elf` instalado como `/system/bin/hb_fd_exec_test.elf`):
**tabela de fds por processo + `FD_CLOEXEC`**. O kernel agora mantém uma
`FdTable` (fds + `next_fd`) por pid; a tabela ativa é trocada no início de
cada syscall (`activate_process`), e `with_process` troca/a restore para
completar operações de outro processo (aceitar em `serve_accept`,
`SCM_RIGHTS` em `deliver_recvmsg`, que também guarda o `sender_pid` junto
dos fds enviados). `clone` fork duplica a tabela (`OpenFile::try_clone`,
incrementando refs de pipe/socket/epoll e preservando `cloexec`); `dup`/
`dup3`/`F_DUPFD(_CLOEXEC)` criam novos fds com o `CLOEXEC` pedido; `fcntl`
`F_GETFD`/`F_SETFD` gerenciam o bit; `openat`, `pipe2`, `socket`,
`socketpair`, `accept4`, `eventfd2` e `epoll_create1` honram `O_CLOEXEC`;
`execve` fecha os fds marcados; a saída/morte de um líder de processo fecha
todos os fds dele (EOF em pipes compartilhados). O probe cobre:
`F_GETFD`/`F_SETFD`, `F_DUPFD`/`F_DUPFD_CLOEXEC`, `dup3` com/sem
`O_CLOEXEC`, offset de arquivo host compartilhado entre fork (filho lê 4 B,
pai lê os 4 seguintes), `close` no filho não afeta o pai, pipe com filho
escritor e EOF após o exit do filho, e execve de helper estático que
verifica que fd 20 (sem CLOEXEC) permanece aberto enquanto 21 (`dup3
O_CLOEXEC`) e 22 (`F_SETFD`) são fechados → `"fd ok\n"`, exit 50 (~411
fatias, `unsupported: []`; +1 teste unitário no kernel, 36 no total).
Limitações da época: `SCM_RIGHTS` não protela refs de mensagens não
recebidas em socket fechado (corrigido no fechamento do G3: os fds são
clonados/ref-contados no `sendmsg` e liberados ao fechar o canal/receptor),
malloc/outros estados continuam globais (só mm e fds são por processo).

Quadragésimo segundo teste (`cow_probe_aarch64.elf`): **COW fino por
página no fork**. `GuestMemory` agora guarda cada página num
`Arc<[u8; 4096]>`; `snapshot()` compartilha os buffers (sem copiar páginas)
e incrementa a geração do pai para o executor refazer a page table. Páginas
compartilhadas e graváveis ficam **sem entrada na write table** do JIT
(`populate_page_table` consulta `is_cow_shared`): o store do fastmem cai no
callback, vira `MemoryFault{Write}` preciso, o kernel chama
`cow_resolve(addr)` (copia via `Arc::make_mut`, marca a faixa suja e
incrementa a geração) e o dispatcher devolve `MemoryFaultAction::Resolved`
→ a instrução que faltou é repetida. `write_bytes` (escritas do kernel,
como `getcwd`) também copia só a página compartilhada. O probe mapeia 2
páginas anônimas RW, filho escreve via JIT (página 0 e 1) e via kernel
(`getcwd`), pai confere que nada vazou, escreve nas duas e segundo filho vê
as escritas do pai sem vazar as dele → `"cow ok\n"`, exit 51 (~386 fatias,
`unsupported: []`; +1 teste unitário na memória, 6 no total).
**Bug importante do Dynarmic descoberto e corrigido**: com
`precise_memory_callbacks`, o get/set elimination descarta escritas de
registrador antes de um acesso à memória; no `MemoryAbort` o contexto salvo
tinha registradores antigos (ex.: `add x8, x0, x23; stp xzr,xzr,[x8]` via
`__cxa_finalize` deixava `x8` com o número de syscall antigo), e a
retentativa escrevia em `0xe2` → SIGSEGV. A bridge agora liga também
`conf.keep_sets_before_memory_access = true`.

Quadragésimo terceiro teste (`proc5_probe_aarch64.elf` +
`proc_exe_helper_aarch64.elf`): **`/proc/self/{exe,cmdline,status,stat}` por
processo**. O kernel guarda `proc_cmdline` (argv separado por NUL) e
`proc_exe`/`proc_environ` por pid; o fork herda os três, `execve`
bem-sucedido grava o caminho executado, o argv e o envp novos, e `wait4`
limpa ao coletar o filho. Diretórios sintéticos `/proc`, `/proc/self`,
`/proc/self/fd` e `/proc/self/task` respondem a `opendir`/`getdents64`.
`/proc/self/exe` (`newfstatat`/`readlinkat`) e `/proc/self/cmdline` usam o
processo ativo; `status`/`stat` agora derivam pid/ppid/threads do pid da
thread (antes fixavam o pid 1000 e os nomes globais). O probe confere o
processo principal (exe `linker64`, cmdline padrão, Pid/Tgid/stat =
getpid), um fork (herda cmdline/exe, mas status/stat têm o pid do filho) e
um `execve` de helper estático que valida `/proc/self/exe` e
`/proc/self/cmdline` (`helper\0hello\0world\0`) já no processo exec'd,
enquanto o pai permanece inalterado → `"proc5 ok\n"`, exit 52 (~404
fatias, `unsupported: []`; +1 teste unitário no kernel, 37 no total).

Quadragésimo quarto teste (`proc6_probe_aarch64.elf` +
`proc_state_exec_helper_aarch64.elf`): **estado de processo por processo**.
`cwd`, `umask`, `rlimits` e `sigactions` agora são por pid: os três
primeiros viajam na `FdTable` e trocam junto com os fds na ativação do
processo; `sigactions` é `pid -> sig -> ação` (fork clona; `execve` reseta
handlers capturados para SIG_DFL e preserva `SIG_IGN`). `prlimit64` aceita o
pid ativo. O probe: pai faz `chdir("/system")`, `umask(022)`, rlimit NOFILE
300/400 e handler SIGUSR1; filho confere a herança, muda cwd para
`/system/lib64`, umask 077, rlimit 100/200 e SIGUSR2=`SIG_IGN`, e executa o
helper estático que valida cwd/umask/rlimit/SIG_IGN preservados e SIGUSR1
resetado (exit 80); o pai confere que seu estado não mudou e que
`/proc/self/cwd` aponta `/system` → `"proc6 ok\n"`, exit 53 (~389 fatias,
`unsupported: []`; +1 teste unitário no kernel, 38 no total).

Quadragésimo quinto teste (`logcat_probe_aarch64.elf`): **leitura dos
buffers do logd virtual** via `liblog.so` real (`android_logger_list_open` /
`android_logger_list_read` / `android_logger_list_free`). A liblog conecta
em `/dev/socket/logdr` com `SOCK_SEQPACKET` (`socket(5)`, agora aceito no
AF_UNIX) e envia um comando textual `dumpAndClose lids=... [tail=%u]
[ timeout=%u start=%u.%09u] [ pid=%u]`; o kernel atende o comando,
filtra `android_logs` por id/pid/start/tail e enfileira um frame
`struct log_msg` por entrada (`logger_entry_v4` 28 B: len/hdr_size/pid/tid/
sec/nsec/lid/uid + payload `[prio][tag\0][msg]`) no canal rx do cliente.
O probe escreve três logs (main `__android_log_write` INFO, system
`__android_log_buf_write` WARN, main `__android_log_print` ERROR), lê o
buffer main (modo O_RDONLY → `dumpAndClose`, `tail=10`) conferindo
tag/mensagem/prioridade e que o system não vaza para o main, depois lê o
system separadamente → `"logcat ok\n"`, exit 54 (~426 fatias,
`unsupported: []`; teste unitário do kernel ampliado com o leitor logdr).

Complementos de memória/arquivos: `madvise`, `msync`, `mlock`/`munlock`,
`mlockall`/`munlockall`, `mincore` (valida páginas mapeadas; `mincore`
devolve 1/0 por página) e `membarrier` (no-op) — arm64 227..233/283 — e
`openat("/proc/self/fd/N")` (ou `/dev/fd/N`) duplicando o descritor com
`try_clone` + refs (`O_CLOEXEC` do novo fd respeitado). Cobertos por
`madvise_msync_mlock_mincore_and_proc_self_fd_open` (39 testes unitários no
kernel).

Quadragésimo sexto teste (`aosp_toybox_probe_aarch64.elf`): **binário real
da imagem AOSP API 30** (`/system/bin/toybox`, extraído do `system.ext4`
pelo `sysroot_from_super.py`, que agora inclui `system/bin/toybox` no
subconjunto; fica fora do repositório). O probe faz `fork` + `execve`
dinâmico de `/system/bin/toybox` com argv de applets — `toybox echo "toybox
hello"`, `toybox pwd` (cwd `/`) e `toybox false` (exit 1) — e confere
stdout e status. O kernel carrega o PIE e o `linker64`, e o linker resolve
as 8 NEEDED reais (`libcrypto`, `libz`, `liblog`, `libprocessgroup`,
`libselinux`, `libc`, `libm`, `libdl`) sem nenhuma syscall ausente
(`unsupported: []`) → `"toybox hello\n/\ntoybox ok\n"`, exit 55 (~2630
fatias, porque o exec dinâmico+libs é mais pesado; sem teste unitário novo
no kernel). O teste é pulado se `/system/bin/toybox` não estiver no sysroot;
com o script de extração atualizado ele roda. As syscalls observadas nesse
caminho real incluem `rt_sigaction`, `umask`, `fstat`/`openat` O_CLOEXEC,
`mmap` de libs e `mmap` anônimo, `prctl`/futex e `exit_group` — tudo já
coberto pelo kernel.

Quadragésimo sétimo teste (`aosp_logcat_probe_aarch64.elf`): **`logcat`
real da imagem AOSP API 30** (`/system/bin/logcat`, também extraído pelo
`sysroot_from_super.py`) lendo o logd virtual. O probe escreve dois logs no
tag `hbreal` via `__android_log_write` (liblog real) e faz `fork` +
`execve("/system/bin/logcat", {"logcat","-d","-t","10"})`; o logcat real
conecta em `/dev/socket/logdr` (SOCK_SEQPACKET), envia o comando, recebe os
frames `log_msg`, formata e imprime `"... I hbreal  : real log one"` /
`"... W hbreal  : real log two"` → `"aosp-logcat ok\n"`, exit 56 (~887
fatias, `unsupported: []`). Duas correções reais surgiram: (1) `dup(1)`
precisava criar uma descrição virtual de console (o logcat faz `dup(1)`;
antes o fd novo dava `EBADF` no `write`); `FileData::Console` grava no
stdout/stderr capturado; (2) o payload `log_msg` precisa do NUL final após a
mensagem (`[prio][tag\0][msg\0]`, `len` incluindo o NUL) — sem ele o
`android_log_processLogBuffer` sobrescreve a última letra da mensagem com
NUL (aparecia "real log on" em vez de "one"). Teste unitário do kernel
estendido para `dup(1)`/write.

Quadragésimo oitavo teste (`aosp_sh_probe_aarch64.elf`): **shell real do
AOSP** (`/system/bin/sh`, também extraído pelo `sysroot_from_super.py`) via
fork+execve dinâmico rodando `sh -c 'echo shell ok; toybox echo inner; toybox mkdir -p /data/local/tmp/hb_sh_dir; echo data123 > /data/local/tmp/hb_sh_dir/f; toybox cat /data/local/tmp/hb_sh_dir/f; toybox rm -r /data/local/tmp/hb_sh_dir'`
(usa toybox real, redirecionamento do shell, escrita/leitura de arquivo via VFS e remoção) → `"shell ok\ninner\ndata123\nsh ok\n"`, exit 57 (~4003 fatias,
`unsupported: []`). O shell real (mksh) revelou duas peças de processo/sinal:
(1) o kernel não gerava **SIGCHLD** ao terminar filho; `mksh` instala handler
de SIGCHLD (17) e espera com `rt_sigsuspend`, então filho que sai agora
enfileira SIGCHLD para o pai (`queue_sigchld`, com `sig_pending_info`
`si_code=CLD_*`/`si_pid`) e pede wake quando há handler; (2) o pump de sinais
montava o frame de sinal sempre em `runtime.memory` (principal) — para
processos forkados o frame precisa ir na memória do processo da thread
(`Runtime::memory_mut_for_key`, chave `guest_memory_key(real)`), senão o
handler do filho lia uma stack sem frame. O pump agora clona o contexto,
muta o frame na memória do processo certo e regrava o contexto. Teste
unitário do kernel `sigchld_queued_to_parent_handler_on_child_exit` (40 no
total). O shell real então faz `wait4`/`SIGCHLD`/exec do toybox correto.

Quadragésimo nono teste (`waitid_probe_aarch64.elf`): **`waitid`**
(syscall 95) com `siginfo_t` de 128 B (`si_signo=SIGCHLD(17)`,
`si_code=CLD_EXITED(1)/CLD_KILLED(2)/CLD_STOPPED(5)`, `si_pid` em +16 e
`si_status` em +24), `P_ALL`/`P_PID`, `WEXITED`/`WSTOPPED`/`WCONTINUED`,
`WNOHANG` (zera siginfo e devolve 0; sem filhos `ECHILD`), `WNOWAIT`
(entrega o evento sem consumir — o filho segue para `wait4`) e espera
bloqueante (`WaitIdWaiter`, acordada em `wake_waitid_waiters` com
`queue_write`/`wake_with_x0(0)`). O probe cobre filho `exit(7)` (código 1,
status 7) + `wait4(WNOHANG)` depois do `WNOWAIT`; filho morto por SIGTERM
(código 2, status 15); filho parado com SIGSTOP (código 5, status 19) e
depois SIGKILL (código 2, status 9); validações (`EINVAL`/`ECHILD`) →
`"waitid ok\n"`, exit 58 (~401 fatias, `unsupported: []`; +1 teste unitário
no kernel, 41 no total).

Complemento do logd virtual: o comando `stream` (modo sem `O_NONBLOCK`,
usado por leitores contínuos) agora mantém o canal do cliente aberto em vez
de fechar após o dump inicial; `record_android_log` empurra cada novo log
para todos os clientes stream que casam com `lids`/`pid` (frames `log_msg`
no `rx_pipe`, acordando `read`/`recvfrom` bloqueados via
`pipe_serve_readers`, com `queue_write` para processos distintos) e
`dumpAndClose` continua zerando o escritor do pipe para dar EOF (o
`logcat_probe` passou a pedir `dumpAndClose` com o bit `O_NONBLOCK=0x800`).
O cliente stream recebe os existentes, devolve `EAGAIN` quando vazio se
não-bloqueante, e recebe novos logs do `logdw` — coberto no teste unitário
do kernel do logd.

Quinquagésimo sexto teste (`shared_probe_aarch64.elf`): **`mmap(MAP_SHARED)`
de memfd sincronizando escritas**. `ProcMm` ganhou `shared_maps`
(`addr/len/Rc<RefCell<MemfdState>>/file_offset`), clonado no fork junto com o
`Rc` do memfd; `mmap` MAP_SHARED lê o snapshot e registra a região (respeita
`F_SEAL_WRITE`/`F_SEAL_FUTURE_WRITE`); `msync`, `munmap` (inclusive parcial,
recortando a região), `mremap` (ajustando endereço/offset), `MAP_FIXED` que
sobrescreve e a saída do processo copiam as páginas guest de volta ao
`MemfdState` antes de desmapear (respeitando `F_SEAL_GROW`). O probe cobre
escrita via ponteiro + `msync`, `munmap` do pai, fork onde o filho modifica e
`munmap` sincroniza no memfd compartilhado, e `MAP_PRIVATE` que não volta →
`"shared ok\n"`, exit 59 (~411 fatias, `unsupported: []`; +1 teste unitário
no kernel, 48 no total). **Atualização (fechamento do G3)**: `MemfdState`
passou a usar `SharedPage`s (`Arc<[AtomicU8; 4096]>`) e `mmap(MAP_SHARED)`
mapeia as mesmas páginas físicas (`GuestMemory::map_shared_pages`), então
escritas são visíveis ao vivo entre mapeamentos/fork e `read`/`write`/
`pread`/`pwrite`; `shared_probe_aarch64.elf` foi estendido para cobrir dois
mapeamentos, `pwrite`, leitura e fork ao vivo.

Quinquagésimo sétimo teste (`splice_probe_aarch64.elf`): **`splice` e `tee`**
(arm64 76/77). `splice(fd_in, off_in, fd_out, off_out, len, flags)` move
bytes entre memfd/arquivo/zero/console/socket e pipes (limita pela capacidade
do pipe de destino; pipe origem vazio com escritor aberto devolve `EAGAIN`;
`off_in`/`off_out` explícitos leem/escrevem na posição preservando a posição
corrente e atualizam o ponteiro guest). `tee(fd_in, fd_out, len, flags)`
duplica bytes de pipe leitura para pipe escrita sem consumir a origem (respeita
`SPLICE_F_NONBLOCK`). O probe cobre memfd→pipe→memfd, `tee` repetido,
offsets explícitos (`off_in=1`→3, `off_out=3`→5), `EAGAIN` em pipe vazio e
erros (`EINVAL`/`EBADF`) → `"splice ok\n"`, exit 60 (~404 fatias,
`unsupported: []`). `vmsplice` (arm64 75) também foi implementado no mesmo
passo: iovecs do guest → pipe (escrita) e pipe → iovecs (leitura), com
`EAGAIN` quando vazio e `EBADF` fora de pipe; `splice` bloqueante em pipe
vazio/destino cheio foi implementado depois no 62º teste.

Quinquagésimo oitavo teste (`netlink_probe_aarch64.elf`): **AF_NETLINK
virtual (NETLINK_ROUTE)** via `getifaddrs()` real da bionic. O kernel aceita
`socket(AF_NETLINK=16, SOCK_RAW/SOCK_DGRAM, proto)`, `bind`/`connect`/
`getsockname` com `sockaddr_nl`, `sendto`/`sendmsg`/`write`, `recvfrom`/
`recvmsg`/`read` (frames datagram) e responde a dumps `RTM_GETLINK` (18) com
`RTM_NEWLINK` (`lo`, ifindex 1, `ARPHRD_LOOPBACK`, `IFF_UP|LOOPBACK|RUNNING`,
attrs IFLA_IFNAME/IFLA_MTU 65536) e `RTM_GETADDR` (22) com `RTM_NEWADDR`
IPv4 `127.0.0.1/8` e IPv6 `::1/128` (+ `IFA_ADDRESS`/`IFA_LOCAL`/`IFA_LABEL`),
seguidos de `NLMSG_DONE`; requisições com `NLM_F_ACK` recebem `NLMSG_ERROR`
0. O probe chama `getifaddrs`/`freeifaddrs` e confere `lo`, flags, endereço e
netmask das duas famílias → `"netlink ok\n"`, exit 61 (~390 fatias,
`unsupported: []`). É um NETLINK_ROUTE mínimo (sem rotas/neigh/rtnetlink
completo).

Quinquagésimo nono teste (`syslibs2_probe_aarch64.elf`): **bibliotecas de
sistema mais pesadas** via `dlopen` — `libsync.so`, `libui.so` (cadeia
gralloc/HIDL/NDK graphics), `libgui.so` (≈1 MB: SurfaceFlinger/binder/HIDL
token/bufferhub/EGL/GLESv2/input) e `libinput.so` (binder/ui) carregam e
resolvem símbolos (`sync_file_info`, `decodeRange`, `DebugEGLImageTracker::
getInstance`, `InputEvent::nextId`) com `unsupported: []`; `libOpenSLES.so`
(-> `libwilhelm` -> `libmedia` -> `libandroidicu.so`) falha de forma limpa
com `dlerror` porque `libandroidicu.so` não existe na partição `system`
sem o APEX `com.android.i18n` (verificado também em `system_ext`/`product`/
`vendor`); se a lib existir, o probe exercita `slCreateEngine`/`Destroy`.
Saída `libsync.so:ok ... syslibs2 ok\n`, exit 62 (~3829 fatias — o linker
real relocaliza ~40 DSOs reais incluindo libc++/binder/HIDL; `unsupported:
[]`).

Sexagésimo teste (`props_set_probe_aarch64.elf` + helper dinâmico
`props_exec_helper_aarch64.elf` instalado como `/system/bin/hb_props_test.elf`):
**`__system_property_set` real** pelo protocolo antigo do bionic. O kernel
mantém agora um store de propriedades dinâmico (`MinimalKernel::properties`,
iniciado com as 23 sintéticas); `socket(AF_UNIX, SOCK_STREAM)` +
`connect("/dev/socket/property_service")` cria um cliente virtual cujo
`sendto`/`write` de 128 B (`prop_msg`: `type=1`, `name` 32 B, `value` 92 B)
é parseado em `handle_property_service_message`, atualizando/adicionando a
propriedade; o `rx_pipe` já nasce com `writers=0` para o `poll` do cliente
ver `POLLHUP` (sucesso do protocolo antigo). `openat`/`newfstatat` geram
`/dev/__properties__/...` a partir do store atual, então um processo novo
via `execve` (libc remapeia as áreas) enxerga o valor. O probe: filho chama
`__system_property_set("persist.hb.test", "hello-prop")` (retorno 0), pai
confere `__system_property_find("ro.build.version.sdk")`, e um segundo
filho `execve` no helper confere `persist.hb.test=hello-prop` e
`ro.build.version.sdk=30` → `"props2 ok\n"`, exit 63 (~800 fatias,
no total). A limitação do mapeamento já inicializado foi corrigida no 61º
teste (atualização ao vivo via `pending_force_writes`);
`__system_property_set` continua usando o protocolo antigo do bionic (sem
`ro.property_service.version` novo).

Sexagésimo primeiro teste (`props_live_probe_aarch64.elf`): **atualização ao
vivo da área `/dev/__properties__` já mapeada**. O arquivo do contexto passou
a ter tamanho fixo de 64 KiB (`PROP_AREA_FILE_SIZE`; o header mantém o
`bytes_used` real), o `ProcMm` registra os mapeamentos desse arquivo por
processo (`prop_maps`) e, quando o property service altera o store, o kernel
regenera a `prop_area` e compara página a página com a anterior, enfileirando
só as páginas mudadas como **escritas forçadas** (`pending_force_writes` +
`GuestMemory::write_bytes_force`, que ignora a proteção somente-leitura mas
mantém COW/dirty tracking) para as threads de cada processo com a área
mapeada; `ExitServices::take_forced_writes` faz o runtime aplicá-las no
início da próxima fatia, inclusive em processos forkados (o `ProcMm` clonado
herda `prop_maps`). `munmap`/`MAP_FIXED`/`mremap` recortam/ajustam os
mapeamentos rastreados. O probe: no mesmo processo, `__system_property_set`
de uma propriedade nova (`persist.hb.live=live-one`) e a mudança de
tamanho de `persist.sys.timezone` são lidas na hora por
`__system_property_get`/`__system_property_find`; um filho forkado cria
`persist.hb.child=from-child` e vê o valor (e o do pai) na hora, e o pai vê
o valor após o `wait4`; um segundo filho altera `persist.hb.live=kid-set` e
o pai lê o novo valor ao retomar → `"props-live ok\n"`, exit 64 (~444
fatias, `unsupported: []`; +1 teste unitário no kernel, 50 no total).

Sexagésimo segundo teste (`splice_block_probe_aarch64.elf`): **`splice`
bloqueante**. O kernel mantém `pending_splices` por tid lógico e reavalia as
operações pendentes em `notify_pollers` (chamado após qualquer mudança em
pipe: escrita, leitura que libera espaço, fechamento/EOF/EPIPE): fonte pipe
vazia com escritor aberto e `len`/flags sem `SPLICE_F_NONBLOCK` devolve
`Block` e acorda com os bytes disponíveis quando outro thread escreve (`4`
para `len=4` com write de 5, deixando 1 no pipe; `3` para write parcial de 3
com `len=8`), `off_in`/`off_out` explícitos são aplicados via
`pending_writes` (o offset do destino vira 12 após escrever 2 em 10), EOF
acorda com 0, e destino pipe cheio bloqueia até um `read` liberar espaço
(escreve 3 bytes ao liberar 3). O `Block` do dispatcher usa o tid lógico como
token como nos demais bloqueios de pipe; o worker em thread é retomado e o
`pthread_join` conclui → `"splice-block ok\n"`, exit 65 (~616 fatias,
`unsupported: []`; +1 teste unitário no kernel, 51 no total). `tee`/`vmsplice`
bloqueantes foram acrescentados no fechamento do G3 abaixo.

Complemento do fechamento do G3 (lacunas e 63º/64º testes):

- **`mmap(MAP_SHARED)` de memfd com coerência viva**: `MemfdState` guarda
  `SharedPage`s (`Arc<[AtomicU8; 4096]>`) e `GuestMemory::map_shared_pages`
  mapeia as mesmas páginas físicas; escritas via ponteiro/JIT, por
  `read`/`write`/`pread`/`pwrite`, por outro mapeamento ou após fork são
  visíveis imediatamente. `MAP_PRIVATE` segue isolado; `mremap` preserva a
  identidade das páginas compartilhadas.
- **`tee`/`vmsplice` bloqueantes**: `pending_tees`/`pending_vmsplices`
  reavaliados em `notify_pollers` (origem vazia/destino cheio), cobertos pelo
  `splice_block_probe_aarch64.elf` (tee vazio→write, vmsplice pipe→iovecs
  vazio e iovecs→pipe cheio). `vmsplice` sem `SPLICE_F_NONBLOCK` em pipe
  vazio bloqueia como no Linux (o probe antigo passou a usar NONBLOCK no caso
  EAGAIN).
- **AF_NETLINK NETLINK_ROUTE**: `RTM_GETROUTE`/`RTM_GETNEIGH` além de
  `RTM_GETLINK`/`RTM_GETADDR` respondem dumps com `RTM_NEWROUTE` (127.0.0.0/8
  main+local, 127.0.0.1/32, ::1/128), `RTM_NEWNEIGH` (127.0.0.1/::1
  permanentes em lo) + `NLMSG_DONE`; `netlink_probe_aarch64.elf` valida os
  dumps crus via socket(AF_NETLINK).
- **`/proc/self/maps` coerente**: `ProcMm.map_names` registra path/offset por
  mapeamento de arquivo (libs do sysroot, memfd etc.) e `build_proc_maps`
  emite nome/offset do arquivo por agrupamento; `/proc/self/fd/N` usa
  `OpenFile.guest_path`.
- **`SCM_RIGHTS` com refs próprias**: `sendmsg` clona/ref-conta os fds no
  envio (`ancillary: VecDeque<Vec<OpenFile>>`), a mensagem sobrevive ao
  fechamento do remetente e as refs são liberadas ao fechar o receptor/canal
  (`drop_ancillary_channel`); teste unitário cobre fechar o remetente antes
  do `recvmsg`.

Sexagésimo terceiro teste (`ndk_probe_aarch64.elf`): **binário dinâmico real
compilado com o Android NDK oficial r21e** (`aarch64-linux-android30-clang`,
headers/CRT/sysroot oficiais; binário versionado, NDK fora do repo como a
imagem). Roda `malloc`/`snprintf`, `__thread` na main e em 2 threads com
`pthread_create`/`pthread_join` + mutex (contador 200), `dlopen("libz.so")` +
`dlsym("zlibVersion")` → `1.2.11`, `/proc/self/maps` (contém `libc.so` e
`r-xp`), `/proc/self/status`, `readlink("/proc/self/exe")` e leitura de
`/system/build.prop` (`ro.build.version.sdk=30`) → `"ndk ok\n"`, exit 66
(~517 fatias, `unsupported: []`). NDK r21e: ZIP
`android-ndk-r21e-windows-x86_64.zip`, 1.109.665.123 B, SHA-1
`FC44FEA8BB3F5A6789821F40F41DCE2D2CD5DC30`, SHA-256
`F71307C5C572E2C163D602B3704B8BC024BEC0C43BA2800DE36BD10F3A21492B`.

Sexagésimo quarto teste
(`g3_reference_differential_matches_aosp_api30_execution`): **diferencial
formal contra execução de referência AOSP API 30**. O
`tools/aosp-ref-runner/ref_runner.py` monta um initramfs com o sysroot AOSP
real + probe + `qemu_ref_init_aarch64.elf` (init estático que monta `/proc`,
faz fork/execve de `/probe`, captura stdout/stderr em arquivos e imprime em
hex com marcadores) e boota o `kernel-ranchu` da mesma imagem no
`qemu-system-aarch64` (`-M virt -cpu cortex-a57`). O teste compara
exit/stdout/stderr do runtime com o AOSP real para 9 probes dinâmicos
(`dyn_probe`, `dyn_libc`, `dyn_multi`, `dyn_pthread`, `signal_probe`,
`mutex_probe`, `cond_probe`, `elf_test`, `ndk_probe`) → 9/9 iguais (pulado se
kernel/qemu/python/sysroot não estiverem presentes), além de exigir
`unsupported: []` em cada probe.

**Lição (cache do JIT após exec/mmap)**: o `DynarmicExecutor` refrescava só a
*page table* quando `GuestMemory::generation()` mudava, mas as traduções já
compiladas no cache do Dynarmic continuam válidas por endereço — após um
`execve` (ou `munmap`/`mremap`/`mmap` no mesmo endereço) o processo novo podia
executar blocos traduzidos para a imagem antiga (o sintoma só aparecia em
certas ordens de carga das bibliotecas, porque o linker bionic embaralha
`load_list` com `arc4random` — trocar `AT_RANDOM`/`getrandom` mudava o
desfecho de crash para loop; single-step em cima do crash fazia passar). A
correção: `GuestMemory` registra faixas "sujas" (`dirty`, drenadas por
`take_dirty_ranges`) em `map_zeroed`/`unmap`/`protect` e em `write_bytes` de
página executável; o executor invalida essas faixas com
`hb_jit_invalidate_range` (`InvalidateCacheRange`) a cada fatia, e ao trocar de
memória (outro processo) limpa o cache inteiro (`hb_jit_clear_cache`). O
diagnóstico ganhou `set_step_trace` (execução instrução a instrução no
bridge, útil para achar o salto para 0).

**Lição (sigsuspend)**: no `sigsuspend`, a máscara antiga costuma
bloquear o próprio sinal que interrompe — é preciso entregar com a máscara
nova ativa e restaurar a antiga depois (restaurar antes faz o
`sig_deliver` re-bloquear o sinal).

```powershell
$env:HB_DYNARMIC_LIBDIR="native/dynarmic-bridge/build-msvc"
$env:HB_BOOST_INCLUDE_DIR="<boost_1_86_0>"
$env:HB_AOSP_SYSROOT="$env:LOCALAPPDATA\hyperbridge\aosp-30\sysroot"
cargo test -p hyperbridge-runtime --features dynarmic --test g3_linker_probe -- --nocapture
```

O caminho percorrido (e as lições que cada falha deixou):
1. **auxv**: fica ACIMA do SP inicial e **imediatamente após o terminador do
   envp** (o linker o localiza caminhando argv/envp); `AT_PHDR`/`AT_PHENT`/
   `AT_PHNUM` do probe, `AT_ENTRY`, `AT_RANDOM`, `AT_EXECFN`, `AT_HWCAP=CRC32`.
2. **`AT_BASE` ≠ 0**: com `AT_BASE=0` o bionic assume "linker executado
   sozinho", usa `AT_PHDR` como phdr dele mesmo e não aplica a self-relocation
   (GOT de ifunc fica zero → salto para 0). `AT_BASE = LINKER_BIAS`.
3. **Self-relocation + ifuncs** do linker (`IRELATIVE`/`.rela.iplt`) reservam
   o `strlen` via GOT.
4. **Syscalls**: sysroot (`openat`/`read`/`pread64`/`lseek`/`fstat`/
   `newfstatat`/`readlinkat`/`faccessat`), `/dev/null`, `/proc/self/exe` e
   `/proc/self/fd/N` sintéticos, `mmap` anônimo/file-backed/MAP_FIXED,
   `mprotect`, `munmap`, `mremap` (CFI shadow do linker), `fcntl`, `dup`/`dup3`,
   `writev`, `rt_sigaction`/`rt_sigprocmask`/`sigaltstack`, `clock_gettime`/
   `gettimeofday`, `sched_getscheduler`/`sched_getaffinity`, `prctl`,
   `statfs`/`fstatfs`, `getrandom`, `getpid`/`gettid`/`uid`/`gid`.
5. **Pilha**: região de ~1 MiB (0x3FF0_0000..0x3FFF_4000). Com 4 páginas o SP
   do linker saiu do mapa; frames salvos viraram zeros e o `ret` saltou p/ 0.
6. **Reservas PROT_NONE esparsas**: o scudo (libc) reserva 8,25 GiB com
   `mmap(PROT_NONE)`; o kernel só anota a reserva (arena 4–16 GiB) e o
   `mprotect` materializa páginas sob demanda no `GuestMemory`.
7. **Page table de 16 GiB** (bits=34) no executor, atualizada incrementalmente
   quando a geração do `GuestMemory` muda (`iter_pages`, sem zerar 64 MiB).

### 5.1. Sinais e temporizadores assíncronos

- `signalfd4` (74): lê sinais pendentes bloqueados como `signalfd_siginfo`
  (128 B), com EAGAIN em `O_NONBLOCK`, poll readiness e wake de leitor
  bloqueado por sinal vindo de outra thread.
- `timerfd_create`/`timerfd_settime`/`timerfd_gettime` (85/86/87): one-shot e
  periódico, contador de expirações, `TFD_TIMER_ABSTIME` em MONOTONIC/REALTIME,
  poll/epoll e leitura bloqueante com deadline integrados ao pump.
- Grupos/sessões: `setpgid`/`getpgid`/`getsid`/`setsid` (154..157), pgid/sid
  herdados no fork, `kill(pid<0)`/`kill(0)` para grupo, `wait4(-pgid)` e
  `waitid(P_PGID)`. Simplificação: o processo raiz do driver pode chamar
  `setsid()` uma vez; um segundo `setsid()` do mesmo líder retorna EPERM.
- Utilitárias: `memfd_create` + `F_ADD_SEALS`/`F_GET_SEALS` (GROW/SHRINK/
  WRITE/SEAL; `mmap(MAP_SHARED)` usa páginas físicas compartilhadas com
  coerência viva), `fallocate` (modos 0/1/3/4), `sync_file_range`, `ioctl` básico
  (`TIOCGWINSZ`/`TIOCSWINSZ`/`TCGETS`/`FIONREAD`/`TIOCGPGRP`), `getcpu`,
  `rseq` no-op e `membarrier` (QUERY + barreiras privadas), `pwrite64` e
  `sendfile` (memfd/host/memória → memfd/host/pipe/socket/console),
  `splice`/`tee`/`vmsplice` (incluindo `splice` bloqueante em pipe vazio ou
  destino cheio).

### 5.2. Área de propriedades (`/dev/__properties__`)

O bionic API 30 usa `ContextsSerialized`: `__system_properties_init()` faz
`stat("/dev/__properties__")`, `access("/dev/__properties__/property_info")`,
mapeia `property_info`, `properties_serial` e, sob demanda,
`/dev/__properties__/<contexto>` via `prop_area`. O kernel gera esses arquivos
em memória (sem copiar nada da imagem AOSP):

- `property_info` v1: header de 24 B (`current_version=1`,
  `minimum_supported_version=1`, `size`, `contexts_offset`, `types_offset`,
  `root_offset`), arrays de contexto/tipo e `TrieNodeInternal` raiz com
  `PropertyEntry` apontando `context_index=0` (qualquer propriedade resolve
  para o contexto `u:object_r:system_prop:s0`).
- `properties_serial`: `prop_area` mínimo (`magic="PROP"`/`0x504F5250`,
  `version=0xFC6ED0AB`) usado por `GetSerialPropArea`.
- área do contexto: `prop_area` com header de 128 B + trie `prop_bt`
  (`left`/`right`/`children`/`prop`; a BST ordena por comprimento do nome e
  depois lexicograficamente) e registros `prop_info`
  (`serial=len<<24`, valor em +4, nome em +0x60), com as 23 propriedades
  iniciais (`ro.build.version.sdk=30`, `ro.product.model=HyperBridge`,
  `persist.sys.timezone=UTC`, `sys.boot_completed=1`, ...).
- O store é dinâmico: `/dev/socket/property_service` aceita `prop_msg` (128 B)
  e adiciona/altera propriedades; a área mapeada é atualizada ao vivo por
  escritas forçadas nas páginas mudadas (60º/61º testes). Probes freestanding
  com `_start` próprio chamam `__system_properties_init()` explicitamente;
  binários com CRT normal (ex.: toybox/sh) já passam por `__libc_init_common`.

## 6. Fechamento do G3 e reprodução

O G3 está concluído: 64/64 testes em `g3_linker_probe` verdes
(`HB_AOSP_SYSROOT`), incluindo `elf_test_aarch64.elf`, o binário NDK r21e
(`ndk_probe_aarch64.elf`), binários AOSP reais (toybox/logcat/sh) e o
diferencial de referência AOSP API 30 no `qemu-system-aarch64`.

```powershell
$env:HB_DYNARMIC_LIBDIR="native/dynarmic-bridge/build-msvc"
$env:HB_BOOST_INCLUDE_DIR="<boost_1_86_0>"
$env:HB_AOSP_SYSROOT="$env:LOCALAPPDATA\hyperbridge\aosp-30\sysroot"
cargo test -p hyperbridge-runtime --features dynarmic --test g3_linker_probe -- --nocapture

# oráculo de referência AOSP API 30 num probe isolado:
python tools/aosp-ref-runner/ref_runner.py --probe tests/fixtures/ndk_probe_aarch64.elf --plain
```

O runner de referência usa o `kernel-ranchu` da imagem AOSP (em
`%LOCALAPPDATA%\hyperbridge\aosp-30\zip\arm64-v8a\kernel-ranchu` ou
`HB_AOSP_KERNEL`) e `qemu-system-aarch64` (`HB_QEMU_AARCH64`). O NDK r21e é
usado apenas para recompilar o probe (fora do repo): os headers/CRT estão em
`toolchains/llvm/prebuilt/windows-x86_64` e o comando é
`aarch64-linux-android30-clang -O2 tests/fixtures/src/ndk_probe_aarch64.c -o tests/fixtures/ndk_probe_aarch64.elf -ldl`.

Simplificações não bloqueantes remanescentes: property service no protocolo
antigo do bionic (sem `ro.property_service.version` novo); `AF_NETLINK`
implementa dumps `NETLINK_ROUTE` do loopback (sem filtros/rtnetlink
completo); runtime/scheduler cooperativos em um host thread.
