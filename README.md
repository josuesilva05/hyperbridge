# HyperBridge

[![CI](https://github.com/josuesilva05/hyperbridge/actions/workflows/ci.yml/badge.svg)](https://github.com/josuesilva05/hyperbridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Runtime ARM64/Android modular para Windows x86-64.

A proposta arquitetural está em [`docs/PROPOSTA_NUCLEO.md`](docs/PROPOSTA_NUCLEO.md) (v3.4); o plano de gates está em [`docs/GATES.md`](docs/GATES.md).

## Estado atual (G0/G1 em andamento)

Implementado o esqueleto do workspace e o primeiro núcleo executável/testável:

- `hyperbridge-core`: contratos (`ExitReason`, `GuestCpuContext`, `GuestExecution`), erros, IDs e handles geracionais.
- `hyperbridge-memory`: espaço de endereços guest paginado em 4 KB, permissões, leitura/escrita e validação.
- `hyperbridge-scheduler`: máquina de estados de threads guest (`READY/RUNNING/BLOCKED/WAITING/STOPPED/EXITED`), filas, wakeups e lease de instância JIT.
- `hyperbridge-dispatcher`: interpretação de `ExitReason` com syscalls simuladas, sem bloquear o dispatcher.
- `hyperbridge-diagnostics`: ring buffer de eventos e crash dump básico.
- `hyperbridge-host-win`: fronteira Windows; módulo `fastmem` com região VA reservada + VEH que commita páginas sob demanda (fundação fastmem G1; DXGI entra depois).
- `hyperbridge-cpu` (spike): `MiniStepExecutor` — executor de fatias Rust puro (subset `MOVZ/MOVN/MOVK`, `ADD/SUB` imm, `B/BL/RET`, `svc #0/#1`) que prova o laço scheduler→CPU→dispatcher antes do Dynarmic.
- `hyperbridge-runtime`: composition root mínimo; `run_one_slice`/`run_burst` executam fatias e despacham `ExitReason`s, `load_static_elf` carrega ELF estático.
- `hyperbridge-elf`: parser ELF64 (cabeçalho, segmentos, seções, `DT_NEEDED`) + loader estático (`PT_LOAD` → `GuestMemory`, BSS zerada, proteções por segmento).
- `tools/elf-inspector` e `tools/opcode-scanner`: relatório de ELF e inventário G0 de features AArch64 (LSE/RCpc/dotprod/FP16/CRC32/JSCVT/PAC/SVE) por máscaras de encoding, com `HWCAP_*` implicados.
- `tools/unicorn-oracle`: oráculo diferencial (Unicorn) dos fixtures AArch64 — resultados iguais aos do Dynarmic.
- `assets/aosp-image/manifest.toml` + `tools/aosp-image-prep/verify.ps1`: imagem AOSP arm64 API 30 (G3) / API 36 (referência G5) pinada por tamanho e SHA-1, sem versionar a imagem.
- `hyperbridge-syscall`: kernel mínimo G1/G3 — `write`/`exit`/`getpid`/…; VFS sobre sysroot (`openat`/`read`/`pread64`/`fstat`/`newfstatat`/`readlinkat`/`/dev/null`/`/proc/self/exe`), `mmap`/`mprotect`/`munmap`/`mremap`, reservas PROT_NONE esparsas, `fcntl`/`dup3`/`writev`/`statfs`/`fstatfs`/`sched_*`/`clone` (threads)/`futex` (`WAIT`/`WAKE`/`BITSET` c/ timeout + `LOCK_PI`/`UNLOCK_PI`/`TRYLOCK_PI` + robust lists + `CLONE_CHILD_CLEARTID`)/sinais (`rt_sigaction` real/`tgkill`/`rt_sigreturn` com frame na pilha)/`getdents64` (diretórios no sysroot)/`sched_yield`/relógio e tempo (`clock_gettime`/`clock_getres`/`gettimeofday`/`nanosleep`/`clock_nanosleep` virtuais, futex com timeout e bitset)`/`pipe2` (bloqueio real de leitura/escrita, EOF/EPIPE/O_NONBLOCK)`/`eventfd2`+`ppoll`/`poll` (eventfd bloqueante/semáforo, readiness de pipe/eventfd, timeout)`/`epoll_create1`/`epoll_ctl`/`epoll_pwait` (ADD/MOD/DEL, waiters com deadline)`/`socketpair` AF_UNIX stream/dgram + `sendto`/`recvfrom`/`shutdown`/`getsockopt`/`setsockopt` (readiness no poll/epoll)`/`socket`/`bind`/`listen`/`accept`/`accept4`/`connect`/`getsockname`/`getpeername` AF_UNIX por caminho/abstrato (namespace virtual; CFI shadow do linker + `mremap` FIXED)/`socket`(AF_INET) loopback TCP/UDP em memória (bind efêmero, sockaddr_in, remetente UDP)/`clone` fork-like + `wait4` + `execve` de binário dinâmico (PIE + `PT_INTERP` `linker64`/`auxv` completo) e estático + fork com snapshot COW por processo e arenas de mm (`mmap`/`mremap`/`brk`) por processo (`fork()` da libc funcional; tabela de fds ainda global; snapshot integral, sem COW fino de páginas)`/`sendmsg`/`recvmsg` com `SCM_RIGHTS` (fds novos por dup, iovecs, controle por mensagem)/entrega de sinal cross-thread (`tkill` acorda a thread alvo e o handler roda nela via `try_deliver_pending`)/`rt_sigtimedwait`/`rt_sigsuspend`/`rt_sigqueueinfo`/`rt_tgsigqueueinfo` (`sigwait`, `sigsuspend`, `sigqueue`)/`umask`/`getcwd`/`chdir`/`getrlimit`/`setrlimit`/`prlimit64`/`statx`/`sched_setscheduler`/`sched_getparam`/`getpgid`/`setsid` + `/dev/zero`/`/dev/urandom`/`/dev/random`/`/proc/self/{stat,statm,limits,status,comm}` + `task/<tid>/comm|stat|status`, `prctl(PR_SET_NAME/PR_GET_NAME)` por thread, `sysinfo`/`getrusage`/`rt_sigprocmask` real (máscaras por thread)/`rt_sigpending`/`kill`/`tkill`/`sigaltstack` real (`SA_ONSTACK`)/`SIGPIPE` real + disposições `SIG_DFL` terminais (exit 128+sig, cross-thread via pump)/`logd` virtual (`/dev/socket/logdw` AF_UNIX dgram: `connect`/`sendto`/`write` capturam e parseiam mensagens Android em `android_log_raw`/`android_logs`)/job control (`SIGSTOP`/`SIGTSTP`/`SIGCONT`, `wait4` com `WUNTRACED`/`WCONTINUED`, `kill` entre processos; parada/retomada via `JobRequest` + `Scheduler::stop/resume`)/VFS de escrita (`mkdirat`/`unlinkat`/`renameat`/`truncate`/`ftruncate`/`fsync`/`fchmod`, `O_TRUNC`/`O_EXCL`/`O_APPEND`, caminho relativo via `cwd` virtual)/tabela de fds por processo + `FD_CLOEXEC` (`fcntl`/`dup3`/`O_CLOEXEC`, fechado no `execve` e na saída do processo)/COW fino por página no fork (`Arc` por página + fault de escrita resolvido e instrução repetida; `write_bytes` copia só a página compartilhada)/estado de processo por pid (`cwd`/`umask`/`rlimits`, `sigactions` com reset no exec e SIG_IGN preservado)/memória `madvise`/`msync`/`mlock`/`mincore` e `/proc/self/fd/N` duplicando fd; desconhecida → `-ENOSYS`; `svc #1` mínimo: host call id 1 = `log(ptr, len)`. **Sonda G3**: `linker64` + `libc.so` reais (AOSP API 30) carregam um executável dinâmico até o `exit(7)` (`tests/g3_linker_probe.rs`, ver `docs/SYSROOT_API30.md`).
- Demais crates (`vfs`, `linker`, `bionic`, `jni`, `java`, `android`, `graphics`, `audio`, `input`, `network`, `workload-ff`): stubs reservados para os gates seguintes.

Backend Dynarmic: fork pinado + bridge C++ com spike de transferência de contexto PASS e FFI Rust sob a feature `dynarmic` (target GNU; ver `native/dynarmic-bridge/README.md`). Ainda não implementado: pool de instâncias/fastmem ligado ao Dynarmic, syscalls reais, loader dinâmico/bionic, GPU/ANGLE. O executor invalida traduções do JIT quando a `GuestMemory` muda (faixas sujas de mapa/permissão/escrita executável via `InvalidateCacheRange`; cache limpo ao trocar de processo, ex.: após `execve`).

## Rodar os testes

Fixtures ARM64 reais em `tests/fixtures/`: estáticos (`hello_aarch64.elf`, `mem_aarch64.elf`) e dinâmicos (`dyn_probe_aarch64.elf`, `dyn_libc_probe_aarch64.elf`, `dyn_multi_probe_aarch64.elf`, `dyn_pthread_probe_aarch64.elf`, `elf_test_aarch64.elf` (TLS/dlopen/dl_iterate_phdr), `crt_probe_aarch64.elf` (init_array/atexit/printf), `libc_io_probe_aarch64.elf` (stdio/qsort), `signal_probe_aarch64.elf` (SIGUSR1), `mutex_probe_aarch64.elf` (pthread_mutex com contenção), `dir_probe_aarch64.elf` (opendir/readdir), `cond_probe_aarch64.elf` (pthread_cond), `cxx_probe_aarch64.elf` (exceções C++ com libc++.so) e `crypto_probe_aarch64.elf` (dlopen libcrypto/BoringSSL + SHA256) , `time_probe_aarch64.elf` (relógios/nanosleep/cond_timedwait) , `expat_probe_aarch64.elf` (libexpat + callbacks no probe) e `pipe_probe_aarch64.elf` (pipe2 com bloqueio entre threads) , `event_probe_aarch64.elf` (eventfd + poll/ppoll) , `epoll_probe_aarch64.elf` (epoll sobre pipe+eventfd) , `png_probe_aarch64.elf` (dlopen libpng → libc++ + libz) , `socket_probe_aarch64.elf` (socketpair AF_UNIX stream/dgram) , `unix_probe_aarch64.elf` (AF_UNIX por caminho/abstrato) , `proc_probe_aarch64.elf` (/proc, nomes de thread, sysinfo/getrusage) , `sig2_probe_aarch64.elf` (máscaras/pendência/altstack de sinais) , `scm_probe_aarch64.elf` (sendmsg/recvmsg + SCM_RIGHTS) , `sig3_probe_aarch64.elf` (sinal cross-thread) , `sigwait_probe_aarch64.elf` (sigwait/sigtimedwait/sigsuspend/sigqueue) e `misc_probe_aarch64.elf` (umask/cwd/rlimits/statx//dev/*) e `pi_probe_aarch64.elf` (futex PI + robust + PRIO_INHERIT) e `inet_probe_aarch64.elf` (AF_INET loopback) e `sig4_probe_aarch64.elf` (SIGPIPE/SIG_DFL fatal) e `sig5_probe_aarch64.elf` (siginfo por origem SA_SIGINFO) e `proc2_probe_aarch64.elf`/`proc3_probe_aarch64.elf`/`proc4_probe_aarch64.elf` (+ `exec_static_aarch64.elf`: fork/wait4/execve, COW por processo, `execve` dinâmico via linker64 e arenas de mm por processo) e `log_probe_aarch64.elf` (`liblog.so` real + logd virtual `/dev/socket/logdw`) e `syslibs_probe_aarch64.elf` (dlopen de 12 bibliotecas reais do sistema: liblog/libcutils/libutils/libssl/libcrypto/libvulkan/libEGL/libGLESv2/libbinder/...) e `sig6_probe_aarch64.elf` (job control: SIGSTOP/SIGTSTP/SIGCONT + wait4 WUNTRACED/WCONTINUED + SIGKILL em filho parado) e `segv_probe_aarch64.elf` (SIGSEGV síncrono preciso de dados e de busca de instrução (inclui NX: página RW sem X): `si_code`/`si_addr` para NULL, PROT_NONE, PROT_READ, RW-sem-X e não mapeado; handler redirecionando `pc`; default terminal) e `ucontext_probe_aarch64.elf` (`ucontext_t` real no frame `SA_SIGINFO`; handler altera `regs`/`pc` e pula a instrução que faltou via `rt_sigreturn`) e `vfs_probe_aarch64.elf` (VFS de escrita: mkdirat/unlinkat/renameat/ftruncate/fsync/fchmod, O_CREAT/O_TRUNC/O_EXCL/O_APPEND, fstat, caminhos relativos ao cwd), `fd_probe_aarch64.elf` (+ `fd_exec_helper_aarch64.elf`: fds por processo, fork/close/exit isolados, FD_CLOEXEC via fcntl/dup3/execve, offset compartilhado) e `cow_probe_aarch64.elf` (COW fino por página no fork: filho/pai gravam via JIT e via kernel sem vazar; a instrução que faltou é repetida) e `proc5_probe_aarch64.elf` (+ `proc_exe_helper_aarch64.elf`: `/proc/self/{exe,cmdline,status,stat}` por processo após fork/execve) e `proc6_probe_aarch64.elf` (+ `proc_state_exec_helper_aarch64.elf`: cwd/umask/rlimits/sigactions por processo em fork/execve) e `logcat_probe_aarch64.elf` (leitura dos buffers do logd virtual via liblog/`/dev/socket/logdr` SOCK_SEQPACKET: `android_logger_list_open`/`read`) e `aosp_toybox_probe_aarch64.elf` (executa o binário real AOSP `/system/bin/toybox` via fork+execve dinâmico) e `aosp_logcat_probe_aarch64.elf` (executa o `/system/bin/logcat` real contra o logd virtual; requer toybox/logcat extraídos no sysroot, fora do repo)); fontes/comandos em `tests/fixtures/src/`; os testes com Dynarmic ficam atrás da feature `dynarmic` (ver `native/dynarmic-bridge/README.md` para o build nativo). Sonda G3: `cargo test -p hyperbridge-runtime --features dynarmic --test g3_linker_probe -- --nocapture` com `HB_AOSP_SYSROOT` (ver `docs/SYSROOT_API30.md`).

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --release
```

## Documentação

- [`docs/PROPOSTA_NUCLEO.md`](docs/PROPOSTA_NUCLEO.md) — proposta de arquitetura (v3.4).
- [`docs/GATES.md`](docs/GATES.md) — marcos, gates e critérios de decisão.
- [`docs/PESQUISA_RELACIONADOS.md`](docs/PESQUISA_RELACIONADOS.md) — projetos relacionados (AXRB, runidbg, rnidbg, armbat, dynarmic-sys…) e o que reaproveitar.
- [`docs/SYSROOT_API30.md`](docs/SYSROOT_API30.md) — extração do sysroot AOSP API 30 (linker64 + bionic) e auditoria de opcodes.
- [`native/dynarmic-bridge/README.md`](native/dynarmic-bridge/README.md) — checklist bloqueador do G1.
- [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) — licenças e proveniência.

## Contribuindo e segurança

- [`CONTRIBUTING.md`](CONTRIBUTING.md) — padrões de código, testes e fluxo de PR.
- [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) — código de conduta.
- [`SECURITY.md`](SECURITY.md) — como reportar vulnerabilidades.

## Licença

MIT — veja [`LICENSE`](LICENSE). Bibliotecas proprietárias (Free Fire, anti-cheat, GMS)
não são redistribuídas por este repositório.
