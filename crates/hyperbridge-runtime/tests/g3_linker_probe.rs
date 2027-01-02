//! Sonda G3 (requer `HB_AOSP_SYSROOT`; sem a variável os testes são pulados):
//! roda o `linker64` real da imagem AOSP API 30 sob Dynarmic + MinimalKernel,
//! que carrega um executável dinâmico (PT_INTERP=`/system/bin/linker64`,
//! DT_NEEDED=`libc.so`) contra o `libc.so` real do sysroot:
//! - `dyn_probe_aarch64.elf`: `_start` faz `exit(7)` via svc direto;
//! - `dyn_libc_probe_aarch64.elf`: usa a libc via PLT — `malloc`, `memset`,
//!   `write`, `free`, `__errno` (TLS) e `exit(9)` da libc (saída `"A"×16`).
//!
//! Uso:
//!   $env:HB_AOSP_SYSROOT="$env:LOCALAPPDATA\hyperbridge\aosp-30\sysroot"
//!   cargo test -p hyperbridge-runtime --features dynarmic --test g3_linker_probe -- --nocapture
#![cfg(all(windows, feature = "dynarmic"))]

use std::path::{Path, PathBuf};

use hyperbridge_core::{GuestCpuContext, GuestException, GuestThreadId, JitInstanceId};
use hyperbridge_cpu::{DynarmicExecutor, DynarmicMonitor};
use hyperbridge_dispatcher::{DispatchOutcome, ExitServices};
use hyperbridge_memory::PageProtection;
use hyperbridge_runtime::Runtime;
use hyperbridge_scheduler::ThreadState;
use hyperbridge_syscall::{AndroidLog, JobRequest, MinimalKernel, SigDelivery};

const MAIN_BIAS: u64 = 0x1000_0000;
/// Bias do linker64: precisa ser != 0 porque AT_BASE==0 faz o bionic interpretar
/// "linker executado sozinho" (usa AT_PHDR como phdr do próprio linker e não
/// faz a self-relocation/ifuncs dele). Fica entre o probe e a pilha e acima de
/// `MMAP_START` (0x2000_0000, faixa do mmap anônimo pequeno do kernel).
const LINKER_BIAS: u64 = 0x3000_0000;
/// Região de pilha mapeada: ~1 MiB abaixo/ao redor do SP inicial. O linker
/// usa pilha funda (frames de centenas de bytes + callbacks); com 4 páginas
/// o SP saiu da região mapeada, os frames salvos viraram zeros e o `ret`
/// saltou para pc=0.
const STACK_BASE: u64 = 0x3FF0_0000;
const STACK_SIZE: u64 = 0xF_4000; // até 0x3FFF_4000
const STACK_TOP: u64 = 0x3FFF_1F00;
/// Layout estilo Linux: `argc` em `STACK_TOP`, `argv` em +8, terminador do
/// `argv` em +0x10, terminador do `envp` em +0x18 e o `auxv` logo em seguida
/// (+0x20) — o linker calcula o auxv caminhando argv/envp. Fica ACIMA do SP
/// inicial (a pilha cresce para baixo); 19 pares ocupam 304 B.
const AUXV_BASE: u64 = STACK_TOP + 0x20;
const RANDOM_ADDR: u64 = 0x3FFF_2D80;
const EXECFN_ADDR: u64 = 0x3FFF_2E00;

fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}
fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

struct ProbeOutput {
    outcome: Option<DispatchOutcome>,
    slices: u32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    unsupported: Vec<u64>,
    tid: GuestThreadId,
    exit_code: Option<i32>,
    log_raw: Vec<Vec<u8>>,
    logs: Vec<AndroidLog>,
}

static DATA_TMP_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn sysroot_from_env() -> Option<PathBuf> {
    std::env::var_os("HB_AOSP_SYSROOT").map(PathBuf::from)
}

/// Pump do kernel: cria as threads pedidas por `clone()`, expira waiters de
/// futex vencidos (timeout) e acorda os pedidos de wake via `Scheduler`,
/// aplicando antes o x0 pendente (0 acordado / -ETIMEDOUT no timeout).
fn pump_kernel(runtime: &mut Runtime, kernel: &mut MinimalKernel) {
    let now = kernel.now_ns();
    kernel.expire_futex_waits(now);
    for req in kernel.take_pending_clones() {
        let real = runtime.spawn_thread(req.context);
        kernel.bind_clone(req.logical_tid, real);
    }
    for real in kernel.take_wake_requests() {
        if let Some(v) = kernel.take_pending_x0(real) {
            let _ = runtime.set_thread_x0(real, v as u64);
        }
        let _ = runtime.scheduler.wake(real);
        // Sinal pendente para a thread acordada (kill/tkill/SIGCHLD): monta
        // o frame na memória DO PROCESSO dela (forkados têm snapshot próprio)
        // e no contexto salvo; põe x0 = sig no handler. Sem handler, tenta
        // servir um rt_sigtimedwait bloqueado; fatal (SIG_DFL) termina a
        // thread (books do kernel + force_exit).
        let mut terminate: Option<u64> = None;
        let Ok(mut ctx) = runtime.scheduler.context(real).cloned() else {
            continue;
        };
        let mem_key = kernel.guest_memory_key(real);
        {
            let memory = runtime.memory_mut_for_key(mem_key);
            match kernel.try_deliver_pending(real, &mut ctx, memory) {
                Some(SigDelivery::Frame(sig)) => ctx.set_x0(sig),
                Some(SigDelivery::Terminate(sig)) => terminate = Some(sig),
                None => {
                    if let Some(rv) = kernel.try_wake_sigwait(real, memory) {
                        ctx.set_x0(rv as u64);
                    }
                }
                Some(SigDelivery::Ignored) | Some(SigDelivery::Stop(_)) => {}
            }
            if let Some(sig) = terminate {
                kernel.handle_signal_termination(real, sig, memory);
            }
        }
        if let Ok(c) = runtime.scheduler.context_mut(real) {
            *c = ctx;
        }
        if let Some(sig) = terminate {
            let _ = runtime.scheduler.force_exit(real, 128 + sig as i32);
        }
    }
    // Job control (SIGSTOP/SIGTSTP/SIGCONT): o kernel só registra o pedido;
    // o scheduler para/retoma as threads do processo aqui.
    for req in kernel.take_job_requests() {
        match req {
            JobRequest::Stop(pid) => {
                for real in kernel.threads_of_pid(pid) {
                    let _ = runtime.scheduler.stop(real);
                }
            }
            JobRequest::Resume(pid) => {
                for real in kernel.threads_of_pid(pid) {
                    if runtime.scheduler.state(real) == Ok(ThreadState::Stopped) {
                        let _ = runtime.scheduler.resume(real);
                    }
                }
            }
        }
    }
}

/// Monta o runtime (linker64 em LINKER_BIAS, probe PIE em MAIN_BIAS, pilha
/// com argv/envp/auxv), roda até sair da fatia ou estourar MAX_SLICES e
/// devolve o resultado + diagnóstico impresso (visível com --nocapture).
fn run_dynamic_probe(root: &Path, probe: &[u8]) -> ProbeOutput {
    let linker_bytes =
        std::fs::read(root.join("system").join("bin").join("linker64")).expect("linker64");

    let mut runtime = Runtime::new().unwrap();

    // linker64 (ET_DYN, p_vaddr base 0) em LINKER_BIAS; probe PIE em MAIN_BIAS.
    let linker_entry =
        hyperbridge_elf::load_at(&mut runtime.memory, &linker_bytes, LINKER_BIAS).unwrap();
    let probe_entry = hyperbridge_elf::load_at(&mut runtime.memory, probe, MAIN_BIAS).unwrap();

    // Cabeçalho do probe p/ auxv: e_phoff, e_phentsize, e_phnum.
    let e_phoff = rd_u64(probe, 32);
    let e_phentsize = rd_u16(probe, 54);
    let e_phnum = rd_u16(probe, 56);

    // Pilha inicial (1 MiB RW).
    runtime
        .memory
        .map_zeroed(STACK_BASE, STACK_SIZE, PageProtection::READ_WRITE)
        .unwrap();
    runtime
        .memory
        .write_bytes(EXECFN_ADDR, b"/system/bin/probe\0")
        .unwrap();
    runtime
        .memory
        .write_bytes(RANDOM_ADDR, &[0x5Au8; 16])
        .unwrap();

    // argc/argv/envp
    runtime.memory.write_u64(STACK_TOP, 1).unwrap(); // argc
    runtime
        .memory
        .write_u64(STACK_TOP + 8, EXECFN_ADDR)
        .unwrap(); // argv[0]
    runtime.memory.write_u64(STACK_TOP + 16, 0).unwrap(); // argv terminator
    runtime.memory.write_u64(STACK_TOP + 24, 0).unwrap(); // envp terminator

    const AT_NULL: u64 = 0;
    const AT_PHDR: u64 = 3;
    const AT_PHENT: u64 = 4;
    const AT_PHNUM: u64 = 5;
    const AT_PAGESZ: u64 = 6;
    const AT_BASE: u64 = 7;
    const AT_FLAGS: u64 = 8;
    const AT_ENTRY: u64 = 9;
    const AT_UID: u64 = 11;
    const AT_EUID: u64 = 12;
    const AT_GID: u64 = 13;
    const AT_EGID: u64 = 14;
    const AT_HWCAP: u64 = 16;
    const AT_CLKTCK: u64 = 17;
    const AT_SECURE: u64 = 23;
    const AT_RANDOM: u64 = 25;
    const AT_HWCAP2: u64 = 26;
    const AT_EXECFN: u64 = 31;
    // HWCAP_CRC32 (bit 7) é o único recurso além do baseline que anunciamos.
    let auxv: [(u64, u64); 19] = [
        (AT_PHDR, MAIN_BIAS + e_phoff),
        (AT_PHENT, e_phentsize as u64),
        (AT_PHNUM, e_phnum as u64),
        (AT_PAGESZ, 4096),
        (AT_BASE, LINKER_BIAS),
        (AT_FLAGS, 0),
        (AT_ENTRY, probe_entry),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        (AT_HWCAP, 0x80),
        (AT_CLKTCK, 100),
        (AT_SECURE, 0),
        (AT_RANDOM, RANDOM_ADDR),
        (AT_HWCAP2, 0),
        (AT_EXECFN, EXECFN_ADDR),
        (AT_NULL, 0),
        (AT_NULL, 0),
    ];
    for (i, (k, v)) in auxv.iter().enumerate() {
        runtime
            .memory
            .write_u64(AUXV_BASE + (2 * i) as u64 * 8, *k)
            .unwrap();
        runtime
            .memory
            .write_u64(AUXV_BASE + (2 * i + 1) as u64 * 8, *v)
            .unwrap();
    }

    let mut ctx = GuestCpuContext::with_pc(linker_entry);
    ctx.sp = STACK_TOP;
    let tid = runtime.spawn_thread(ctx);

    let monitor = DynarmicMonitor::new(2).unwrap();
    let mut executor = DynarmicExecutor::new(&runtime.memory, Some(&monitor)).unwrap();
    if std::env::var_os("HB_PROBE_TRACE").is_some() {
        executor.set_trace(true);
    }
    let mut kernel = MinimalKernel::new().with_sysroot(root);
    kernel.trace_calls = true;

    // Cada fatia termina num svc; linker + libc levam ~350 fatias até o
    // _start do probe.
    const MAX_SLICES: u32 = 20_000;
    let mut slices = 0u32;
    let mut last_outcome = None;
    loop {
        if slices >= MAX_SLICES {
            break;
        }
        match runtime.run_one_slice(
            &mut executor,
            JitInstanceId::from_raw(1),
            200_000,
            &mut kernel,
        ) {
            Ok(Some(outcome)) => {
                slices += 1;
                pump_kernel(&mut runtime, &mut kernel);
                // Erro terminal para a thread: para a sonda. `Exited`/`Blocked`
                // continuam enquanto houver outra thread READY (pthread).
                let terminal = matches!(
                    outcome,
                    DispatchOutcome::Stopped { .. }
                        | DispatchOutcome::GuestException { .. }
                        | DispatchOutcome::HostFault { .. }
                );
                last_outcome = Some(outcome);
                if terminal {
                    break;
                }
            }
            // Nenhuma thread READY: pode haver futex com deadline (timeout).
            // Dorme até o próximo deadline, expira e tenta de novo.
            Ok(None) => {
                let Some(deadline) = kernel.next_wait_deadline() else {
                    break;
                };
                let now = kernel.now_ns();
                if deadline > now {
                    std::thread::sleep(std::time::Duration::from_nanos(deadline - now));
                }
                pump_kernel(&mut runtime, &mut kernel);
                if runtime.scheduler.ready_len() == 0 {
                    break;
                }
            }
            Err(err) => {
                eprintln!("run_one_slice => {err:?}");
                break;
            }
        }
    }

    eprintln!(
        "linker_entry={linker_entry:#x} probe_entry={probe_entry:#x} slices={slices} last_outcome={last_outcome:?}"
    );
    eprintln!("stdout: {:?}", String::from_utf8_lossy(&kernel.stdout));
    eprintln!("stderr: {:?}", String::from_utf8_lossy(&kernel.stderr));
    eprintln!("unsupported: {:?}", kernel.unsupported);
    if let Ok(c) = runtime.scheduler.context(tid) {
        eprintln!(
            "regs: pc={:#x} sp={:#x} x0={:#x} x8={:#x}",
            c.pc,
            c.sp,
            c.x0(),
            c.x[8]
        );
    } else {
        eprintln!("regs: (thread já coletada)");
    }
    // Em falha de decodificação do JIT, mostra as instruções ao redor do PC.
    if let Some(DispatchOutcome::GuestException {
        thread_id,
        exception,
    }) = &last_outcome
    {
        if let Ok(c) = runtime.scheduler.context(*thread_id) {
            eprintln!(
                "fault thread={thread_id:?} {exception:?} pc={:#x} lr={:#x} sp={:#x} fp={:#x} tpidr={:#x} x0..x5={:x?} x8={:#x}",
                c.pc, c.x[30], c.sp, c.x[29], c.tpidr_el0,
                &c.x[0..6], c.x[8]
            );
            let sp = c.sp & !7;
            let mut stack = [0u8; 128];
            if runtime.memory.read_bytes(sp, &mut stack).is_ok() {
                let words: Vec<u64> = stack
                    .chunks(8)
                    .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                    .collect();
                eprintln!("fault stack @ {sp:#x}: {:016x?}", words);
            }
            let lr = c.x[30];
            if lr >= 16 {
                let mut code = [0u8; 32];
                if runtime.memory.read_bytes(lr - 16, &mut code).is_ok() {
                    let w: Vec<u32> = code
                        .chunks(4)
                        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                        .collect();
                    eprintln!("fault code @ lr-16 {:#x}: {w:08x?}", lr - 16);
                }
            }
            for (name, addr) in [("x0", c.x[0]), ("x1", c.x[1])] {
                if (16..(1u64 << 34)).contains(&addr) {
                    let mut b = [0u8; 32];
                    if runtime.memory.read_bytes(addr, &mut b).is_ok() {
                        let w: Vec<u64> = b
                            .chunks(8)
                            .map(|x| u64::from_le_bytes(x.try_into().unwrap()))
                            .collect();
                        eprintln!("fault *{name} @ {addr:#x}: {w:016x?}");
                    }
                }
            }
        }
    }
    if let Some(DispatchOutcome::GuestException {
        exception: GuestException::Unhandled { pc, .. },
        ..
    }) = &last_outcome
    {
        eprintln!(
            "protection @ {pc:#x}: {:?}",
            runtime.memory.protection(pc & !0xfff)
        );
        let start = pc.saturating_sub(8) & !3;
        let page = start & !0xfff;
        if let Some(ptr) = runtime.memory.page_host_ptr(page) {
            let off = (start - page) as usize;
            let mut b = [0u8; 16];
            // SAFETY: página mapeada; leitura crua p/ diagnóstico de opcode.
            unsafe {
                std::ptr::copy_nonoverlapping(ptr.add(off), b.as_mut_ptr(), 16);
            }
            let w: Vec<u32> = b
                .chunks(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
                .collect();
            eprintln!("insn dump @ {start:#x}: {w:08x?} (pc={pc:#x})");
        }
    }
    if std::env::var_os("HB_PROBE_MAPS").is_some() {
        let mut run: Option<(u64, u64, PageProtection)> = None;
        for (addr, _ptr, prot) in runtime.memory.iter_pages() {
            match run {
                Some((start, end, p)) if end == addr && p == prot => {
                    run = Some((start, addr + 0x1000, p))
                }
                Some((start, end, p)) => {
                    eprintln!(
                        "map {start:#x}-{end:#x} {}{}{}",
                        if p.read { "r" } else { "-" },
                        if p.write { "w" } else { "-" },
                        if p.exec { "x" } else { "-" }
                    );
                    run = Some((addr, addr + 0x1000, prot));
                }
                None => run = Some((addr, addr + 0x1000, prot)),
            }
        }
        if let Some((start, end, p)) = run {
            eprintln!(
                "map {start:#x}-{end:#x} {}{}{}",
                if p.read { "r" } else { "-" },
                if p.write { "w" } else { "-" },
                if p.exec { "x" } else { "-" }
            );
        }
        for (start, len) in kernel.reservations_snapshot() {
            eprintln!("reserve {start:#x}+{len:#x}");
        }
        let pcs = executor.last_trace_pcs(40);
        let s: Vec<String> = pcs.iter().map(|p| format!("{p:#x}")).collect();
        eprintln!("trace tail: {}", s.join(" "));
    }
    let n_tail = std::env::var("HB_PROBE_TAIL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(14usize);
    let tail = kernel.call_log.len().saturating_sub(n_tail);
    for (nr, args) in &kernel.call_log[tail..] {
        eprintln!(
            "  syscall {nr} ({:#x}, {:#x}, {:#x}, {:#x})",
            args[0], args[1], args[2], args[3]
        );
    }

    let exit_code = runtime.scheduler.info(tid).ok().and_then(|i| i.exit_code);
    ProbeOutput {
        outcome: last_outcome,
        slices,
        stdout: kernel.stdout,
        stderr: kernel.stderr,
        unsupported: kernel.unsupported,
        tid,
        exit_code,
        log_raw: kernel.android_log_raw.clone(),
        logs: kernel.android_logs.clone(),
    }
}

#[test]
fn linker64_loads_dynamic_probe() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/dyn_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);

    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 7
        }),
        "linker64+libc deveriam chegar ao _start do probe e sair com 7 (stderr={:?})",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
    assert!(out.stdout.is_empty());
    assert_eq!(out.exit_code, Some(7));
}

#[test]
fn linker64_loads_libc_probe_using_malloc_write_exit() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/dyn_libc_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!("slices={} exit={:?}", out.slices, out.exit_code);

    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 9
        }),
        "probe da libc deveria sair com 9 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.stdout,
        vec![b'A'; 16],
        "write(1, p, 16) via libc deveria emitir 16 'A'"
    );
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn linker64_loads_pthread_probe_with_clone_and_futex() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // pthread_create (clone) + pthread_join (futex no tid do filho, acordado
    // por CLONE_CHILD_CLEARTID no exit do filho); worker escreve "B".
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/dyn_pthread_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );

    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 13
        }),
        "probe pthread deveria sair com 13 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"B", "worker deveria ter escrito 'B'");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn elf_test_fixture_exercises_tls_phdr_and_dlopen() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // "hb-elf-test": TLS initial-exec (__thread), ponteiro global p/ função da
    // libc (reloc de dados), malloc/free, dlopen de erro + dlerror, dlopen
    // libz + dlsym, dl_iterate_phdr. Saída esperada:
    //   "OK\n<zlibVersion>\nelf-test ok\n"; exit(0).
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/elf_test_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    eprintln!(
        "slices={} exit={:?} stdout={stdout:?}",
        out.slices, out.exit_code
    );

    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 0
        }),
        "elf-test deveria sair com 0 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        stdout
    );
    assert!(stdout.starts_with("OK\n"), "saída inesperada: {stdout:?}");
    assert!(
        stdout.contains("maps ok\n"),
        "faltou a linha 'maps ok' (/proc/self/maps dinâmico): {stdout:?}"
    );
    assert!(
        stdout.contains("dladdr ok\n"),
        "faltou a linha 'dladdr ok' (dladdr/dlsym RTLD_DEFAULT): {stdout:?}"
    );
    assert!(
        stdout.contains("proc ok\n"),
        "faltou a linha 'proc ok' (/proc/self/status e cmdline): {stdout:?}"
    );
    assert!(
        stdout.contains("elf-test ok\n"),
        "faltou a linha final 'elf-test ok': {stdout:?}"
    );
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn crt_probe_runs_init_array_printf_and_fini_array() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // Construtor (init_array) escreve "I\n" antes do _start; _start usa printf
    // ("M:%d\n" → stdio com flush no exit); exit(15) chama o destructor ("D\n").
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/crt_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    eprintln!(
        "slices={} exit={:?} stdout={stdout:?}",
        out.slices, out.exit_code
    );

    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 15
        }),
        "crt probe deveria sair com 15 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        stdout
    );
    assert!(stdout.contains("I\n"), "construtor não rodou: {stdout:?}");
    assert!(stdout.contains("M:42\n"), "printf não saiu: {stdout:?}");
    assert!(stdout.contains("D\n"), "destructor não rodou: {stdout:?}");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn libc_io_probe_uses_snprintf_stdio_and_qsort() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // snprintf + fopen/fread/fclose em /system/build.prop + qsort com callback.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/libc_io_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 16
        }),
        "libc-io deveria sair com 16 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"io ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn signal_probe_installs_handler_and_receives_sigusr1() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // signal(SIGUSR1, handler) -> raise(SIGUSR1) -> handler roda e retorna
    // (rt_sigreturn pelo __restore_rt da libc) -> fluxo continua.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/signal_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 17
        }),
        "signal probe deveria sair com 17 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"sig ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn mutex_probe_contends_pthread_mutex_between_two_workers() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // 2 workers x 50x { lock; counter++; sched_yield(); unlock } — contenção
    // real no futex do pthread_mutex (WAIT_BITSET/WAKE) + join.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/mutex_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 18
        }),
        "mutex probe deveria sair com 18 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"mutex ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn dir_probe_lists_sysroot_directories_with_readdir() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // opendir/readdir/closedir (getdents64): /system/lib64 tem libc.so/libm.so/
    // libz.so, /system/bin tem linker64, diretório inexistente devolve NULL.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/dir_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 19
        }),
        "dir probe deveria sair com 19 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"dir ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn cond_probe_wakes_waiters_with_signal_and_broadcast() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // pthread_cond_wait/signal (1 waiter) e broadcast (2 waiters): futex do
    // condvar + re-aquisição do mutex no retorno.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/cond_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 20
        }),
        "cond probe deveria sair com 20 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"cond ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn cxx_probe_throws_and_catches_with_libcxx_unwinder() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // Exceções C++ com libc++.so: throw/catch de int/double/objeto, rethrow,
    // unwind por 3 frames com destrutores de locais (libc++ + _Unwind_* da libc).
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/cxx_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 21
        }),
        "cxx probe deveria sair com 21 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"cxx ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn crypto_probe_dlopens_libcrypto_and_computes_sha256() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // dlopen("libcrypto.so") (biblioteca real da AOSP, ~1.1 MiB, milhares de
    // relocs + constructors) + dlsym("SHA256")/"OpenSSL_version".
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/crypto_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 22
        }),
        "crypto probe deveria sair com 22 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"crypto ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn time_probe_checks_clocks_nanosleep_and_cond_timedwait() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // clock_gettime/gettimeofday reais, nanosleep virtual (adianta 50 ms),
    // pthread_cond_timedwait expirando com ETIMEDOUT (deadline MONOTONICO e
    // REALTIME) e sendo acordado por signal de outra thread.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/time_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 23
        }),
        "time probe deveria sair com 23 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"time ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn expat_probe_parses_xml_with_callbacks_into_probe_code() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // dlopen("libexpat.so") + callbacks do probe chamados pela biblioteca
    // (start/end element), atributos, parse em 2 pedaços e XML malformado.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/expat_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 24
        }),
        "expat probe deveria sair com 24 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"expat ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn pipe_probe_blocks_readers_writers_and_handles_nonblock_eof_epipe() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // pipe2: basico, O_NONBLOCK/EAGAIN + F_GETFL, leitura bloqueante entre
    // threads, escrita de 100 KB bloqueante drenada pelo leitor, EOF, EPIPE.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/pipe_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 25
        }),
        "pipe probe deveria sair com 25 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"pipe ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn event_probe_exercises_eventfd_and_poll_with_timeouts() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // eventfd (basico/O_NONBLOCK/EFD_SEMAPHORE/leitura bloqueante) +
    // poll/ppoll (timeout, acordado por pipe, multiplos fds, POLLHUP/POLLNVAL).
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/event_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 26
        }),
        "event probe deveria sair com 26 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"ev ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn epoll_probe_adds_mods_dels_and_waits_on_pipe_and_eventfd() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // epoll_create1/epoll_ctl(ADD/MOD/DEL)/epoll_wait: pipe e eventfd prontos
    // (1 e 2 eventos), EPOLLOUT imediato, timeout, bloqueio acordado por
    // worker, EPOLLHUP, EEXIST/ENOENT.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/epoll_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 27
        }),
        "epoll probe deveria sair com 27 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"epoll ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn png_probe_dlopens_cxx_library_and_resolves_dependencies() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // dlopen("libpng.so") carrega a cadeia libpng -> libc++.so + libz.so;
    // dlsym no handle encontra png_access_version_number/png_sig_cmp e,
    // pelas dependências, crc32/zlibVersion (CRC de "123456789").
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/png_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 28
        }),
        "png probe deveria sair com 28 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"png ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn socket_probe_exercises_unix_socketpair_stream_and_dgram() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // socketpair AF_UNIX stream/dgram: I/O bidirecional, shutdown/EOF/EPIPE,
    // recv bloqueante entre threads, poll/epoll readiness, datagramas com
    // fronteiras/truncamento, SO_TYPE, SOCK_NONBLOCK/EAGAIN.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/socket_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 29
        }),
        "socket probe deveria sair com 29 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"sock ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn unix_probe_binds_listens_accepts_and_connects_by_path_and_abstract() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // AF_UNIX por caminho: stream (bind/listen/accept bloqueante + backlog +
    // poll), datagram (sendto por caminho + connect), namespace abstrato.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/unix_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 30
        }),
        "unix probe deveria sair com 30 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"unix ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn proc_probe_reads_synthetic_proc_files_and_thread_names() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // /proc/self/{stat,statm,limits,status,comm}, /proc/self/task/<tid>/comm,
    // pthread_setname_np/getname_np, prctl PR_SET/GET_NAME, sysinfo/getrusage.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/proc_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 31
        }),
        "proc probe deveria sair com 31 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"proc ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn sig2_probe_checks_masks_pending_kill_and_altstack() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // sigprocmask bloqueia SIGUSR1 (pendente), SIG_UNBLOCK entrega na hora;
    // raise/kill/tkill; ESRCH; sigaltstack real com SA_ONSTACK/SS_ONSTACK.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/sig2_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 32
        }),
        "sig2 probe deveria sair com 32 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"sig2 ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn scm_probe_sends_and_receives_fds_with_sendmsg_recvmsg() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // sendmsg/recvmsg com SCM_RIGHTS (1 e 2 fds), scatter/gather por iovecs,
    // controle por mensagem (stream e dgram), sem vazar entre mensagens.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/scm_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 33
        }),
        "scm probe deveria sair com 33 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"scm ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn sig3_probe_delivers_signals_to_another_thread() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // tkill(worker_tid, sig): worker bloqueado em read e acordado com o
    // handler rodando nele; com o sinal bloqueado fica pendente e e entregue
    // no desbloqueio.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/sig3_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 34
        }),
        "sig3 probe deveria sair com 34 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"sig3 ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn sigwait_probe_tests_sigtimedwait_sigwait_sigsuspend_and_sigqueue() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // sigtimedwait (timeout EAGAIN e acordado por tkill cross-thread),
    // sigwait, sigsuspend (restaura mascara), sigqueue/sigwaitinfo com
    // SI_QUEUE/si_value, EINVAL para SIGKILL no set.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/sigwait_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 35
        }),
        "sigwait probe deveria sair com 35 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"sigwait ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn misc_probe_covers_umask_cwd_rlimits_devices_statx_and_sched() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // umask, getcwd/chdir, getrlimit/setrlimit/prlimit64, /dev/urandom|
    // random|zero, statx, sched_setscheduler/getparam, getpgid/setsid.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/misc_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 36
        }),
        "misc probe deveria sair com 36 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"misc ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn pi_probe_exercises_futex_pi_and_robust_owner_death() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // pthread PRIO_INHERIT (LOCK_PI do bionic), raw LOCK_PI/UNLOCK_PI/
    // TRYLOCK_PI (EDEADLK/EAGAIN/ETIMEDOUT), robust death (EOWNERDEAD).
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/pi_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 37
        }),
        "pi probe deveria sair com 37 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"pi ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn inet_probe_exercises_tcp_and_udp_loopback() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // AF_INET loopback: TCP bind(porta 0)/listen/connect/accept + troca de
    // dados; UDP bind/sendto/recvfrom com remetente + connect; erros.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/inet_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 38
        }),
        "inet probe deveria sair com 38 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"inet ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn proc2_probe_forks_waits_and_execs_static_binary() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // Instala o ELF estatico de exec no sysroot (asset de teste, fora do repo).
    let exec_bytes: &[u8] = include_bytes!("../../../tests/fixtures/exec_static_aarch64.elf");
    let dest = root.join("system").join("bin").join("hb_exec_test.elf");
    std::fs::write(&dest, exec_bytes).expect("instalar hb_exec_test.elf no sysroot");

    // fork-like via clone (filho escreve "kid" e sai 7) + wait4 bloqueante;
    // wait4 repetido/WNOHANG sem filhos -> ECHILD; execve estatico na main
    // escreve "exec ok" e sai 39.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/proc2_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 39
        }),
        "proc2 probe deveria sair com 39 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"kid\nexec ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn sig4_probe_checks_sigpipe_and_fatal_default_signals() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // SIGPIPE com handler (write -> handler + -EPIPE), SIG_IGN, filho morre
    // por SIGTERM (wait4 sinalizado), worker morre por tkill cross-thread e
    // main morre por SIGPIPE default (exit 141).
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/sig4_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 141
        }),
        "sig4 probe deveria sair com 141 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"p1\np2\np3\np4\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn sig5_probe_checks_sa_siginfo_by_origin() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // SA_SIGINFO: kill=SI_USER, tkill=SI_TKILL, SIGPIPE de write=SI_KERNEL+
    // EPIPE, sigqueue=SI_QUEUE+si_value; pendente cross-thread guarda origem.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/sig5_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 40
        }),
        "sig5 probe deveria sair com 40 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"siginfo ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn proc3_probe_fork_cow_and_child_execve() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let exec_bytes: &[u8] = include_bytes!("../../../tests/fixtures/exec_static_aarch64.elf");
    let dest = root.join("system").join("bin").join("hb_exec_test.elf");
    std::fs::write(&dest, exec_bytes).expect("instalar hb_exec_test.elf no sysroot");

    // fork() da libc com snapshot COW por processo: escrita do filho nao
    // vaza; execve no filho nao troca a imagem do pai.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/proc3_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 42
        }),
        "proc3 probe deveria sair com 42 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"kid\nexec ok\nproc3 ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn proc4_probe_child_execve_dynamic_and_per_process_mm_arenas() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // Instala o probe dinâmico (PIE + linker64 + libc) como alvo do execve.
    let dyn_bytes: &[u8] = include_bytes!("../../../tests/fixtures/dyn_libc_probe_aarch64.elf");
    let dest = root.join("system").join("bin").join("hb_exec_dyn_test.elf");
    let tmp = root
        .join("system")
        .join("bin")
        .join("hb_exec_dyn_test.elf.tmp");
    std::fs::write(&tmp, dyn_bytes).expect("gravar hb_exec_dyn_test.elf");
    std::fs::rename(&tmp, &dest).expect("instalar hb_exec_dyn_test.elf no sysroot");

    // fork() + execve de um binário dinâmico: o kernel carrega o PIE e o
    // linker64 (PT_INTERP); o filho imprime "A"×16 e sai 9; o pai segue com
    // a própria memória e arenas de mm.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/proc4_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 43
        }),
        "proc4 probe deveria sair com 43 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"AAAAAAAAAAAAAAAAproc4 ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn log_probe_liblog_captures_android_log_messages() {
    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // liblog.so real: dlopen + __android_log_write/__android_log_print/
    // __android_log_buf_write → socket AF_UNIX dgram conectado ao logd
    // virtual do kernel (/dev/socket/logdw).
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/log_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} logs={}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        out.log_raw.len()
    );
    for (i, m) in out.log_raw.iter().enumerate() {
        let hex: String = m.iter().map(|b| format!("{b:02x}")).collect();
        eprintln!("log[{i}] len={} hex={hex}", m.len());
    }
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 44
        }),
        "log probe deveria sair com 44 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"log ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
    assert_eq!(out.log_raw.len(), 3, "três chamadas de log → 3 datagramas");
    assert_eq!(out.logs.len(), 3, "mensagens parseadas: {:?}", out.logs);
    assert_eq!(
        out.logs[0],
        AndroidLog {
            id: 0,
            priority: 4,
            pid: 1000,
            sec: out.logs[0].sec,
            nsec: out.logs[0].nsec,
            tag: "hbtag".to_string(),
            message: "hello log".to_string(),
        }
    );
    assert_eq!(out.logs[1].tag, "hbtag");
    assert_eq!(out.logs[1].priority, 5);
    assert_eq!(out.logs[1].message, "value=42");
    assert_eq!(out.logs[2].id, 3);
    assert_eq!(out.logs[2].priority, 6);
    assert_eq!(out.logs[2].tag, "hbbuf");
    assert_eq!(out.logs[2].message, "system msg");
    assert!(out.logs[0].sec >= 1_700_000_000);
    assert!(out
        .log_raw
        .iter()
        .any(|m| contains(m, b"hbtag") && contains(m, b"hello log")));
}

#[test]
fn linker64_loads_multi_needed_probe_with_dlopen() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // DT_NEEDED: libc.so, libm.so, libdl.so, liblog.so; chama sin() da libm,
    // dlopen("libz.so") + dlsym("zlibVersion") via libdl, imprime a versão e
    // sai com 11 (98/97/96 = falha em sin/dlopen/dlsym).
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/dyn_multi_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    eprintln!(
        "slices={} exit={:?} stdout={stdout:?}",
        out.slices, out.exit_code
    );

    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 11
        }),
        "probe multi-NEEDED deveria sair com 11 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        stdout
    );
    assert!(
        !stdout.is_empty() && stdout.contains('.') && stdout.len() < 40,
        "zlibVersion() deveria imprimir a versão (ex.: 1.2.x), veio {stdout:?}"
    );
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn syslibs_probe_dlopens_real_system_libraries() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/syslibs_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 45
        }),
        "syslibs probe deveria sair com 45 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.stdout,
        concat!(
            "liblog.so:ok\nlibcutils.so:ok\nlibutils.so:ok\nlibbase.so:ok\n",
            "libziparchive.so:ok\nlibssl.so:ok\nlibcrypto.so:ok\nlibvulkan.so:ok\n",
            "libnativewindow.so:ok\nlibEGL.so:ok\nlibGLESv2.so:ok\nlibbinder.so:ok\n",
            "syslibs ok\n"
        )
        .as_bytes()
    );
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn sig6_probe_job_control_stop_cont_wait4() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/sig6_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 46
        }),
        "sig6 probe deveria sair com 46 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"cont\ntstp\nign\nsig6 ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn segv_probe_synchronous_memory_faults() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/segv_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 47
        }),
        "segv probe deveria sair com 47 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"segv ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn ucontext_probe_sa_siginfo_frame_allows_skip_and_reg_override() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/ucontext_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 48
        }),
        "ucontext probe deveria sair com 48 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"ucontext ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn vfs_probe_write_ops_on_writable_sysroot_tmp() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let _tmp_guard = DATA_TMP_LOCK.lock().unwrap();
    let data_dir = root.join("data");
    let data_existed = data_dir.exists();
    std::fs::create_dir_all(root.join("data").join("local").join("tmp"))
        .expect("criar /data/local/tmp do sysroot");
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/vfs_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    // Limpa o que a sonda criou antes de checar asserções.
    if !data_existed {
        let _ = std::fs::remove_dir_all(&data_dir);
    } else {
        let _ = std::fs::remove_dir_all(
            root.join("data")
                .join("local")
                .join("tmp")
                .join("hb_vfs_dir"),
        );
    }
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 49
        }),
        "vfs probe deveria sair com 49 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"vfs ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn fd_probe_per_process_fd_tables_and_cloexec() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // Instala o helper estático que verifica FD_CLOEXEC após execve.
    let helper: &[u8] = include_bytes!("../../../tests/fixtures/fd_exec_helper_aarch64.elf");
    let dest = root.join("system").join("bin").join("hb_fd_exec_test.elf");
    std::fs::write(&dest, helper).expect("instalar hb_fd_exec_test.elf no sysroot");

    let _tmp_guard = DATA_TMP_LOCK.lock().unwrap();
    let data_dir = root.join("data");
    let data_existed = data_dir.exists();
    std::fs::create_dir_all(root.join("data").join("local").join("tmp"))
        .expect("criar /data/local/tmp do sysroot");
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/fd_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    let _ = std::fs::remove_file(
        root.join("data")
            .join("local")
            .join("tmp")
            .join("hb_fd_test"),
    );
    if !data_existed {
        let _ = std::fs::remove_dir_all(&data_dir);
    }
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 50
        }),
        "fd probe deveria sair com 50 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"fd ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn cow_probe_fork_per_page_cow_jit_and_kernel_writes() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/cow_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 51
        }),
        "cow probe deveria sair com 51 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"cow ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn proc5_probe_per_process_proc_self_exe_cmdline_status_stat() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let helper: &[u8] = include_bytes!("../../../tests/fixtures/proc_exe_helper_aarch64.elf");
    let dest = root.join("system").join("bin").join("hb_proc_exe_test.elf");
    std::fs::write(&dest, helper).expect("instalar hb_proc_exe_test.elf no sysroot");
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/proc5_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 52
        }),
        "proc5 probe deveria sair com 52 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"proc5 ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn proc6_probe_per_process_cwd_umask_rlimit_sigactions_fork_exec() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let helper: &[u8] =
        include_bytes!("../../../tests/fixtures/proc_state_exec_helper_aarch64.elf");
    let dest = root
        .join("system")
        .join("bin")
        .join("hb_proc_state_exec.elf");
    std::fs::write(&dest, helper).expect("instalar hb_proc_state_exec.elf no sysroot");
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/proc6_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 53
        }),
        "proc6 probe deveria sair com 53 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"proc6 ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn logcat_probe_reads_virtual_logd_buffers_via_liblog() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/logcat_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 54
        }),
        "logcat probe deveria sair com 54 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"logcat ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn aosp_toybox_real_binary_runs_via_kernel_execve() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    if !root.join("system").join("bin").join("toybox").exists() {
        eprintln!(
            "skip: /system/bin/toybox ausente no sysroot (rode sysroot_from_super.py; binário AOSP real fica fora do repo)"
        );
        return;
    }
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/aosp_toybox_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 55
        }),
        "toybox probe deveria sair com 55 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"toybox hello\n/\ntoybox ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn aosp_logcat_real_binary_reads_virtual_logd() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    if !root.join("system").join("bin").join("logcat").exists() {
        eprintln!("skip: /system/bin/logcat ausente no sysroot (rode sysroot_from_super.py)");
        return;
    }
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/aosp_logcat_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    let stdout = String::from_utf8_lossy(&out.stdout);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        stdout,
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 56
        }),
        "logcat real probe deveria sair com 56 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        stdout
    );
    assert!(
        stdout.contains("hbreal"),
        "stdout sem tag hbreal: {stdout:?}"
    );
    assert!(
        stdout.contains("real log one") && stdout.contains("real log two"),
        "stdout sem as mensagens: {stdout:?}"
    );
    assert!(stdout.ends_with("aosp-logcat ok\n"));
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn aosp_sh_real_binary_runs_script_with_toybox() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    if !root.join("system").join("bin").join("sh").exists()
        || !root.join("system").join("bin").join("toybox").exists()
    {
        eprintln!("skip: /system/bin/sh ou toybox ausente no sysroot (rode sysroot_from_super.py)");
        return;
    }
    let _tmp_guard = DATA_TMP_LOCK.lock().unwrap();
    let data_dir = root.join("data");
    let data_existed = data_dir.exists();
    std::fs::create_dir_all(root.join("data").join("local").join("tmp"))
        .expect("criar /data/local/tmp do sysroot");
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/aosp_sh_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    let _ = std::fs::remove_dir_all(
        root.join("data")
            .join("local")
            .join("tmp")
            .join("hb_sh_dir"),
    );
    if !data_existed {
        let _ = std::fs::remove_dir_all(&data_dir);
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        stdout,
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 57
        }),
        "sh real probe deveria sair com 57 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        stdout
    );
    assert_eq!(stdout, "shell ok\ninner\ndata123\nsh ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn waitid_probe_siginfo_wnowait_and_blocking_stop_exit() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/waitid_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 58
        }),
        "waitid probe deveria sair com 58 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"waitid ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn signalfd_probe_reads_pending_signals_and_blocks_with_poll() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/signalfd_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 59
        }),
        "signalfd probe deveria sair com 59 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"signalfd ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn timerfd_probe_periodic_one_shot_poll_epoll_and_abstime() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/timerfd_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 60
        }),
        "timerfd probe deveria sair com 60 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"timerfd ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn procgrp_probe_process_groups_setpgid_kill_group_and_waitid_pgid() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/procgrp_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 61
        }),
        "procgrp probe deveria sair com 61 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"procgrp ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn extras_probe_memfd_seals_fallocate_ioctl_getcpu_rseq_membarrier() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/extras_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 62
        }),
        "extras probe deveria sair com 62 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"extras ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn props_probe_reads_synthetic_bionic_property_area() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/props_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 63
        }),
        "props probe deveria sair com 63 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"props ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn fileops_probe_pwrite64_and_sendfile_to_memfd_pipe_and_socket() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/fileops_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 64
        }),
        "fileops probe deveria sair com 64 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"fileops ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn shared_probe_memfd_mmap_shared_sync_on_msync_munmap_and_fork() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/shared_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 59
        }),
        "shared probe deveria sair com 59 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"shared ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn splice_probe_splice_and_tee_between_memfd_and_pipes() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/splice_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 60
        }),
        "splice probe deveria sair com 60 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"splice ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn netlink_probe_getifaddrs_over_virtual_route_netlink() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/netlink_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 61
        }),
        "netlink probe deveria sair com 61 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"netlink ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn syslibs2_probe_loads_heavy_system_libraries_and_opensl() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/syslibs2_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    let stdout = String::from_utf8_lossy(&out.stdout);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        stdout,
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 62
        }),
        "syslibs2 probe deveria sair com 62 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        stdout
    );
    assert!(stdout.ends_with("syslibs2 ok\n"));
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn props2_probe_system_property_set_updates_virtual_store_for_new_process() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let helper: &[u8] = include_bytes!("../../../tests/fixtures/props_exec_helper_aarch64.elf");
    let dest = root.join("system").join("bin").join("hb_props_test.elf");
    std::fs::write(&dest, helper).expect("instalar hb_props_test.elf no sysroot");
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/props_set_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 63
        }),
        "props2 probe deveria sair com 63 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"props2 ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn props_live_probe_updates_already_mapped_property_area() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // Area /dev/__properties__ ja mapeada (somente-leitura) e atualizada ao
    // vivo pelo property service: nova prop e mudanca de valor no mesmo
    // processo, set em filho forkado visto nele e no pai apos wait4.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/props_live_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 64
        }),
        "props-live probe deveria sair com 64 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"props-live ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn splice_block_probe_blocks_on_empty_source_and_full_dest() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // splice bloqueante entre threads: fonte pipe vazia (len/parcial/
    // off_out/EOF) e destino pipe cheio (off_in). Saida "splice-block ok\n".
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/splice_block_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 65
        }),
        "splice-block probe deveria sair com 65 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"splice-block ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

#[test]
fn ndk_probe_real_ndk_binary_runs_with_tls_threads_and_dlopen() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    // Binario compilado com o Android NDK oficial r21e (API 30, CRT/headers
    // reais): malloc/stdio, TLS __thread, pthread, dlopen libz, /proc/self e
    // build.prop.
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/ndk_probe_aarch64.elf");
    let out = run_dynamic_probe(&root, probe);
    eprintln!(
        "slices={} exit={:?} stdout={:?} stderr={:?}",
        out.slices,
        out.exit_code,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.outcome,
        Some(DispatchOutcome::Exited {
            thread_id: out.tid,
            code: 66
        }),
        "ndk probe deveria sair com 66 (stderr={:?}, stdout={:?})",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.stdout, b"ndk ok\n");
    assert!(
        out.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        out.unsupported
    );
}

fn decode_hex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let val = |c: u8| -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        }
    };
    let mut i = 0;
    while i + 1 < bytes.len() {
        out.push((val(bytes[i]) << 4) | val(bytes[i + 1]));
        i += 2;
    }
    out
}

/// Diferencial formal contra execução de referência AOSP API 30: o mesmo
/// probe dinâmico roda no nosso runtime (Dynarmic + MinimalKernel) e no
/// userland AOSP API 30 real (linker64/libc do sysroot) sobre o kernel-ranchu
/// da imagem, via qemu-system-aarch64 (`tools/aosp-ref-runner`). Compara
/// exit/stdout/stderr. Pulado se Python/qemu/kernel da imagem não existirem.
#[test]
fn g3_reference_differential_matches_aosp_api30_execution() {
    let Some(root) = sysroot_from_env() else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/aosp-ref-runner/ref_runner.py");
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let kernel = std::env::var_os("HB_AOSP_KERNEL")
        .map(PathBuf::from)
        .or_else(|| {
            local
                .as_ref()
                .map(|p| p.join("hyperbridge/aosp-30/zip/arm64-v8a/kernel-ranchu"))
        });
    let qemu = std::env::var_os("HB_QEMU_AARCH64")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\qemu\qemu-system-aarch64.exe"));
    let Some(kernel) = kernel.filter(|p| p.is_file()) else {
        eprintln!("skip: kernel-ranchu da imagem AOSP ausente");
        return;
    };
    if !qemu.is_file() || !script.is_file() {
        eprintln!("skip: qemu-system-aarch64 ou ref_runner.py ausente");
        return;
    }
    let probes: [(&str, &[u8]); 9] = [
        (
            "dyn_probe_aarch64.elf",
            include_bytes!("../../../tests/fixtures/dyn_probe_aarch64.elf"),
        ),
        (
            "dyn_libc_probe_aarch64.elf",
            include_bytes!("../../../tests/fixtures/dyn_libc_probe_aarch64.elf"),
        ),
        (
            "dyn_multi_probe_aarch64.elf",
            include_bytes!("../../../tests/fixtures/dyn_multi_probe_aarch64.elf"),
        ),
        (
            "dyn_pthread_probe_aarch64.elf",
            include_bytes!("../../../tests/fixtures/dyn_pthread_probe_aarch64.elf"),
        ),
        (
            "signal_probe_aarch64.elf",
            include_bytes!("../../../tests/fixtures/signal_probe_aarch64.elf"),
        ),
        (
            "mutex_probe_aarch64.elf",
            include_bytes!("../../../tests/fixtures/mutex_probe_aarch64.elf"),
        ),
        (
            "cond_probe_aarch64.elf",
            include_bytes!("../../../tests/fixtures/cond_probe_aarch64.elf"),
        ),
        (
            "elf_test_aarch64.elf",
            include_bytes!("../../../tests/fixtures/elf_test_aarch64.elf"),
        ),
        (
            "ndk_probe_aarch64.elf",
            include_bytes!("../../../tests/fixtures/ndk_probe_aarch64.elf"),
        ),
    ];
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
    for (name, bytes) in probes {
        let probe_path = fixture_dir.join(name);
        let out = run_dynamic_probe(&root, bytes);
        let runtime_exit = out.exit_code.unwrap_or(-1);
        let runtime_stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let runtime_stderr = String::from_utf8_lossy(&out.stderr).to_string();
        let ref_out = std::process::Command::new("python")
            .arg(&script)
            .arg("--probe")
            .arg(&probe_path)
            .arg("--sysroot")
            .arg(&root)
            .arg("--kernel")
            .arg(&kernel)
            .arg("--qemu")
            .arg(&qemu)
            .arg("--plain")
            .arg("--timeout")
            .arg("120")
            .output()
            .expect("executar ref_runner.py");
        assert!(
            ref_out.status.success(),
            "ref_runner falhou para {name}: {}",
            String::from_utf8_lossy(&ref_out.stderr)
        );
        let text = String::from_utf8_lossy(&ref_out.stdout);
        let mut ref_exit = -1i32;
        let mut ref_stdout = Vec::new();
        let mut ref_stderr = Vec::new();
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("exit=") {
                ref_exit = v.trim().parse().unwrap_or(-1);
            } else if let Some(v) = line.strip_prefix("stdout_hex=") {
                ref_stdout = decode_hex(v.trim());
            } else if let Some(v) = line.strip_prefix("stderr_hex=") {
                ref_stderr = decode_hex(v.trim());
            }
        }
        eprintln!(
            "ref-diff {name}: runtime(exit={runtime_exit}, out={runtime_stdout:?}) vs aosp(exit={ref_exit}, out={:?})",
            String::from_utf8_lossy(&ref_stdout)
        );
        assert_eq!(runtime_exit, ref_exit, "{name}: exit divergente");
        assert_eq!(
            out.stdout, ref_stdout,
            "{name}: stdout divergente do AOSP API 30"
        );
        assert_eq!(
            runtime_stderr.as_bytes(),
            ref_stderr.as_slice(),
            "{name}: stderr divergente do AOSP API 30"
        );
        assert!(
            out.unsupported.is_empty(),
            "{name}: syscalls não implementadas: {:?}",
            out.unsupported
        );
    }
}
