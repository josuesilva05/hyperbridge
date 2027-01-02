//! Sonda G3 (requer `HB_AOSP_SYSROOT`; sem a variável o teste é pulado):
//! roda o `linker64` real da imagem AOSP API 30 sob Dynarmic + MinimalKernel
//! tentando carregar `dyn_probe_aarch64.elf` (PT_INTERP=`/system/bin/linker64`,
//! DT_NEEDED=`libc.so`) e chegar ao `exit(7)` do probe.
//!
//! Uso:
//!   $env:HB_AOSP_SYSROOT="$env:LOCALAPPDATA\hyperbridge\aosp-30\sysroot"
//!   cargo test -p hyperbridge-runtime --features dynarmic --test g3_linker_probe -- --nocapture
#![cfg(all(windows, feature = "dynarmic"))]

use std::path::PathBuf;

use hyperbridge_core::{GuestCpuContext, JitInstanceId};
use hyperbridge_cpu::{DynarmicExecutor, DynarmicMonitor};
use hyperbridge_memory::PageProtection;
use hyperbridge_runtime::Runtime;
use hyperbridge_syscall::MinimalKernel;

const MAIN_BIAS: u64 = 0x1000_0000;
/// Bias do linker64: precisa ser != 0 porque AT_BASE==0 faz o bionic interpretar
/// "linker executado sozinho" (usa AT_PHDR como phdr do próprio linker e não
/// faz a self-relocation/ifuncs dele). Fica entre o probe e a pilha e acima de
/// `MMAP_START` (0x2000_0000, faixa do mmap anônimo do kernel).
const LINKER_BIAS: u64 = 0x3000_0000;
const STACK_BASE: u64 = 0x3FFF_0000;
const STACK_TOP: u64 = 0x3FFF_1F00;
/// Layout estilo Linux: `argc` em `STACK_TOP`, `argv` em +8, terminador do
/// `argv` em +0x10, terminador do `envp` em +0x18 e o `auxv` logo em seguida
/// (+0x20) — o linker calcula o auxv caminhando argv/envp. Fica ACIMA do SP
/// inicial (a pilha cresce para baixo); 19 pares ocupam 304 B (até +0x150).
const AUXV_BASE: u64 = STACK_TOP + 0x20;
const RANDOM_ADDR: u64 = 0x3FFF_2D80;
const EXECFN_ADDR: u64 = 0x3FFF_2E00;

fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}
fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

#[test]
fn linker64_loads_dynamic_probe() {
    let Some(root) = std::env::var_os("HB_AOSP_SYSROOT") else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let root = PathBuf::from(root);
    let linker_bytes =
        std::fs::read(root.join("system").join("bin").join("linker64")).expect("linker64");
    let probe: &[u8] = include_bytes!("../../../tests/fixtures/dyn_probe_aarch64.elf");

    let mut runtime = Runtime::new().unwrap();

    // linker64 (ET_DYN, p_vaddr base 0) em LINKER_BIAS; probe PIE em MAIN_BIAS.
    let linker_entry =
        hyperbridge_elf::load_at(&mut runtime.memory, &linker_bytes, LINKER_BIAS).unwrap();
    let probe_entry = hyperbridge_elf::load_at(&mut runtime.memory, probe, MAIN_BIAS).unwrap();

    // Cabeçalho do probe p/ auxv: e_phoff, e_phentsize, e_phnum.
    let e_phoff = rd_u64(probe, 32);
    let e_phentsize = rd_u16(probe, 54);
    let e_phnum = rd_u16(probe, 56);

    // Pilha inicial (4 páginas RW: 0x3FFF_0000..0x3FFF_4000).
    runtime
        .memory
        .map_zeroed(STACK_BASE, 0x4000, PageProtection::READ_WRITE)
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
    let mut kernel = MinimalKernel::new().with_sysroot(&root);
    kernel.trace_calls = true;

    // Laço manual (com log amostrado por fatia) para depuração do bring-up.
    // Cada fatia termina num svc, então o linker precisa de muitas fatias.
    const MAX_SLICES: u32 = 5000;
    let mut slices = 0u32;
    let mut last_outcome = None;
    loop {
        match runtime.run_one_slice(
            &mut executor,
            JitInstanceId::from_raw(1),
            200_000,
            &mut kernel,
        ) {
            Ok(Some(outcome)) => {
                slices += 1;
                let done = !matches!(
                    outcome,
                    hyperbridge_dispatcher::DispatchOutcome::Ready { .. }
                );
                if slices <= 8 || slices >= 70 || done {
                    let pc_now = runtime.scheduler.context(tid).map(|c| c.pc).unwrap_or(0);
                    let x0 = runtime.scheduler.context(tid).map(|c| c.x0()).unwrap_or(0);
                    eprintln!("slice {slices}: pc={pc_now:#x} x0={x0:#x} outcome={outcome:?}");
                }
                last_outcome = Some(outcome);
                if done || slices >= MAX_SLICES {
                    break;
                }
            }
            other => {
                eprintln!("run_one_slice => {other:?}");
                break;
            }
        }
    }
    eprintln!("slices={slices}");

    // Diagnóstico sempre impresso (rode com --nocapture).
    eprintln!("linker_entry={linker_entry:#x} probe_entry={probe_entry:#x}");
    eprintln!("last_outcome: {last_outcome:?}");
    eprintln!("stdout: {:?}", String::from_utf8_lossy(&kernel.stdout));
    eprintln!("stderr: {:?}", String::from_utf8_lossy(&kernel.stderr));
    eprintln!("unsupported: {:?}", kernel.unsupported);
    eprintln!("scheduler state: {:?}", runtime.scheduler.info(tid));
    if let Ok(c) = runtime.scheduler.context(tid) {
        eprintln!(
            "regs at stop: pc={:#x} sp={:#x} x30(lr)={:#x} x0={:#x} x1={:#x} x2={:#x} x8={:#x}",
            c.pc,
            c.sp,
            c.x[30],
            c.x0(),
            c.x[1],
            c.x[2],
            c.x[8]
        );
        eprintln!("x19..x28: {:x?}", &c.x[19..=28]);
        eprintln!("x0..x18: {:x?}", &c.x[0..=18]);
        eprintln!("x29={:#x}", c.x[29]);
        eprintln!(
            "GOT[strlen] em {:#x} = {:#x}",
            LINKER_BIAS + 0xeb448,
            runtime.memory.read_u64(LINKER_BIAS + 0xeb448).unwrap_or(0)
        );
        let auxv_ptr = runtime.memory.read_u64(LINKER_BIAS + 0xecf70).unwrap_or(0);
        eprintln!("shared_globals->auxv = {auxv_ptr:#x} (esperado {AUXV_BASE:#x})");
        for i in 0..4u64 {
            let t = runtime.memory.read_u64(AUXV_BASE + 16 * i).unwrap_or(0);
            let v = runtime.memory.read_u64(AUXV_BASE + 16 * i + 8).unwrap_or(0);
            eprintln!("auxv[{i}] type={t:#x} val={v:#x}");
        }
        // Caminhada pela cadeia de frame pointers (x29) p/ ver o call stack.
        let mut fp = c.x[29];
        for depth in 0..16 {
            if fp == 0 || fp >= STACK_BASE + 0x4000 || fp < STACK_BASE {
                break;
            }
            let next_fp = runtime.memory.read_u64(fp).unwrap_or(0);
            let lr = runtime.memory.read_u64(fp + 8).unwrap_or(0);
            eprintln!("frame {depth}: fp={fp:#x} lr={lr:#x}");
            fp = next_fp;
        }
    }
    let tail = kernel.call_log.len().saturating_sub(40);
    for (nr, args) in &kernel.call_log[tail..] {
        eprintln!(
            "  syscall {nr} ({:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x})",
            args[0], args[1], args[2], args[3], args[4], args[5]
        );
    }
    let _ = tid;
}
