//! Sonda G4: probe PIE dinâmico AArch64 chama EGL/GLES via libEGL.so/
//! libGLESv2.so stubs (`svc #1` HLE) -> `GfxHle` -> ANGLE no host, desenha um
//! triângulo, lê pixels e sai com 77.
//!
//! Requer `HB_AOSP_SYSROOT` (para o `linker64` real) e ANGLE disponível no
//! host; sem qualquer um dos dois o teste e pulado.
#![cfg(all(windows, feature = "dynarmic"))]

use std::path::{Path, PathBuf};

use hyperbridge_core::{GuestCpuContext, GuestThreadId, JitInstanceId};
use hyperbridge_cpu::{DynarmicExecutor, DynarmicMonitor};
use hyperbridge_dispatcher::DispatchOutcome;
use hyperbridge_graphics::GfxHle;
use hyperbridge_memory::PageProtection;
use hyperbridge_runtime::{KernelGraphicsServices, Runtime};
use hyperbridge_syscall::MinimalKernel;

const MAIN_BIAS: u64 = 0x1000_0000;
const LINKER_BIAS: u64 = 0x3000_0000;
const STACK_BASE: u64 = 0x3FF0_0000;
const STACK_SIZE: u64 = 0xF_4000;
const STACK_TOP: u64 = 0x3FFF_1F00;
const AUXV_BASE: u64 = STACK_TOP + 0x20;
const RANDOM_ADDR: u64 = 0x3FFF_2D80;
const EXECFN_ADDR: u64 = 0x3FFF_2E00;

fn rd_u16(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap())
}

fn rd_u64(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
}

struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn with_fixtures(linker64: &Path, fixtures: &Path) -> Self {
        let unique = format!(
            "hb-gfx-probe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        let bin = path.join("system").join("bin");
        let lib = path.join("system").join("lib64");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::copy(linker64, bin.join("linker64")).unwrap();
        for (fixture, guest_name) in [
            ("libEGL_stub_aarch64.elf", "libEGL.so"),
            ("libGLESv2_stub_aarch64.elf", "libGLESv2.so"),
        ] {
            let src = fixtures.join("gfx").join(fixture);
            std::fs::copy(&src, lib.join(guest_name)).unwrap();
        }
        Self { path }
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn setup_initial_stack(runtime: &mut Runtime, probe: &[u8], probe_entry: u64) {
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
    runtime.memory.write_u64(STACK_TOP, 1).unwrap();
    runtime
        .memory
        .write_u64(STACK_TOP + 8, EXECFN_ADDR)
        .unwrap();
    runtime.memory.write_u64(STACK_TOP + 16, 0).unwrap();
    runtime.memory.write_u64(STACK_TOP + 24, 0).unwrap();

    let e_phoff = rd_u64(probe, 32);
    let e_phentsize = rd_u16(probe, 54);
    let e_phnum = rd_u16(probe, 56);
    let auxv: [(u64, u64); 19] = [
        (3, MAIN_BIAS + e_phoff), // AT_PHDR
        (4, e_phentsize as u64),  // AT_PHENT
        (5, e_phnum as u64),      // AT_PHNUM
        (6, 4096),                // AT_PAGESZ
        (7, LINKER_BIAS),         // AT_BASE
        (8, 0),                   // AT_FLAGS
        (9, probe_entry),         // AT_ENTRY
        (11, 0),                  // AT_UID
        (12, 0),                  // AT_EUID
        (13, 0),                  // AT_GID
        (14, 0),                  // AT_EGID
        (16, 0x80),               // AT_HWCAP
        (17, 100),                // AT_CLKTCK
        (23, 0),                  // AT_SECURE
        (25, RANDOM_ADDR),        // AT_RANDOM
        (26, 0),                  // AT_HWCAP2
        (31, EXECFN_ADDR),        // AT_EXECFN
        (0, 0),
        (0, 0),
    ];
    for (i, (key, value)) in auxv.iter().enumerate() {
        runtime
            .memory
            .write_u64(AUXV_BASE + (2 * i) as u64 * 8, *key)
            .unwrap();
        runtime
            .memory
            .write_u64(AUXV_BASE + (2 * i + 1) as u64 * 8, *value)
            .unwrap();
    }
}

fn pump_kernel(runtime: &mut Runtime, kernel: &mut MinimalKernel) {
    for req in kernel.take_pending_clones() {
        let real = runtime.spawn_thread(req.context);
        kernel.bind_clone(req.logical_tid, real);
    }
    for real in kernel.take_wake_requests() {
        if let Some(value) = kernel.take_pending_x0(real) {
            let _ = runtime.set_thread_x0(real, value as u64);
        }
        let _ = runtime.scheduler.wake(real);
    }
    kernel.expire_futex_waits(kernel.now_ns());
}

#[test]
fn guest_egl_gles_probe_renders_triangle_via_hle_and_angle() {
    let Some(sysroot) = std::env::var_os("HB_AOSP_SYSROOT").map(PathBuf::from) else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let linker_path = sysroot.join("system").join("bin").join("linker64");
    if !linker_path.is_file() {
        eprintln!("skip: linker64 ausente em {}", linker_path.display());
        return;
    }
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
    let probe = std::fs::read(fixtures.join("gfx_probe_aarch64.elf")).expect("probe fixture");
    let linker_bytes = std::fs::read(&linker_path).expect("linker64");
    let gfx = match GfxHle::new() {
        Ok(gfx) => gfx,
        Err(err) => {
            eprintln!("skip: ANGLE indisponível: {err}");
            return;
        }
    };
    let temp_root = TempRoot::with_fixtures(&linker_path, &fixtures);

    let mut runtime = Runtime::new().unwrap();
    let linker_entry =
        hyperbridge_elf::load_at(&mut runtime.memory, &linker_bytes, LINKER_BIAS).unwrap();
    let probe_entry = hyperbridge_elf::load_at(&mut runtime.memory, &probe, MAIN_BIAS).unwrap();
    setup_initial_stack(&mut runtime, &probe, probe_entry);

    let mut ctx = GuestCpuContext::with_pc(linker_entry);
    ctx.sp = STACK_TOP;
    let _tid: GuestThreadId = runtime.spawn_thread(ctx);
    let monitor = DynarmicMonitor::new(2).unwrap();
    let mut executor = DynarmicExecutor::new(&runtime.memory, Some(&monitor)).unwrap();
    let mut kernel = MinimalKernel::new().with_sysroot(&temp_root.path);
    kernel.trace_calls = std::env::var_os("HB_PROBE_TRACE").is_some();
    let mut gfx = gfx;

    const MAX_SLICES: u32 = 20_000;
    let mut slices = 0u32;
    let mut last_outcome = None;
    let mut exit_code = None;
    loop {
        if slices >= MAX_SLICES {
            break;
        }
        let mut services = KernelGraphicsServices {
            kernel: &mut kernel,
            graphics: &mut gfx,
        };
        match runtime.run_one_slice(
            &mut executor,
            JitInstanceId::from_raw(1),
            200_000,
            &mut services,
        ) {
            Ok(Some(outcome)) => {
                slices += 1;
                let done = match &outcome {
                    DispatchOutcome::Exited { code, .. } => {
                        exit_code = Some(*code);
                        true
                    }
                    DispatchOutcome::Stopped { .. }
                    | DispatchOutcome::GuestException { .. }
                    | DispatchOutcome::HostFault { .. } => true,
                    _ => false,
                };
                last_outcome = Some(outcome);
                pump_kernel(&mut runtime, &mut kernel);
                if done {
                    break;
                }
            }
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

    if std::env::var_os("HB_PROBE_TRACE").is_some() {
        let start = kernel.call_log.len().saturating_sub(32);
        eprintln!("call_log tail: {:?}", &kernel.call_log[start..]);
    }
    let stdout = String::from_utf8_lossy(&kernel.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&kernel.stderr).into_owned();
    let stats = gfx.stats();
    eprintln!(
        "g4 gfx probe: slices={slices} exit={exit_code:?} stdout={stdout:?} stderr={stderr:?} unsupported={:?} unsupported_host={:?} stats={stats:?} last={last_outcome:?}",
        kernel.unsupported, kernel.unsupported_host_calls
    );
    for log in &kernel.android_logs {
        eprintln!(
            "logd {} {:?}: {}",
            log.tag,
            log.priority,
            log.message.replace('\n', "\\n")
        );
    }
    assert_eq!(
        exit_code,
        Some(77),
        "probe falhou: stdout={stdout:?} stderr={stderr:?} unsupported={:?} unsupported_host={:?} last={last_outcome:?}",
        kernel.unsupported,
        kernel.unsupported_host_calls
    );
    assert!(stdout.contains("gfx ok"), "stdout inesperado: {stdout:?}");
    assert!(
        kernel.unsupported_host_calls.is_empty(),
        "host calls desconhecidos: {:?}",
        kernel.unsupported_host_calls
    );
    assert!(
        stats.egl_initializes >= 1,
        "EGL não inicializado: {stats:?}"
    );
    assert!(stats.shader_sources >= 2, "shaders não enviados: {stats:?}");
    assert!(stats.draws >= 1, "draw não executado: {stats:?}");
    assert!(stats.readbacks >= 1, "readback não executado: {stats:?}");
}
