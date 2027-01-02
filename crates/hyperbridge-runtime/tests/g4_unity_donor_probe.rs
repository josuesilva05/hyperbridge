//! Sonda G4 de doador Unity real (externo, fora do repo): carrega
//! `libmain.so`/`libunity.so`/`libil2cpp.so` de um APK Unity IL2CPP arm64
//! usando o harness JNI mínimo `unity_jni_probe_aarch64.elf` sobre
//! `linker64` real + Dynarmic + `MinimalKernel` com overlays VFS.
//!
//! Requer `HB_AOSP_SYSROOT` e um doador em `HB_UNITY_DONOR` (default
//! `%LOCALAPPDATA%/hyperbridge/donors/turing`) contendo
//! `lib/arm64-v8a/libmain.so` & cia. e `apex-libs/libandroidicu.so` & cia.
//! (extraídos do APEX `com.android.art.debug.apex` da imagem AOSP API 30).
//! Sem esses arquivos o teste é pulado.
#![cfg(all(windows, feature = "dynarmic"))]

use std::path::{Path, PathBuf};

use hyperbridge_core::{GuestCpuContext, JitInstanceId};
use hyperbridge_cpu::{DynarmicExecutor, DynarmicMonitor};
use hyperbridge_dispatcher::{DispatchOutcome, ExitServices};
use hyperbridge_memory::PageProtection;
use hyperbridge_runtime::Runtime;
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

fn setup_initial_stack(runtime: &mut Runtime, probe: &[u8], probe_entry: u64) {
    runtime
        .memory
        .map_zeroed(STACK_BASE, STACK_SIZE, PageProtection::READ_WRITE)
        .unwrap();
    runtime
        .memory
        .write_bytes(EXECFN_ADDR, b"/system/bin/unity_jni_probe\0")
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
        (3, MAIN_BIAS + e_phoff),
        (4, e_phentsize as u64),
        (5, e_phnum as u64),
        (6, 4096),
        (7, LINKER_BIAS),
        (8, 0),
        (9, probe_entry),
        (11, 0),
        (12, 0),
        (13, 0),
        (14, 0),
        (16, 0x80),
        (17, 100),
        (23, 0),
        (25, RANDOM_ADDR),
        (26, 0),
        (31, EXECFN_ADDR),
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

fn donor_default() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("hyperbridge/donors/turing"))
}

fn donor_has_libs(donor: &Path) -> bool {
    ["libmain.so", "libunity.so", "libil2cpp.so"]
        .iter()
        .all(|name| donor.join("lib/arm64-v8a").join(name).is_file())
        && ["libandroidicu.so", "libicui18n.so", "libicuuc.so"]
            .iter()
            .all(|name| donor.join("apex-libs").join(name).is_file())
}

#[test]
fn unity_il2cpp_donor_loads_libmain_libunity_libil2cpp_via_jni_harness() {
    let Some(sysroot) = std::env::var_os("HB_AOSP_SYSROOT").map(PathBuf::from) else {
        eprintln!("skip: HB_AOSP_SYSROOT não definido");
        return;
    };
    let donor = match std::env::var_os("HB_UNITY_DONOR") {
        Some(path) => PathBuf::from(path),
        None => match donor_default() {
            Some(path) => path,
            None => return,
        },
    };
    if !donor_has_libs(&donor) {
        eprintln!(
            "skip: doador Unity/apex-libs ausente em {}",
            donor.display()
        );
        return;
    }
    let linker_path = sysroot.join("system").join("bin").join("linker64");
    if !linker_path.is_file() {
        eprintln!("skip: linker64 ausente");
        return;
    }
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
    let probe = std::fs::read(fixtures.join("unity_jni_probe_aarch64.elf"))
        .expect("unity_jni_probe_aarch64.elf");
    let linker = std::fs::read(&linker_path).expect("linker64");
    let donor_libs = donor.join("lib/arm64-v8a");
    let apex_libs = donor.join("apex-libs");

    let mut runtime = Runtime::new().unwrap();
    let linker_entry = hyperbridge_elf::load_at(&mut runtime.memory, &linker, LINKER_BIAS).unwrap();
    let probe_entry = hyperbridge_elf::load_at(&mut runtime.memory, &probe, MAIN_BIAS).unwrap();
    setup_initial_stack(&mut runtime, &probe, probe_entry);

    let mut ctx = GuestCpuContext::with_pc(linker_entry);
    ctx.sp = STACK_TOP;
    runtime.spawn_thread(ctx);

    let mut kernel = MinimalKernel::new().with_sysroot(&sysroot).with_overlay(
        "/system/lib64/libandroid.so",
        fixtures.join("libandroid_stub_aarch64.elf"),
    );
    for lib in [
        "libandroidicu.so",
        "libnativehelper.so",
        "libicui18n.so",
        "libicuuc.so",
    ] {
        let host = apex_libs.join(lib);
        if host.is_file() {
            kernel = kernel.with_overlay(format!("/system/lib64/{lib}"), host);
        }
    }
    if !apex_libs.join("libnativehelper.so").is_file() {
        kernel = kernel.with_overlay(
            "/system/lib64/libnativehelper.so",
            fixtures.join("libnativehelper_stub_aarch64.elf"),
        );
    }
    for lib in [
        "libmain.so",
        "libunity.so",
        "libil2cpp.so",
        "lib_burst_generated.so",
    ] {
        let host = donor_libs.join(lib);
        if host.is_file() {
            kernel = kernel.with_overlay(format!("/system/lib64/{lib}"), host);
        }
    }
    kernel.trace_calls = std::env::var_os("HB_PROBE_TRACE").is_some();

    let monitor = DynarmicMonitor::new(2).unwrap();
    let mut executor = DynarmicExecutor::new(&runtime.memory, Some(&monitor)).unwrap();
    const MAX_SLICES: u32 = 100_000;
    let mut slices = 0u32;
    let mut last_outcome = None;
    let mut exit_code = None;
    loop {
        if slices >= MAX_SLICES {
            break;
        }
        match runtime.run_one_slice(
            &mut executor,
            JitInstanceId::from_raw(1),
            200_000,
            &mut kernel as &mut dyn ExitServices,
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

    let stdout = String::from_utf8_lossy(&kernel.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&kernel.stderr).into_owned();
    let logs: Vec<String> = kernel
        .android_logs
        .iter()
        .map(|log| {
            format!(
                "{} {:?}: {}",
                log.tag,
                log.priority,
                log.message.replace('\n', "\\n")
            )
        })
        .collect();
    eprintln!(
        "unity donor: slices={slices} exit={exit_code:?} last={last_outcome:?} unsupported={:?} host={:?} logs={}",
        kernel.unsupported,
        kernel.unsupported_host_calls,
        logs.len()
    );
    if exit_code != Some(79) {
        eprintln!("unity donor stdout:\n{stdout}");
        eprintln!("unity donor stderr:\n{stderr}");
        for log in &logs {
            eprintln!("logd {log}");
        }
        if std::env::var_os("HB_PROBE_TRACE").is_some() {
            let start = kernel.call_log.len().saturating_sub(60);
            eprintln!("call_log tail: {:?}", &kernel.call_log[start..]);
        }
    }
    assert_eq!(
        exit_code,
        Some(79),
        "harness Unity não concluiu load do doador: stdout={stdout:?} stderr={stderr:?} last={last_outcome:?}"
    );
    assert!(
        stdout.contains("unity load ok"),
        "stdout inesperado: {stdout:?}"
    );
    assert!(
        stderr.contains("NativeLoader.load -> 1 fatal=0 unhandled=0"),
        "harness deveria carregar libunity/libil2cpp sem JNI desconhecido:\n{stderr}"
    );
    assert!(
        stderr.contains("[jni] RegisterNatives(com/unity3d/player/NativeLoader"),
        "RegisterNatives do NativeLoader ausente:\n{stderr}"
    );
    assert!(
        logs.iter()
            .any(|log| log.contains("IL2CPP") && log.contains("JNI_OnLoad")),
        "libil2cpp não logou JNI_OnLoad: {logs:?}"
    );
    assert!(
        kernel.unsupported.is_empty(),
        "syscalls não implementadas: {:?}",
        kernel.unsupported
    );
    assert!(
        kernel.unsupported_host_calls.is_empty(),
        "host calls desconhecidas: {:?}",
        kernel.unsupported_host_calls
    );
}
