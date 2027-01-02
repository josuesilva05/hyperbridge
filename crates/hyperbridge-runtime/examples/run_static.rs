//! Executa um ELF64 AArch64 estático no Dynarmic + MinimalKernel e imprime
//! um JSON simples `{exit, stdout, error}` para o `tools/diff-runner`.
//! Uso:
//!   cargo run -q -p hyperbridge-runtime --features dynarmic --example run_static -- <elf>

use std::path::PathBuf;

use hyperbridge_core::{GuestCpuContext, JitInstanceId};
use hyperbridge_cpu::{DynarmicExecutor, DynarmicMonitor};
use hyperbridge_dispatcher::DispatchOutcome;
use hyperbridge_memory::PageProtection;
use hyperbridge_runtime::Runtime;
use hyperbridge_syscall::MinimalKernel;

fn json_escape(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn print_error(msg: &str) {
    println!(
        "{{\"exit\":null,\"stdout\":\"\",\"error\":\"{}\"}}",
        json_escape(msg.as_bytes())
    );
}

fn main() {
    let Some(path) = std::env::args_os().nth(1).map(PathBuf::from) else {
        print_error("uso: run_static <elf>");
        return;
    };
    let Ok(elf) = std::fs::read(&path) else {
        print_error("nao foi possivel ler o ELF");
        return;
    };
    let mut runtime = match Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            print_error(&format!("runtime: {e}"));
            return;
        }
    };
    let entry = match runtime.load_static_elf(&elf) {
        Ok(e) => e,
        Err(e) => {
            print_error(&format!("load: {e}"));
            return;
        }
    };
    // Mesmo layout de pilha do oráculo Unicorn: 0x3FFF0000 (4 KiB RW),
    // SP = 0x3FFF0F00.
    if let Err(e) = runtime
        .memory
        .map_zeroed(0x3FFF_0000, 4096, PageProtection::READ_WRITE)
    {
        print_error(&format!("stack: {e}"));
        return;
    }
    let mut ctx = GuestCpuContext::with_pc(entry);
    ctx.sp = 0x3FFF_0F00;
    let tid = runtime.spawn_thread(ctx);
    let monitor = match DynarmicMonitor::new(2) {
        Ok(m) => m,
        Err(e) => {
            print_error(&format!("monitor: {e}"));
            return;
        }
    };
    let mut executor = match DynarmicExecutor::new(&runtime.memory, Some(&monitor)) {
        Ok(x) => x,
        Err(e) => {
            print_error(&format!("executor: {e}"));
            return;
        }
    };
    let mut kernel = MinimalKernel::new();
    let burst = match runtime.run_burst(
        &mut executor,
        JitInstanceId::from_raw(1),
        1_000_000,
        64,
        &mut kernel,
    ) {
        Ok(b) => b,
        Err(e) => {
            print_error(&format!("run: {e}"));
            return;
        }
    };
    let exit = match burst.last {
        Some(DispatchOutcome::Exited { code, .. }) => code as i64,
        Some(other) => {
            print_error(&format!("outcome inesperado: {other:?}"));
            return;
        }
        None => {
            print_error("sem outcome (orcamento de fatias?)");
            return;
        }
    };
    let _ = tid;
    println!(
        "{{\"exit\":{},\"stdout\":\"{}\",\"error\":null}}",
        exit,
        json_escape(&kernel.stdout)
    );
}
