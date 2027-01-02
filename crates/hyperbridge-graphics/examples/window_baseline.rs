//! Roda a cena controlada numa superfície EGL de janela Win32 oculta
//! (`eglSwapBuffers`, `eglSwapInterval(0)`, sem readback por frame) e imprime
//! um JSON com o baseline.
//!
//! Uso:
//!   cargo run -p hyperbridge-graphics --example window_baseline -- [frames]

use hyperbridge_graphics::WindowedContext;

fn main() {
    let frames = std::env::args()
        .nth(1)
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(60);
    let mut ctx = match WindowedContext::new(320, 180) {
        Ok(ctx) => ctx,
        Err(err) => {
            eprintln!("erro: {err}");
            std::process::exit(2);
        }
    };
    let info = ctx.info();
    let hwnd = ctx.hwnd();
    let baseline = match ctx.render_frames(frames) {
        Ok(baseline) => baseline,
        Err(err) => {
            eprintln!("erro render: {err}");
            std::process::exit(3);
        }
    };
    println!(
        concat!(
            "{{\"surface\":\"window\",\"hwnd\":{},\"gl_version\":\"{}\",\"gl_renderer\":\"{}\",",
            "\"frames\":{},\"width\":{},\"height\":{},\"p50_ns\":{},\"p99_ns\":{},",
            "\"p999_ns\":{},\"max_ns\":{},\"mean_ns\":{},\"jitter_ns\":{}}}"
        ),
        hwnd,
        info.gl_version.replace('"', "\\\""),
        info.gl_renderer.replace('"', "\\\""),
        baseline.frames,
        baseline.width,
        baseline.height,
        baseline.stats.p50_ns,
        baseline.stats.p99_ns,
        baseline.stats.p999_ns,
        baseline.stats.max_ns,
        baseline.stats.mean_ns,
        baseline.stats.jitter_ns
    );
}
