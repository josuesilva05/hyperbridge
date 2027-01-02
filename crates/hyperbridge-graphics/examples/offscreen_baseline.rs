//! Roda a cena controlada offscreen no ANGLE e imprime um JSON com o
//! baseline de frame time + hash/cobertura do screenshot.
//!
//! Uso:
//!   cargo run -p hyperbridge-graphics --example offscreen_baseline -- [frames] [ppm_path]

use std::path::PathBuf;

use hyperbridge_graphics::{OffscreenContext, SCENE_BG};

fn main() {
    let mut args = std::env::args().skip(1);
    let frames = args
        .next()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(60);
    let ppm_path = args.next().map(PathBuf::from);
    let mut ctx = match OffscreenContext::new(128, 128) {
        Ok(ctx) => ctx,
        Err(err) => {
            eprintln!("erro: {err}");
            std::process::exit(2);
        }
    };
    let info = ctx.info();
    let baseline = match ctx.render_frames(frames) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("erro render: {err}");
            std::process::exit(3);
        }
    };
    let shot = match ctx.read_screenshot() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("erro screenshot: {err}");
            std::process::exit(4);
        }
    };
    if let Some(path) = ppm_path {
        if let Err(err) = std::fs::write(&path, shot.to_ppm()) {
            eprintln!("erro escrevendo {}: {err}", path.display());
            std::process::exit(5);
        }
    }
    println!(
        concat!(
            "{{\"gl_version\":\"{}\",\"gl_renderer\":\"{}\",\"frames\":{},",
            "\"width\":{},\"height\":{},\"p50_ns\":{},\"p99_ns\":{},\"p999_ns\":{},",
            "\"max_ns\":{},\"mean_ns\":{},\"jitter_ns\":{},\"non_bg_pixels\":{},",
            "\"screenshot_hash\":\"{:016x}\"}}"
        ),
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
        baseline.stats.jitter_ns,
        shot.count_not_equal(SCENE_BG),
        shot.fnv1a64()
    );
}
