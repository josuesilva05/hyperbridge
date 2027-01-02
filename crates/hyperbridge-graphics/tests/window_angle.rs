use hyperbridge_graphics::WindowedContext;

static EGL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn window_surface_renders_frames_with_swap_without_readback() {
    let _guard = EGL_LOCK.lock().unwrap();
    assert!(WindowedContext::new(0, 64).is_err());
    let mut ctx = match WindowedContext::new(320, 180) {
        Ok(ctx) => ctx,
        Err(err) => {
            eprintln!("skip: janela/ANGLE indisponível: {err}");
            return;
        }
    };
    assert_ne!(ctx.hwnd(), 0);
    assert_eq!((ctx.width(), ctx.height()), (320, 180));
    let info = ctx.info();
    assert!(
        info.gl_version.contains("OpenGL ES"),
        "contexto GLES inesperado: {info:?}"
    );
    assert!(info.egl_version.contains("1."), "EGL inesperado: {info:?}");

    let baseline = ctx.render_frames(30).expect("render 30 window frames");
    assert_eq!(baseline.frames, 30);
    assert_eq!((baseline.width, baseline.height), (320, 180));
    assert_eq!(baseline.stats.frames, 30);
    assert!(baseline.stats.p50_ns > 0);
    assert!(baseline.stats.p999_ns >= baseline.stats.p99_ns);
    assert!(baseline.stats.p99_ns >= baseline.stats.p50_ns);

    let more = ctx.render_frames(5).expect("render 5 window frames");
    assert_eq!(more.frames, 5);
    eprintln!(
        "window baseline 30 frames: p50={}us p99={}us p999={}us max={}us hwnd={:#x}",
        baseline.stats.p50_ns / 1000,
        baseline.stats.p99_ns / 1000,
        baseline.stats.p999_ns / 1000,
        baseline.stats.max_ns / 1000,
        ctx.hwnd()
    );
}
