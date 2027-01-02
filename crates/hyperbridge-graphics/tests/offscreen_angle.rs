use hyperbridge_graphics::{OffscreenContext, SCENE_BG};

static EGL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn renders_controlled_scene_with_angle_and_reads_screenshot() {
    let _guard = EGL_LOCK.lock().unwrap();
    let mut ctx = match OffscreenContext::new(64, 64) {
        Ok(ctx) => ctx,
        Err(err) => {
            eprintln!("skip: ANGLE indisponível: {err}");
            return;
        }
    };
    let info = ctx.info();
    eprintln!(
        "ANGLE: {} | {} | {} | {}",
        info.gl_vendor, info.gl_renderer, info.gl_version, info.shading_language_version
    );
    assert!(
        info.gl_version.contains("OpenGL ES"),
        "contexto GLES inesperado: {info:?}"
    );
    assert!(info.egl_version.contains("1."), "EGL inesperado: {info:?}");

    let baseline = ctx.render_frames(30).expect("render 30 frames");
    assert_eq!(baseline.frames, 30);
    assert_eq!(baseline.width, 64);
    assert_eq!(baseline.height, 64);
    assert_eq!(baseline.stats.frames, 30);
    assert!(baseline.stats.p50_ns > 0);
    assert!(baseline.stats.p999_ns >= baseline.stats.p99_ns);
    assert!(baseline.stats.p99_ns >= baseline.stats.p50_ns);

    let shot = ctx.read_screenshot().expect("screenshot");
    assert_eq!((shot.width, shot.height), (64, 64));
    assert_eq!(shot.rgba.len(), 64 * 64 * 4);
    assert_eq!(shot.pixel(0, 0), Some(SCENE_BG));
    assert_eq!(shot.pixel(63, 0), Some(SCENE_BG));
    let center = shot.pixel(32, 32).unwrap();
    assert_ne!(center, SCENE_BG, "triângulo não cobriu o centro");
    let non_bg = shot.count_not_equal(SCENE_BG);
    assert!(
        (500..4096).contains(&non_bg),
        "cobertura inesperada do triângulo: {non_bg} pixels"
    );
    let again = ctx.read_screenshot().expect("segundo screenshot");
    assert_eq!(shot.fnv1a64(), again.fnv1a64());
    eprintln!(
        "baseline 30 frames: p50={}us p99={}us p999={}us max={}us | pixels não-fundo={} hash={:016x}",
        baseline.stats.p50_ns / 1000,
        baseline.stats.p99_ns / 1000,
        baseline.stats.p999_ns / 1000,
        baseline.stats.max_ns / 1000,
        non_bg,
        shot.fnv1a64()
    );
}
