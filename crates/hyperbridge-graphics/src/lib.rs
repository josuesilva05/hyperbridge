//! `hb-gfx` (G4): EGL/GLES via ANGLE no host Windows.
//!
//! Este primeiro recorte entrega contexto offscreen (Pbuffer EGL + GLES2),
//! uma cena controlada (clear + triângulo com VBO/shaders) e readback sob
//! demanda para screenshot/hash, sem `glReadPixels` por frame. O baseline
//! de frame time usa `hyperbridge_diagnostics::FrameProfiler` (p50/p99/p99.9).
//!
//! A carga das DLLs e todo o `unsafe` ficam em `hyperbridge_host_win::angle`;
//! este crate permanece `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use std::time::Instant;

use hyperbridge_core::HostError;
use hyperbridge_diagnostics::{FrameProfiler, FrameStats};
use hyperbridge_host_win::angle::AngleLib;
use hyperbridge_host_win::window::HiddenWindow;

pub mod hle;
pub use hle::{GfxHle, GfxHleStats};

// EGL 1.4/1.5 constants.
const EGL_SURFACE_TYPE: i32 = 0x3033;
const EGL_PBUFFER_BIT: i32 = 0x0001;
const EGL_WINDOW_BIT: i32 = 0x0004;
const EGL_RENDERABLE_TYPE: i32 = 0x3040;
const EGL_OPENGL_ES2_BIT: i32 = 0x0004;
const EGL_RED_SIZE: i32 = 0x3024;
const EGL_GREEN_SIZE: i32 = 0x3023;
const EGL_BLUE_SIZE: i32 = 0x3022;
const EGL_ALPHA_SIZE: i32 = 0x3021;
const EGL_DEPTH_SIZE: i32 = 0x3025;
const EGL_NONE: i32 = 0x3038;
const EGL_WIDTH: i32 = 0x3057;
const EGL_HEIGHT: i32 = 0x3056;
const EGL_OPENGL_ES_API: u32 = 0x30A0;
const EGL_CONTEXT_CLIENT_VERSION: i32 = 0x3098;
const EGL_VENDOR: i32 = 0x3053;
const EGL_VERSION: i32 = 0x3054;

// GLES2 constants.
const GL_VENDOR: u32 = 0x1F00;
const GL_RENDERER: u32 = 0x1F01;
const GL_VERSION: u32 = 0x1F02;
const GL_SHADING_LANGUAGE_VERSION: u32 = 0x8B8C;
const GL_COLOR_BUFFER_BIT: u32 = 0x4000;
const GL_DEPTH_TEST: u32 = 0x0B71;
const GL_PACK_ALIGNMENT: u32 = 0x0D05;
pub const GL_RGBA: u32 = 0x1908;
pub const GL_UNSIGNED_BYTE: u32 = 0x1401;
const GL_FRAGMENT_SHADER: u32 = 0x8B30;
const GL_VERTEX_SHADER: u32 = 0x8B31;
const GL_COMPILE_STATUS: u32 = 0x8B81;
const GL_LINK_STATUS: u32 = 0x8B82;
const GL_ARRAY_BUFFER: u32 = 0x8892;
const GL_STATIC_DRAW: u32 = 0x88E4;
const GL_FLOAT: u32 = 0x1406;
const GL_TRIANGLES: u32 = 0x0004;

pub const SCENE_BG: [u8; 4] = [16, 32, 48, 255];

const VERTEX_SHADER_SRC: &str = r#"#version 100
attribute vec2 a_pos;
attribute vec3 a_color;
varying vec3 v_color;
void main() {
    v_color = a_color;
    gl_Position = vec4(a_pos, 0.0, 1.0);
}
"#;

const FRAGMENT_SHADER_SRC: &str = r#"#version 100
precision mediump float;
varying vec3 v_color;
uniform vec4 u_tint;
void main() {
    gl_FragColor = vec4(v_color * u_tint.rgb, 1.0);
}
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlInfo {
    pub egl_vendor: String,
    pub egl_version: String,
    pub gl_vendor: String,
    pub gl_renderer: String,
    pub gl_version: String,
    pub shading_language_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Screenshot {
    pub width: u32,
    pub height: u32,
    /// RGBA8, orientação top-left (como imagem).
    pub rgba: Vec<u8>,
}

impl Screenshot {
    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let off = ((y * self.width + x) * 4) as usize;
        Some([
            self.rgba[off],
            self.rgba[off + 1],
            self.rgba[off + 2],
            self.rgba[off + 3],
        ])
    }

    pub fn count_not_equal(&self, color: [u8; 4]) -> usize {
        self.rgba
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|px| **px != color)
            .count()
    }

    pub fn fnv1a64(&self) -> u64 {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for &byte in &self.rgba {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x100_0000_01b3);
        }
        hash
    }

    /// Codifica em PPM (P6) para evidência/depuração de screenshot.
    pub fn to_ppm(&self) -> Vec<u8> {
        let mut out = format!("P6\n{} {}\n255\n", self.width, self.height).into_bytes();
        out.reserve((self.rgba.len() / 4) * 3);
        for px in self.rgba.as_chunks::<4>().0 {
            out.extend_from_slice(&px[..3]);
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameBaseline {
    pub frames: u32,
    pub width: u32,
    pub height: u32,
    pub stats: FrameStats,
}

struct ControlledScene {
    program: u32,
    vbo: u32,
    tint_location: i32,
}

impl ControlledScene {
    fn create(angle: &AngleLib) -> Result<Self, HostError> {
        let vs = compile_shader(angle, GL_VERTEX_SHADER, VERTEX_SHADER_SRC)?;
        let fs = compile_shader(angle, GL_FRAGMENT_SHADER, FRAGMENT_SHADER_SRC)?;
        let program = angle.gl_create_program();
        if program == 0 {
            angle.gl_delete_shader(vs);
            angle.gl_delete_shader(fs);
            return Err(gl_error("glCreateProgram retornou 0"));
        }
        angle.gl_attach_shader(program, vs);
        angle.gl_attach_shader(program, fs);
        angle.gl_bind_attrib_location(program, 0, "a_pos")?;
        angle.gl_bind_attrib_location(program, 1, "a_color")?;
        angle.gl_link_program(program);
        let linked = angle.gl_get_program_iv(program, GL_LINK_STATUS);
        if linked == 0 {
            let log = angle.gl_get_program_info_log(program);
            angle.gl_delete_program(program);
            angle.gl_delete_shader(vs);
            angle.gl_delete_shader(fs);
            return Err(gl_error(format!("link de programa GL falhou: {log}")));
        }
        angle.gl_delete_shader(vs);
        angle.gl_delete_shader(fs);

        let vbo = angle.gl_gen_buffer();
        if vbo == 0 {
            angle.gl_delete_program(program);
            return Err(gl_error("glGenBuffers retornou 0"));
        }
        let vertices: [[f32; 5]; 3] = [
            [0.0, 0.85, 1.0, 0.15, 0.15],
            [-0.85, -0.75, 0.15, 0.9, 0.25],
            [0.85, -0.75, 0.2, 0.35, 1.0],
        ];
        let mut bytes = Vec::with_capacity(vertices.len() * 20);
        for vertex in vertices {
            for value in vertex {
                bytes.extend_from_slice(&value.to_le_bytes());
            }
        }
        angle.gl_bind_buffer(GL_ARRAY_BUFFER, vbo);
        angle.gl_buffer_data(GL_ARRAY_BUFFER, &bytes, GL_STATIC_DRAW);
        angle.gl_bind_buffer(GL_ARRAY_BUFFER, 0);
        let tint_location = angle.gl_get_uniform_location(program, "u_tint");
        Ok(Self {
            program,
            vbo,
            tint_location,
        })
    }

    fn draw(&self, angle: &AngleLib, width: u32, height: u32) -> Result<(), HostError> {
        angle.gl_viewport(0, 0, width as i32, height as i32);
        angle.gl_disable(GL_DEPTH_TEST);
        angle.gl_clear_color(
            SCENE_BG[0] as f32 / 255.0,
            SCENE_BG[1] as f32 / 255.0,
            SCENE_BG[2] as f32 / 255.0,
            1.0,
        );
        angle.gl_clear(GL_COLOR_BUFFER_BIT);
        angle.gl_use_program(self.program);
        angle.gl_bind_buffer(GL_ARRAY_BUFFER, self.vbo);
        // Stride 5 floats: x,y,r,g,b.
        angle.gl_enable_vertex_attrib_array(0);
        angle.gl_vertex_attrib_pointer(0, 2, GL_FLOAT, false, 20, 0);
        angle.gl_enable_vertex_attrib_array(1);
        angle.gl_vertex_attrib_pointer(1, 3, GL_FLOAT, false, 20, 8);
        angle.gl_uniform4f(self.tint_location, 1.0, 1.0, 1.0, 1.0);
        angle.gl_draw_arrays(GL_TRIANGLES, 0, 3);
        angle.gl_bind_buffer(GL_ARRAY_BUFFER, 0);
        let err = angle.gl_get_error();
        if err != 0 {
            return Err(gl_error(format!("GL error 0x{err:04x} no draw")));
        }
        Ok(())
    }

    fn destroy(&self, angle: &AngleLib) {
        angle.gl_delete_buffer(self.vbo);
        angle.gl_delete_program(self.program);
    }
}

fn gl_error(message: impl Into<String>) -> HostError {
    HostError::new("graphics", "gl_error", message.into())
}

fn compile_shader(angle: &AngleLib, shader_type: u32, source: &str) -> Result<u32, HostError> {
    let shader = angle.gl_create_shader(shader_type);
    if shader == 0 {
        return Err(gl_error("glCreateShader retornou 0"));
    }
    angle.gl_shader_source(shader, source)?;
    angle.gl_compile_shader(shader);
    if angle.gl_get_shader_iv(shader, GL_COMPILE_STATUS) == 0 {
        let log = angle.gl_get_shader_info_log(shader);
        angle.gl_delete_shader(shader);
        return Err(gl_error(format!("compile de shader falhou: {log}")));
    }
    Ok(shader)
}

pub struct OffscreenContext {
    angle: AngleLib,
    display: usize,
    surface: usize,
    context: usize,
    width: u32,
    height: u32,
    scene: ControlledScene,
}

impl std::fmt::Debug for OffscreenContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OffscreenContext")
            .field("width", &self.width)
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

impl OffscreenContext {
    /// Cria um contexto EGL offscreen (Pbuffer) GLES2 com ANGLE descoberto no
    /// host (`HB_ANGLE_DIR`, diretórios padrão ou PATH).
    pub fn new(width: u32, height: u32) -> Result<Self, HostError> {
        let angle = AngleLib::discover()?;
        Self::with_angle(angle, width, height)
    }

    pub fn with_angle(angle: AngleLib, width: u32, height: u32) -> Result<Self, HostError> {
        if width == 0 || height == 0 {
            return Err(HostError::new(
                "graphics",
                "invalid_size",
                "largura/altura do contexto devem ser > 0",
            ));
        }
        let display = angle.egl_get_display();
        if display == 0 {
            return Err(HostError::new(
                "graphics",
                "egl_display",
                "eglGetDisplay retornou nulo",
            ));
        }
        let _version = angle.egl_initialize(display)?;
        let surface_and_context = (|| -> Result<(usize, usize), HostError> {
            let config_attrs = [
                EGL_SURFACE_TYPE,
                EGL_PBUFFER_BIT,
                EGL_RENDERABLE_TYPE,
                EGL_OPENGL_ES2_BIT,
                EGL_RED_SIZE,
                8,
                EGL_GREEN_SIZE,
                8,
                EGL_BLUE_SIZE,
                8,
                EGL_ALPHA_SIZE,
                8,
                EGL_DEPTH_SIZE,
                24,
                EGL_NONE,
            ];
            let config = angle.egl_choose_config(display, &config_attrs)?;
            let pbuffer_attrs = [
                EGL_WIDTH,
                width.min(i32::MAX as u32) as i32,
                EGL_HEIGHT,
                height.min(i32::MAX as u32) as i32,
                EGL_NONE,
            ];
            let surface = angle.egl_create_pbuffer_surface(display, config, &pbuffer_attrs)?;
            if !angle.egl_bind_api(EGL_OPENGL_ES_API) {
                angle.egl_destroy_surface(display, surface);
                return Err(HostError::new(
                    "graphics",
                    "egl_bind_api",
                    "eglBindAPI(EGL_OPENGL_ES_API) falhou",
                ));
            }
            let context_attrs = [EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE];
            let context = match angle.egl_create_context(display, config, 0, &context_attrs) {
                Ok(ctx) => ctx,
                Err(err) => {
                    angle.egl_destroy_surface(display, surface);
                    return Err(err);
                }
            };
            if !angle.egl_make_current(display, surface, surface, context) {
                angle.egl_destroy_context(display, context);
                angle.egl_destroy_surface(display, surface);
                return Err(HostError::new(
                    "graphics",
                    "egl_make_current",
                    "eglMakeCurrent falhou",
                ));
            }
            Ok((surface, context))
        })();
        let (surface, context) = match surface_and_context {
            Ok(v) => v,
            Err(err) => {
                angle.egl_terminate(display);
                return Err(err);
            }
        };
        let scene = match ControlledScene::create(&angle) {
            Ok(scene) => scene,
            Err(err) => {
                angle.egl_make_current(display, 0, 0, 0);
                angle.egl_destroy_context(display, context);
                angle.egl_destroy_surface(display, surface);
                angle.egl_terminate(display);
                return Err(err);
            }
        };
        Ok(Self {
            angle,
            display,
            surface,
            context,
            width,
            height,
            scene,
        })
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn info(&self) -> GlInfo {
        collect_gl_info(&self.angle, self.display)
    }

    /// Desenha um frame da cena controlada (clear + triângulo colorido).
    pub fn render_frame(&mut self, _frame_index: u32) -> Result<(), HostError> {
        self.scene.draw(&self.angle, self.width, self.height)
    }

    /// Renderiza `frames` frames medindo o tempo de cada frame (submit +
    /// `glFinish`, sem readback por frame) e devolve o baseline estatístico.
    pub fn render_frames(&mut self, frames: u32) -> Result<FrameBaseline, HostError> {
        if frames == 0 {
            return Err(gl_error("frames deve ser > 0"));
        }
        let mut profiler = FrameProfiler::with_capacity(frames as usize);
        for frame in 0..frames {
            let start = Instant::now();
            self.render_frame(frame)?;
            self.angle.gl_finish();
            profiler.record_duration(start.elapsed());
        }
        let stats = profiler.stats().unwrap_or_default();
        Ok(FrameBaseline {
            frames,
            width: self.width,
            height: self.height,
            stats,
        })
    }

    /// Lê o framebuffer atual sob demanda (screenshot); não deve ser chamado
    /// no caminho por frame.
    pub fn read_screenshot(&self) -> Result<Screenshot, HostError> {
        self.angle.gl_finish();
        let len = (self.width as usize)
            .checked_mul(self.height as usize)
            .and_then(|p| p.checked_mul(4))
            .ok_or_else(|| gl_error("dimensões de screenshot overflow"))?;
        let mut raw = vec![0u8; len];
        self.angle.gl_pixel_storei(GL_PACK_ALIGNMENT, 1);
        self.angle.gl_read_pixels(
            (0, 0, self.width as i32, self.height as i32),
            GL_RGBA,
            GL_UNSIGNED_BYTE,
            &mut raw,
        );
        let err = self.angle.gl_get_error();
        if err != 0 {
            return Err(gl_error(format!("GL error 0x{err:04x} no readback")));
        }
        let row_bytes = self.width as usize * 4;
        let mut rgba = vec![0u8; len];
        for y in 0..self.height as usize {
            let src = (self.height as usize - 1 - y) * row_bytes;
            let dst = y * row_bytes;
            rgba[dst..dst + row_bytes].copy_from_slice(&raw[src..src + row_bytes]);
        }
        Ok(Screenshot {
            width: self.width,
            height: self.height,
            rgba,
        })
    }
}

impl Drop for OffscreenContext {
    fn drop(&mut self) {
        self.scene.destroy(&self.angle);
        self.angle.egl_make_current(self.display, 0, 0, 0);
        self.angle.egl_destroy_context(self.display, self.context);
        self.angle.egl_destroy_surface(self.display, self.surface);
        self.angle.egl_terminate(self.display);
    }
}

fn collect_gl_info(angle: &AngleLib, display: usize) -> GlInfo {
    GlInfo {
        egl_vendor: angle
            .egl_query_string(display, EGL_VENDOR)
            .unwrap_or_default(),
        egl_version: angle
            .egl_query_string(display, EGL_VERSION)
            .unwrap_or_default(),
        gl_vendor: angle.gl_get_string(GL_VENDOR).unwrap_or_default(),
        gl_renderer: angle.gl_get_string(GL_RENDERER).unwrap_or_default(),
        gl_version: angle.gl_get_string(GL_VERSION).unwrap_or_default(),
        shading_language_version: angle
            .gl_get_string(GL_SHADING_LANGUAGE_VERSION)
            .unwrap_or_default(),
    }
}

/// Contexto EGL sobre uma janela Win32 oculta (superfície de janela real,
/// swap via `eglSwapBuffers`, sem `glReadPixels` no caminho por frame).
pub struct WindowedContext {
    angle: AngleLib,
    window: HiddenWindow,
    display: usize,
    surface: usize,
    context: usize,
    width: u32,
    height: u32,
    scene: ControlledScene,
}

impl std::fmt::Debug for WindowedContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowedContext")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("hwnd", &self.window.hwnd())
            .finish_non_exhaustive()
    }
}

impl WindowedContext {
    /// Cria janela oculta + superfície EGL de janela + contexto GLES2 com
    /// ANGLE descoberto no host. `eglSwapInterval(0)` evita bloquear no vsync.
    pub fn new(width: u32, height: u32) -> Result<Self, HostError> {
        if width == 0 || height == 0 {
            return Err(HostError::new(
                "graphics",
                "invalid_size",
                "largura/altura do contexto devem ser > 0",
            ));
        }
        let angle = AngleLib::discover()?;
        let window = HiddenWindow::new(width, height, "HyperBridge")?;
        Self::with_angle(angle, window, width, height)
    }

    pub fn with_angle(
        angle: AngleLib,
        window: HiddenWindow,
        width: u32,
        height: u32,
    ) -> Result<Self, HostError> {
        if width == 0 || height == 0 {
            return Err(HostError::new(
                "graphics",
                "invalid_size",
                "largura/altura do contexto devem ser > 0",
            ));
        }
        let display = angle.egl_get_display();
        if display == 0 {
            return Err(HostError::new(
                "graphics",
                "egl_display",
                "eglGetDisplay retornou nulo",
            ));
        }
        let _version = angle.egl_initialize(display)?;
        let surface_and_context = (|| -> Result<(usize, usize), HostError> {
            let config_attrs = [
                EGL_SURFACE_TYPE,
                EGL_WINDOW_BIT,
                EGL_RENDERABLE_TYPE,
                EGL_OPENGL_ES2_BIT,
                EGL_RED_SIZE,
                8,
                EGL_GREEN_SIZE,
                8,
                EGL_BLUE_SIZE,
                8,
                EGL_ALPHA_SIZE,
                8,
                EGL_DEPTH_SIZE,
                24,
                EGL_NONE,
            ];
            let config = angle.egl_choose_config(display, &config_attrs)?;
            let surface =
                angle.egl_create_window_surface(display, config, window.hwnd(), &[EGL_NONE])?;
            if !angle.egl_bind_api(EGL_OPENGL_ES_API) {
                angle.egl_destroy_surface(display, surface);
                return Err(HostError::new(
                    "graphics",
                    "egl_bind_api",
                    "eglBindAPI(EGL_OPENGL_ES_API) falhou",
                ));
            }
            let context_attrs = [EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE];
            let context = match angle.egl_create_context(display, config, 0, &context_attrs) {
                Ok(ctx) => ctx,
                Err(err) => {
                    angle.egl_destroy_surface(display, surface);
                    return Err(err);
                }
            };
            if !angle.egl_make_current(display, surface, surface, context) {
                angle.egl_destroy_context(display, context);
                angle.egl_destroy_surface(display, surface);
                return Err(HostError::new(
                    "graphics",
                    "egl_make_current",
                    "eglMakeCurrent falhou",
                ));
            }
            // Benchmark/zero-copy sem vsync bloqueante; pacing vem depois (G7).
            let _ = angle.egl_swap_interval(display, 0);
            Ok((surface, context))
        })();
        let (surface, context) = match surface_and_context {
            Ok(value) => value,
            Err(err) => {
                angle.egl_terminate(display);
                return Err(err);
            }
        };
        let scene = match ControlledScene::create(&angle) {
            Ok(scene) => scene,
            Err(err) => {
                angle.egl_make_current(display, 0, 0, 0);
                angle.egl_destroy_context(display, context);
                angle.egl_destroy_surface(display, surface);
                angle.egl_terminate(display);
                return Err(err);
            }
        };
        Ok(Self {
            angle,
            window,
            display,
            surface,
            context,
            width,
            height,
            scene,
        })
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn hwnd(&self) -> usize {
        self.window.hwnd()
    }

    pub fn info(&self) -> GlInfo {
        collect_gl_info(&self.angle, self.display)
    }

    /// Desenha a cena controlada e apresenta via `eglSwapBuffers`.
    pub fn render_frame(&mut self, _frame_index: u32) -> Result<(), HostError> {
        self.scene.draw(&self.angle, self.width, self.height)?;
        if !self.angle.egl_swap_buffers(self.display, self.surface) {
            return Err(HostError::new(
                "graphics",
                "egl_swap_buffers",
                "eglSwapBuffers falhou",
            ));
        }
        Ok(())
    }

    /// Renderiza `frames` frames medindo submit + `eglSwapBuffers` (sem
    /// readback e sem `glFinish` por frame) e devolve o baseline.
    pub fn render_frames(&mut self, frames: u32) -> Result<FrameBaseline, HostError> {
        if frames == 0 {
            return Err(gl_error("frames deve ser > 0"));
        }
        let mut profiler = FrameProfiler::with_capacity(frames as usize);
        for frame in 0..frames {
            let start = Instant::now();
            self.render_frame(frame)?;
            profiler.record_duration(start.elapsed());
        }
        let stats = profiler.stats().unwrap_or_default();
        Ok(FrameBaseline {
            frames,
            width: self.width,
            height: self.height,
            stats,
        })
    }
}

impl Drop for WindowedContext {
    fn drop(&mut self) {
        self.scene.destroy(&self.angle);
        self.angle.egl_make_current(self.display, 0, 0, 0);
        self.angle.egl_destroy_context(self.display, self.context);
        self.angle.egl_destroy_surface(self.display, self.surface);
        self.angle.egl_terminate(self.display);
    }
}
