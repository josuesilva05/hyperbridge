//! HLE gráfico para `svc #1` (`x16` = id): traduz um subconjunto de
//! EGL/GLES para o ANGLE do host.
//!
//! O guest nunca recebe ponteiros crus do host: `EGLDisplay`, `EGLConfig`,
//! `EGLSurface` e `EGLContext` são handles opacos validados contra tabelas
//! internas antes de qualquer chamada ao ANGLE. Buffers, strings, atributos e
//! pixels trafegam pela memória guest via `GuestMemory`.
//!
//! ABI (id em `x16`; args em `x0..x5`, retorno em `x0`):
//! - EGL em `0x200..=0x20A`;
//! - GLES em `0x240..=0x261`.
//!
//! `glReadPixels` passa um ponteiro (`x0`) para 7 `u64` na memória guest:
//! `{ x, y, width, height, format, type, pixels }`.

use std::collections::HashMap;

use hyperbridge_core::HostError;
use hyperbridge_host_win::angle::{AngleLib, TexImage2D};
use hyperbridge_memory::GuestMemory;

// EGL constants.
const EGL_DEFAULT_DISPLAY: u64 = 0;
const EGL_NONE: i32 = 0x3038;
const EGL_SUCCESS: i32 = 0;
const EGL_NOT_INITIALIZED: i32 = 0x3001;
const EGL_BAD_ATTRIBUTE: i32 = 0x3004;
const EGL_BAD_CONFIG: i32 = 0x3005;
const EGL_BAD_CONTEXT: i32 = 0x3006;
const EGL_BAD_DISPLAY: i32 = 0x3008;
const EGL_BAD_PARAMETER: i32 = 0x3009;
const EGL_BAD_SURFACE: i32 = 0x300D;

// GLES constants.
const GL_NO_ERROR: u32 = 0;
const GL_INVALID_ENUM: u32 = 0x0500;
const GL_INVALID_VALUE: u32 = 0x0501;
const GL_INVALID_OPERATION: u32 = 0x0502;
pub const GL_RGBA: u32 = 0x1908;
pub const GL_UNSIGNED_BYTE: u32 = 0x1401;
const GL_UNSIGNED_SHORT: u32 = 0x1403;
const GL_UNSIGNED_INT: u32 = 0x1405;
const GL_ARRAY_BUFFER: u32 = 0x8892;
const GL_ELEMENT_ARRAY_BUFFER: u32 = 0x8893;

pub const HLE_EGL_GET_DISPLAY: u32 = 0x200;
pub const HLE_EGL_INITIALIZE: u32 = 0x201;
pub const HLE_EGL_CHOOSE_CONFIG: u32 = 0x202;
pub const HLE_EGL_CREATE_PBUFFER_SURFACE: u32 = 0x203;
pub const HLE_EGL_BIND_API: u32 = 0x204;
pub const HLE_EGL_CREATE_CONTEXT: u32 = 0x205;
pub const HLE_EGL_MAKE_CURRENT: u32 = 0x206;
pub const HLE_EGL_DESTROY_CONTEXT: u32 = 0x207;
pub const HLE_EGL_DESTROY_SURFACE: u32 = 0x208;
pub const HLE_EGL_TERMINATE: u32 = 0x209;
pub const HLE_EGL_GET_ERROR: u32 = 0x20A;

pub const HLE_GL_GET_ERROR: u32 = 0x240;
pub const HLE_GL_VIEWPORT: u32 = 0x241;
pub const HLE_GL_CLEAR_COLOR: u32 = 0x242;
pub const HLE_GL_CLEAR: u32 = 0x243;
pub const HLE_GL_FINISH: u32 = 0x244;
pub const HLE_GL_READ_PIXELS: u32 = 0x245;
pub const HLE_GL_ENABLE: u32 = 0x246;
pub const HLE_GL_DISABLE: u32 = 0x247;
pub const HLE_GL_PIXEL_STOREI: u32 = 0x248;
pub const HLE_GL_CREATE_SHADER: u32 = 0x249;
pub const HLE_GL_SHADER_SOURCE: u32 = 0x24A;
pub const HLE_GL_COMPILE_SHADER: u32 = 0x24B;
pub const HLE_GL_GET_SHADER_IV: u32 = 0x24C;
pub const HLE_GL_GET_SHADER_INFO_LOG: u32 = 0x24D;
pub const HLE_GL_DELETE_SHADER: u32 = 0x24E;
pub const HLE_GL_CREATE_PROGRAM: u32 = 0x24F;
pub const HLE_GL_ATTACH_SHADER: u32 = 0x250;
pub const HLE_GL_BIND_ATTRIB_LOCATION: u32 = 0x251;
pub const HLE_GL_LINK_PROGRAM: u32 = 0x252;
pub const HLE_GL_GET_PROGRAM_IV: u32 = 0x253;
pub const HLE_GL_GET_PROGRAM_INFO_LOG: u32 = 0x254;
pub const HLE_GL_USE_PROGRAM: u32 = 0x255;
pub const HLE_GL_DELETE_PROGRAM: u32 = 0x256;
pub const HLE_GL_GET_UNIFORM_LOCATION: u32 = 0x257;
pub const HLE_GL_UNIFORM4F: u32 = 0x258;
pub const HLE_GL_UNIFORM1F: u32 = 0x259;
pub const HLE_GL_UNIFORM_MATRIX4FV: u32 = 0x25A;
pub const HLE_GL_GEN_BUFFERS: u32 = 0x25B;
pub const HLE_GL_BIND_BUFFER: u32 = 0x25C;
pub const HLE_GL_BUFFER_DATA: u32 = 0x25D;
pub const HLE_GL_DELETE_BUFFERS: u32 = 0x25E;
pub const HLE_GL_ENABLE_VERTEX_ATTRIB_ARRAY: u32 = 0x25F;
pub const HLE_GL_VERTEX_ATTRIB_POINTER: u32 = 0x260;
pub const HLE_GL_DRAW_ARRAYS: u32 = 0x261;
pub const HLE_GL_DRAW_ELEMENTS: u32 = 0x262;
pub const HLE_GL_ACTIVE_TEXTURE: u32 = 0x263;
pub const HLE_GL_GEN_TEXTURES: u32 = 0x264;
pub const HLE_GL_BIND_TEXTURE: u32 = 0x265;
pub const HLE_GL_TEX_IMAGE_2D: u32 = 0x266;
pub const HLE_GL_TEX_PARAMETERI: u32 = 0x267;
pub const HLE_GL_DELETE_TEXTURES: u32 = 0x268;
pub const HLE_GL_GET_INTEGERV: u32 = 0x269;
pub const HLE_GL_SCISSOR: u32 = 0x26A;
pub const HLE_GL_BLEND_FUNC: u32 = 0x26B;
pub const HLE_GL_DEPTH_FUNC: u32 = 0x26C;
pub const HLE_GL_CULL_FACE: u32 = 0x26D;
pub const HLE_GL_FRONT_FACE: u32 = 0x26E;
pub const HLE_GL_DEPTH_MASK: u32 = 0x26F;

const DISPLAY_GUEST: u64 = 1;
const MAX_ATTRIB_VALUES: usize = 256;
const MAX_SHADER_BYTES: usize = 64 * 1024;
const MAX_BUFFER_BYTES: usize = 16 * 1024 * 1024;
const MAX_PIXEL_BYTES: usize = 64 * 1024 * 1024;
const MAX_BUFFERS: usize = 1024;
const MAX_TEXTURE_DIM: i32 = 8192;
const MAX_ELEMENT_INDICES: usize = 1024 * 1024;

/// Contadores observáveis para testes/diagnóstico.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GfxHleStats {
    pub host_calls: u64,
    pub egl_initializes: u64,
    pub shader_sources: u64,
    pub texture_uploads: u64,
    pub draws: u64,
    pub readbacks: u64,
}

/// Serviço HLE de EGL/GLES sobre ANGLE.
pub struct GfxHle {
    angle: AngleLib,
    display_host: usize,
    initialized: bool,
    configs: HashMap<u64, usize>,
    surfaces: HashMap<u64, usize>,
    contexts: HashMap<u64, usize>,
    next_config: u64,
    next_surface: u64,
    next_context: u64,
    current_draw: u64,
    current_read: u64,
    current_context: u64,
    bound_array_buffer: u32,
    bound_element_buffer: u32,
    pending_egl_error: i32,
    pending_gl_error: u32,
    stats: GfxHleStats,
}

impl std::fmt::Debug for GfxHle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GfxHle")
            .field("initialized", &self.initialized)
            .field("surfaces", &self.surfaces.len())
            .field("contexts", &self.contexts.len())
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl GfxHle {
    /// Carrega o ANGLE do host e prepara o display EGL.
    pub fn new() -> Result<Self, HostError> {
        let angle = AngleLib::discover()?;
        let display_host = angle.egl_get_display();
        if display_host == 0 {
            return Err(HostError::new(
                "graphics",
                "egl_display",
                "eglGetDisplay retornou nulo",
            ));
        }
        Ok(Self {
            angle,
            display_host,
            initialized: false,
            configs: HashMap::new(),
            surfaces: HashMap::new(),
            contexts: HashMap::new(),
            next_config: 1,
            next_surface: 1,
            next_context: 1,
            current_draw: 0,
            current_read: 0,
            current_context: 0,
            bound_array_buffer: 0,
            bound_element_buffer: 0,
            pending_egl_error: EGL_SUCCESS,
            pending_gl_error: GL_NO_ERROR,
            stats: GfxHleStats::default(),
        })
    }

    pub fn stats(&self) -> GfxHleStats {
        self.stats
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    fn set_egl_error(&mut self, error: i32) {
        if self.pending_egl_error == EGL_SUCCESS {
            self.pending_egl_error = error;
        }
    }

    fn set_gl_error(&mut self, error: u32) {
        if self.pending_gl_error == GL_NO_ERROR {
            self.pending_gl_error = error;
        }
    }

    fn check_display(&mut self, guest_display: u64) -> bool {
        if guest_display == DISPLAY_GUEST {
            true
        } else {
            self.set_egl_error(EGL_BAD_DISPLAY);
            false
        }
    }

    fn require_initialized(&mut self, guest_display: u64) -> bool {
        if !self.check_display(guest_display) {
            return false;
        }
        if !self.initialized {
            self.set_egl_error(EGL_NOT_INITIALIZED);
            return false;
        }
        true
    }

    fn require_current(&mut self) -> bool {
        if self.current_context != 0 {
            true
        } else {
            self.set_gl_error(GL_INVALID_OPERATION);
            false
        }
    }

    fn reset_current_state(&mut self) {
        self.current_draw = 0;
        self.current_read = 0;
        self.current_context = 0;
        self.bound_array_buffer = 0;
        self.bound_element_buffer = 0;
    }

    /// Despacha um host call de gráficos. Retorna `None` se o id não pertence
    /// ao espaço EGL/GLES (o chamador deve repassar ao kernel).
    pub fn handle_host_call(
        &mut self,
        id: u32,
        args: [u64; 6],
        memory: &mut GuestMemory,
    ) -> Option<u64> {
        let value = match id {
            HLE_EGL_GET_DISPLAY
            | HLE_EGL_INITIALIZE
            | HLE_EGL_CHOOSE_CONFIG
            | HLE_EGL_CREATE_PBUFFER_SURFACE
            | HLE_EGL_BIND_API
            | HLE_EGL_CREATE_CONTEXT
            | HLE_EGL_MAKE_CURRENT
            | HLE_EGL_DESTROY_CONTEXT
            | HLE_EGL_DESTROY_SURFACE
            | HLE_EGL_TERMINATE
            | HLE_EGL_GET_ERROR
            | HLE_GL_GET_ERROR
            | HLE_GL_VIEWPORT
            | HLE_GL_CLEAR_COLOR
            | HLE_GL_CLEAR
            | HLE_GL_FINISH
            | HLE_GL_READ_PIXELS
            | HLE_GL_ENABLE
            | HLE_GL_DISABLE
            | HLE_GL_PIXEL_STOREI
            | HLE_GL_CREATE_SHADER
            | HLE_GL_SHADER_SOURCE
            | HLE_GL_COMPILE_SHADER
            | HLE_GL_GET_SHADER_IV
            | HLE_GL_GET_SHADER_INFO_LOG
            | HLE_GL_DELETE_SHADER
            | HLE_GL_CREATE_PROGRAM
            | HLE_GL_ATTACH_SHADER
            | HLE_GL_BIND_ATTRIB_LOCATION
            | HLE_GL_LINK_PROGRAM
            | HLE_GL_GET_PROGRAM_IV
            | HLE_GL_GET_PROGRAM_INFO_LOG
            | HLE_GL_USE_PROGRAM
            | HLE_GL_DELETE_PROGRAM
            | HLE_GL_GET_UNIFORM_LOCATION
            | HLE_GL_UNIFORM4F
            | HLE_GL_UNIFORM1F
            | HLE_GL_UNIFORM_MATRIX4FV
            | HLE_GL_GEN_BUFFERS
            | HLE_GL_BIND_BUFFER
            | HLE_GL_BUFFER_DATA
            | HLE_GL_DELETE_BUFFERS
            | HLE_GL_ENABLE_VERTEX_ATTRIB_ARRAY
            | HLE_GL_VERTEX_ATTRIB_POINTER
            | HLE_GL_DRAW_ARRAYS
            | HLE_GL_DRAW_ELEMENTS
            | HLE_GL_ACTIVE_TEXTURE
            | HLE_GL_GEN_TEXTURES
            | HLE_GL_BIND_TEXTURE
            | HLE_GL_TEX_IMAGE_2D
            | HLE_GL_TEX_PARAMETERI
            | HLE_GL_DELETE_TEXTURES
            | HLE_GL_GET_INTEGERV
            | HLE_GL_SCISSOR
            | HLE_GL_BLEND_FUNC
            | HLE_GL_DEPTH_FUNC
            | HLE_GL_CULL_FACE
            | HLE_GL_FRONT_FACE
            | HLE_GL_DEPTH_MASK => {
                self.stats.host_calls += 1;
                self.dispatch_known(id, args, memory)
            }
            _ => return None,
        };
        Some(value)
    }

    fn dispatch_known(&mut self, id: u32, args: [u64; 6], memory: &mut GuestMemory) -> u64 {
        match id {
            HLE_EGL_GET_DISPLAY => {
                if args[0] == EGL_DEFAULT_DISPLAY {
                    DISPLAY_GUEST
                } else {
                    self.set_egl_error(EGL_BAD_PARAMETER);
                    0
                }
            }
            HLE_EGL_INITIALIZE => self.egl_initialize(args, memory),
            HLE_EGL_CHOOSE_CONFIG => self.egl_choose_config(args, memory),
            HLE_EGL_CREATE_PBUFFER_SURFACE => self.egl_create_pbuffer_surface(args, memory),
            HLE_EGL_BIND_API => u64::from(self.angle.egl_bind_api(args[0] as u32)),
            HLE_EGL_CREATE_CONTEXT => self.egl_create_context(args, memory),
            HLE_EGL_MAKE_CURRENT => self.egl_make_current(args),
            HLE_EGL_DESTROY_CONTEXT => self.egl_destroy_context(args),
            HLE_EGL_DESTROY_SURFACE => self.egl_destroy_surface(args),
            HLE_EGL_TERMINATE => self.egl_terminate(args),
            HLE_EGL_GET_ERROR => {
                let err = if self.pending_egl_error != EGL_SUCCESS {
                    std::mem::replace(&mut self.pending_egl_error, EGL_SUCCESS)
                } else {
                    self.angle.egl_get_error()
                };
                err as u32 as u64
            }
            HLE_GL_GET_ERROR => {
                let err = if self.pending_gl_error != GL_NO_ERROR {
                    std::mem::replace(&mut self.pending_gl_error, GL_NO_ERROR)
                } else if self.current_context != 0 {
                    self.angle.gl_get_error()
                } else {
                    GL_NO_ERROR
                };
                u64::from(err)
            }
            HLE_GL_VIEWPORT => {
                if self.require_current() {
                    self.angle.gl_viewport(
                        args[0] as i32,
                        args[1] as i32,
                        args[2] as i32,
                        args[3] as i32,
                    );
                }
                0
            }
            HLE_GL_CLEAR_COLOR => {
                if self.require_current() {
                    self.angle.gl_clear_color(
                        f32::from_bits(args[0] as u32),
                        f32::from_bits(args[1] as u32),
                        f32::from_bits(args[2] as u32),
                        f32::from_bits(args[3] as u32),
                    );
                }
                0
            }
            HLE_GL_CLEAR => {
                if self.require_current() {
                    self.angle.gl_clear(args[0] as u32);
                }
                0
            }
            HLE_GL_FINISH => {
                if self.require_current() {
                    self.angle.gl_finish();
                }
                0
            }
            HLE_GL_READ_PIXELS => self.gl_read_pixels(args, memory),
            HLE_GL_ENABLE => {
                if self.require_current() {
                    self.angle.gl_enable(args[0] as u32);
                }
                0
            }
            HLE_GL_DISABLE => {
                if self.require_current() {
                    self.angle.gl_disable(args[0] as u32);
                }
                0
            }
            HLE_GL_PIXEL_STOREI => {
                if self.require_current() {
                    self.angle.gl_pixel_storei(args[0] as u32, args[1] as i32);
                }
                0
            }
            HLE_GL_CREATE_SHADER => {
                if !self.require_current() {
                    return 0;
                }
                u64::from(self.angle.gl_create_shader(args[0] as u32))
            }
            HLE_GL_SHADER_SOURCE => self.gl_shader_source(args, memory),
            HLE_GL_COMPILE_SHADER => {
                if self.require_current() {
                    self.angle.gl_compile_shader(args[0] as u32);
                }
                0
            }
            HLE_GL_GET_SHADER_IV => {
                if !self.require_current() {
                    return 0;
                }
                let value = self.angle.gl_get_shader_iv(args[0] as u32, args[1] as u32);
                if !write_i32(memory, args[2], value) {
                    self.set_gl_error(GL_INVALID_VALUE);
                }
                0
            }
            HLE_GL_GET_SHADER_INFO_LOG => {
                if !self.require_current() {
                    return 0;
                }
                let log = self.angle.gl_get_shader_info_log(args[0] as u32);
                if !write_info_log(memory, args[1] as i32, args[2], args[3], log.as_bytes()) {
                    self.set_gl_error(GL_INVALID_VALUE);
                }
                0
            }
            HLE_GL_DELETE_SHADER => {
                if self.require_current() {
                    self.angle.gl_delete_shader(args[0] as u32);
                }
                0
            }
            HLE_GL_CREATE_PROGRAM => {
                if !self.require_current() {
                    return 0;
                }
                u64::from(self.angle.gl_create_program())
            }
            HLE_GL_ATTACH_SHADER => {
                if self.require_current() {
                    self.angle.gl_attach_shader(args[0] as u32, args[1] as u32);
                }
                0
            }
            HLE_GL_BIND_ATTRIB_LOCATION => {
                if !self.require_current() {
                    return 0;
                }
                match read_c_string(memory, args[2], MAX_SHADER_BYTES) {
                    Some(name) => {
                        let name = String::from_utf8_lossy(&name);
                        let _ = self.angle.gl_bind_attrib_location(
                            args[0] as u32,
                            args[1] as u32,
                            &name,
                        );
                    }
                    None => self.set_gl_error(GL_INVALID_VALUE),
                }
                0
            }
            HLE_GL_LINK_PROGRAM => {
                if self.require_current() {
                    self.angle.gl_link_program(args[0] as u32);
                }
                0
            }
            HLE_GL_GET_PROGRAM_IV => {
                if !self.require_current() {
                    return 0;
                }
                let value = self.angle.gl_get_program_iv(args[0] as u32, args[1] as u32);
                if !write_i32(memory, args[2], value) {
                    self.set_gl_error(GL_INVALID_VALUE);
                }
                0
            }
            HLE_GL_GET_PROGRAM_INFO_LOG => {
                if !self.require_current() {
                    return 0;
                }
                let log = self.angle.gl_get_program_info_log(args[0] as u32);
                if !write_info_log(memory, args[1] as i32, args[2], args[3], log.as_bytes()) {
                    self.set_gl_error(GL_INVALID_VALUE);
                }
                0
            }
            HLE_GL_USE_PROGRAM => {
                if self.require_current() {
                    self.angle.gl_use_program(args[0] as u32);
                }
                0
            }
            HLE_GL_DELETE_PROGRAM => {
                if self.require_current() {
                    self.angle.gl_delete_program(args[0] as u32);
                }
                0
            }
            HLE_GL_GET_UNIFORM_LOCATION => {
                if !self.require_current() {
                    return u64::MAX;
                }
                let Some(name) = read_c_string(memory, args[1], MAX_SHADER_BYTES) else {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return (-1i64) as u64;
                };
                let name = String::from_utf8_lossy(&name);
                let location = self.angle.gl_get_uniform_location(args[0] as u32, &name);
                (location as i64) as u64
            }
            HLE_GL_UNIFORM4F => {
                if self.require_current() {
                    self.angle.gl_uniform4f(
                        args[0] as u32 as i32,
                        f32::from_bits(args[1] as u32),
                        f32::from_bits(args[2] as u32),
                        f32::from_bits(args[3] as u32),
                        f32::from_bits(args[4] as u32),
                    );
                }
                0
            }
            HLE_GL_UNIFORM1F => {
                if self.require_current() {
                    self.angle
                        .gl_uniform1f(args[0] as u32 as i32, f32::from_bits(args[1] as u32));
                }
                0
            }
            HLE_GL_UNIFORM_MATRIX4FV => {
                if !self.require_current() {
                    return 0;
                }
                let count = args[1] as i32;
                if !(0..=64).contains(&count) {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                }
                let mut bytes = vec![0u8; count as usize * 16 * 4];
                if !bytes.is_empty() && memory.read_bytes(args[3], &mut bytes).is_err() {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                }
                let transpose = args[2] != 0;
                for chunk in bytes.as_chunks::<64>().0 {
                    let mut matrix = [0f32; 16];
                    for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
                        matrix[i] = f32::from_le_bytes(*word);
                    }
                    self.angle
                        .gl_uniform_matrix4fv(args[0] as u32 as i32, transpose, &matrix);
                }
                0
            }
            HLE_GL_GEN_BUFFERS => {
                if !self.require_current() {
                    return 0;
                }
                let count = args[0] as i32;
                if count <= 0 || count as usize > MAX_BUFFERS || args[1] == 0 {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                }
                let mut ids = vec![0u32; count as usize];
                self.angle.gl_gen_buffers(&mut ids);
                if !write_u32s(memory, args[1], &ids) {
                    self.set_gl_error(GL_INVALID_VALUE);
                }
                0
            }
            HLE_GL_BIND_BUFFER => {
                if self.require_current() {
                    let target = args[0] as u32;
                    let buffer = args[1] as u32;
                    self.angle.gl_bind_buffer(target, buffer);
                    match target {
                        GL_ARRAY_BUFFER => self.bound_array_buffer = buffer,
                        GL_ELEMENT_ARRAY_BUFFER => self.bound_element_buffer = buffer,
                        _ => {}
                    }
                }
                0
            }
            HLE_GL_BUFFER_DATA => {
                if !self.require_current() {
                    return 0;
                }
                let size = args[1] as i64;
                if size < 0 || size as usize > MAX_BUFFER_BYTES {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                }
                let target = args[0] as u32;
                let usage = args[3] as u32;
                if args[2] == 0 || size == 0 {
                    self.angle.gl_buffer_data_null(target, size as isize, usage);
                } else {
                    let mut data = vec![0u8; size as usize];
                    if memory.read_bytes(args[2], &mut data).is_err() {
                        self.set_gl_error(GL_INVALID_VALUE);
                        return 0;
                    }
                    self.angle.gl_buffer_data(target, &data, usage);
                }
                0
            }
            HLE_GL_DELETE_BUFFERS => {
                if !self.require_current() {
                    return 0;
                }
                let count = args[0] as i32;
                if count <= 0 || count as usize > MAX_BUFFERS || args[1] == 0 {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                }
                let mut ids = vec![0u32; count as usize];
                if !read_u32s(memory, args[1], &mut ids) {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                }
                self.angle.gl_delete_buffers(&ids);
                if ids.contains(&self.bound_array_buffer) {
                    self.bound_array_buffer = 0;
                }
                if ids.contains(&self.bound_element_buffer) {
                    self.bound_element_buffer = 0;
                }
                0
            }
            HLE_GL_ENABLE_VERTEX_ATTRIB_ARRAY => {
                if self.require_current() {
                    self.angle.gl_enable_vertex_attrib_array(args[0] as u32);
                }
                0
            }
            HLE_GL_VERTEX_ATTRIB_POINTER => {
                if !self.require_current() {
                    return 0;
                }
                // Arrays de cliente (endereço guest) não podem ser passados
                // crus ao ANGLE; exigimos VBO até existir cópia/ponte própria.
                if self.bound_array_buffer == 0 {
                    self.set_gl_error(GL_INVALID_OPERATION);
                    return 0;
                }
                self.angle.gl_vertex_attrib_pointer(
                    args[0] as u32,
                    args[1] as i32,
                    args[2] as u32,
                    args[3] != 0,
                    args[4] as i32,
                    args[5] as usize,
                );
                0
            }
            HLE_GL_DRAW_ARRAYS => {
                if self.require_current() {
                    self.angle
                        .gl_draw_arrays(args[0] as u32, args[1] as i32, args[2] as i32);
                    self.stats.draws += 1;
                }
                0
            }
            HLE_GL_DRAW_ELEMENTS => {
                if !self.require_current() {
                    return 0;
                }
                let mode = args[0] as u32;
                let count = args[1] as i32;
                let ty = args[2] as u32;
                let indices = args[3];
                if count <= 0 || count as usize > MAX_ELEMENT_INDICES {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                }
                let elem_size = match ty {
                    GL_UNSIGNED_BYTE => 1usize,
                    GL_UNSIGNED_SHORT => 2,
                    GL_UNSIGNED_INT => 4,
                    _ => {
                        self.set_gl_error(GL_INVALID_ENUM);
                        return 0;
                    }
                };
                if self.bound_element_buffer != 0 {
                    self.angle
                        .gl_draw_elements_offset(mode, count, ty, indices as usize);
                } else {
                    if indices == 0 {
                        self.set_gl_error(GL_INVALID_VALUE);
                        return 0;
                    }
                    let mut data = vec![0u8; count as usize * elem_size];
                    if memory.read_bytes(indices, &mut data).is_err() {
                        self.set_gl_error(GL_INVALID_VALUE);
                        return 0;
                    }
                    self.angle.gl_draw_elements_client(mode, count, ty, &data);
                }
                self.stats.draws += 1;
                0
            }
            HLE_GL_ACTIVE_TEXTURE => {
                if self.require_current() {
                    self.angle.gl_active_texture(args[0] as u32);
                }
                0
            }
            HLE_GL_GEN_TEXTURES => {
                if !self.require_current() {
                    return 0;
                }
                let count = args[0] as i32;
                if count <= 0 || count as usize > MAX_BUFFERS || args[1] == 0 {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                }
                let mut ids = vec![0u32; count as usize];
                self.angle.gl_gen_textures(&mut ids);
                if !write_u32s(memory, args[1], &ids) {
                    self.set_gl_error(GL_INVALID_VALUE);
                }
                0
            }
            HLE_GL_BIND_TEXTURE => {
                if self.require_current() {
                    self.angle.gl_bind_texture(args[0] as u32, args[1] as u32);
                }
                0
            }
            HLE_GL_TEX_IMAGE_2D => {
                if !self.require_current() {
                    return 0;
                }
                let mut params = [0u64; 9];
                for (i, slot) in params.iter_mut().enumerate() {
                    match memory.read_u64(args[0] + (i as u64) * 8) {
                        Ok(value) => *slot = value,
                        Err(_) => {
                            self.set_gl_error(GL_INVALID_VALUE);
                            return 0;
                        }
                    }
                }
                let width = params[3] as i32;
                let height = params[4] as i32;
                let border = params[5] as i32;
                let format = params[6] as u32;
                let ty = params[7] as u32;
                let pixels_ptr = params[8];
                if width <= 0
                    || height <= 0
                    || width > MAX_TEXTURE_DIM
                    || height > MAX_TEXTURE_DIM
                    || border != 0
                    || (params[1] as i32) < 0
                {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                }
                if format != GL_RGBA || ty != GL_UNSIGNED_BYTE {
                    self.set_gl_error(GL_INVALID_OPERATION);
                    return 0;
                }
                let Some(len) = (width as usize)
                    .checked_mul(height as usize)
                    .and_then(|pixels| pixels.checked_mul(4))
                else {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                };
                if len > MAX_PIXEL_BYTES {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                }
                let data = if pixels_ptr == 0 {
                    None
                } else {
                    let mut bytes = vec![0u8; len];
                    if memory.read_bytes(pixels_ptr, &mut bytes).is_err() {
                        self.set_gl_error(GL_INVALID_VALUE);
                        return 0;
                    }
                    Some(bytes)
                };
                self.angle.gl_tex_image_2d(TexImage2D {
                    target: params[0] as u32,
                    level: params[1] as i32,
                    internal_format: params[2] as i32,
                    width,
                    height,
                    border,
                    format,
                    ty,
                    data: data.as_deref(),
                });
                self.stats.texture_uploads += 1;
                0
            }
            HLE_GL_TEX_PARAMETERI => {
                if self.require_current() {
                    self.angle
                        .gl_tex_parameteri(args[0] as u32, args[1] as u32, args[2] as i32);
                }
                0
            }
            HLE_GL_DELETE_TEXTURES => {
                if !self.require_current() {
                    return 0;
                }
                let count = args[0] as i32;
                if count <= 0 || count as usize > MAX_BUFFERS || args[1] == 0 {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                }
                let mut ids = vec![0u32; count as usize];
                if !read_u32s(memory, args[1], &mut ids) {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                }
                self.angle.gl_delete_textures(&ids);
                0
            }
            HLE_GL_GET_INTEGERV => {
                if !self.require_current() {
                    return 0;
                }
                let mut value = 0i32;
                self.angle.gl_get_integerv(args[0] as u32, &mut value);
                if !write_i32(memory, args[1], value) {
                    self.set_gl_error(GL_INVALID_VALUE);
                }
                0
            }
            HLE_GL_SCISSOR => {
                if self.require_current() {
                    self.angle.gl_scissor(
                        args[0] as i32,
                        args[1] as i32,
                        args[2] as i32,
                        args[3] as i32,
                    );
                }
                0
            }
            HLE_GL_BLEND_FUNC => {
                if self.require_current() {
                    self.angle.gl_blend_func(args[0] as u32, args[1] as u32);
                }
                0
            }
            HLE_GL_DEPTH_FUNC => {
                if self.require_current() {
                    self.angle.gl_depth_func(args[0] as u32);
                }
                0
            }
            HLE_GL_CULL_FACE => {
                if self.require_current() {
                    self.angle.gl_cull_face(args[0] as u32);
                }
                0
            }
            HLE_GL_FRONT_FACE => {
                if self.require_current() {
                    self.angle.gl_front_face(args[0] as u32);
                }
                0
            }
            HLE_GL_DEPTH_MASK => {
                if self.require_current() {
                    self.angle.gl_depth_mask(args[0] != 0);
                }
                0
            }
            _ => 0,
        }
    }

    fn egl_initialize(&mut self, args: [u64; 6], memory: &mut GuestMemory) -> u64 {
        if !self.check_display(args[0]) {
            return 0;
        }
        if !self.initialized {
            match self.angle.egl_initialize(self.display_host) {
                Ok((major, minor)) => {
                    if !write_i32(memory, args[1], major) || !write_i32(memory, args[2], minor) {
                        let _ = self.angle.egl_terminate(self.display_host);
                        self.set_egl_error(EGL_BAD_PARAMETER);
                        return 0;
                    }
                    self.initialized = true;
                    self.stats.egl_initializes += 1;
                }
                Err(_) => return 0,
            }
        }
        1
    }

    fn egl_choose_config(&mut self, args: [u64; 6], memory: &mut GuestMemory) -> u64 {
        if !self.require_initialized(args[0]) {
            return 0;
        }
        let Some(attributes) = read_attribs(memory, args[1]) else {
            self.set_egl_error(EGL_BAD_ATTRIBUTE);
            return 0;
        };
        let config_size = args[3] as i32;
        if config_size < 0 {
            self.set_egl_error(EGL_BAD_PARAMETER);
            return 0;
        }
        let config_host = match self.angle.egl_choose_config(self.display_host, &attributes) {
            Ok(config) => config,
            Err(_) => return 0,
        };
        let config_id = self.next_config;
        self.next_config += 1;
        self.configs.insert(config_id, config_host);
        if config_size > 0 && args[2] != 0 && !write_u64(memory, args[2], config_id) {
            self.set_egl_error(EGL_BAD_PARAMETER);
            return 0;
        }
        if !write_i32(memory, args[4], 1) {
            self.set_egl_error(EGL_BAD_PARAMETER);
            return 0;
        }
        1
    }

    fn egl_create_pbuffer_surface(&mut self, args: [u64; 6], memory: &mut GuestMemory) -> u64 {
        if !self.require_initialized(args[0]) {
            return 0;
        }
        let Some(&config_host) = self.configs.get(&args[1]) else {
            self.set_egl_error(EGL_BAD_CONFIG);
            return 0;
        };
        let Some(attributes) = read_attribs(memory, args[2]) else {
            self.set_egl_error(EGL_BAD_ATTRIBUTE);
            return 0;
        };
        let surface_host =
            match self
                .angle
                .egl_create_pbuffer_surface(self.display_host, config_host, &attributes)
            {
                Ok(surface) => surface,
                Err(_) => return 0,
            };
        let surface_id = self.next_surface;
        self.next_surface += 1;
        self.surfaces.insert(surface_id, surface_host);
        surface_id
    }

    fn egl_create_context(&mut self, args: [u64; 6], memory: &mut GuestMemory) -> u64 {
        if !self.require_initialized(args[0]) {
            return 0;
        }
        let Some(&config_host) = self.configs.get(&args[1]) else {
            self.set_egl_error(EGL_BAD_CONFIG);
            return 0;
        };
        let share_host = if args[2] == 0 {
            0
        } else {
            match self.contexts.get(&args[2]) {
                Some(&ctx) => ctx,
                None => {
                    self.set_egl_error(EGL_BAD_CONTEXT);
                    return 0;
                }
            }
        };
        let Some(attributes) = read_attribs(memory, args[3]) else {
            self.set_egl_error(EGL_BAD_ATTRIBUTE);
            return 0;
        };
        let context_host = match self.angle.egl_create_context(
            self.display_host,
            config_host,
            share_host,
            &attributes,
        ) {
            Ok(context) => context,
            Err(_) => return 0,
        };
        let context_id = self.next_context;
        self.next_context += 1;
        self.contexts.insert(context_id, context_host);
        context_id
    }

    fn egl_make_current(&mut self, args: [u64; 6]) -> u64 {
        if !self.require_initialized(args[0]) {
            return 0;
        }
        let draw_guest = args[1];
        let read_guest = args[2];
        let context_guest = args[3];
        if context_guest == 0 {
            let ok = self.angle.egl_make_current(self.display_host, 0, 0, 0);
            if ok {
                self.reset_current_state();
            }
            return u64::from(ok);
        }
        let Some(&context_host) = self.contexts.get(&context_guest) else {
            self.set_egl_error(EGL_BAD_CONTEXT);
            return 0;
        };
        let draw_host = if draw_guest == 0 {
            0
        } else {
            match self.surfaces.get(&draw_guest) {
                Some(&surface) => surface,
                None => {
                    self.set_egl_error(EGL_BAD_SURFACE);
                    return 0;
                }
            }
        };
        let read_host = if read_guest == 0 {
            draw_host
        } else {
            match self.surfaces.get(&read_guest) {
                Some(&surface) => surface,
                None => {
                    self.set_egl_error(EGL_BAD_SURFACE);
                    return 0;
                }
            }
        };
        let ok = self
            .angle
            .egl_make_current(self.display_host, draw_host, read_host, context_host);
        if ok {
            self.current_draw = draw_guest;
            self.current_read = if read_guest == 0 {
                draw_guest
            } else {
                read_guest
            };
            self.current_context = context_guest;
            self.bound_array_buffer = 0;
            self.bound_element_buffer = 0;
        }
        u64::from(ok)
    }

    fn egl_destroy_context(&mut self, args: [u64; 6]) -> u64 {
        if !self.require_initialized(args[0]) {
            return 0;
        }
        let context_guest = args[1];
        let Some(&context_host) = self.contexts.get(&context_guest) else {
            self.set_egl_error(EGL_BAD_CONTEXT);
            return 0;
        };
        if self.current_context == context_guest {
            let _ = self.angle.egl_make_current(self.display_host, 0, 0, 0);
            self.reset_current_state();
        }
        self.contexts.remove(&context_guest);
        u64::from(
            self.angle
                .egl_destroy_context(self.display_host, context_host),
        )
    }

    fn egl_destroy_surface(&mut self, args: [u64; 6]) -> u64 {
        if !self.require_initialized(args[0]) {
            return 0;
        }
        let surface_guest = args[1];
        let Some(&surface_host) = self.surfaces.get(&surface_guest) else {
            self.set_egl_error(EGL_BAD_SURFACE);
            return 0;
        };
        if self.current_draw == surface_guest || self.current_read == surface_guest {
            let _ = self.angle.egl_make_current(self.display_host, 0, 0, 0);
            self.reset_current_state();
        }
        self.surfaces.remove(&surface_guest);
        u64::from(
            self.angle
                .egl_destroy_surface(self.display_host, surface_host),
        )
    }

    fn egl_terminate(&mut self, args: [u64; 6]) -> u64 {
        if !self.check_display(args[0]) {
            return 0;
        }
        if !self.initialized {
            self.set_egl_error(EGL_NOT_INITIALIZED);
            return 0;
        }
        let _ = self.angle.egl_make_current(self.display_host, 0, 0, 0);
        self.reset_current_state();
        for (_, context) in self.contexts.drain() {
            let _ = self.angle.egl_destroy_context(self.display_host, context);
        }
        for (_, surface) in self.surfaces.drain() {
            let _ = self.angle.egl_destroy_surface(self.display_host, surface);
        }
        self.configs.clear();
        self.initialized = false;
        u64::from(self.angle.egl_terminate(self.display_host))
    }

    fn gl_read_pixels(&mut self, args: [u64; 6], memory: &mut GuestMemory) -> u64 {
        if !self.require_current() {
            return 0;
        }
        let mut params = [0u64; 7];
        for (i, slot) in params.iter_mut().enumerate() {
            match memory.read_u64(args[0] + (i as u64) * 8) {
                Ok(value) => *slot = value,
                Err(_) => {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                }
            }
        }
        let x = params[0] as i32;
        let y = params[1] as i32;
        let width = params[2] as i32;
        let height = params[3] as i32;
        let format = params[4] as u32;
        let ty = params[5] as u32;
        let pixels_ptr = params[6];
        if width <= 0 || height <= 0 || format != GL_RGBA || ty != GL_UNSIGNED_BYTE {
            self.set_gl_error(GL_INVALID_VALUE);
            return 0;
        }
        let Some(len) = (width as usize)
            .checked_mul(height as usize)
            .and_then(|pixels| pixels.checked_mul(4))
        else {
            self.set_gl_error(GL_INVALID_VALUE);
            return 0;
        };
        if len > MAX_PIXEL_BYTES || pixels_ptr == 0 {
            self.set_gl_error(GL_INVALID_VALUE);
            return 0;
        }
        let mut out = vec![0u8; len];
        self.angle
            .gl_read_pixels((x, y, width, height), format, ty, &mut out);
        if memory.write_bytes(pixels_ptr, &out).is_err() {
            self.set_gl_error(GL_INVALID_VALUE);
            return 0;
        }
        self.stats.readbacks += 1;
        0
    }

    fn gl_shader_source(&mut self, args: [u64; 6], memory: &mut GuestMemory) -> u64 {
        if !self.require_current() {
            return 0;
        }
        let count = args[1] as i32;
        if count <= 0 || count as usize > 64 || args[2] == 0 {
            self.set_gl_error(GL_INVALID_VALUE);
            return 0;
        }
        let count_usize = count as usize;
        let mut strings = vec![0u64; count_usize];
        let mut lengths = vec![0i32; count_usize];
        for (i, slot) in strings.iter_mut().enumerate() {
            match memory.read_u64(args[2] + (i as u64) * 8) {
                Ok(ptr) => *slot = ptr,
                Err(_) => {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                }
            }
        }
        if args[3] != 0 {
            for (i, slot) in lengths.iter_mut().enumerate() {
                match memory.read_u32(args[3] + (i as u64) * 4) {
                    Ok(value) => *slot = value as i32,
                    Err(_) => {
                        self.set_gl_error(GL_INVALID_VALUE);
                        return 0;
                    }
                }
            }
        }
        let mut source = Vec::new();
        for i in 0..count_usize {
            let ptr = strings[i];
            if ptr == 0 {
                continue;
            }
            let piece = if args[3] != 0 && lengths[i] > 0 {
                let len = lengths[i] as usize;
                if len > MAX_SHADER_BYTES || source.len() + len > MAX_SHADER_BYTES {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                }
                let mut buf = vec![0u8; len];
                if memory.read_bytes(ptr, &mut buf).is_err() {
                    self.set_gl_error(GL_INVALID_VALUE);
                    return 0;
                }
                buf
            } else {
                match read_c_string(memory, ptr, MAX_SHADER_BYTES - source.len()) {
                    Some(s) => s,
                    None => {
                        self.set_gl_error(GL_INVALID_VALUE);
                        return 0;
                    }
                }
            };
            source.extend_from_slice(&piece);
        }
        let source = String::from_utf8_lossy(&source).into_owned();
        if self
            .angle
            .gl_shader_source(args[0] as u32, &source)
            .is_err()
        {
            self.set_gl_error(GL_INVALID_VALUE);
            return 0;
        }
        self.stats.shader_sources += 1;
        0
    }
}

impl Drop for GfxHle {
    fn drop(&mut self) {
        if !self.initialized {
            return;
        }
        let _ = self.angle.egl_make_current(self.display_host, 0, 0, 0);
        self.bound_array_buffer = 0;
        self.bound_element_buffer = 0;
        for (_, context) in self.contexts.drain() {
            let _ = self.angle.egl_destroy_context(self.display_host, context);
        }
        for (_, surface) in self.surfaces.drain() {
            let _ = self.angle.egl_destroy_surface(self.display_host, surface);
        }
        let _ = self.angle.egl_terminate(self.display_host);
    }
}

fn write_i32(memory: &mut GuestMemory, addr: u64, value: i32) -> bool {
    if addr == 0 {
        return true;
    }
    memory.write_bytes(addr, &value.to_le_bytes()).is_ok()
}

fn write_u64(memory: &mut GuestMemory, addr: u64, value: u64) -> bool {
    memory.write_bytes(addr, &value.to_le_bytes()).is_ok()
}

fn write_u32s(memory: &mut GuestMemory, addr: u64, values: &[u32]) -> bool {
    let mut bytes = Vec::with_capacity(values.len() * 4);
    for value in values {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    memory.write_bytes(addr, &bytes).is_ok()
}

fn read_u32s(memory: &GuestMemory, addr: u64, out: &mut [u32]) -> bool {
    let mut bytes = vec![0u8; out.len() * 4];
    if memory.read_bytes(addr, &mut bytes).is_err() {
        return false;
    }
    for (slot, chunk) in out.iter_mut().zip(bytes.as_chunks::<4>().0.iter()) {
        *slot = u32::from_le_bytes(*chunk);
    }
    true
}

fn read_attribs(memory: &GuestMemory, addr: u64) -> Option<Vec<i32>> {
    if addr == 0 {
        return None;
    }
    let mut values = Vec::new();
    for index in 0..MAX_ATTRIB_VALUES {
        let raw = memory.read_u32(addr + index as u64 * 4).ok()?;
        let value = raw as i32;
        values.push(value);
        if value == EGL_NONE {
            return Some(values);
        }
    }
    None
}

fn read_c_string(memory: &GuestMemory, addr: u64, max_len: usize) -> Option<Vec<u8>> {
    if addr == 0 || max_len == 0 {
        return None;
    }
    let mut out = Vec::new();
    for index in 0..max_len {
        let mut b = [0u8; 1];
        memory.read_bytes(addr + index as u64, &mut b).ok()?;
        if b[0] == 0 {
            return Some(out);
        }
        out.push(b[0]);
    }
    None
}

fn write_info_log(
    memory: &mut GuestMemory,
    buf_size: i32,
    len_ptr: u64,
    buf_ptr: u64,
    bytes: &[u8],
) -> bool {
    if buf_size <= 0 {
        return write_i32(memory, len_ptr, 0);
    }
    let capacity = buf_size as usize;
    let copy_len = bytes.len().min(capacity.saturating_sub(1));
    if buf_ptr != 0 {
        if copy_len > 0 && memory.write_bytes(buf_ptr, &bytes[..copy_len]).is_err() {
            return false;
        }
        if capacity > copy_len {
            let nul = [0u8; 1];
            if memory.write_bytes(buf_ptr + copy_len as u64, &nul).is_err() {
                return false;
            }
        }
    }
    write_i32(memory, len_ptr, copy_len as i32)
}
