//! Loader dinâmico de ANGLE (`libEGL.dll`/`libGLESv2.dll`) no Windows.
//!
//! Esta é a ilha `unsafe` da fronteira Win32 para o `hb-gfx`: carrega as DLLs
//! por caminho explícito (`LoadLibraryExW` com `LOAD_WITH_ALTERED_SEARCH_PATH`
//! para resolver `libc++.dll`/`zlib1.dll` no mesmo diretório), resolve os
//! símbolos EGL/GLES e expõe wrappers seguros. Os handles EGL/GL são tratados
//! como `usize` opacos; o crate `hyperbridge-graphics` não usa `unsafe`.
#![allow(unsafe_code)]

use std::ffi::{c_void, CStr, CString};
use std::path::{Path, PathBuf};

use hyperbridge_core::HostError;

#[cfg(windows)]
mod win {
    use std::ffi::c_void;

    pub const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;

    #[link(name = "kernel32")]
    extern "system" {
        pub fn LoadLibraryExW(file_name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
        pub fn GetProcAddress(module: *mut c_void, proc_name: *const i8) -> *mut c_void;
        pub fn FreeLibrary(module: *mut c_void) -> i32;
        pub fn GetLastError() -> u32;
    }
}

fn host_err(code: &'static str, message: String) -> HostError {
    HostError::new("host-win", code, message)
}

#[cfg(windows)]
fn wide_path(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn load_module(path: &Path) -> Result<*mut c_void, HostError> {
    let wide = wide_path(path);
    let handle = unsafe {
        win::LoadLibraryExW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            win::LOAD_WITH_ALTERED_SEARCH_PATH,
        )
    };
    if handle.is_null() {
        let code = unsafe { win::GetLastError() };
        Err(host_err(
            "angle_load_failed",
            format!(
                "LoadLibraryExW({}) falhou: GetLastError={code}",
                path.display()
            ),
        ))
    } else {
        Ok(handle)
    }
}

#[cfg(windows)]
unsafe fn load_symbol<T: Copy>(
    module: *mut c_void,
    module_name: &str,
    symbol: &str,
) -> Result<T, HostError> {
    let name = CString::new(symbol)
        .map_err(|_| host_err("angle_symbol", format!("símbolo inválido: {symbol}")))?;
    let proc = unsafe { win::GetProcAddress(module, name.as_ptr()) };
    if proc.is_null() {
        return Err(host_err(
            "angle_symbol_missing",
            format!("{module_name}: símbolo {symbol} ausente"),
        ));
    }
    if std::mem::size_of::<T>() != std::mem::size_of::<*mut c_void>() {
        return Err(host_err(
            "angle_symbol",
            format!("tamanho de ponteiro inválido para {symbol}"),
        ));
    }
    Ok(unsafe { std::mem::transmute_copy(&proc) })
}

#[cfg(windows)]
macro_rules! sym {
    ($module:expr, $module_name:expr, $name:literal, $ty:ty) => {
        unsafe { load_symbol::<$ty>($module, $module_name, $name)? }
    };
}

#[cfg(windows)]
type EglGetDisplayFn = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
#[cfg(windows)]
type EglInitializeFn = unsafe extern "system" fn(*mut c_void, *mut i32, *mut i32) -> u32;
#[cfg(windows)]
type EglChooseConfigFn =
    unsafe extern "system" fn(*mut c_void, *const i32, *mut *mut c_void, i32, *mut i32) -> u32;
#[cfg(windows)]
type EglCreatePbufferSurfaceFn =
    unsafe extern "system" fn(*mut c_void, *mut c_void, *const i32) -> *mut c_void;
#[cfg(windows)]
type EglCreateWindowSurfaceFn =
    unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void, *const i32) -> *mut c_void;
#[cfg(windows)]
type EglBindApiFn = unsafe extern "system" fn(u32) -> u32;
#[cfg(windows)]
type EglCreateContextFn =
    unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void, *const i32) -> *mut c_void;
#[cfg(windows)]
type EglMakeCurrentFn =
    unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) -> u32;
#[cfg(windows)]
type EglDestroyContextFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> u32;
#[cfg(windows)]
type EglDestroySurfaceFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> u32;
#[cfg(windows)]
type EglTerminateFn = unsafe extern "system" fn(*mut c_void) -> u32;
#[cfg(windows)]
type EglGetErrorFn = unsafe extern "system" fn() -> i32;
#[cfg(windows)]
type EglQueryStringFn = unsafe extern "system" fn(*mut c_void, i32) -> *const i8;
#[cfg(windows)]
type EglSwapBuffersFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> u32;
#[cfg(windows)]
type EglSwapIntervalFn = unsafe extern "system" fn(*mut c_void, i32) -> u32;

#[cfg(windows)]
type GlGetStringFn = unsafe extern "system" fn(u32) -> *const i8;
#[cfg(windows)]
type GlGetErrorFn = unsafe extern "system" fn() -> u32;
#[cfg(windows)]
type GlGetIntegervFn = unsafe extern "system" fn(u32, *mut i32);
#[cfg(windows)]
type GlViewportFn = unsafe extern "system" fn(i32, i32, i32, i32);
#[cfg(windows)]
type GlClearColorFn = unsafe extern "system" fn(f32, f32, f32, f32);
#[cfg(windows)]
type GlClearFn = unsafe extern "system" fn(u32);
#[cfg(windows)]
type GlFinishFn = unsafe extern "system" fn();
#[cfg(windows)]
type GlReadPixelsFn = unsafe extern "system" fn(i32, i32, i32, i32, u32, u32, *mut c_void);
#[cfg(windows)]
type GlPixelStoreiFn = unsafe extern "system" fn(u32, i32);
#[cfg(windows)]
type GlEnableFn = unsafe extern "system" fn(u32);
#[cfg(windows)]
type GlDisableFn = unsafe extern "system" fn(u32);
#[cfg(windows)]
type GlCreateShaderFn = unsafe extern "system" fn(u32) -> u32;
#[cfg(windows)]
type GlShaderSourceFn = unsafe extern "system" fn(u32, i32, *const *const i8, *const i32);
#[cfg(windows)]
type GlCompileShaderFn = unsafe extern "system" fn(u32);
#[cfg(windows)]
type GlGetShaderivFn = unsafe extern "system" fn(u32, u32, *mut i32);
#[cfg(windows)]
type GlGetShaderInfoLogFn = unsafe extern "system" fn(u32, i32, *mut i32, *mut i8);
#[cfg(windows)]
type GlDeleteShaderFn = unsafe extern "system" fn(u32);
#[cfg(windows)]
type GlCreateProgramFn = unsafe extern "system" fn() -> u32;
#[cfg(windows)]
type GlAttachShaderFn = unsafe extern "system" fn(u32, u32);
#[cfg(windows)]
type GlBindAttribLocationFn = unsafe extern "system" fn(u32, u32, *const i8);
#[cfg(windows)]
type GlLinkProgramFn = unsafe extern "system" fn(u32);
#[cfg(windows)]
type GlGetProgramivFn = unsafe extern "system" fn(u32, u32, *mut i32);
#[cfg(windows)]
type GlGetProgramInfoLogFn = unsafe extern "system" fn(u32, i32, *mut i32, *mut i8);
#[cfg(windows)]
type GlUseProgramFn = unsafe extern "system" fn(u32);
#[cfg(windows)]
type GlDeleteProgramFn = unsafe extern "system" fn(u32);
#[cfg(windows)]
type GlGetUniformLocationFn = unsafe extern "system" fn(u32, *const i8) -> i32;
#[cfg(windows)]
type GlUniform4fFn = unsafe extern "system" fn(i32, f32, f32, f32, f32);
#[cfg(windows)]
type GlUniform1fFn = unsafe extern "system" fn(i32, f32);
#[cfg(windows)]
type GlUniformMatrix4fvFn = unsafe extern "system" fn(i32, i32, u8, *const f32);
#[cfg(windows)]
type GlGenBuffersFn = unsafe extern "system" fn(i32, *mut u32);
#[cfg(windows)]
type GlBindBufferFn = unsafe extern "system" fn(u32, u32);
#[cfg(windows)]
type GlBufferDataFn = unsafe extern "system" fn(u32, isize, *const c_void, u32);
#[cfg(windows)]
type GlDeleteBuffersFn = unsafe extern "system" fn(i32, *const u32);
#[cfg(windows)]
type GlEnableVertexAttribArrayFn = unsafe extern "system" fn(u32);
#[cfg(windows)]
type GlVertexAttribPointerFn = unsafe extern "system" fn(u32, i32, u32, u8, i32, *const c_void);
#[cfg(windows)]
type GlDrawArraysFn = unsafe extern "system" fn(u32, i32, i32);
#[cfg(windows)]
type GlActiveTextureFn = unsafe extern "system" fn(u32);
#[cfg(windows)]
type GlGenTexturesFn = unsafe extern "system" fn(i32, *mut u32);
#[cfg(windows)]
type GlBindTextureFn = unsafe extern "system" fn(u32, u32);
#[cfg(windows)]
type GlTexImage2DFn =
    unsafe extern "system" fn(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void);
#[cfg(windows)]
type GlTexParameteriFn = unsafe extern "system" fn(u32, u32, i32);
#[cfg(windows)]
type GlDeleteTexturesFn = unsafe extern "system" fn(i32, *const u32);
#[cfg(windows)]
type GlDrawElementsFn = unsafe extern "system" fn(u32, i32, u32, *const c_void);
#[cfg(windows)]
type GlScissorFn = unsafe extern "system" fn(i32, i32, i32, i32);
#[cfg(windows)]
type GlBlendFuncFn = unsafe extern "system" fn(u32, u32);
#[cfg(windows)]
type GlDepthFuncFn = unsafe extern "system" fn(u32);
#[cfg(windows)]
type GlCullFaceFn = unsafe extern "system" fn(u32);
#[cfg(windows)]
type GlFrontFaceFn = unsafe extern "system" fn(u32);
#[cfg(windows)]
type GlDepthMaskFn = unsafe extern "system" fn(u8);

/// Parâmetros de `glTexImage2D` (agrupados para evitar excesso de argumentos).
pub struct TexImage2D<'a> {
    pub target: u32,
    pub level: i32,
    pub internal_format: i32,
    pub width: i32,
    pub height: i32,
    pub border: i32,
    pub format: u32,
    pub ty: u32,
    pub data: Option<&'a [u8]>,
}

/// Wrappers seguros sobre `libEGL.dll` + `libGLESv2.dll` (ANGLE).
pub struct AngleLib {
    #[cfg(windows)]
    egl_module: *mut c_void,
    #[cfg(windows)]
    gles_module: *mut c_void,
    #[cfg(windows)]
    egl_get_display: EglGetDisplayFn,
    #[cfg(windows)]
    egl_initialize: EglInitializeFn,
    #[cfg(windows)]
    egl_choose_config: EglChooseConfigFn,
    #[cfg(windows)]
    egl_create_pbuffer_surface: EglCreatePbufferSurfaceFn,
    #[cfg(windows)]
    egl_create_window_surface: EglCreateWindowSurfaceFn,
    #[cfg(windows)]
    egl_bind_api: EglBindApiFn,
    #[cfg(windows)]
    egl_create_context: EglCreateContextFn,
    #[cfg(windows)]
    egl_make_current: EglMakeCurrentFn,
    #[cfg(windows)]
    egl_destroy_context: EglDestroyContextFn,
    #[cfg(windows)]
    egl_destroy_surface: EglDestroySurfaceFn,
    #[cfg(windows)]
    egl_terminate: EglTerminateFn,
    #[cfg(windows)]
    egl_get_error: EglGetErrorFn,
    #[cfg(windows)]
    egl_query_string: EglQueryStringFn,
    #[cfg(windows)]
    egl_swap_buffers: EglSwapBuffersFn,
    #[cfg(windows)]
    egl_swap_interval: EglSwapIntervalFn,
    #[cfg(windows)]
    gl_get_string: GlGetStringFn,
    #[cfg(windows)]
    gl_get_error: GlGetErrorFn,
    #[cfg(windows)]
    gl_get_integerv: GlGetIntegervFn,
    #[cfg(windows)]
    gl_viewport: GlViewportFn,
    #[cfg(windows)]
    gl_clear_color: GlClearColorFn,
    #[cfg(windows)]
    gl_clear: GlClearFn,
    #[cfg(windows)]
    gl_finish: GlFinishFn,
    #[cfg(windows)]
    gl_read_pixels: GlReadPixelsFn,
    #[cfg(windows)]
    gl_pixel_storei: GlPixelStoreiFn,
    #[cfg(windows)]
    gl_enable: GlEnableFn,
    #[cfg(windows)]
    gl_disable: GlDisableFn,
    #[cfg(windows)]
    gl_create_shader: GlCreateShaderFn,
    #[cfg(windows)]
    gl_shader_source: GlShaderSourceFn,
    #[cfg(windows)]
    gl_compile_shader: GlCompileShaderFn,
    #[cfg(windows)]
    gl_get_shaderiv: GlGetShaderivFn,
    #[cfg(windows)]
    gl_get_shader_info_log: GlGetShaderInfoLogFn,
    #[cfg(windows)]
    gl_delete_shader: GlDeleteShaderFn,
    #[cfg(windows)]
    gl_create_program: GlCreateProgramFn,
    #[cfg(windows)]
    gl_attach_shader: GlAttachShaderFn,
    #[cfg(windows)]
    gl_bind_attrib_location: GlBindAttribLocationFn,
    #[cfg(windows)]
    gl_link_program: GlLinkProgramFn,
    #[cfg(windows)]
    gl_get_programiv: GlGetProgramivFn,
    #[cfg(windows)]
    gl_get_program_info_log: GlGetProgramInfoLogFn,
    #[cfg(windows)]
    gl_use_program: GlUseProgramFn,
    #[cfg(windows)]
    gl_delete_program: GlDeleteProgramFn,
    #[cfg(windows)]
    gl_get_uniform_location: GlGetUniformLocationFn,
    #[cfg(windows)]
    gl_uniform4f: GlUniform4fFn,
    #[cfg(windows)]
    gl_uniform1f: GlUniform1fFn,
    #[cfg(windows)]
    gl_uniform_matrix4fv: GlUniformMatrix4fvFn,
    #[cfg(windows)]
    gl_gen_buffers: GlGenBuffersFn,
    #[cfg(windows)]
    gl_bind_buffer: GlBindBufferFn,
    #[cfg(windows)]
    gl_buffer_data: GlBufferDataFn,
    #[cfg(windows)]
    gl_delete_buffers: GlDeleteBuffersFn,
    #[cfg(windows)]
    gl_enable_vertex_attrib_array: GlEnableVertexAttribArrayFn,
    #[cfg(windows)]
    gl_vertex_attrib_pointer: GlVertexAttribPointerFn,
    #[cfg(windows)]
    gl_draw_arrays: GlDrawArraysFn,
    #[cfg(windows)]
    gl_active_texture: GlActiveTextureFn,
    #[cfg(windows)]
    gl_gen_textures: GlGenTexturesFn,
    #[cfg(windows)]
    gl_bind_texture: GlBindTextureFn,
    #[cfg(windows)]
    gl_tex_image_2d: GlTexImage2DFn,
    #[cfg(windows)]
    gl_tex_parameteri: GlTexParameteriFn,
    #[cfg(windows)]
    gl_delete_textures: GlDeleteTexturesFn,
    #[cfg(windows)]
    gl_draw_elements: GlDrawElementsFn,
    #[cfg(windows)]
    gl_scissor: GlScissorFn,
    #[cfg(windows)]
    gl_blend_func: GlBlendFuncFn,
    #[cfg(windows)]
    gl_depth_func: GlDepthFuncFn,
    #[cfg(windows)]
    gl_cull_face: GlCullFaceFn,
    #[cfg(windows)]
    gl_front_face: GlFrontFaceFn,
    #[cfg(windows)]
    gl_depth_mask: GlDepthMaskFn,
    #[cfg(not(windows))]
    _unsupported: (),
}

impl std::fmt::Debug for AngleLib {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AngleLib").finish_non_exhaustive()
    }
}

impl AngleLib {
    pub const LIB_EGL: &'static str = "libEGL.dll";
    pub const LIB_GLES: &'static str = "libGLESv2.dll";

    /// Procura `libEGL.dll`/`libGLESv2.dll` em `HB_ANGLE_DIR`, em diretórios
    /// comuns (ex.: QEMU no Windows) e no `PATH`.
    pub fn discover() -> Result<Self, HostError> {
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(dir) = std::env::var_os("HB_ANGLE_DIR") {
            dirs.push(PathBuf::from(dir));
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            dirs.push(PathBuf::from(local).join("hyperbridge").join("angle"));
        }
        if let Some(program_files) = std::env::var_os("ProgramFiles") {
            dirs.push(PathBuf::from(program_files).join("qemu"));
        }
        if let Some(path) = std::env::var_os("PATH") {
            dirs.extend(std::env::split_paths(&path));
        }
        for dir in dirs {
            if dir.join(Self::LIB_EGL).is_file() && dir.join(Self::LIB_GLES).is_file() {
                return Self::load_from_dir(&dir);
            }
        }
        Err(host_err(
            "angle_not_found",
            "libEGL.dll/libGLESv2.dll não encontrados (defina HB_ANGLE_DIR)".to_string(),
        ))
    }

    #[cfg(windows)]
    pub fn load_from_dir(dir: &Path) -> Result<Self, HostError> {
        let egl_path = dir.join(Self::LIB_EGL);
        let gles_path = dir.join(Self::LIB_GLES);
        let egl_module = load_module(&egl_path)?;
        let gles_module = match load_module(&gles_path) {
            Ok(handle) => handle,
            Err(err) => {
                unsafe {
                    win::FreeLibrary(egl_module);
                }
                return Err(err);
            }
        };
        let egl_name = "libEGL.dll";
        let gles_name = "libGLESv2.dll";
        let result: Result<Self, HostError> = (|| {
            Ok(Self {
                egl_module,
                gles_module,
                egl_get_display: sym!(egl_module, egl_name, "eglGetDisplay", EglGetDisplayFn),
                egl_initialize: sym!(egl_module, egl_name, "eglInitialize", EglInitializeFn),
                egl_choose_config: sym!(egl_module, egl_name, "eglChooseConfig", EglChooseConfigFn),
                egl_create_pbuffer_surface: sym!(
                    egl_module,
                    egl_name,
                    "eglCreatePbufferSurface",
                    EglCreatePbufferSurfaceFn
                ),
                egl_create_window_surface: sym!(
                    egl_module,
                    egl_name,
                    "eglCreateWindowSurface",
                    EglCreateWindowSurfaceFn
                ),
                egl_bind_api: sym!(egl_module, egl_name, "eglBindAPI", EglBindApiFn),
                egl_create_context: sym!(
                    egl_module,
                    egl_name,
                    "eglCreateContext",
                    EglCreateContextFn
                ),
                egl_make_current: sym!(egl_module, egl_name, "eglMakeCurrent", EglMakeCurrentFn),
                egl_destroy_context: sym!(
                    egl_module,
                    egl_name,
                    "eglDestroyContext",
                    EglDestroyContextFn
                ),
                egl_destroy_surface: sym!(
                    egl_module,
                    egl_name,
                    "eglDestroySurface",
                    EglDestroySurfaceFn
                ),
                egl_terminate: sym!(egl_module, egl_name, "eglTerminate", EglTerminateFn),
                egl_get_error: sym!(egl_module, egl_name, "eglGetError", EglGetErrorFn),
                egl_query_string: sym!(egl_module, egl_name, "eglQueryString", EglQueryStringFn),
                egl_swap_buffers: sym!(egl_module, egl_name, "eglSwapBuffers", EglSwapBuffersFn),
                egl_swap_interval: sym!(egl_module, egl_name, "eglSwapInterval", EglSwapIntervalFn),
                gl_get_string: sym!(gles_module, gles_name, "glGetString", GlGetStringFn),
                gl_get_error: sym!(gles_module, gles_name, "glGetError", GlGetErrorFn),
                gl_get_integerv: sym!(gles_module, gles_name, "glGetIntegerv", GlGetIntegervFn),
                gl_viewport: sym!(gles_module, gles_name, "glViewport", GlViewportFn),
                gl_clear_color: sym!(gles_module, gles_name, "glClearColor", GlClearColorFn),
                gl_clear: sym!(gles_module, gles_name, "glClear", GlClearFn),
                gl_finish: sym!(gles_module, gles_name, "glFinish", GlFinishFn),
                gl_read_pixels: sym!(gles_module, gles_name, "glReadPixels", GlReadPixelsFn),
                gl_pixel_storei: sym!(gles_module, gles_name, "glPixelStorei", GlPixelStoreiFn),
                gl_enable: sym!(gles_module, gles_name, "glEnable", GlEnableFn),
                gl_disable: sym!(gles_module, gles_name, "glDisable", GlDisableFn),
                gl_create_shader: sym!(gles_module, gles_name, "glCreateShader", GlCreateShaderFn),
                gl_shader_source: sym!(gles_module, gles_name, "glShaderSource", GlShaderSourceFn),
                gl_compile_shader: sym!(
                    gles_module,
                    gles_name,
                    "glCompileShader",
                    GlCompileShaderFn
                ),
                gl_get_shaderiv: sym!(gles_module, gles_name, "glGetShaderiv", GlGetShaderivFn),
                gl_get_shader_info_log: sym!(
                    gles_module,
                    gles_name,
                    "glGetShaderInfoLog",
                    GlGetShaderInfoLogFn
                ),
                gl_delete_shader: sym!(gles_module, gles_name, "glDeleteShader", GlDeleteShaderFn),
                gl_create_program: sym!(
                    gles_module,
                    gles_name,
                    "glCreateProgram",
                    GlCreateProgramFn
                ),
                gl_attach_shader: sym!(gles_module, gles_name, "glAttachShader", GlAttachShaderFn),
                gl_bind_attrib_location: sym!(
                    gles_module,
                    gles_name,
                    "glBindAttribLocation",
                    GlBindAttribLocationFn
                ),
                gl_link_program: sym!(gles_module, gles_name, "glLinkProgram", GlLinkProgramFn),
                gl_get_programiv: sym!(gles_module, gles_name, "glGetProgramiv", GlGetProgramivFn),
                gl_get_program_info_log: sym!(
                    gles_module,
                    gles_name,
                    "glGetProgramInfoLog",
                    GlGetProgramInfoLogFn
                ),
                gl_use_program: sym!(gles_module, gles_name, "glUseProgram", GlUseProgramFn),
                gl_delete_program: sym!(
                    gles_module,
                    gles_name,
                    "glDeleteProgram",
                    GlDeleteProgramFn
                ),
                gl_get_uniform_location: sym!(
                    gles_module,
                    gles_name,
                    "glGetUniformLocation",
                    GlGetUniformLocationFn
                ),
                gl_uniform4f: sym!(gles_module, gles_name, "glUniform4f", GlUniform4fFn),
                gl_uniform1f: sym!(gles_module, gles_name, "glUniform1f", GlUniform1fFn),
                gl_uniform_matrix4fv: sym!(
                    gles_module,
                    gles_name,
                    "glUniformMatrix4fv",
                    GlUniformMatrix4fvFn
                ),
                gl_gen_buffers: sym!(gles_module, gles_name, "glGenBuffers", GlGenBuffersFn),
                gl_bind_buffer: sym!(gles_module, gles_name, "glBindBuffer", GlBindBufferFn),
                gl_buffer_data: sym!(gles_module, gles_name, "glBufferData", GlBufferDataFn),
                gl_delete_buffers: sym!(
                    gles_module,
                    gles_name,
                    "glDeleteBuffers",
                    GlDeleteBuffersFn
                ),
                gl_enable_vertex_attrib_array: sym!(
                    gles_module,
                    gles_name,
                    "glEnableVertexAttribArray",
                    GlEnableVertexAttribArrayFn
                ),
                gl_vertex_attrib_pointer: sym!(
                    gles_module,
                    gles_name,
                    "glVertexAttribPointer",
                    GlVertexAttribPointerFn
                ),
                gl_draw_arrays: sym!(gles_module, gles_name, "glDrawArrays", GlDrawArraysFn),
                gl_active_texture: sym!(
                    gles_module,
                    gles_name,
                    "glActiveTexture",
                    GlActiveTextureFn
                ),
                gl_gen_textures: sym!(gles_module, gles_name, "glGenTextures", GlGenTexturesFn),
                gl_bind_texture: sym!(gles_module, gles_name, "glBindTexture", GlBindTextureFn),
                gl_tex_image_2d: sym!(gles_module, gles_name, "glTexImage2D", GlTexImage2DFn),
                gl_tex_parameteri: sym!(
                    gles_module,
                    gles_name,
                    "glTexParameteri",
                    GlTexParameteriFn
                ),
                gl_delete_textures: sym!(
                    gles_module,
                    gles_name,
                    "glDeleteTextures",
                    GlDeleteTexturesFn
                ),
                gl_draw_elements: sym!(gles_module, gles_name, "glDrawElements", GlDrawElementsFn),
                gl_scissor: sym!(gles_module, gles_name, "glScissor", GlScissorFn),
                gl_blend_func: sym!(gles_module, gles_name, "glBlendFunc", GlBlendFuncFn),
                gl_depth_func: sym!(gles_module, gles_name, "glDepthFunc", GlDepthFuncFn),
                gl_cull_face: sym!(gles_module, gles_name, "glCullFace", GlCullFaceFn),
                gl_front_face: sym!(gles_module, gles_name, "glFrontFace", GlFrontFaceFn),
                gl_depth_mask: sym!(gles_module, gles_name, "glDepthMask", GlDepthMaskFn),
            })
        })();
        if result.is_err() {
            unsafe {
                win::FreeLibrary(egl_module);
                win::FreeLibrary(gles_module);
            }
        }
        result
    }

    #[cfg(not(windows))]
    pub fn load_from_dir(_dir: &Path) -> Result<Self, HostError> {
        Err(host_err(
            "unsupported_os",
            "ANGLE dinâmico requer Windows".to_string(),
        ))
    }

    pub fn egl_get_display(&self) -> usize {
        #[cfg(windows)]
        {
            unsafe { (self.egl_get_display)(std::ptr::null_mut()) as usize }
        }
        #[cfg(not(windows))]
        {
            0
        }
    }

    pub fn egl_get_error(&self) -> i32 {
        #[cfg(windows)]
        {
            unsafe { (self.egl_get_error)() }
        }
        #[cfg(not(windows))]
        {
            0
        }
    }

    fn egl_fail(&self, operation: &str) -> HostError {
        host_err(
            "egl_error",
            format!(
                "{operation} falhou (eglGetError=0x{:04x})",
                self.egl_get_error()
            ),
        )
    }

    pub fn egl_initialize(&self, display: usize) -> Result<(i32, i32), HostError> {
        #[cfg(windows)]
        {
            let mut major = 0i32;
            let mut minor = 0i32;
            let ok = unsafe {
                (self.egl_initialize)(
                    display as *mut c_void,
                    &mut major as *mut i32,
                    &mut minor as *mut i32,
                )
            };
            if ok == 0 {
                Err(self.egl_fail("eglInitialize"))
            } else {
                Ok((major, minor))
            }
        }
        #[cfg(not(windows))]
        {
            let _ = display;
            Err(host_err("unsupported_os", "EGL requer Windows".to_string()))
        }
    }

    pub fn egl_bind_api(&self, api: u32) -> bool {
        #[cfg(windows)]
        {
            unsafe { (self.egl_bind_api)(api) != 0 }
        }
        #[cfg(not(windows))]
        {
            let _ = api;
            false
        }
    }

    pub fn egl_choose_config(
        &self,
        display: usize,
        attributes: &[i32],
    ) -> Result<usize, HostError> {
        #[cfg(windows)]
        {
            let mut config: *mut c_void = std::ptr::null_mut();
            let mut count = 0i32;
            let ok = unsafe {
                (self.egl_choose_config)(
                    display as *mut c_void,
                    attributes.as_ptr(),
                    &mut config,
                    1,
                    &mut count,
                )
            };
            if ok == 0 || count == 0 || config.is_null() {
                Err(self.egl_fail("eglChooseConfig"))
            } else {
                Ok(config as usize)
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (display, attributes);
            Err(host_err("unsupported_os", "EGL requer Windows".to_string()))
        }
    }

    pub fn egl_create_pbuffer_surface(
        &self,
        display: usize,
        config: usize,
        attributes: &[i32],
    ) -> Result<usize, HostError> {
        #[cfg(windows)]
        {
            let surface = unsafe {
                (self.egl_create_pbuffer_surface)(
                    display as *mut c_void,
                    config as *mut c_void,
                    attributes.as_ptr(),
                )
            };
            if surface.is_null() {
                Err(self.egl_fail("eglCreatePbufferSurface"))
            } else {
                Ok(surface as usize)
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (display, config, attributes);
            Err(host_err("unsupported_os", "EGL requer Windows".to_string()))
        }
    }

    pub fn egl_create_window_surface(
        &self,
        display: usize,
        config: usize,
        native_window: usize,
        attributes: &[i32],
    ) -> Result<usize, HostError> {
        #[cfg(windows)]
        {
            let surface = unsafe {
                (self.egl_create_window_surface)(
                    display as *mut c_void,
                    config as *mut c_void,
                    native_window as *mut c_void,
                    attributes.as_ptr(),
                )
            };
            if surface.is_null() {
                Err(self.egl_fail("eglCreateWindowSurface"))
            } else {
                Ok(surface as usize)
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (display, config, native_window, attributes);
            Err(host_err("unsupported_os", "EGL requer Windows".to_string()))
        }
    }

    pub fn egl_create_context(
        &self,
        display: usize,
        config: usize,
        share_context: usize,
        attributes: &[i32],
    ) -> Result<usize, HostError> {
        #[cfg(windows)]
        {
            let context = unsafe {
                (self.egl_create_context)(
                    display as *mut c_void,
                    config as *mut c_void,
                    share_context as *mut c_void,
                    attributes.as_ptr(),
                )
            };
            if context.is_null() {
                Err(self.egl_fail("eglCreateContext"))
            } else {
                Ok(context as usize)
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (display, config, share_context, attributes);
            Err(host_err("unsupported_os", "EGL requer Windows".to_string()))
        }
    }

    pub fn egl_make_current(
        &self,
        display: usize,
        draw: usize,
        read: usize,
        context: usize,
    ) -> bool {
        #[cfg(windows)]
        {
            unsafe {
                (self.egl_make_current)(
                    display as *mut c_void,
                    draw as *mut c_void,
                    read as *mut c_void,
                    context as *mut c_void,
                ) != 0
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (display, draw, read, context);
            false
        }
    }

    pub fn egl_destroy_context(&self, display: usize, context: usize) -> bool {
        #[cfg(windows)]
        {
            unsafe {
                (self.egl_destroy_context)(display as *mut c_void, context as *mut c_void) != 0
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (display, context);
            false
        }
    }

    pub fn egl_destroy_surface(&self, display: usize, surface: usize) -> bool {
        #[cfg(windows)]
        {
            unsafe {
                (self.egl_destroy_surface)(display as *mut c_void, surface as *mut c_void) != 0
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (display, surface);
            false
        }
    }

    pub fn egl_terminate(&self, display: usize) -> bool {
        #[cfg(windows)]
        {
            unsafe { (self.egl_terminate)(display as *mut c_void) != 0 }
        }
        #[cfg(not(windows))]
        {
            let _ = display;
            false
        }
    }

    pub fn egl_swap_buffers(&self, display: usize, surface: usize) -> bool {
        #[cfg(windows)]
        {
            unsafe { (self.egl_swap_buffers)(display as *mut c_void, surface as *mut c_void) != 0 }
        }
        #[cfg(not(windows))]
        {
            let _ = (display, surface);
            false
        }
    }

    pub fn egl_swap_interval(&self, display: usize, interval: i32) -> bool {
        #[cfg(windows)]
        {
            unsafe { (self.egl_swap_interval)(display as *mut c_void, interval) != 0 }
        }
        #[cfg(not(windows))]
        {
            let _ = (display, interval);
            false
        }
    }

    pub fn egl_query_string(&self, display: usize, name: i32) -> Option<String> {
        #[cfg(windows)]
        {
            let ptr = unsafe { (self.egl_query_string)(display as *mut c_void, name) };
            if ptr.is_null() {
                None
            } else {
                Some(
                    unsafe { CStr::from_ptr(ptr) }
                        .to_string_lossy()
                        .into_owned(),
                )
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (display, name);
            None
        }
    }

    pub fn gl_get_string(&self, name: u32) -> Option<String> {
        #[cfg(windows)]
        {
            let ptr = unsafe { (self.gl_get_string)(name) };
            if ptr.is_null() {
                None
            } else {
                Some(
                    unsafe { CStr::from_ptr(ptr) }
                        .to_string_lossy()
                        .into_owned(),
                )
            }
        }
        #[cfg(not(windows))]
        {
            let _ = name;
            None
        }
    }

    pub fn gl_get_error(&self) -> u32 {
        #[cfg(windows)]
        {
            unsafe { (self.gl_get_error)() }
        }
        #[cfg(not(windows))]
        {
            0
        }
    }

    pub fn gl_get_integerv(&self, pname: u32, out: &mut i32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_get_integerv)(pname, out as *mut i32);
        }
        #[cfg(not(windows))]
        {
            let _ = (pname, out);
        }
    }

    pub fn gl_viewport(&self, x: i32, y: i32, width: i32, height: i32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_viewport)(x, y, width, height);
        }
        #[cfg(not(windows))]
        {
            let _ = (x, y, width, height);
        }
    }

    pub fn gl_clear_color(&self, r: f32, g: f32, b: f32, a: f32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_clear_color)(r, g, b, a);
        }
        #[cfg(not(windows))]
        {
            let _ = (r, g, b, a);
        }
    }

    pub fn gl_clear(&self, mask: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_clear)(mask);
        }
        #[cfg(not(windows))]
        {
            let _ = mask;
        }
    }

    pub fn gl_finish(&self) {
        #[cfg(windows)]
        unsafe {
            (self.gl_finish)();
        }
    }

    pub fn gl_read_pixels(&self, rect: (i32, i32, i32, i32), format: u32, ty: u32, out: &mut [u8]) {
        let (x, y, width, height) = rect;
        #[cfg(windows)]
        unsafe {
            (self.gl_read_pixels)(
                x,
                y,
                width,
                height,
                format,
                ty,
                out.as_mut_ptr() as *mut c_void,
            );
        }
        #[cfg(not(windows))]
        {
            let _ = (x, y, width, height, format, ty, out);
        }
    }

    pub fn gl_pixel_storei(&self, pname: u32, value: i32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_pixel_storei)(pname, value);
        }
        #[cfg(not(windows))]
        {
            let _ = (pname, value);
        }
    }

    pub fn gl_enable(&self, cap: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_enable)(cap);
        }
        #[cfg(not(windows))]
        {
            let _ = cap;
        }
    }

    pub fn gl_disable(&self, cap: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_disable)(cap);
        }
        #[cfg(not(windows))]
        {
            let _ = cap;
        }
    }

    pub fn gl_create_shader(&self, shader_type: u32) -> u32 {
        #[cfg(windows)]
        {
            unsafe { (self.gl_create_shader)(shader_type) }
        }
        #[cfg(not(windows))]
        {
            let _ = shader_type;
            0
        }
    }

    pub fn gl_shader_source(&self, shader: u32, source: &str) -> Result<(), HostError> {
        #[cfg(windows)]
        {
            let c = CString::new(source)
                .map_err(|_| host_err("gl_shader_source", "shader contém NUL".to_string()))?;
            let ptr = c.as_ptr();
            let len = source.len() as i32;
            unsafe {
                (self.gl_shader_source)(shader, 1, &ptr, &len);
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = (shader, source);
            Err(host_err(
                "unsupported_os",
                "GLES requer Windows".to_string(),
            ))
        }
    }

    pub fn gl_compile_shader(&self, shader: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_compile_shader)(shader);
        }
        #[cfg(not(windows))]
        {
            let _ = shader;
        }
    }

    pub fn gl_get_shader_iv(&self, shader: u32, pname: u32) -> i32 {
        #[cfg(windows)]
        {
            let mut value = 0i32;
            unsafe {
                (self.gl_get_shaderiv)(shader, pname, &mut value);
            }
            value
        }
        #[cfg(not(windows))]
        {
            let _ = (shader, pname);
            0
        }
    }

    pub fn gl_get_shader_info_log(&self, shader: u32) -> String {
        #[cfg(windows)]
        {
            let mut buf = vec![0u8; 2048];
            let mut len = 0i32;
            unsafe {
                (self.gl_get_shader_info_log)(
                    shader,
                    buf.len() as i32,
                    &mut len,
                    buf.as_mut_ptr() as *mut i8,
                );
            }
            let n = (len.max(0) as usize).min(buf.len());
            String::from_utf8_lossy(&buf[..n]).into_owned()
        }
        #[cfg(not(windows))]
        {
            let _ = shader;
            String::new()
        }
    }

    pub fn gl_delete_shader(&self, shader: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_delete_shader)(shader);
        }
        #[cfg(not(windows))]
        {
            let _ = shader;
        }
    }

    pub fn gl_create_program(&self) -> u32 {
        #[cfg(windows)]
        {
            unsafe { (self.gl_create_program)() }
        }
        #[cfg(not(windows))]
        {
            0
        }
    }

    pub fn gl_attach_shader(&self, program: u32, shader: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_attach_shader)(program, shader);
        }
        #[cfg(not(windows))]
        {
            let _ = (program, shader);
        }
    }

    pub fn gl_bind_attrib_location(
        &self,
        program: u32,
        index: u32,
        name: &str,
    ) -> Result<(), HostError> {
        #[cfg(windows)]
        {
            let c = CString::new(name)
                .map_err(|_| host_err("gl_bind_attrib_location", "nome com NUL".to_string()))?;
            unsafe {
                (self.gl_bind_attrib_location)(program, index, c.as_ptr());
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = (program, index, name);
            Err(host_err(
                "unsupported_os",
                "GLES requer Windows".to_string(),
            ))
        }
    }

    pub fn gl_link_program(&self, program: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_link_program)(program);
        }
        #[cfg(not(windows))]
        {
            let _ = program;
        }
    }

    pub fn gl_get_program_iv(&self, program: u32, pname: u32) -> i32 {
        #[cfg(windows)]
        {
            let mut value = 0i32;
            unsafe {
                (self.gl_get_programiv)(program, pname, &mut value);
            }
            value
        }
        #[cfg(not(windows))]
        {
            let _ = (program, pname);
            0
        }
    }

    pub fn gl_get_program_info_log(&self, program: u32) -> String {
        #[cfg(windows)]
        {
            let mut buf = vec![0u8; 2048];
            let mut len = 0i32;
            unsafe {
                (self.gl_get_program_info_log)(
                    program,
                    buf.len() as i32,
                    &mut len,
                    buf.as_mut_ptr() as *mut i8,
                );
            }
            let n = (len.max(0) as usize).min(buf.len());
            String::from_utf8_lossy(&buf[..n]).into_owned()
        }
        #[cfg(not(windows))]
        {
            let _ = program;
            String::new()
        }
    }

    pub fn gl_use_program(&self, program: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_use_program)(program);
        }
        #[cfg(not(windows))]
        {
            let _ = program;
        }
    }

    pub fn gl_delete_program(&self, program: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_delete_program)(program);
        }
        #[cfg(not(windows))]
        {
            let _ = program;
        }
    }

    pub fn gl_get_uniform_location(&self, program: u32, name: &str) -> i32 {
        #[cfg(windows)]
        {
            let Ok(c) = CString::new(name) else {
                return -1;
            };
            unsafe { (self.gl_get_uniform_location)(program, c.as_ptr()) }
        }
        #[cfg(not(windows))]
        {
            let _ = (program, name);
            -1
        }
    }

    pub fn gl_uniform4f(&self, location: i32, x: f32, y: f32, z: f32, w: f32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_uniform4f)(location, x, y, z, w);
        }
        #[cfg(not(windows))]
        {
            let _ = (location, x, y, z, w);
        }
    }

    pub fn gl_uniform1f(&self, location: i32, x: f32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_uniform1f)(location, x);
        }
        #[cfg(not(windows))]
        {
            let _ = (location, x);
        }
    }

    pub fn gl_uniform_matrix4fv(&self, location: i32, transpose: bool, matrix: &[f32; 16]) {
        #[cfg(windows)]
        unsafe {
            (self.gl_uniform_matrix4fv)(location, 1, transpose as u8, matrix.as_ptr());
        }
        #[cfg(not(windows))]
        {
            let _ = (location, transpose, matrix);
        }
    }

    pub fn gl_gen_buffer(&self) -> u32 {
        let mut id = [0u32; 1];
        self.gl_gen_buffers(&mut id);
        id[0]
    }

    pub fn gl_gen_buffers(&self, buffers: &mut [u32]) {
        if buffers.is_empty() {
            return;
        }
        #[cfg(windows)]
        unsafe {
            (self.gl_gen_buffers)(buffers.len() as i32, buffers.as_mut_ptr());
        }
        #[cfg(not(windows))]
        {
            let _ = buffers;
        }
    }

    pub fn gl_bind_buffer(&self, target: u32, buffer: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_bind_buffer)(target, buffer);
        }
        #[cfg(not(windows))]
        {
            let _ = (target, buffer);
        }
    }

    pub fn gl_buffer_data(&self, target: u32, data: &[u8], usage: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_buffer_data)(
                target,
                data.len() as isize,
                data.as_ptr() as *const c_void,
                usage,
            );
        }
        #[cfg(not(windows))]
        {
            let _ = (target, data, usage);
        }
    }

    /// `glBufferData` com ponteiro nulo (aloca buffer sem dados iniciais).
    pub fn gl_buffer_data_null(&self, target: u32, size: isize, usage: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_buffer_data)(target, size, std::ptr::null(), usage);
        }
        #[cfg(not(windows))]
        {
            let _ = (target, size, usage);
        }
    }

    pub fn gl_delete_buffer(&self, buffer: u32) {
        self.gl_delete_buffers(&[buffer]);
    }

    pub fn gl_delete_buffers(&self, buffers: &[u32]) {
        if buffers.is_empty() {
            return;
        }
        #[cfg(windows)]
        unsafe {
            (self.gl_delete_buffers)(buffers.len() as i32, buffers.as_ptr());
        }
        #[cfg(not(windows))]
        {
            let _ = buffers;
        }
    }

    pub fn gl_enable_vertex_attrib_array(&self, index: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_enable_vertex_attrib_array)(index);
        }
        #[cfg(not(windows))]
        {
            let _ = index;
        }
    }

    pub fn gl_vertex_attrib_pointer(
        &self,
        index: u32,
        size: i32,
        ty: u32,
        normalized: bool,
        stride: i32,
        offset: usize,
    ) {
        #[cfg(windows)]
        unsafe {
            (self.gl_vertex_attrib_pointer)(
                index,
                size,
                ty,
                normalized as u8,
                stride,
                offset as *const c_void,
            );
        }
        #[cfg(not(windows))]
        {
            let _ = (index, size, ty, normalized, stride, offset);
        }
    }

    pub fn gl_draw_arrays(&self, mode: u32, first: i32, count: i32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_draw_arrays)(mode, first, count);
        }
        #[cfg(not(windows))]
        {
            let _ = (mode, first, count);
        }
    }

    pub fn gl_active_texture(&self, texture: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_active_texture)(texture);
        }
        #[cfg(not(windows))]
        {
            let _ = texture;
        }
    }

    pub fn gl_gen_textures(&self, textures: &mut [u32]) {
        if textures.is_empty() {
            return;
        }
        #[cfg(windows)]
        unsafe {
            (self.gl_gen_textures)(textures.len() as i32, textures.as_mut_ptr());
        }
        #[cfg(not(windows))]
        {
            let _ = textures;
        }
    }

    pub fn gl_bind_texture(&self, target: u32, texture: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_bind_texture)(target, texture);
        }
        #[cfg(not(windows))]
        {
            let _ = (target, texture);
        }
    }

    pub fn gl_tex_image_2d(&self, params: TexImage2D<'_>) {
        let data_ptr = params
            .data
            .map_or(std::ptr::null(), |data| data.as_ptr() as *const c_void);
        #[cfg(windows)]
        unsafe {
            (self.gl_tex_image_2d)(
                params.target,
                params.level,
                params.internal_format,
                params.width,
                params.height,
                params.border,
                params.format,
                params.ty,
                data_ptr,
            );
        }
        #[cfg(not(windows))]
        {
            let _ = (params, data_ptr);
        }
    }

    pub fn gl_tex_parameteri(&self, target: u32, pname: u32, param: i32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_tex_parameteri)(target, pname, param);
        }
        #[cfg(not(windows))]
        {
            let _ = (target, pname, param);
        }
    }

    pub fn gl_delete_textures(&self, textures: &[u32]) {
        if textures.is_empty() {
            return;
        }
        #[cfg(windows)]
        unsafe {
            (self.gl_delete_textures)(textures.len() as i32, textures.as_ptr());
        }
        #[cfg(not(windows))]
        {
            let _ = textures;
        }
    }

    pub fn gl_draw_elements_offset(&self, mode: u32, count: i32, ty: u32, offset: usize) {
        #[cfg(windows)]
        unsafe {
            (self.gl_draw_elements)(mode, count, ty, offset as *const c_void);
        }
        #[cfg(not(windows))]
        {
            let _ = (mode, count, ty, offset);
        }
    }

    pub fn gl_draw_elements_client(&self, mode: u32, count: i32, ty: u32, indices: &[u8]) {
        #[cfg(windows)]
        unsafe {
            (self.gl_draw_elements)(mode, count, ty, indices.as_ptr() as *const c_void);
        }
        #[cfg(not(windows))]
        {
            let _ = (mode, count, ty, indices);
        }
    }

    pub fn gl_scissor(&self, x: i32, y: i32, width: i32, height: i32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_scissor)(x, y, width, height);
        }
        #[cfg(not(windows))]
        {
            let _ = (x, y, width, height);
        }
    }

    pub fn gl_blend_func(&self, sfactor: u32, dfactor: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_blend_func)(sfactor, dfactor);
        }
        #[cfg(not(windows))]
        {
            let _ = (sfactor, dfactor);
        }
    }

    pub fn gl_depth_func(&self, func: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_depth_func)(func);
        }
        #[cfg(not(windows))]
        {
            let _ = func;
        }
    }

    pub fn gl_cull_face(&self, mode: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_cull_face)(mode);
        }
        #[cfg(not(windows))]
        {
            let _ = mode;
        }
    }

    pub fn gl_front_face(&self, mode: u32) {
        #[cfg(windows)]
        unsafe {
            (self.gl_front_face)(mode);
        }
        #[cfg(not(windows))]
        {
            let _ = mode;
        }
    }

    pub fn gl_depth_mask(&self, flag: bool) {
        #[cfg(windows)]
        unsafe {
            (self.gl_depth_mask)(flag as u8);
        }
        #[cfg(not(windows))]
        {
            let _ = flag;
        }
    }
}

#[cfg(windows)]
impl Drop for AngleLib {
    fn drop(&mut self) {
        unsafe {
            win::FreeLibrary(self.gles_module);
            win::FreeLibrary(self.egl_module);
        }
    }
}
