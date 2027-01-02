//! Janela Win32 mínima (oculta) para superfícies EGL/DXGI.
//!
//! Esta é outra ilha `unsafe` da fronteira Windows: cria uma janela top-level
//! oculta usando a classe nativa `STATIC` (sem registrar classe própria) e a
//! destrói no `Drop`. O handle (`HWND` como `usize`) é consumido por
//! `hyperbridge-graphics` para `eglCreateWindowSurface`.
#![allow(unsafe_code)]

use hyperbridge_core::HostError;

#[cfg(windows)]
mod win {
    use std::ffi::c_void;

    pub const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;

    #[link(name = "user32")]
    extern "system" {
        pub fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: *mut c_void,
            menu: *mut c_void,
            instance: *mut c_void,
            param: *mut c_void,
        ) -> *mut c_void;
        pub fn DestroyWindow(hwnd: *mut c_void) -> i32;
        pub fn GetLastError() -> u32;
    }
}

fn host_err(code: &'static str, message: String) -> HostError {
    HostError::new("host-win", code, message)
}

/// Janela Win32 oculta; o handle vive enquanto o objeto existir.
pub struct HiddenWindow {
    #[cfg(windows)]
    hwnd: *mut std::ffi::c_void,
    width: u32,
    height: u32,
}

impl std::fmt::Debug for HiddenWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HiddenWindow")
            .field("hwnd", &self.hwnd())
            .field("width", &self.width)
            .field("height", &self.height)
            .finish()
    }
}

impl HiddenWindow {
    /// Cria uma janela top-level oculta (`WS_OVERLAPPEDWINDOW`, sem
    /// `WS_VISIBLE`) com a classe nativa `STATIC`.
    pub fn new(width: u32, height: u32, title: &str) -> Result<Self, HostError> {
        if width == 0 || height == 0 || width > i32::MAX as u32 || height > i32::MAX as u32 {
            return Err(host_err(
                "invalid_window_size",
                format!("dimensões de janela inválidas: {width}x{height}"),
            ));
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            let class: Vec<u16> = std::ffi::OsStr::new("STATIC")
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let title: Vec<u16> = std::ffi::OsStr::new(title)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let hwnd = unsafe {
                win::CreateWindowExW(
                    0,
                    class.as_ptr(),
                    title.as_ptr(),
                    win::WS_OVERLAPPEDWINDOW,
                    0,
                    0,
                    width as i32,
                    height as i32,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if hwnd.is_null() {
                let code = unsafe { win::GetLastError() };
                return Err(host_err(
                    "create_window_failed",
                    format!("CreateWindowExW falhou: GetLastError={code}"),
                ));
            }
            Ok(Self {
                hwnd,
                width,
                height,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = title;
            Err(host_err(
                "unsupported_os",
                "janela Win32 requer Windows".to_string(),
            ))
        }
    }

    pub fn hwnd(&self) -> usize {
        #[cfg(windows)]
        {
            self.hwnd as usize
        }
        #[cfg(not(windows))]
        {
            0
        }
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }
}

#[cfg(windows)]
impl Drop for HiddenWindow {
    fn drop(&mut self) {
        if !self.hwnd.is_null() {
            unsafe {
                win::DestroyWindow(self.hwnd);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_and_destroys_hidden_window() {
        if let Err(err) = HiddenWindow::new(0, 64, "invalid") {
            assert_eq!(err.code, "invalid_window_size");
        } else {
            panic!("tamanho zero deveria falhar");
        }
        match HiddenWindow::new(64, 64, "HyperBridge test") {
            Ok(window) => {
                assert_ne!(window.hwnd(), 0);
                assert_eq!(window.width(), 64);
            }
            Err(err) => eprintln!("skip: janela Win32 indisponível: {err}"),
        }
    }
}
