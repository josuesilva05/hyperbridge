use hyperbridge_graphics::hle::{
    HLE_EGL_BIND_API, HLE_EGL_CHOOSE_CONFIG, HLE_EGL_CREATE_CONTEXT,
    HLE_EGL_CREATE_PBUFFER_SURFACE, HLE_EGL_GET_DISPLAY, HLE_EGL_GET_ERROR, HLE_EGL_INITIALIZE,
    HLE_EGL_MAKE_CURRENT, HLE_EGL_TERMINATE, HLE_GL_BIND_BUFFER, HLE_GL_CLEAR, HLE_GL_CLEAR_COLOR,
    HLE_GL_DRAW_ELEMENTS, HLE_GL_GEN_BUFFERS, HLE_GL_GET_ERROR, HLE_GL_TEX_IMAGE_2D,
    HLE_GL_VERTEX_ATTRIB_POINTER,
};
use hyperbridge_graphics::GfxHle;
use hyperbridge_memory::{GuestMemory, PageProtection};

/// `eglInitialize`/`eglTerminate` no display default do ANGLE é estado global;
/// serializa os testes deste binário.
static EGL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn scratch_memory() -> GuestMemory {
    let mut memory = GuestMemory::new();
    memory
        .map_zeroed(0x1000, 0x4000, PageProtection::READ_WRITE)
        .unwrap();
    memory
}

fn write_i32_array(memory: &mut GuestMemory, addr: u64, values: &[i32]) {
    for (index, value) in values.iter().enumerate() {
        memory
            .write_u32(addr + index as u64 * 4, *value as u32)
            .unwrap();
    }
}

#[test]
fn hle_validates_opaque_handles_and_tracks_errors() {
    let _guard = EGL_LOCK.lock().unwrap();
    let mut gfx = match GfxHle::new() {
        Ok(gfx) => gfx,
        Err(err) => {
            eprintln!("skip: ANGLE indisponível: {err}");
            return;
        }
    };
    let mut memory = scratch_memory();

    assert_eq!(
        gfx.handle_host_call(0x999, [0; 6], &mut memory),
        None,
        "id fora do espaço de gráficos deve ir para o kernel"
    );
    assert_eq!(
        gfx.handle_host_call(HLE_EGL_GET_DISPLAY, [0; 6], &mut memory),
        Some(1)
    );
    assert_eq!(
        gfx.handle_host_call(HLE_EGL_GET_DISPLAY, [1, 0, 0, 0, 0, 0], &mut memory),
        Some(0)
    );
    assert_eq!(
        gfx.handle_host_call(HLE_EGL_GET_ERROR, [0; 6], &mut memory),
        Some(0x3009), // EGL_BAD_PARAMETER
    );

    // MakeCurrent antes de Initialize falha sem tocar no ANGLE.
    assert_eq!(
        gfx.handle_host_call(HLE_EGL_MAKE_CURRENT, [1, 0, 0, 0, 0, 0], &mut memory),
        Some(0)
    );
    assert_eq!(
        gfx.handle_host_call(HLE_EGL_GET_ERROR, [0; 6], &mut memory),
        Some(0x3001), // EGL_NOT_INITIALIZED
    );

    // Initialize escreve major/minor na memória guest.
    assert_eq!(
        gfx.handle_host_call(
            HLE_EGL_INITIALIZE,
            [1, 0x1000, 0x1004, 0, 0, 0],
            &mut memory
        ),
        Some(1)
    );
    let major = memory.read_u32(0x1000).unwrap() as i32;
    let minor = memory.read_u32(0x1004).unwrap() as i32;
    assert!(major >= 1, "EGL major inesperado: {major}");
    assert!(minor >= 4, "EGL minor inesperado: {minor}");
    assert!(gfx.is_initialized());

    // Attrib list sem terminator EGL_NONE é rejeitada.
    assert_eq!(
        gfx.handle_host_call(
            HLE_EGL_CHOOSE_CONFIG,
            [1, 0x1100, 0x1200, 1, 0x1300, 0],
            &mut memory
        ),
        Some(0)
    );
    assert_eq!(
        gfx.handle_host_call(HLE_EGL_GET_ERROR, [0; 6], &mut memory),
        Some(0x3004), // EGL_BAD_ATTRIBUTE
    );

    write_i32_array(
        &mut memory,
        0x1100,
        &[
            0x3033, 1, // EGL_SURFACE_TYPE, EGL_PBUFFER_BIT
            0x3040, 4,      // EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT
            0x3038, // EGL_NONE
        ],
    );
    assert_eq!(
        gfx.handle_host_call(
            HLE_EGL_CHOOSE_CONFIG,
            [1, 0x1100, 0x1200, 1, 0x1300, 0],
            &mut memory
        ),
        Some(1)
    );
    let config_id = memory.read_u64(0x1200).unwrap();
    assert_ne!(config_id, 0);
    assert_eq!(memory.read_u32(0x1300).unwrap(), 1);

    // Config inexistente não é encaminhada ao ANGLE.
    assert_eq!(
        gfx.handle_host_call(
            HLE_EGL_CREATE_PBUFFER_SURFACE,
            [1, config_id.wrapping_add(999), 0x1400, 0, 0, 0],
            &mut memory
        ),
        Some(0)
    );
    assert_eq!(
        gfx.handle_host_call(HLE_EGL_GET_ERROR, [0; 6], &mut memory),
        Some(0x3005), // EGL_BAD_CONFIG
    );

    // Sem contexto corrente, GLES não chama o ANGLE e reporta INVALID_OPERATION.
    assert_eq!(
        gfx.handle_host_call(HLE_GL_CLEAR_COLOR, [0, 0, 0, 0, 0, 0], &mut memory),
        Some(0)
    );
    assert_eq!(
        gfx.handle_host_call(HLE_GL_CLEAR, [0x4000, 0, 0, 0, 0, 0], &mut memory),
        Some(0)
    );
    assert_eq!(
        gfx.handle_host_call(HLE_GL_GET_ERROR, [0; 6], &mut memory),
        Some(0x0502), // GL_INVALID_OPERATION
    );
    assert_eq!(
        gfx.handle_host_call(HLE_GL_GET_ERROR, [0; 6], &mut memory),
        Some(0), // limpo após leitura
    );

    assert_eq!(
        gfx.handle_host_call(HLE_EGL_TERMINATE, [1, 0, 0, 0, 0, 0], &mut memory),
        Some(1)
    );
    assert!(!gfx.is_initialized());
    let stats = gfx.stats();
    assert_eq!(stats.egl_initializes, 1);
    assert!(stats.host_calls > 0);
    assert_eq!(stats.draws, 0);
}

fn create_context(gfx: &mut GfxHle, memory: &mut GuestMemory) {
    assert_eq!(
        gfx.handle_host_call(HLE_EGL_GET_DISPLAY, [0; 6], memory),
        Some(1)
    );
    assert_eq!(
        gfx.handle_host_call(HLE_EGL_INITIALIZE, [1, 0x1000, 0x1004, 0, 0, 0], memory),
        Some(1)
    );
    write_i32_array(
        memory,
        0x1100,
        &[
            0x3033, 1, 0x3040, 4, 0x3024, 8, 0x3023, 8, 0x3022, 8, 0x3021, 8, 0x3025, 24, 0x3038,
        ],
    );
    assert_eq!(
        gfx.handle_host_call(
            HLE_EGL_CHOOSE_CONFIG,
            [1, 0x1100, 0x1200, 1, 0x1300, 0],
            memory
        ),
        Some(1)
    );
    let config_id = memory.read_u64(0x1200).unwrap();
    write_i32_array(memory, 0x1180, &[0x3057, 8, 0x3056, 8, 0x3038]);
    let surface = gfx
        .handle_host_call(
            HLE_EGL_CREATE_PBUFFER_SURFACE,
            [1, config_id, 0x1180, 0, 0, 0],
            memory,
        )
        .unwrap();
    assert_ne!(surface, 0);
    assert_eq!(
        gfx.handle_host_call(HLE_EGL_BIND_API, [0x30A0, 0, 0, 0, 0, 0], memory),
        Some(1)
    );
    write_i32_array(memory, 0x1280, &[0x3098, 2, 0x3038]);
    let context = gfx
        .handle_host_call(
            HLE_EGL_CREATE_CONTEXT,
            [1, config_id, 0, 0x1280, 0, 0],
            memory,
        )
        .unwrap();
    assert_ne!(context, 0);
    assert_eq!(
        gfx.handle_host_call(
            HLE_EGL_MAKE_CURRENT,
            [1, surface, surface, context, 0, 0],
            memory
        ),
        Some(1)
    );
}

#[test]
fn hle_rejects_client_arrays_and_unsupported_texture_format() {
    let _guard = EGL_LOCK.lock().unwrap();
    let mut gfx = match GfxHle::new() {
        Ok(gfx) => gfx,
        Err(err) => {
            eprintln!("skip: ANGLE indisponível: {err}");
            return;
        }
    };
    let mut memory = scratch_memory();
    create_context(&mut gfx, &mut memory);

    // Sem VBO vinculado, VertexAttribPointer não pode repassar endereço guest.
    assert_eq!(
        gfx.handle_host_call(
            HLE_GL_VERTEX_ATTRIB_POINTER,
            [0, 2, 0x1406, 0, 16, 0x2000],
            &mut memory
        ),
        Some(0)
    );
    assert_eq!(
        gfx.handle_host_call(HLE_GL_GET_ERROR, [0; 6], &mut memory),
        Some(0x0502), // GL_INVALID_OPERATION
    );

    // DrawElements sem EBO e com ponteiro nulo é rejeitado, não lido do host.
    assert_eq!(
        gfx.handle_host_call(HLE_GL_DRAW_ELEMENTS, [4, 3, 0x1403, 0, 0, 0], &mut memory),
        Some(0)
    );
    assert_eq!(
        gfx.handle_host_call(HLE_GL_GET_ERROR, [0; 6], &mut memory),
        Some(0x0501), // GL_INVALID_VALUE
    );

    // Com VBO vinculado, o mesmo VertexAttribPointer (offset) é aceito.
    assert_eq!(
        gfx.handle_host_call(HLE_GL_GEN_BUFFERS, [1, 0x1400, 0, 0, 0, 0], &mut memory),
        Some(0)
    );
    let vbo = memory.read_u32(0x1400).unwrap();
    assert_ne!(vbo, 0);
    assert_eq!(
        gfx.handle_host_call(
            HLE_GL_BIND_BUFFER,
            [0x8892, vbo as u64, 0, 0, 0, 0],
            &mut memory
        ),
        Some(0)
    );
    assert_eq!(
        gfx.handle_host_call(
            HLE_GL_VERTEX_ATTRIB_POINTER,
            [0, 2, 0x1406, 0, 16, 0],
            &mut memory
        ),
        Some(0)
    );
    assert_eq!(
        gfx.handle_host_call(HLE_GL_GET_ERROR, [0; 6], &mut memory),
        Some(0)
    );

    // glTexImage2D com formato não suportado (RGB) é rejeitado antes do ANGLE.
    for (i, value) in [0x0DE1u64, 0, 0x1908, 1, 1, 0, 0x1907, 0x1401, 0]
        .iter()
        .enumerate()
    {
        memory.write_u64(0x1500 + i as u64 * 8, *value).unwrap();
    }
    assert_eq!(
        gfx.handle_host_call(HLE_GL_TEX_IMAGE_2D, [0x1500, 0, 0, 0, 0, 0], &mut memory),
        Some(0)
    );
    assert_eq!(
        gfx.handle_host_call(HLE_GL_GET_ERROR, [0; 6], &mut memory),
        Some(0x0502), // GL_INVALID_OPERATION
    );
}
