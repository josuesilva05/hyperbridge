//! Build do backend Dynarmic (feature `dynarmic`): compila
//! `native/dynarmic-bridge/bridge.cpp` via `cc` e linka as libs
//! estáticas pré-compiladas do spike (ver README da bridge p/ como
//! gerá-las com CMake). Sem a feature, este script não faz nada.

fn main() {
    println!("cargo:rerun-if-env-changed=HB_DYNARMIC_LIBDIR");
    println!("cargo:rerun-if-env-changed=HB_BOOST_INCLUDE_DIR");
    println!("cargo:rerun-if-env-changed=HB_DYNARMIC_CONFIG");
    #[cfg(feature = "dynarmic")]
    run();
}

#[cfg(feature = "dynarmic")]
fn run() {
    use std::path::PathBuf;

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let bridge_cpp = root.join("../../native/dynarmic-bridge/bridge.cpp");
    let dynarmic_src = root.join("../../third_party/dynarmic/src");
    let externals = root.join("../../third_party/dynarmic/externals");
    println!("cargo:rerun-if-changed={}", bridge_cpp.display());
    println!(
        "cargo:rerun-if-changed={}",
        root.join("../../native/dynarmic-bridge/hb_dynarmic_bridge.h")
            .display()
    );

    let mut cmd = cc::Build::new();
    cmd.cpp(true)
        .std("c++20")
        .define("NOMINMAX", None)
        .file(&bridge_cpp)
        .include(&dynarmic_src)
        .include(externals.join("mcl/src"))
        .include(externals.join("robin-map/include"))
        .include(externals.join("fmt/include"));
    if let Ok(boost) = std::env::var("HB_BOOST_INCLUDE_DIR") {
        cmd.include(boost);
    }
    cmd.compile("hyperbridge_dynarmic_bridge");

    let build_root = std::env::var("HB_DYNARMIC_LIBDIR").unwrap_or_else(|_| {
        panic!(
            "HB_DYNARMIC_LIBDIR não definido: aponte p/ o diretório de build \
             do spike (native/dynarmic-bridge/build) — ver README da bridge"
        )
    });
    let build_root = PathBuf::from(build_root);
    // Gerador Ninja põe as libs direto em <sub>; o gerador Visual Studio
    // (multi-config) põe em <sub>/<Config> (Release por padrão).
    let config = std::env::var("HB_DYNARMIC_CONFIG").unwrap_or_else(|_| "Release".to_string());
    for sub in [
        "dynarmic-build/src/dynarmic",
        "dynarmic-build/externals/fmt",
        "dynarmic-build/externals/mcl/src",
        "dynarmic-build/externals/zydis",
        "dynarmic-build/externals/zydis/zycore",
    ] {
        let dir = build_root.join(sub);
        println!("cargo:rustc-link-search=native={}", dir.display());
        let cfg_dir = dir.join(&config);
        if cfg_dir.is_dir() {
            println!("cargo:rustc-link-search=native={}", cfg_dir.display());
        }
    }
    for lib in ["dynarmic", "fmt", "mcl", "Zydis", "Zycore"] {
        println!("cargo:rustc-link-lib=static={lib}");
    }
    // No target GNU o rustc não linka a stdlib C++ automaticamente.
    let target = std::env::var("TARGET").unwrap_or_default();
    if target.contains("windows-gnu") {
        println!("cargo:rustc-link-lib=stdc++");
    }
}
