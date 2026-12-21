use std::collections::HashMap;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=ui");
    println!("cargo:rerun-if-changed=lang");
    println!("cargo:rerun-if-changed=assets");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_DEBUG_TOOLS");
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let debug = std::env::var_os("CARGO_FEATURE_DEBUG_TOOLS").is_some();
    let (entry, slot) = if debug {
        ("ui/app_debug.slint", manifest_dir.join("ui/slots/debug.slint"))
    } else {
        ("ui/app.slint", manifest_dir.join("ui/slots/release.slint"))
    };
    let mut libs = HashMap::new();
    libs.insert("debug-slot".to_owned(), slot);
    let config = slint_build::CompilerConfiguration::new()
        .with_library_paths(libs)
        .with_bundled_translations("lang");
    slint_build::compile_with_config(entry, config).expect("slint compilation failed");
}
