use std::path::{Path, PathBuf};

const INPUTS: [&str; 2] = ["src", "data"];

fn collect(dir: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, files);
        } else {
            files.push(path);
        }
    }
}

fn feed(hash: &mut u64, bytes: &[u8]) {
    for &byte in bytes.iter().filter(|&&byte| byte != b'\r') {
        *hash ^= u64::from(byte);
        *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

fn main() {
    let root = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    let mut files = Vec::new();
    for input in INPUTS {
        println!("cargo:rerun-if-changed={input}");
        collect(&root.join(input), &mut files);
    }
    files.sort();
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for path in &files {
        let relative = path.strip_prefix(&root).unwrap_or(path).to_string_lossy().replace('\\', "/");
        feed(&mut hash, relative.as_bytes());
        feed(&mut hash, &[0]);
        match std::fs::read(path) {
            Ok(body) => feed(&mut hash, &body),
            Err(error) => panic!("{}: {error}", path.display()),
        }
        feed(&mut hash, &[0]);
    }
    println!("cargo:rustc-env=SULAQ_EXTRACTOR_REVISION={hash:016x}");
}
