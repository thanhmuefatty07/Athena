use std::fs;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let lock_path = manifest_dir.join("../Cargo.lock");
    let ws_toml_path = manifest_dir.join("../Cargo.toml");

    println!("cargo:rerun-if-changed={}", lock_path.display());
    println!("cargo:rerun-if-changed={}", ws_toml_path.display());

    let version = extract_wasmtime_from_lock(&lock_path)
        .or_else(|| extract_wasmtime_from_workspace_toml(&ws_toml_path))
        .unwrap_or_else(|| "unknown".to_owned());

    println!("cargo:rustc-env=ATHENA_WASMTIME_VERSION={version}");
}

fn extract_wasmtime_from_lock(path: &PathBuf) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    let mut in_wasmtime_pkg = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            in_wasmtime_pkg = false;
            continue;
        }
        if trimmed == r#"name = "wasmtime""# {
            in_wasmtime_pkg = true;
            continue;
        }
        if in_wasmtime_pkg
            && let Some(rest) = trimmed.strip_prefix(r#"version = ""#)
            && let Some(ver) = rest.strip_suffix('"')
        {
            return Some(ver.to_owned());
        }
    }
    None
}

fn extract_wasmtime_from_workspace_toml(path: &PathBuf) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("wasmtime") {
            let after_eq = rest.trim_start().strip_prefix('=')?.trim_start();
            if let Some(quoted) = after_eq.strip_prefix('"')
                && let Some(end) = quoted.find('"')
            {
                return Some(quoted[..end].to_owned());
            }
            if let Some(idx) = after_eq.find(r#"version = ""#) {
                let tail = &after_eq[idx + 11..];
                if let Some(end) = tail.find('"') {
                    return Some(tail[..end].to_owned());
                }
            }
        }
    }
    None
}
