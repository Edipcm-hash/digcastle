//! Embeds the application icon into Windows executables when a MinGW-compatible
//! resource compiler (`windres`) is available. Other platforms and toolchains
//! simply skip this optional step.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=resources/digcastle.rc");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("out dir"));
    let resource_out = out_dir.join("digcastle-icon.res");
    let windres = std::env::var("WINDRES").unwrap_or_else(|_| "windres".to_owned());

    // The RC file is deliberately tiny (a single ICON statement) and needs no C
    // preprocessor. windres nevertheless insists on launching one. Use a small
    // rustc-built passthrough when available so the build does not depend on a
    // separate GCC installation being on PATH. If that is unavailable, let
    // windres use its default preprocessor.
    let passthrough = build_passthrough(&out_dir);
    let mut attempts = Vec::new();
    if let Some(helper) = passthrough {
        attempts.push(Some(helper));
    }
    attempts.push(None);

    for preprocessor in attempts {
        if run_windres(
            &windres,
            &manifest_dir,
            &resource_out,
            preprocessor.as_deref(),
        ) {
            println!(
                "cargo:rustc-link-arg-bins={}",
                resource_out.to_string_lossy()
            );
            return;
        }
    }

    println!("cargo:warning=windres ile Windows simgesi eklenemedi (isteğe bağlı); uygulama simgesiz derlendi.");
}

fn run_windres(
    windres: &str,
    manifest_dir: &Path,
    resource_out: &Path,
    preprocessor: Option<&Path>,
) -> bool {
    let mut command = Command::new(windres);
    command
        .current_dir(manifest_dir)
        .arg("-O")
        .arg("coff")
        .arg("-i")
        .arg(manifest_dir.join("resources").join("digcastle.rc"))
        .arg("-o")
        .arg(resource_out);
    if let Some(preprocessor) = preprocessor {
        command.arg(format!("--preprocessor={}", preprocessor.display()));
    }
    command
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// Builds a tiny native helper that prints the RC source to stdout while
/// ignoring the preprocessor flags windres passes. Because our RC file only
/// contains an ICON statement, no macro expansion is required.
fn build_passthrough(out_dir: &Path) -> Option<PathBuf> {
    let source = out_dir.join("digcastle-rc-passthrough.rs");
    let binary = out_dir.join("digcastle-rc-passthrough.exe");
    let code = r#"
fn main() {
    let path = std::env::args().skip(1).find(|arg| arg.to_ascii_lowercase().ends_with(".rc"));
    if let Some(path) = path {
        if let Ok(text) = std::fs::read_to_string(path) {
            print!("{text}");
        }
    }
}
"#;
    std::fs::write(&source, code).ok()?;
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    let status = Command::new(rustc)
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .status()
        .ok()?;
    if status.success() && binary.is_file() {
        Some(binary)
    } else {
        None
    }
}
