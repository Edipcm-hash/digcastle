//! # DigCastle
//!
//! DigCastle is a local-first file vault and read-only system security auditor
//! written in Rust.
//!
//! * Hybrid public-key mode combines X25519 and ML-KEM-768 (FIPS 203) with
//!   HKDF-SHA-256 and AES-256-GCM.
//! * Passphrase mode uses Argon2id and AES-256-GCM.
//! * Files up to 100 MiB are processed in 1 MiB authenticated chunks.
//! * Key material is held in page-locked, self-zeroizing buffers where the OS
//!   permits it.
//!
//! See the README and `docs/FORMAT.md` for the threat model and format details.

#![forbid(unsafe_op_in_unsafe_fn)]

pub mod audit;
pub mod cli;
pub mod crypto;
pub mod error;
pub mod ui;

pub use crypto::engine::{
    decrypt_with_identity, decrypt_with_passphrase, default_decrypted_path, default_encrypted_path,
    encrypt_for_recipient, encrypt_with_passphrase, inspect_container, verify_container_layout,
    verify_passphrase_container, ArgonParams, ContainerInfo, ContainerVerification,
    OperationReport, ProgressFn,
};
pub use crypto::format::{ProtectionMode, MAX_FILE_SIZE};
pub use crypto::keys::{
    format_fingerprint_hex, format_fingerprint_short, generate_recipient_keypair,
    inspect_identity_file, normalize_private_key_path, KeyFileInfo, RecipientIdentity,
    RecipientPublicKey,
};
pub use crypto::passwords::{
    assess_password, export_password_record, generate_password, validate_new_password,
    PasswordAssessment, GENERATED_PASSWORD_CHARS, MIN_NEW_PASSWORD_CHARS, MIN_PASSWORD_SCORE,
};
pub use error::Error;

/// Human-readable application name.
pub const APP_NAME: &str = "DigCastle";
/// Semantic version exposed in the UI and CLI.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Formats a byte count using binary units with Turkish decimal commas.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let value = bytes as f64;
    if value >= GIB {
        format!("{:.2} GB", value / GIB).replace('.', ",")
    } else if value >= MIB {
        format!("{:.2} MB", value / MIB).replace('.', ",")
    } else if value >= KIB {
        format!("{:.1} KB", value / KIB).replace('.', ",")
    } else {
        format!("{bytes} bayt")
    }
}

#[cfg(test)]
mod format_tests {
    use super::format_bytes;

    #[test]
    fn byte_formatting_uses_binary_units_and_turkish_decimal_comma() {
        assert_eq!(format_bytes(0), "0 bayt");
        assert_eq!(format_bytes(1023), "1023 bayt");
        assert_eq!(format_bytes(1536), "1,5 KB");
        assert_eq!(format_bytes(100 * 1024 * 1024), "100,00 MB");
    }
}
