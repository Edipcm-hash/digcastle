//! Error types shared by the library, CLI and GUI.

use std::path::PathBuf;
use thiserror::Error;

use crate::crypto::format::MAX_FILE_SIZE;

/// Every fallible DigCastle operation returns this error type.
#[derive(Debug, Error)]
pub enum Error {
    #[error("Dosya seçilmedi.")]
    MissingInput,

    #[error("Girdi normal bir dosya değil: {0}")]
    NotAFile(PathBuf),

    #[error("Dosya 100 MB sınırını aşıyor ({0} bayt). En fazla {1} bayt desteklenir.")]
    FileTooLarge(u64, u64),

    #[error("Geçersiz veya desteklenmeyen DigCastle dosyası: {0}")]
    InvalidHeader(String),

    #[error("Parola en az 25 karakter olmalı.")]
    PasswordTooShort,

    #[error("Parola çok basit veya tekrar ediyor. En az 25 karakter, farklı karakter türleri ve yeterli çeşitlilik gerekli.")]
    PasswordTooWeak,

    #[error("Parolalar eşleşmiyor.")]
    PasswordMismatch,

    #[error("Parola en fazla 1024 bayt olabilir.")]
    PasswordTooLong,

    #[error("Kasa açılamadı: parola yanlış ya da başlık kurcalanmış.")]
    UnlockFailed,

    #[error("Kimlik doğrulama başarısız: şifreli veri bozulmuş veya kurcalanmış.")]
    IntegrityFailed,

    #[error("Kimlik doğrulama başarısız: dosya kesilmiş olabilir.")]
    Truncated,

    #[error("Şifreli dosyanın sonunda beklenmeyen veri var.")]
    TrailingData,

    #[error("Hedef dosya zaten var: {0}")]
    OutputExists(PathBuf),

    #[error("Anahtar dosyası geçersiz: {0}")]
    InvalidKeyFile(String),

    #[error("Bu özel anahtar, dosyanın alıcısıyla eşleşmiyor.")]
    WrongIdentity,

    #[error("Bu dosya farklı bir koruma yöntemiyle şifrelenmiş.")]
    WrongUnlockMethod,

    #[error("Girdi işlem sırasında değişti; güvenli olmadığı için işlem iptal edildi.")]
    InputChanged,

    #[error("Kriptografik işlem başarısız: {0}")]
    Crypto(String),

    #[error("Anahtar türetme başarısız: {0}")]
    Kdf(String),

    #[error("Bellek ayırma veya kilitleme başarısız: {0}")]
    Memory(String),

    #[error("G/Ç hatası: {0}")]
    Io(#[from] std::io::Error),
}

impl Error {
    pub(crate) fn io_context(context: &str, error: std::io::Error) -> Self {
        Self::Io(std::io::Error::new(
            error.kind(),
            format!("{context}: {error}"),
        ))
    }

    /// Human-friendly error used by the CLI and GUI.
    pub fn user_message(&self) -> String {
        match self {
            Self::FileTooLarge(size, max) => format!(
                "Dosya çok büyük: {} bayt. En fazla {} bayt (100 MB) desteklenir.",
                size, max
            ),
            _ => self.to_string(),
        }
    }
}

/// Compact helper to validate a file-size limit against `MAX_FILE_SIZE`.
pub(crate) fn ensure_within_limit(size: u64) -> Result<(), Error> {
    if size > MAX_FILE_SIZE {
        Err(Error::FileTooLarge(size, MAX_FILE_SIZE))
    } else {
        Ok(())
    }
}
