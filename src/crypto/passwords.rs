//! New-password policy, cryptographically random suggestions and a deliberate,
//! user-triggered plaintext password export for removable media.
//!
//! Decryption stays backward compatible: `validate_new_password` is enforced
//! only when creating a *new* container. Existing v1 containers that used a
//! shorter password can still be opened.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rand_core::{OsRng, RngCore};
use zeroize::Zeroize;

use crate::error::Error;

/// Minimum length enforced for newly encrypted containers.
pub const MIN_NEW_PASSWORD_CHARS: usize = 25;
/// Hard upper bound for password bytes accepted by the engine.
pub const MAX_PASSWORD_BYTES: usize = 1024;
/// Length of a generated random password.
pub const GENERATED_PASSWORD_CHARS: usize = 40;
/// Minimum heuristic score required for newly encrypted containers.
pub const MIN_PASSWORD_SCORE: u8 = 4;
const MAX_PASSWORD_SCORE: u8 = 8;

// Deliberately omit visually ambiguous characters (I, l, O, 0, 1).
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const DIGITS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}:,.?";

/// Explainable password assessment shared by the engine, CLI and GUI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordAssessment {
    pub length: usize,
    /// 0.0–8.0 heuristic score (integer points).
    pub score: u8,
    /// Whether the password satisfies the new-container policy.
    pub policy_ok: bool,
    pub label: &'static str,
    pub hint: &'static str,
}

impl PasswordAssessment {
    /// Score normalised to 0.0..=1.0 for progress widgets.
    pub fn fraction(&self) -> f32 {
        self.score as f32 / MAX_PASSWORD_SCORE as f32
    }
}

/// Assesses a password against the hardened new-container policy.
///
/// Policy: at least 25 characters, at most 1024 UTF-8 bytes, and a score of at
/// least 4. The score rewards length (25/32/40 thresholds), character-class
/// diversity (including whitespace for passphrases), character uniqueness and
/// multi-word passphrases. It is an explainable policy heuristic, not an
/// entropy proof.
pub fn assess_password(password: &str) -> PasswordAssessment {
    let length = password.chars().count();
    if password.is_empty() {
        return PasswordAssessment {
            length: 0,
            score: 0,
            policy_ok: false,
            label: "Zayıf",
            hint: "En az 25 karakterlik güçlü bir parola veya parola cümlesi girin.",
        };
    }

    let has_lower = password.chars().any(|c| c.is_lowercase());
    let has_upper = password.chars().any(|c| c.is_uppercase());
    let has_digit = password.chars().any(|c| c.is_numeric());
    let has_symbol = password
        .chars()
        .any(|c| !c.is_alphanumeric() && !c.is_whitespace());
    let has_space = password.chars().any(|c| c.is_whitespace());
    let classes = [has_lower, has_upper, has_digit, has_symbol, has_space]
        .iter()
        .filter(|&&present| present)
        .count();
    let unique = password.chars().collect::<HashSet<_>>().len();
    let distinct_words = password
        .split_whitespace()
        .filter(|word| word.chars().count() >= 2)
        .collect::<HashSet<_>>()
        .len();

    let mut score: u8 = 0;
    if length >= MIN_NEW_PASSWORD_CHARS {
        score += 2;
    }
    if length >= 32 {
        score += 1;
    }
    if length >= 40 {
        score += 1;
    }
    if classes >= 2 {
        score += 1;
    }
    if classes >= 3 {
        score += 1;
    }
    if classes >= 4 {
        score += 1;
    }
    if unique >= 12 && unique * 100 >= length.max(1) * 55 {
        score += 1;
    }
    if distinct_words >= 3 {
        // Recognise multi-word passphrases without rewarding repeated filler.
        score += 1;
    }
    score = score.min(MAX_PASSWORD_SCORE);

    let policy_ok = length >= MIN_NEW_PASSWORD_CHARS
        && password.len() <= MAX_PASSWORD_BYTES
        && score >= MIN_PASSWORD_SCORE;

    let label = match score {
        0..=3 => "Zayıf",
        4..=5 => "Orta",
        6..=7 => "Güçlü",
        _ => "Çok güçlü",
    };

    let hint = if length < MIN_NEW_PASSWORD_CHARS {
        "En az 25 karakter gerekli. Daha uzun bir parola cümlesi daha güçlüdür."
    } else if password.len() > MAX_PASSWORD_BYTES {
        "Parola en fazla 1024 bayt olabilir."
    } else if !policy_ok {
        "Tekrar eden veya çok basit bir parola. Farklı karakter türleri ekleyin ya da daha uzun bir cümle seçin."
    } else if score <= 5 {
        "Kabul edildi. Daha uzun ve daha çeşitli bir parola daha güçlüdür."
    } else {
        "Kabul edildi. Parolayı USB'ye kaydedip güvenli bir yerde saklayın."
    };

    PasswordAssessment {
        length,
        score,
        policy_ok,
        label,
        hint,
    }
}

/// Validates a password that is about to protect a new container.
pub fn validate_new_password(password: &str) -> Result<(), Error> {
    if password.chars().count() < MIN_NEW_PASSWORD_CHARS {
        return Err(Error::PasswordTooShort);
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(Error::PasswordTooLong);
    }
    if !assess_password(password).policy_ok {
        return Err(Error::PasswordTooWeak);
    }
    Ok(())
}

/// Generates a 40-character ASCII password from the operating system RNG.
///
/// The result contains at least one uppercase letter, lowercase letter, digit
/// and symbol. Selection is unbiased (rejection sampling) and the characters
/// are shuffled with the same RNG. Intended to be saved to removable media,
/// not memorised.
pub fn generate_password() -> Result<String, Error> {
    let all_sets: [&[u8]; 4] = [UPPER, LOWER, DIGITS, SYMBOLS];
    let mut pool = Vec::with_capacity(UPPER.len() + LOWER.len() + DIGITS.len() + SYMBOLS.len());
    for set in all_sets {
        pool.extend_from_slice(set);
    }

    let mut buffer = [0u8; GENERATED_PASSWORD_CHARS];
    let result = (|| -> Result<String, Error> {
        let mut filled = 0usize;
        for set in all_sets {
            let index = uniform_index(set.len())?;
            buffer[filled] = set[index];
            filled += 1;
        }
        while filled < buffer.len() {
            let index = uniform_index(pool.len())?;
            buffer[filled] = pool[index];
            filled += 1;
        }
        for i in (1..buffer.len()).rev() {
            let j = uniform_index(i + 1)?;
            buffer.swap(i, j);
        }
        let password = std::str::from_utf8(&buffer)
            .map_err(|_| Error::Crypto("rastgele parola ASCII değil".into()))?
            .to_owned();
        validate_new_password(&password)?;
        Ok(password)
    })();

    buffer.zeroize();
    pool.zeroize();
    result
}

/// Uniform random index in `0..bound` using rejection sampling on `OsRng`.
fn uniform_index(bound: usize) -> Result<usize, Error> {
    if bound == 0 || bound > u32::MAX as usize {
        return Err(Error::Crypto("geçersiz rastgele seçim aralığı".into()));
    }
    let bound = bound as u32;
    // Accept v < zone so that the accepted range is an exact multiple of bound.
    let zone = u32::MAX - (u32::MAX % bound);
    loop {
        let mut bytes = [0u8; 4];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| Error::Crypto("işletim sistemi rastgelelik kaynağı okunamadı".into()))?;
        let value = u32::from_le_bytes(bytes);
        if value < zone {
            return Ok((value % bound) as usize);
        }
    }
}

/// Writes a clearly labelled **plaintext** password record into `folder` (for
/// example a mounted USB drive) and returns the created file's path.
///
/// This function is never called automatically. It uses `create_new`, so an
/// existing file is never overwritten, and removes a partially written record
/// on I/O failure. On Unix the record is created with `0600` permissions.
pub fn export_password_record(
    folder: &Path,
    password: &str,
    target_container_name: Option<&str>,
) -> Result<PathBuf, Error> {
    validate_new_password(password)?;

    let metadata = fs::metadata(folder)
        .map_err(|e| Error::io_context("USB hedef klasörü bulunamadı veya okunamadı", e))?;
    if !metadata.is_dir() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "USB hedefi bir klasör değil",
        )));
    }

    let (stamp, readable) = utc_now();
    let safe_target: Option<String> = target_container_name.map(|name| {
        name.chars()
            .filter(|character| !character.is_control())
            .take(200)
            .collect()
    });
    let target_line = safe_target
        .as_deref()
        .filter(|name| !name.is_empty())
        .map(|name| format!("Hedef kasa: {name}\r\n"))
        .unwrap_or_default();
    let content = format!(
        "DigCastle — PAROLA KAYDI (DÜZ METİN)\r\n\
         ========================================\r\n\
         Oluşturulma: {readable}\r\n\
         {target_line}\r\n\
         PAROLA:\r\n\
         {password}\r\n\r\n\
         UYARI:\r\n\
         Bu dosya parolayı DÜZ METİN olarak içerir. USB belleği veya bu dosyayı ele geçiren herkes kasayı açabilir. Parolayı kasadan ayrı, güvenli bir yerde saklayın; kaybetmeyin veya paylaşmayın.\r\n"
    );

    for attempt in 0..1000u32 {
        let file_name = if attempt == 0 {
            format!("DigCastle-parola-{stamp}.txt")
        } else {
            format!("DigCastle-parola-{stamp}-{}.txt", attempt + 1)
        };
        let path = folder.join(file_name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }

        match options.open(&path) {
            Ok(mut file) => {
                let write_result = file
                    .write_all(content.as_bytes())
                    .and_then(|_| file.sync_all());
                return match write_result {
                    Ok(()) => Ok(path),
                    Err(error) => {
                        drop(file);
                        let _ = fs::remove_file(&path);
                        Err(Error::io_context("parola kaydı USB'ye yazılamadı", error))
                    }
                };
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(Error::io_context(
                    "parola kaydı USB'ye oluşturulamadı",
                    error,
                ));
            }
        }
    }

    Err(Error::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "bu saniye için benzersiz parola kaydı adı bulunamadı",
    )))
}

fn utc_now() -> (String, String) {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let days = seconds.div_euclid(86_400);
    let second_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = second_of_day / 3_600;
    let minute = (second_of_day % 3_600) / 60;
    let second = second_of_day % 60;
    (
        format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}"),
        format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC"),
    )
}

/// Converts days since 1970-01-01 to a proleptic Gregorian (year, month, day).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU32, Ordering};

    const STRONG: &str = "Dogru At Pil Hafiye 2026!";

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    fn temp_dir() -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "digcastle-passwords-test-{}-{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn policy_enforces_25_chars_and_rejects_repetitive_passwords() {
        assert_eq!(assess_password("").score, 0);
        assert!(assess_password("A!1a").score < MIN_PASSWORD_SCORE);
        assert!(matches!(
            validate_new_password("A!1a A!1a A!1a A!1a A!1"), // 23 chars
            Err(Error::PasswordTooShort)
        ));
        assert!(matches!(
            validate_new_password(&"a".repeat(30)),
            Err(Error::PasswordTooWeak)
        ));
        assert!(matches!(
            validate_new_password("abcdefghijklmnopqrstuvwxy"),
            Err(Error::PasswordTooWeak)
        ));
        assert!(matches!(
            validate_new_password(&"Aa1!".repeat(260)),
            Err(Error::PasswordTooLong)
        ));
        assert!(validate_new_password(STRONG).is_ok());
    }

    #[test]
    fn generated_password_is_long_mixed_random_and_accepted() {
        let a = generate_password().unwrap();
        let b = generate_password().unwrap();
        assert_eq!(a.chars().count(), GENERATED_PASSWORD_CHARS);
        assert_ne!(a, b);
        assert!(a.chars().any(|c| c.is_ascii_uppercase()));
        assert!(a.chars().any(|c| c.is_ascii_lowercase()));
        assert!(a.chars().any(|c| c.is_ascii_digit()));
        assert!(a.chars().any(|c| !c.is_ascii_alphanumeric()));
        let assessment = assess_password(&a);
        assert!(assessment.policy_ok);
        assert_eq!(assessment.label, "Çok güçlü");
        assert!(validate_new_password(&a).is_ok());
    }

    #[test]
    fn export_creates_unique_plaintext_record_with_warning() {
        let dir = temp_dir();
        let first = export_password_record(&dir, STRONG, Some("rapor.pdf.dcastle")).unwrap();
        let second = export_password_record(&dir, STRONG, None).unwrap();
        assert_ne!(first, second);
        assert_eq!(first.parent(), Some(dir.as_path()));
        let name = first.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with("DigCastle-parola-"));
        assert!(name.ends_with(".txt"));
        let text = fs::read_to_string(&first).unwrap();
        assert!(text.contains(STRONG));
        assert!(text.contains("PAROLA KAYDI (DÜZ METİN)"));
        assert!(text.contains("UYARI:"));
        assert!(text.contains("rapor.pdf.dcastle"));
        assert!(fs::read_to_string(&second).unwrap().contains("UYARI:"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn export_rejects_invalid_policy_missing_folder_and_file_destination() {
        let dir = temp_dir();
        assert!(matches!(
            export_password_record(&dir, &"a".repeat(30), None),
            Err(Error::PasswordTooWeak)
        ));
        let not_a_dir = dir.join("plain.txt");
        fs::write(&not_a_dir, b"x").unwrap();
        assert!(export_password_record(&not_a_dir, STRONG, None).is_err());
        let missing = dir.join("yok");
        assert!(export_password_record(&missing, STRONG, None).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn exported_record_has_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir();
        let path = export_password_record(&dir, STRONG, None).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn utc_formatting_helpers_produce_safe_file_names() {
        let (stamp, readable) = utc_now();
        assert_eq!(stamp.len(), 15);
        assert!(stamp.chars().all(|c| c.is_ascii_digit() || c == '-'));
        assert!(readable.ends_with("UTC"));
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
        assert_eq!(civil_from_days(20_454), (2026, 1, 1));
    }
}
