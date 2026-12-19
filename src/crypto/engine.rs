//! Streaming file encryption and decryption.
//!
//! Plaintext is processed in 1 MiB chunks and never loaded in full. Outputs are
//! written to a private temporary file in the destination directory and only
//! renamed into place after every chunk (and the final-chunk marker) has been
//! authenticated. Existing files are never overwritten.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, MlKem768};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use tempfile::{Builder, NamedTempFile};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::format::{
    chunk_aad, chunk_nonce, ContainerHeader, HybridHeader, ParsedHeader, ProtectionMode,
    CHUNK_SIZE, DEFAULT_ARGON_ITERS, DEFAULT_ARGON_MEM_KIB, FINGERPRINT_LEN, MAX_ARGON_ITERS,
    MAX_ARGON_MEM_KIB, MAX_CONTAINER_SIZE, MIN_ARGON_MEM_KIB, NONCE_LEN, SALT_LEN, TAG_LEN,
    WRAPPED_KEY_LEN,
};
use crate::crypto::keys::{RecipientIdentity, RecipientPublicKey};
use crate::crypto::memory::LockedBytes;
use crate::crypto::passwords::{validate_new_password, MAX_PASSWORD_BYTES};
use crate::error::{ensure_within_limit, Error};

/// Progress callback: `(processed_plaintext_bytes, total_plaintext_bytes)`.
pub type ProgressFn<'a> = dyn FnMut(u64, u64) + 'a;

const HYBRID_KEK_INFO: &[u8] = b"DigCastle/v1/hybrid-kek";
const KEY_WRAP_NONCE: [u8; NONCE_LEN] = [0u8; NONCE_LEN];

/// Argon2id cost parameters stored in passphrase containers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArgonParams {
    /// Memory cost in KiB.
    pub mem_kib: u32,
    /// Number of iterations (time cost).
    pub iters: u32,
}

impl Default for ArgonParams {
    fn default() -> Self {
        Self {
            mem_kib: DEFAULT_ARGON_MEM_KIB,
            iters: DEFAULT_ARGON_ITERS,
        }
    }
}

impl ArgonParams {
    /// Validates the parameters against the ranges accepted by the format.
    pub fn validate(self) -> Result<(), Error> {
        if !(MIN_ARGON_MEM_KIB..=MAX_ARGON_MEM_KIB).contains(&self.mem_kib) {
            return Err(Error::Kdf(format!(
                "Argon2 bellek maliyeti {}-{} KiB aralığında olmalı",
                MIN_ARGON_MEM_KIB, MAX_ARGON_MEM_KIB
            )));
        }
        if !(1..=MAX_ARGON_ITERS).contains(&self.iters) {
            return Err(Error::Kdf(format!(
                "Argon2 tur sayısı 1-{} aralığında olmalı",
                MAX_ARGON_ITERS
            )));
        }
        Ok(())
    }
}

/// Public metadata read from a container header (no secret required).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerInfo {
    pub mode: ProtectionMode,
    pub plaintext_len: u64,
    pub container_len: u64,
    pub chunk_size: u32,
    pub chunks: u64,
    pub header_len: usize,
    pub argon_mem_kib: u32,
    pub argon_iters: u32,
    pub recipient_fingerprint: Option<[u8; FINGERPRINT_LEN]>,
}

/// Result of a successful encrypt or decrypt operation.
#[derive(Clone, Debug)]
pub struct OperationReport {
    pub output_path: PathBuf,
    pub plaintext_len: u64,
    pub container_len: u64,
    pub mode: ProtectionMode,
    pub elapsed: Duration,
}

/// Result of re-opening a freshly written container for verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerVerification {
    pub info: ContainerInfo,
    /// `true` only when every AEAD tag was re-authenticated (passphrase mode).
    pub full_authentication: bool,
}

/// Inspects a container header without modifying anything.
pub fn inspect_container(path: &Path) -> Result<ContainerInfo, Error> {
    let metadata = regular_file_metadata(path, "kasa dosyası")?;
    if metadata.len() > MAX_CONTAINER_SIZE {
        return Err(Error::InvalidHeader(
            "dosya, 100 MB sınırındaki bir kasa için beklenenden büyük".into(),
        ));
    }
    let mut file = File::open(path).map_err(|e| {
        Error::io_context(&format!("kasa dosyası açılamadı: {}", path.display()), e)
    })?;
    let parsed = ParsedHeader::read_from(&mut file)?;
    let header = &parsed.header;
    Ok(ContainerInfo {
        mode: header.mode,
        plaintext_len: header.plaintext_len,
        container_len: metadata.len(),
        chunk_size: CHUNK_SIZE,
        chunks: header.chunk_count(),
        header_len: parsed.raw.len(),
        argon_mem_kib: header.argon_mem_kib,
        argon_iters: header.argon_iters,
        recipient_fingerprint: header
            .hybrid
            .as_ref()
            .map(|hybrid| hybrid.recipient_fingerprint),
    })
}

/// Encrypts `input` with a password-derived key (Argon2id + AES-256-GCM).
///
/// The password is borrowed, never copied into the container or logs. The UI
/// layer is responsible for clearing its own password field afterwards.
pub fn encrypt_with_passphrase(
    input: &Path,
    output: &Path,
    password: &str,
    params: ArgonParams,
    progress: &mut ProgressFn<'_>,
) -> Result<OperationReport, Error> {
    validate_encrypt_password(password)?;
    params.validate()?;
    let started = Instant::now();

    let mut input_file = open_plain_input(input)?;
    let plaintext_len = input_file.metadata()?.len();
    ensure_within_limit(plaintext_len)?;
    refuse_existing_output(output)?;

    let mut base_nonce = [0u8; NONCE_LEN];
    random_fill(&mut base_nonce)?;
    let mut salt = [0u8; SALT_LEN];
    random_fill(&mut salt)?;

    let header = ContainerHeader {
        mode: ProtectionMode::Passphrase,
        plaintext_len,
        base_nonce,
        salt,
        argon_mem_kib: params.mem_kib,
        argon_iters: params.iters,
        hybrid: None,
    };
    let prefix = header.prefix_bytes()?;

    let file_key = LockedBytes::random(32)?;
    let kek = derive_argon_key(password.as_bytes(), &salt, params)?;
    let wrapped_key = wrap_file_key(&kek, &file_key, &prefix)?;
    drop(kek);

    let raw_header = header.raw_with_wrapped_key(&wrapped_key)?;
    write_encrypted_output(
        &mut input_file,
        output,
        &header,
        &raw_header,
        plaintext_len,
        &file_key,
        progress,
    )?;

    let container_len = fs::metadata(output)
        .map_err(|e| Error::io_context("çıktı dosyası doğrulanamadı", e))?
        .len();
    Ok(OperationReport {
        output_path: output.to_path_buf(),
        plaintext_len,
        container_len,
        mode: ProtectionMode::Passphrase,
        elapsed: started.elapsed(),
    })
}

/// Encrypts `input` to a recipient public key using X25519 + ML-KEM-768 hybrid
/// key encapsulation and AES-256-GCM content encryption.
pub fn encrypt_for_recipient(
    input: &Path,
    output: &Path,
    recipient: &RecipientPublicKey,
    progress: &mut ProgressFn<'_>,
) -> Result<OperationReport, Error> {
    let started = Instant::now();

    let mut input_file = open_plain_input(input)?;
    let plaintext_len = input_file.metadata()?.len();
    ensure_within_limit(plaintext_len)?;
    refuse_existing_output(output)?;

    let mut base_nonce = [0u8; NONCE_LEN];
    random_fill(&mut base_nonce)?;
    let mut salt = [0u8; SALT_LEN];
    random_fill(&mut salt)?;

    let file_key = LockedBytes::random(32)?;

    // Ephemeral X25519 contribution.
    let mut ephemeral_bytes = [0u8; 32];
    random_fill(&mut ephemeral_bytes)?;
    let ephemeral_secret = StaticSecret::from(ephemeral_bytes);
    ephemeral_bytes.zeroize();
    let ephemeral_public = PublicKey::from(&ephemeral_secret).to_bytes();
    let mut x_shared = ephemeral_secret
        .diffie_hellman(&recipient.x25519_public())
        .to_bytes();

    // ML-KEM-768 contribution.
    let encapsulation_key = recipient.mlkem_encap_key()?;
    let (mlkem_ciphertext, mut mlkem_shared) = encapsulation_key
        .encapsulate(&mut OsRng)
        .map_err(|_| Error::Crypto("ML-KEM kapsülleme başarısız".into()))?;
    let mut mlkem_ct_bytes = [0u8; crate::crypto::format::MLKEM_CT_LEN];
    mlkem_ct_bytes.copy_from_slice(mlkem_ciphertext.as_slice());
    let mut mlkem_shared_bytes = [0u8; 32];
    mlkem_shared_bytes.copy_from_slice(mlkem_shared.as_slice());
    mlkem_shared.as_mut_slice().zeroize();

    let hybrid_header = HybridHeader {
        recipient_fingerprint: *recipient.fingerprint(),
        ephemeral_x25519: ephemeral_public,
        mlkem_ciphertext: mlkem_ct_bytes,
    };
    let header = ContainerHeader {
        mode: ProtectionMode::Hybrid,
        plaintext_len,
        base_nonce,
        salt,
        argon_mem_kib: 0,
        argon_iters: 0,
        hybrid: Some(hybrid_header.clone()),
    };
    let prefix = header.prefix_bytes()?;

    let kek = derive_hybrid_kek(
        &x_shared,
        &mlkem_shared_bytes,
        &salt,
        &hybrid_header.recipient_fingerprint,
        &hybrid_header.ephemeral_x25519,
        &hybrid_header.mlkem_ciphertext,
    )?;
    x_shared.zeroize();
    mlkem_shared_bytes.zeroize();

    let wrapped_key = wrap_file_key(&kek, &file_key, &prefix)?;
    drop(kek);
    let raw_header = header.raw_with_wrapped_key(&wrapped_key)?;

    write_encrypted_output(
        &mut input_file,
        output,
        &header,
        &raw_header,
        plaintext_len,
        &file_key,
        progress,
    )?;

    let container_len = fs::metadata(output)
        .map_err(|e| Error::io_context("çıktı dosyası doğrulanamadı", e))?
        .len();
    Ok(OperationReport {
        output_path: output.to_path_buf(),
        plaintext_len,
        container_len,
        mode: ProtectionMode::Hybrid,
        elapsed: started.elapsed(),
    })
}

/// Decrypts a passphrase-protected container.
pub fn decrypt_with_passphrase(
    input: &Path,
    output: &Path,
    password: &str,
    progress: &mut ProgressFn<'_>,
) -> Result<OperationReport, Error> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(Error::PasswordTooLong);
    }
    let started = Instant::now();
    refuse_existing_output(output)?;

    let mut input_file = open_container_input(input)?;
    let container_len = input_file.metadata()?.len();
    let parsed = ParsedHeader::read_from(&mut input_file)?;
    if parsed.header.mode != ProtectionMode::Passphrase {
        return Err(Error::WrongUnlockMethod);
    }

    let kek = derive_argon_key(
        password.as_bytes(),
        &parsed.header.salt,
        ArgonParams {
            mem_kib: parsed.header.argon_mem_kib,
            iters: parsed.header.argon_iters,
        },
    )?;
    let file_key = unwrap_file_key(&kek, &parsed)?;
    drop(kek);

    write_decrypted_output(
        &mut input_file,
        output,
        &parsed,
        &file_key,
        container_len,
        progress,
    )?;
    Ok(OperationReport {
        output_path: output.to_path_buf(),
        plaintext_len: parsed.header.plaintext_len,
        container_len,
        mode: parsed.header.mode,
        elapsed: started.elapsed(),
    })
}

/// Decrypts a hybrid-recipient container using the matching private identity.
pub fn decrypt_with_identity(
    input: &Path,
    output: &Path,
    identity: &RecipientIdentity,
    progress: &mut ProgressFn<'_>,
) -> Result<OperationReport, Error> {
    let started = Instant::now();
    refuse_existing_output(output)?;

    let mut input_file = open_container_input(input)?;
    let container_len = input_file.metadata()?.len();
    let parsed = ParsedHeader::read_from(&mut input_file)?;
    if parsed.header.mode != ProtectionMode::Hybrid {
        return Err(Error::WrongUnlockMethod);
    }

    let kek = derive_hybrid_kek_for_decrypt(&parsed, identity)?;
    let file_key = unwrap_file_key(&kek, &parsed)?;
    drop(kek);

    write_decrypted_output(
        &mut input_file,
        output,
        &parsed,
        &file_key,
        container_len,
        progress,
    )?;
    Ok(OperationReport {
        output_path: output.to_path_buf(),
        plaintext_len: parsed.header.plaintext_len,
        container_len,
        mode: parsed.header.mode,
        elapsed: started.elapsed(),
    })
}

/// Verifies a container's header, exact size, per-chunk framing lengths and
/// absence of trailing data **without requiring a key**. This detects
/// truncation and structural corruption; it does not authenticate ciphertext
/// bits (that requires the file key).
pub fn verify_container_layout(input: &Path) -> Result<ContainerInfo, Error> {
    let mut file = open_container_input(input)?;
    let container_len = file.metadata()?.len();
    let parsed = ParsedHeader::read_from(&mut file)?;
    let header = &parsed.header;
    let chunk_count = header.chunk_count();
    let expected_total = parsed.raw.len() as u64
        + chunk_count * 4
        + header.plaintext_len
        + chunk_count * TAG_LEN as u64;

    if container_len < expected_total {
        return Err(Error::Truncated);
    }
    if container_len > expected_total {
        return Err(Error::TrailingData);
    }

    let mut offset = 0u64;
    for _ in 0..chunk_count {
        let remaining = header.plaintext_len - offset;
        let expected = remaining.min(CHUNK_SIZE as u64) as usize;
        let mut length_bytes = [0u8; 4];
        file.read_exact(&mut length_bytes)
            .map_err(|_| Error::Truncated)?;
        if u32::from_be_bytes(length_bytes) as usize != expected {
            return Err(Error::IntegrityFailed);
        }
        file.seek(SeekFrom::Current((expected + TAG_LEN) as i64))
            .map_err(Error::Io)?;
        offset += expected as u64;
    }

    let mut extra = [0u8; 1];
    if file.read(&mut extra)? != 0 {
        return Err(Error::TrailingData);
    }
    Ok(container_info_from_parsed(&parsed, container_len))
}

/// Re-opens a freshly written passphrase container and authenticates every
/// chunk again, writing decrypted bytes only to `std::io::sink()` (never to
/// disk). This is the stronger post-encryption check used by the GUI/CLI.
pub fn verify_passphrase_container(
    input: &Path,
    password: &str,
    progress: &mut ProgressFn<'_>,
) -> Result<ContainerVerification, Error> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(Error::PasswordTooLong);
    }
    let mut file = open_container_input(input)?;
    let container_len = file.metadata()?.len();
    let parsed = ParsedHeader::read_from(&mut file)?;
    if parsed.header.mode != ProtectionMode::Passphrase {
        return Err(Error::WrongUnlockMethod);
    }
    let kek = derive_argon_key(
        password.as_bytes(),
        &parsed.header.salt,
        ArgonParams {
            mem_kib: parsed.header.argon_mem_kib,
            iters: parsed.header.argon_iters,
        },
    )?;
    let file_key = unwrap_file_key(&kek, &parsed)?;
    drop(kek);

    let mut sink = std::io::sink();
    decrypt_chunks(&mut file, &mut sink, &parsed, &file_key, progress)?;
    Ok(ContainerVerification {
        info: container_info_from_parsed(&parsed, container_len),
        full_authentication: true,
    })
}

fn container_info_from_parsed(parsed: &ParsedHeader, container_len: u64) -> ContainerInfo {
    let header = &parsed.header;
    ContainerInfo {
        mode: header.mode,
        plaintext_len: header.plaintext_len,
        container_len,
        chunk_size: CHUNK_SIZE,
        chunks: header.chunk_count(),
        header_len: parsed.raw.len(),
        argon_mem_kib: header.argon_mem_kib,
        argon_iters: header.argon_iters,
        recipient_fingerprint: header
            .hybrid
            .as_ref()
            .map(|hybrid| hybrid.recipient_fingerprint),
    }
}

fn validate_encrypt_password(password: &str) -> Result<(), Error> {
    validate_new_password(password)
}

fn random_fill(buffer: &mut [u8]) -> Result<(), Error> {
    OsRng
        .try_fill_bytes(buffer)
        .map_err(|_| Error::Crypto("işletim sistemi rastgelelik kaynağı okunamadı".into()))
}

fn open_plain_input(path: &Path) -> Result<File, Error> {
    let _ = regular_file_metadata(path, "girdi dosyası")?;
    let file = File::open(path).map_err(|e| {
        Error::io_context(&format!("girdi dosyası açılamadı: {}", path.display()), e)
    })?;
    Ok(file)
}

fn open_container_input(path: &Path) -> Result<File, Error> {
    let metadata = regular_file_metadata(path, "kasa dosyası")?;
    if metadata.len() > MAX_CONTAINER_SIZE {
        return Err(Error::InvalidHeader(
            "kasa dosyası izin verilen üst sınırı aşıyor".into(),
        ));
    }
    let file = File::open(path).map_err(|e| {
        Error::io_context(&format!("kasa dosyası açılamadı: {}", path.display()), e)
    })?;
    Ok(file)
}

fn regular_file_metadata(path: &Path, what: &str) -> Result<fs::Metadata, Error> {
    let metadata = fs::metadata(path).map_err(|e| {
        Error::io_context(
            &format!("{what} bulunamadı veya okunamadı: {}", path.display()),
            e,
        )
    })?;
    if !metadata.is_file() {
        return Err(Error::NotAFile(path.to_path_buf()));
    }
    Ok(metadata)
}

fn refuse_existing_output(output: &Path) -> Result<(), Error> {
    if output.file_name().is_none() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "hedef dosya adı yok",
        )));
    }
    if output.exists() {
        return Err(Error::OutputExists(output.to_path_buf()));
    }
    Ok(())
}

fn create_temp_output(output: &Path) -> Result<NamedTempFile, Error> {
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temp = Builder::new()
        .prefix(".digcastle-")
        .suffix(".part")
        .tempfile_in(parent)
        .map_err(|e| Error::io_context("hedef klasörde geçici dosya oluşturulamadı", e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = temp
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(temp)
}

fn persist_output(temp: NamedTempFile, output: &Path) -> Result<(), Error> {
    match temp.persist_noclobber(output) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(Error::OutputExists(output.to_path_buf()))
        }
        Err(error) => Err(Error::io_context(
            "çıktı dosyası kaydedilemedi",
            error.error,
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn write_encrypted_output(
    input: &mut File,
    output: &Path,
    header: &ContainerHeader,
    raw_header: &[u8],
    plaintext_len: u64,
    file_key: &LockedBytes,
    progress: &mut ProgressFn<'_>,
) -> Result<(), Error> {
    let mut temp = create_temp_output(output)?;
    {
        let writer = temp.as_file_mut();
        writer.write_all(raw_header)?;

        let cipher = Aes256Gcm::new_from_slice(file_key.as_slice())
            .map_err(|_| Error::Crypto("AES-256 anahtarı oluşturulamadı".into()))?;
        let mut plaintext = Zeroizing::new(vec![0u8; CHUNK_SIZE as usize]);
        let chunk_count = header.chunk_count();
        let mut offset = 0u64;

        for index in 0..chunk_count {
            let remaining = plaintext_len - offset;
            let take = remaining.min(CHUNK_SIZE as u64) as usize;
            read_plain_exact(input, &mut plaintext[..take])?;

            let is_final = index + 1 == chunk_count;
            let nonce = chunk_nonce(&header.base_nonce, index);
            let aad = chunk_aad(raw_header, index, is_final);
            let ciphertext = cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &plaintext[..take],
                        aad: &aad,
                    },
                )
                .map_err(|_| Error::Crypto("parça şifrelenemedi".into()))?;

            writer.write_all(&(take as u32).to_be_bytes())?;
            writer.write_all(&ciphertext)?;

            offset += take as u64;
            progress(offset, plaintext_len);
        }

        // Detect a source file that grew while it was being encrypted.
        let mut extra = [0u8; 1];
        if input.read(&mut extra)? != 0 {
            return Err(Error::InputChanged);
        }
        writer.flush()?;
        writer.sync_all()?;
    }
    persist_output(temp, output)
}

fn read_plain_exact(input: &mut File, buffer: &mut [u8]) -> Result<(), Error> {
    input.read_exact(buffer).map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            Error::InputChanged
        } else {
            Error::Io(error)
        }
    })
}

fn write_decrypted_output(
    input: &mut File,
    output: &Path,
    parsed: &ParsedHeader,
    file_key: &LockedBytes,
    container_len: u64,
    progress: &mut ProgressFn<'_>,
) -> Result<(), Error> {
    let mut temp = create_temp_output(output)?;

    {
        let writer = temp.as_file_mut();
        decrypt_chunks(input, writer, parsed, file_key, progress)?;
        writer.flush()?;
        writer.sync_all()?;
    }

    persist_output(temp, output).map_err(|error| match error {
        Error::Io(error) => Error::io_context(
            &format!("düz metin çıktısı yazılamadı ({container_len} bayt kasa)"),
            error,
        ),
        other => other,
    })
}

/// Decrypts every authenticated chunk into `writer` and verifies the final
/// chunk marker and absence of trailing bytes. The caller owns output handling.
fn decrypt_chunks<R: Read, W: Write>(
    input: &mut R,
    writer: &mut W,
    parsed: &ParsedHeader,
    file_key: &LockedBytes,
    progress: &mut ProgressFn<'_>,
) -> Result<(), Error> {
    let header = &parsed.header;
    let cipher = Aes256Gcm::new_from_slice(file_key.as_slice())
        .map_err(|_| Error::Crypto("AES-256 anahtarı oluşturulamadı".into()))?;
    let chunk_count = header.chunk_count();
    let mut offset = 0u64;

    for index in 0..chunk_count {
        let remaining = header.plaintext_len - offset;
        let expected = remaining.min(CHUNK_SIZE as u64) as usize;

        let mut length_bytes = [0u8; 4];
        input
            .read_exact(&mut length_bytes)
            .map_err(|_| Error::Truncated)?;
        let declared = u32::from_be_bytes(length_bytes) as usize;
        if declared != expected {
            return Err(Error::IntegrityFailed);
        }

        let mut ciphertext = vec![0u8; expected + TAG_LEN];
        input
            .read_exact(&mut ciphertext)
            .map_err(|_| Error::Truncated)?;

        let is_final = index + 1 == chunk_count;
        let nonce = chunk_nonce(&header.base_nonce, index);
        let aad = chunk_aad(&parsed.raw, index, is_final);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| Error::IntegrityFailed)?,
        );

        writer.write_all(&plaintext)?;
        offset += expected as u64;
        progress(offset, header.plaintext_len);
    }

    // Anything after the authenticated final chunk is an error, not ignored.
    let mut extra = [0u8; 1];
    if input.read(&mut extra)? != 0 {
        return Err(Error::TrailingData);
    }
    Ok(())
}

fn derive_argon_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: ArgonParams,
) -> Result<LockedBytes, Error> {
    params.validate()?;
    let argon_params = Params::new(params.mem_kib, params.iters, 1, Some(32))
        .map_err(|e| Error::Kdf(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = LockedBytes::zeroed(32)?;
    argon
        .hash_password_into(password, salt, key.as_mut_slice())
        .map_err(|e| Error::Kdf(e.to_string()))?;
    Ok(key)
}

fn derive_hybrid_kek(
    x25519_shared: &[u8; 32],
    mlkem_shared: &[u8; 32],
    salt: &[u8; SALT_LEN],
    recipient_fingerprint: &[u8; FINGERPRINT_LEN],
    ephemeral_x25519: &[u8; 32],
    mlkem_ciphertext: &[u8; crate::crypto::format::MLKEM_CT_LEN],
) -> Result<LockedBytes, Error> {
    // Concatenate both shared secrets in a fixed order and run them through
    // HKDF-SHA-256. The transcript binds the derived key to this recipient,
    // ephemeral key and ciphertext, preventing mix-and-match attacks.
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(x25519_shared);
    ikm[32..].copy_from_slice(mlkem_shared);

    let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm.as_slice());
    let mut info =
        Vec::with_capacity(HYBRID_KEK_INFO.len() + FINGERPRINT_LEN + 32 + mlkem_ciphertext.len());
    info.extend_from_slice(HYBRID_KEK_INFO);
    info.extend_from_slice(recipient_fingerprint);
    info.extend_from_slice(ephemeral_x25519);
    info.extend_from_slice(mlkem_ciphertext);

    let mut key = LockedBytes::zeroed(32)?;
    hkdf.expand(&info, key.as_mut_slice())
        .map_err(|_| Error::Kdf("HKDF-SHA-256 genişletme başarısız".into()))?;
    Ok(key)
}

fn derive_hybrid_kek_for_decrypt(
    parsed: &ParsedHeader,
    identity: &RecipientIdentity,
) -> Result<LockedBytes, Error> {
    let hybrid = parsed
        .header
        .hybrid
        .as_ref()
        .ok_or_else(|| Error::InvalidHeader("hibrit başlık alanları eksik".into()))?;

    let public = identity.public_key()?;
    if public.fingerprint() != &hybrid.recipient_fingerprint {
        return Err(Error::WrongIdentity);
    }

    let ephemeral_public = PublicKey::from(hybrid.ephemeral_x25519);
    let mut x_shared = identity
        .x25519_secret()?
        .diffie_hellman(&ephemeral_public)
        .to_bytes();

    let decapsulation_key = identity.mlkem_decap_key()?;
    let ciphertext = Ciphertext::<MlKem768>::try_from(hybrid.mlkem_ciphertext.as_slice())
        .map_err(|_| Error::Crypto("ML-KEM şifreli metni hatalı".into()))?;
    let mut mlkem_shared = decapsulation_key
        .decapsulate(&ciphertext)
        .map_err(|_| Error::Crypto("ML-KEM çözümleme başarısız".into()))?;
    let mut mlkem_shared_bytes = [0u8; 32];
    mlkem_shared_bytes.copy_from_slice(mlkem_shared.as_slice());
    mlkem_shared.as_mut_slice().zeroize();

    let kek = derive_hybrid_kek(
        &x_shared,
        &mlkem_shared_bytes,
        &parsed.header.salt,
        &hybrid.recipient_fingerprint,
        &hybrid.ephemeral_x25519,
        &hybrid.mlkem_ciphertext,
    )?;
    x_shared.zeroize();
    mlkem_shared_bytes.zeroize();
    Ok(kek)
}

fn wrap_file_key(
    kek: &LockedBytes,
    file_key: &LockedBytes,
    aad: &[u8],
) -> Result<[u8; WRAPPED_KEY_LEN], Error> {
    let cipher = Aes256Gcm::new_from_slice(kek.as_slice())
        .map_err(|_| Error::Crypto("anahtar sarma anahtarı oluşturulamadı".into()))?;
    let wrapped = cipher
        .encrypt(
            Nonce::from_slice(&KEY_WRAP_NONCE),
            Payload {
                msg: file_key.as_slice(),
                aad,
            },
        )
        .map_err(|_| Error::Crypto("dosya anahtarı sarmalanamadı".into()))?;
    let wrapped: [u8; WRAPPED_KEY_LEN] = wrapped
        .try_into()
        .map_err(|_| Error::Crypto("sarmalanmış anahtar uzunluğu beklenmedik".into()))?;
    Ok(wrapped)
}

fn unwrap_file_key(kek: &LockedBytes, parsed: &ParsedHeader) -> Result<LockedBytes, Error> {
    let cipher = Aes256Gcm::new_from_slice(kek.as_slice()).map_err(|_| Error::UnlockFailed)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&KEY_WRAP_NONCE),
                Payload {
                    msg: &parsed.wrapped_key,
                    aad: parsed.wrap_aad(),
                },
            )
            .map_err(|_| Error::UnlockFailed)?,
    );
    if plaintext.len() != 32 {
        return Err(Error::UnlockFailed);
    }
    LockedBytes::from_slice(&plaintext)
}

// ---------------------------------------------------------------------------
// Output naming helpers shared by the CLI and GUI
// ---------------------------------------------------------------------------

/// Suggests a non-colliding encrypted path in the input file's directory.
pub fn default_encrypted_path(input: &Path) -> PathBuf {
    let mut os = input.as_os_str().to_os_string();
    os.push(".dcastle");
    unique_path(PathBuf::from(os))
}

/// Suggests a non-colliding decrypted path. A trailing `.dcastle` extension is
/// removed; any other extension is kept.
pub fn default_decrypted_path(input: &Path) -> PathBuf {
    let candidate = match input.extension().and_then(|ext| ext.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("dcastle") => input.with_extension(""),
        _ => {
            let mut os = input.as_os_str().to_os_string();
            os.push(".decrypted");
            PathBuf::from(os)
        }
    };
    unique_path(candidate)
}

fn unique_path(base: PathBuf) -> PathBuf {
    if !base.exists() {
        return base;
    }
    for counter in 2u32..=9999 {
        if let Some(candidate) = numbered_path(&base, counter) {
            if !candidate.exists() {
                return candidate;
            }
        }
    }
    base
}

fn numbered_path(base: &Path, counter: u32) -> Option<PathBuf> {
    let parent = base.parent().unwrap_or_else(|| Path::new("."));
    let stem = base.file_stem()?.to_str()?;
    let name = match base.extension().and_then(|ext| ext.to_str()) {
        Some(ext) => format!("{stem} ({counter}).{ext}"),
        None => format!("{stem} ({counter})"),
    };
    Some(parent.join(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon_defaults_are_valid_and_bad_values_rejected() {
        assert!(ArgonParams::default().validate().is_ok());
        assert!(ArgonParams {
            mem_kib: 1,
            iters: 1
        }
        .validate()
        .is_err());
        assert!(ArgonParams {
            mem_kib: DEFAULT_ARGON_MEM_KIB,
            iters: 0
        }
        .validate()
        .is_err());
        assert!(ArgonParams {
            mem_kib: MAX_ARGON_MEM_KIB + 1,
            iters: 1
        }
        .validate()
        .is_err());
    }

    #[test]
    fn default_names_avoid_collisions() {
        let dir = std::env::temp_dir().join(format!("digcastle-names-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let input = dir.join("rapor.pdf");
        fs::write(&input, b"x").unwrap();
        let first = default_encrypted_path(&input);
        assert_eq!(first.file_name().unwrap(), "rapor.pdf.dcastle");
        fs::write(&first, b"x").unwrap();
        let second = default_encrypted_path(&input);
        assert_eq!(second.file_name().unwrap(), "rapor.pdf (2).dcastle");
        fs::write(&second, b"x").unwrap();
        // The original still exists, so decrypting the container must not clobber it.
        assert_eq!(
            default_decrypted_path(&first).file_name().unwrap(),
            "rapor (2).pdf"
        );
        fs::write(dir.join("rapor (2).pdf"), b"x").unwrap();
        assert_eq!(
            default_decrypted_path(&first).file_name().unwrap(),
            "rapor (3).pdf"
        );
        // An unrelated extension is preserved and `.dcastle` is stripped.
        assert_eq!(
            default_decrypted_path(&second).file_name().unwrap(),
            "rapor.pdf (2)"
        );
        let _ = fs::remove_dir_all(dir);
    }
}
