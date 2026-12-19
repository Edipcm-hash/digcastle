//! Hybrid recipient keys: X25519 + ML-KEM-768.
//!
//! * `.dcpub` files contain only public key material and may be shared freely.
//! * `.dckey` files contain the X25519 secret and ML-KEM decapsulation key. They
//!   are generated with owner-only permissions on Unix and must be backed up
//!   securely. Losing a `.dckey` makes every file encrypted to it unrecoverable.
//! * All secret key bytes live in [`LockedBytes`] while loaded.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use ml_kem::kem::{DecapsulationKey, EncapsulationKey};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use tempfile::Builder;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::format::{
    FINGERPRINT_LEN, MLKEM_CT_LEN, MLKEM_DK_LEN, MLKEM_EK_LEN, X25519_KEY_LEN,
};
use crate::crypto::memory::LockedBytes;
use crate::error::Error;

const PUBLIC_KEY_MAGIC: &[u8; 8] = b"DGCPUB01";
const SECRET_KEY_MAGIC: &[u8; 8] = b"DGCKEY01";
const PUBLIC_FILE_LEN: usize = 8 + X25519_KEY_LEN + MLKEM_EK_LEN;
const SECRET_FILE_LEN: usize = 8 + X25519_KEY_LEN + MLKEM_DK_LEN;

type MlKemDecap = DecapsulationKey<MlKem768Params>;
type MlKemEncap = EncapsulationKey<MlKem768Params>;

/// Public recipient key: safe to publish, share, or attach to a message.
#[derive(Clone, PartialEq, Eq)]
pub struct RecipientPublicKey {
    x25519: [u8; X25519_KEY_LEN],
    mlkem_ek: Box<[u8; MLKEM_EK_LEN]>,
    fingerprint: [u8; FINGERPRINT_LEN],
}

impl fmt::Debug for RecipientPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecipientPublicKey")
            .field("fingerprint", &format_fingerprint_short(&self.fingerprint))
            .finish()
    }
}

impl RecipientPublicKey {
    fn from_parts(x25519: [u8; X25519_KEY_LEN], mlkem_ek: &[u8]) -> Result<Self, Error> {
        if mlkem_ek.len() != MLKEM_EK_LEN {
            return Err(Error::InvalidKeyFile(format!(
                "ML-KEM ortak anahtarı {} bayt olmalı, {} bayt bulundu",
                MLKEM_EK_LEN,
                mlkem_ek.len()
            )));
        }
        let mut boxed = Box::new([0u8; MLKEM_EK_LEN]);
        boxed.copy_from_slice(mlkem_ek);
        let fingerprint = compute_fingerprint(&x25519, &boxed);
        Ok(Self {
            x25519,
            mlkem_ek: boxed,
            fingerprint,
        })
    }

    /// Full 32-byte recipient fingerprint (SHA-256 domain-separated digest).
    pub fn fingerprint(&self) -> &[u8; FINGERPRINT_LEN] {
        &self.fingerprint
    }

    /// Grouped lowercase hexadecimal fingerprint, e.g. `a1b2 c3d4 ...`.
    pub fn fingerprint_hex(&self) -> String {
        format_fingerprint_hex(&self.fingerprint)
    }

    /// Compact first-96-bit fingerprint used in badges.
    pub fn fingerprint_short(&self) -> String {
        format_fingerprint_short(&self.fingerprint)
    }

    /// Serialises to the documented `.dcpub` format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_FILE_LEN);
        out.extend_from_slice(PUBLIC_KEY_MAGIC);
        out.extend_from_slice(&self.x25519);
        out.extend_from_slice(self.mlkem_ek.as_slice());
        out
    }

    /// Parses a `.dcpub` byte slice.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != PUBLIC_FILE_LEN {
            return Err(Error::InvalidKeyFile(format!(
                "ortak anahtar dosyası {PUBLIC_FILE_LEN} bayt olmalı, {} bayt bulundu",
                bytes.len()
            )));
        }
        if &bytes[..8] != PUBLIC_KEY_MAGIC {
            return Err(Error::InvalidKeyFile(
                "ortak anahtar dosyası imzası tanınmıyor".into(),
            ));
        }
        let mut x25519 = [0u8; X25519_KEY_LEN];
        x25519.copy_from_slice(&bytes[8..8 + X25519_KEY_LEN]);
        let ek_slice = &bytes[8 + X25519_KEY_LEN..];

        // Validate that ML-KEM accepts the encoded key before any use.
        let encoded = Encoded::<MlKemEncap>::try_from(ek_slice)
            .map_err(|_| Error::InvalidKeyFile("ML-KEM ortak anahtarı hatalı".into()))?;
        let _validated = MlKemEncap::from_bytes(&encoded);

        Self::from_parts(x25519, ek_slice)
    }

    /// Loads a `.dcpub` file.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let bytes = fs::read(path).map_err(|e| Error::io_context("ortak anahtar okunamadı", e))?;
        Self::from_bytes(&bytes)
    }

    pub(crate) fn x25519_public(&self) -> PublicKey {
        PublicKey::from(self.x25519)
    }

    pub(crate) fn mlkem_encap_key(&self) -> Result<MlKemEncap, Error> {
        let encoded = Encoded::<MlKemEncap>::try_from(self.mlkem_ek.as_slice())
            .map_err(|_| Error::InvalidKeyFile("ML-KEM ortak anahtarı hatalı".into()))?;
        Ok(MlKemEncap::from_bytes(&encoded))
    }
}

/// Private recipient identity. Secret material is page-locked and zeroed on drop.
pub struct RecipientIdentity {
    x25519_secret: LockedBytes,
    mlkem_dk: LockedBytes,
}

impl fmt::Debug for RecipientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecipientIdentity(<redacted>)")
    }
}

impl RecipientIdentity {
    /// Generates a fresh recipient key pair using the operating system RNG.
    pub fn generate() -> Result<(Self, RecipientPublicKey), Error> {
        let x25519_secret = LockedBytes::random(X25519_KEY_LEN)?;
        let (dk, ek): (MlKemDecap, MlKemEncap) = MlKem768::generate(&mut OsRng);

        let mut dk_bytes = dk.as_bytes();
        let mlkem_dk = LockedBytes::from_slice(dk_bytes.as_slice())?;
        dk_bytes.as_mut_slice().zeroize();

        let mut ek_bytes = ek.as_bytes();
        let public =
            RecipientPublicKey::from_parts(public_x25519(&x25519_secret)?, ek_bytes.as_slice())?;
        ek_bytes.as_mut_slice().zeroize();

        Ok((
            Self {
                x25519_secret,
                mlkem_dk,
            },
            public,
        ))
    }

    /// Parses secret key bytes into locked memory.
    pub fn from_bytes(x25519_secret: &[u8], mlkem_dk: &[u8]) -> Result<Self, Error> {
        if x25519_secret.len() != X25519_KEY_LEN {
            return Err(Error::InvalidKeyFile(
                "X25519 özel anahtarı 32 bayt olmalı".into(),
            ));
        }
        if mlkem_dk.len() != MLKEM_DK_LEN {
            return Err(Error::InvalidKeyFile(format!(
                "ML-KEM özel anahtarı {MLKEM_DK_LEN} bayt olmalı"
            )));
        }

        let identity = Self {
            x25519_secret: LockedBytes::from_slice(x25519_secret)?,
            mlkem_dk: LockedBytes::from_slice(mlkem_dk)?,
        };
        // Force parsing once so malformed keys are rejected at load time rather
        // than surfacing as an opaque unlock failure later.
        let _ = identity.mlkem_decap_key()?;
        let _ = identity.public_key()?;
        Ok(identity)
    }

    /// Serialises the private identity. The returned buffer zeroizes on drop.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(SECRET_FILE_LEN));
        out.extend_from_slice(SECRET_KEY_MAGIC);
        out.extend_from_slice(self.x25519_secret.as_slice());
        out.extend_from_slice(self.mlkem_dk.as_slice());
        out
    }

    /// Parses a `.dckey` byte slice.
    pub fn parse_secret_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != SECRET_FILE_LEN {
            return Err(Error::InvalidKeyFile(format!(
                "özel anahtar dosyası {SECRET_FILE_LEN} bayt olmalı, {} bayt bulundu",
                bytes.len()
            )));
        }
        if &bytes[..8] != SECRET_KEY_MAGIC {
            return Err(Error::InvalidKeyFile(
                "özel anahtar dosyası imzası tanınmıyor".into(),
            ));
        }
        Self::from_bytes(&bytes[8..8 + X25519_KEY_LEN], &bytes[8 + X25519_KEY_LEN..])
    }

    /// Loads a `.dckey` file into locked memory and wipes the file buffer.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let mut bytes =
            fs::read(path).map_err(|e| Error::io_context("özel anahtar okunamadı", e))?;
        let result = Self::parse_secret_bytes(&bytes);
        bytes.zeroize();
        result
    }

    /// Derives the matching public key (and its fingerprint).
    pub fn public_key(&self) -> Result<RecipientPublicKey, Error> {
        let x_public = public_x25519(&self.x25519_secret)?;
        let dk = self.mlkem_decap_key()?;
        let mut ek_bytes = dk.encapsulation_key().as_bytes();
        let public = RecipientPublicKey::from_parts(x_public, ek_bytes.as_slice())?;
        ek_bytes.as_mut_slice().zeroize();
        Ok(public)
    }

    pub(crate) fn x25519_secret(&self) -> Result<StaticSecret, Error> {
        let mut bytes = [0u8; X25519_KEY_LEN];
        bytes.copy_from_slice(self.x25519_secret.as_slice());
        let secret = StaticSecret::from(bytes);
        bytes.zeroize();
        Ok(secret)
    }

    pub(crate) fn mlkem_decap_key(&self) -> Result<MlKemDecap, Error> {
        let encoded = Encoded::<MlKemDecap>::try_from(self.mlkem_dk.as_slice())
            .map_err(|_| Error::InvalidKeyFile("ML-KEM özel anahtarı hatalı".into()))?;
        Ok(MlKemDecap::from_bytes(&encoded))
    }
}

/// Information about a newly generated key pair written to disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyFileInfo {
    pub private_key_path: PathBuf,
    pub public_key_path: PathBuf,
    pub fingerprint: [u8; FINGERPRINT_LEN],
    pub fingerprint_hex: String,
    pub fingerprint_short: String,
}

/// Adds the `.dckey` suffix unless the path already ends with it.
pub fn normalize_private_key_path(path: &Path) -> PathBuf {
    match path.extension().and_then(|e| e.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("dckey") => path.to_path_buf(),
        _ => {
            let mut os = path.as_os_str().to_os_string();
            os.push(".dckey");
            PathBuf::from(os)
        }
    }
}

/// Generates a key pair and writes `<seçilen>.dckey` plus `<seçilen>.dcpub`.
/// Existing files are never overwritten. The private file is owner-only on Unix.
pub fn generate_recipient_keypair(private_path: &Path) -> Result<KeyFileInfo, Error> {
    let private_key_path = normalize_private_key_path(private_path);
    let public_key_path = private_key_path.with_extension("dcpub");

    if private_key_path.exists() {
        return Err(Error::OutputExists(private_key_path));
    }
    if public_key_path.exists() {
        return Err(Error::OutputExists(public_key_path));
    }

    let (identity, public) = RecipientIdentity::generate()?;
    let secret_bytes = identity.to_secret_bytes();
    let public_bytes = public.to_bytes();

    write_new_file(&private_key_path, secret_bytes.as_slice(), true)?;
    if let Err(error) = write_new_file(&public_key_path, &public_bytes, false) {
        // Do not leave a half-generated pair behind.
        let _ = fs::remove_file(&private_key_path);
        return Err(error);
    }

    Ok(KeyFileInfo {
        private_key_path,
        public_key_path,
        fingerprint: *public.fingerprint(),
        fingerprint_hex: public.fingerprint_hex(),
        fingerprint_short: public.fingerprint_short(),
    })
}

/// Reads an identity file just long enough to derive its public fingerprint.
pub fn inspect_identity_file(path: &Path) -> Result<[u8; FINGERPRINT_LEN], Error> {
    let identity = RecipientIdentity::load(path)?;
    Ok(*identity.public_key()?.fingerprint())
}

/// Writes a new file atomically without replacing an existing destination.
fn write_new_file(path: &Path, data: &[u8], private: bool) -> Result<(), Error> {
    if path.exists() {
        return Err(Error::OutputExists(path.to_path_buf()));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp = Builder::new()
        .prefix(".digcastle-key-")
        .tempfile_in(parent)
        .map_err(|e| Error::io_context("anahtar için geçici dosya oluşturulamadı", e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if private { 0o600 } else { 0o644 };
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| Error::io_context("anahtar dosyası izinleri ayarlanamadı", e))?;
    }
    #[cfg(not(unix))]
    let _ = private;

    temp.write_all(data)
        .map_err(|e| Error::io_context("anahtar dosyası yazılamadı", e))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| Error::io_context("anahtar dosyası diske eşitlenemedi", e))?;

    match temp.persist_noclobber(path) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(Error::OutputExists(path.to_path_buf()))
        }
        Err(error) => Err(Error::io_context(
            "anahtar dosyası kaydedilemedi",
            error.error,
        )),
    }
}

const FINGERPRINT_DOMAIN: &[u8] = b"DigCastle/hybrid-recipient/v1";

fn compute_fingerprint(
    x25519: &[u8; X25519_KEY_LEN],
    mlkem_ek: &[u8; MLKEM_EK_LEN],
) -> [u8; FINGERPRINT_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(FINGERPRINT_DOMAIN);
    hasher.update(x25519);
    hasher.update(mlkem_ek);
    hasher.finalize().into()
}

fn public_x25519(secret: &LockedBytes) -> Result<[u8; X25519_KEY_LEN], Error> {
    if secret.len() != X25519_KEY_LEN {
        return Err(Error::InvalidKeyFile("X25519 özel anahtarı hatalı".into()));
    }
    let mut bytes = [0u8; X25519_KEY_LEN];
    bytes.copy_from_slice(secret.as_slice());
    let public = PublicKey::from(&StaticSecret::from(bytes)).to_bytes();
    bytes.zeroize();
    Ok(public)
}

/// Lowercase hexadecimal encoding helper.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Full fingerprint grouped in four-character blocks for easier comparison.
pub fn format_fingerprint_hex(fingerprint: &[u8]) -> String {
    let hex = hex_encode(fingerprint);
    let mut out = String::with_capacity(hex.len() + hex.len() / 4);
    for (index, chunk) in hex.as_bytes().chunks(4).enumerate() {
        if index > 0 {
            out.push(' ');
        }
        out.push_str(std::str::from_utf8(chunk).expect("hex is ASCII"));
    }
    out
}

/// First 12 bytes (96 bits) of the fingerprint, grouped for a compact badge.
pub fn format_fingerprint_short(fingerprint: &[u8]) -> String {
    format_fingerprint_hex(&fingerprint[..fingerprint.len().min(12)])
}

/// Re-export of the ML-KEM ciphertext type size used by tests and the engine.
pub const MLKEM_CIPHERTEXT_LEN: usize = MLKEM_CT_LEN;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    fn temp_dir() -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("digcastle-key-test-{}-{}", std::process::id(), n));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn public_bytes_roundtrip_and_fingerprint_is_stable() {
        let (identity, public) = RecipientIdentity::generate().unwrap();
        let parsed = RecipientPublicKey::from_bytes(&public.to_bytes()).unwrap();
        assert_eq!(parsed.fingerprint(), public.fingerprint());
        assert_eq!(
            parsed.fingerprint(),
            identity.public_key().unwrap().fingerprint()
        );
        assert_eq!(parsed.fingerprint_hex().len(), 79);
        assert_eq!(parsed.fingerprint_short().len(), 29);
    }

    #[test]
    fn secret_bytes_roundtrip() {
        let (identity, public) = RecipientIdentity::generate().unwrap();
        let bytes = identity.to_secret_bytes();
        let parsed = RecipientIdentity::parse_secret_bytes(&bytes).unwrap();
        assert_eq!(parsed.public_key().unwrap(), public);
        assert!(format!("{identity:?}").contains("redacted"));
    }

    #[test]
    fn keypair_files_are_created_and_loadable() {
        let dir = temp_dir();
        let requested = dir.join("ayse");
        let info = generate_recipient_keypair(&requested).unwrap();
        assert!(info.private_key_path.ends_with("ayse.dckey"));
        assert!(info.public_key_path.ends_with("ayse.dcpub"));
        assert!(info.private_key_path.exists());
        assert!(info.public_key_path.exists());
        let public = RecipientPublicKey::load(&info.public_key_path).unwrap();
        assert_eq!(public.fingerprint(), &info.fingerprint);
        assert_eq!(
            inspect_identity_file(&info.private_key_path).unwrap(),
            info.fingerprint
        );
        assert_eq!(public.to_bytes().len(), 1224);
        assert_eq!(fs::read(&info.private_key_path).unwrap().len(), 2440);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn existing_key_files_are_never_overwritten() {
        let dir = temp_dir();
        let requested = dir.join("mehmet");
        let info = generate_recipient_keypair(&requested).unwrap();
        let before = fs::read(&info.private_key_path).unwrap();
        assert!(matches!(
            generate_recipient_keypair(&requested),
            Err(Error::OutputExists(_))
        ));
        assert_eq!(fs::read(&info.private_key_path).unwrap(), before);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn malformed_key_files_are_rejected() {
        assert!(RecipientPublicKey::from_bytes(b"not a key").is_err());
        let mut bytes = vec![0u8; PUBLIC_FILE_LEN];
        bytes[..8].copy_from_slice(PUBLIC_KEY_MAGIC);
        assert!(RecipientPublicKey::from_bytes(&bytes).is_ok());
        bytes[0] ^= 1;
        assert!(RecipientPublicKey::from_bytes(&bytes).is_err());
        assert!(RecipientIdentity::parse_secret_bytes(&[0u8; 100]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn private_key_file_permissions_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir();
        let info = generate_recipient_keypair(&dir.join("perms")).unwrap();
        let mode = fs::metadata(&info.private_key_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let pub_mode = fs::metadata(&info.public_key_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(pub_mode, 0o644);
        let _ = fs::remove_dir_all(dir);
    }
}
