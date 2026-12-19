//! On-disk container format for DigCastle v1.
//!
//! All integers are big-endian. The header layout is:
//!
//! ```text
//! offset  size  field
//! 0       8     magic "DIGCSTL1"
//! 8       1     format version (1)
//! 9       1     protection mode (1 = passphrase, 2 = hybrid public key)
//! 10      1     cipher suite (1 = Argon2id + AES-256-GCM, 2 = X25519 + ML-KEM-768 + AES-256-GCM)
//! 11      1     reserved flags (0)
//! 12      4     plaintext chunk size (1 MiB)
//! 16      8     plaintext length in bytes
//! 24      12    base nonce for the chunk nonce XOR
//! 36      16    KDF salt
//! 52      4     Argon2id memory cost in KiB (0 for hybrid mode)
//! 56      4     Argon2id iteration count (0 for hybrid mode)
//! 60      32    recipient fingerprint             } hybrid only
//! 92      32    ephemeral X25519 public key        } hybrid only
//! 124     1088  ML-KEM-768 ciphertext              } hybrid only
//! H-48    48    wrapped file key: 32-byte key + 16-byte GCM tag
//! ```
//!
//! `H` is 108 for passphrase containers and 1260 for hybrid containers.
//! The file key is wrapped with AES-256-GCM using an all-zero nonce and the
//! header prefix (everything before the wrapped key) as associated data.
//! Content chunks use the complete header as associated data plus the chunk
//! index and a final-chunk flag, which prevents truncation, reordering and
//! cross-file chunk substitution.

use std::io::Read;

use crate::error::Error;

pub const MAGIC: &[u8; 8] = b"DIGCSTL1";
pub const FORMAT_VERSION: u8 = 1;
pub const SUITE_PASSPHRASE: u8 = 1;
pub const SUITE_HYBRID: u8 = 2;

pub const CHUNK_SIZE: u32 = 1024 * 1024;
pub const MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;
pub const HEADER_PREFIX_LEN: usize = 60;
pub const HYBRID_EXTRA_LEN: usize = 32 + 32 + MLKEM_CT_LEN;
pub const WRAPPED_KEY_LEN: usize = 32 + TAG_LEN;
pub const TAG_LEN: usize = 16;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const X25519_KEY_LEN: usize = 32;
pub const FINGERPRINT_LEN: usize = 32;
pub const MLKEM_EK_LEN: usize = 1184;
pub const MLKEM_DK_LEN: usize = 2400;
pub const MLKEM_CT_LEN: usize = 1088;

pub const DEFAULT_ARGON_MEM_KIB: u32 = 256 * 1024;
pub const DEFAULT_ARGON_ITERS: u32 = 4;
pub const MIN_ARGON_MEM_KIB: u32 = 8 * 1024;
pub const MAX_ARGON_MEM_KIB: u32 = 512 * 1024;
pub const MAX_ARGON_ITERS: u32 = 20;

/// Largest legitimate container for a 100 MB plaintext (header + per-chunk
/// framing + generous slack). Used to reject absurd inputs before parsing.
pub const MAX_CONTAINER_SIZE: u64 = MAX_FILE_SIZE + 64 * 1024;

/// How the random file key is protected in a container.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProtectionMode {
    /// Argon2id-derived key wrapping; no recipient key material is needed.
    Passphrase = 1,
    /// X25519 + ML-KEM-768 hybrid encapsulation to a recipient public key.
    Hybrid = 2,
}

impl ProtectionMode {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Passphrase),
            2 => Some(Self::Hybrid),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Passphrase => "Parola + Argon2id",
            Self::Hybrid => "Hibrit alıcı anahtarı",
        }
    }

    pub fn algorithm_label(self) -> &'static str {
        match self {
            Self::Passphrase => "Argon2id + AES-256-GCM",
            Self::Hybrid => "X25519 + ML-KEM-768 + AES-256-GCM",
        }
    }
}

/// Public, mode-specific portion of a hybrid container header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridHeader {
    pub recipient_fingerprint: [u8; FINGERPRINT_LEN],
    pub ephemeral_x25519: [u8; X25519_KEY_LEN],
    pub mlkem_ciphertext: [u8; MLKEM_CT_LEN],
}

/// A parsed but not-yet-authenticated DigCastle header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerHeader {
    pub mode: ProtectionMode,
    pub plaintext_len: u64,
    pub base_nonce: [u8; NONCE_LEN],
    pub salt: [u8; SALT_LEN],
    pub argon_mem_kib: u32,
    pub argon_iters: u32,
    pub hybrid: Option<HybridHeader>,
}

/// Header together with the wrapped key bytes, as read from a container.
#[derive(Clone)]
pub struct ParsedHeader {
    pub header: ContainerHeader,
    pub wrapped_key: [u8; WRAPPED_KEY_LEN],
    /// Canonical bytes of prefix + wrapped key. Used as chunk AEAD associated data.
    pub raw: Vec<u8>,
}

impl std::fmt::Debug for ParsedHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedHeader")
            .field("header", &self.header)
            .field("header_len", &self.raw.len())
            .finish_non_exhaustive()
    }
}

impl ContainerHeader {
    /// Number of header bytes for this mode (including the wrapped key).
    pub fn total_len_for_mode(mode: ProtectionMode) -> usize {
        let extra = match mode {
            ProtectionMode::Passphrase => 0,
            ProtectionMode::Hybrid => HYBRID_EXTRA_LEN,
        };
        HEADER_PREFIX_LEN + extra + WRAPPED_KEY_LEN
    }

    /// Serialises the header prefix (everything authenticated by the key wrap,
    /// i.e. everything before the wrapped file key).
    pub fn prefix_bytes(&self) -> Result<Vec<u8>, Error> {
        self.validate_fields()?;

        let mut out = Vec::with_capacity(Self::total_len_for_mode(self.mode) - WRAPPED_KEY_LEN);
        out.extend_from_slice(MAGIC);
        out.push(FORMAT_VERSION);
        out.push(self.mode as u8);
        out.push(match self.mode {
            ProtectionMode::Passphrase => SUITE_PASSPHRASE,
            ProtectionMode::Hybrid => SUITE_HYBRID,
        });
        out.push(0); // reserved flags
        out.extend_from_slice(&CHUNK_SIZE.to_be_bytes());
        out.extend_from_slice(&self.plaintext_len.to_be_bytes());
        out.extend_from_slice(&self.base_nonce);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.argon_mem_kib.to_be_bytes());
        out.extend_from_slice(&self.argon_iters.to_be_bytes());

        if let Some(hybrid) = &self.hybrid {
            out.extend_from_slice(&hybrid.recipient_fingerprint);
            out.extend_from_slice(&hybrid.ephemeral_x25519);
            out.extend_from_slice(&hybrid.mlkem_ciphertext);
        }

        debug_assert_eq!(
            out.len(),
            Self::total_len_for_mode(self.mode) - WRAPPED_KEY_LEN
        );
        Ok(out)
    }

    /// Parses and validates a header prefix. Returns the header and the number
    /// of bytes consumed. The wrapped key is deliberately not parsed here.
    pub fn parse_prefix(bytes: &[u8]) -> Result<(Self, usize), Error> {
        if bytes.len() < HEADER_PREFIX_LEN {
            return Err(Error::InvalidHeader("başlık eksik".into()));
        }
        if &bytes[0..8] != MAGIC {
            return Err(Error::InvalidHeader("DigCastle imzası bulunamadı".into()));
        }
        if bytes[8] != FORMAT_VERSION {
            return Err(Error::InvalidHeader(format!(
                "desteklenmeyen biçim sürümü {}",
                bytes[8]
            )));
        }

        let mode = ProtectionMode::from_u8(bytes[9])
            .ok_or_else(|| Error::InvalidHeader("bilinmeyen koruma yöntemi".into()))?;
        let expected_suite = match mode {
            ProtectionMode::Passphrase => SUITE_PASSPHRASE,
            ProtectionMode::Hybrid => SUITE_HYBRID,
        };
        if bytes[10] != expected_suite {
            return Err(Error::InvalidHeader("şifre paketi modla uyuşmuyor".into()));
        }
        if bytes[11] != 0 {
            return Err(Error::InvalidHeader("bilinmeyen başlık bayrakları".into()));
        }

        let chunk_size = read_u32(bytes, 12);
        if chunk_size != CHUNK_SIZE {
            return Err(Error::InvalidHeader(format!(
                "desteklenmeyen parça boyutu {chunk_size}"
            )));
        }

        let plaintext_len = read_u64(bytes, 16);
        if plaintext_len > MAX_FILE_SIZE {
            return Err(Error::FileTooLarge(plaintext_len, MAX_FILE_SIZE));
        }

        let mut base_nonce = [0u8; NONCE_LEN];
        base_nonce.copy_from_slice(&bytes[24..36]);
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[36..52]);

        let argon_mem_kib = read_u32(bytes, 52);
        let argon_iters = read_u32(bytes, 56);

        let extra = match mode {
            ProtectionMode::Passphrase => 0,
            ProtectionMode::Hybrid => HYBRID_EXTRA_LEN,
        };
        let consumed = HEADER_PREFIX_LEN + extra;
        if bytes.len() < consumed {
            return Err(Error::InvalidHeader("hibrit başlık alanları eksik".into()));
        }

        let hybrid = if mode == ProtectionMode::Hybrid {
            let mut recipient_fingerprint = [0u8; FINGERPRINT_LEN];
            recipient_fingerprint.copy_from_slice(&bytes[60..92]);
            let mut ephemeral_x25519 = [0u8; X25519_KEY_LEN];
            ephemeral_x25519.copy_from_slice(&bytes[92..124]);
            let mut mlkem_ciphertext = [0u8; MLKEM_CT_LEN];
            mlkem_ciphertext.copy_from_slice(&bytes[124..124 + MLKEM_CT_LEN]);
            Some(HybridHeader {
                recipient_fingerprint,
                ephemeral_x25519,
                mlkem_ciphertext,
            })
        } else {
            None
        };

        let header = Self {
            mode,
            plaintext_len,
            base_nonce,
            salt,
            argon_mem_kib,
            argon_iters,
            hybrid,
        };
        header.validate_fields()?;

        let prefix = header.prefix_bytes()?;
        if prefix.as_slice() != &bytes[..consumed] {
            return Err(Error::InvalidHeader("başlık kanonik değil".into()));
        }

        Ok((header, consumed))
    }

    /// Checks field invariants shared by writers and parsers.
    pub fn validate_fields(&self) -> Result<(), Error> {
        if self.plaintext_len > MAX_FILE_SIZE {
            return Err(Error::FileTooLarge(self.plaintext_len, MAX_FILE_SIZE));
        }
        match self.mode {
            ProtectionMode::Passphrase => {
                if self.hybrid.is_some() {
                    return Err(Error::InvalidHeader(
                        "parola modunda hibrit alanlar bulunmamalı".into(),
                    ));
                }
                if !(MIN_ARGON_MEM_KIB..=MAX_ARGON_MEM_KIB).contains(&self.argon_mem_kib) {
                    return Err(Error::InvalidHeader(format!(
                        "Argon2 bellek maliyeti güvenli aralık dışında: {} KiB",
                        self.argon_mem_kib
                    )));
                }
                if !(1..=MAX_ARGON_ITERS).contains(&self.argon_iters) {
                    return Err(Error::InvalidHeader(format!(
                        "Argon2 tur sayısı güvenli aralık dışında: {}",
                        self.argon_iters
                    )));
                }
            }
            ProtectionMode::Hybrid => {
                if self.hybrid.is_none() {
                    return Err(Error::InvalidHeader("hibrit başlık alanları eksik".into()));
                }
                if self.argon_mem_kib != 0 || self.argon_iters != 0 {
                    return Err(Error::InvalidHeader(
                        "hibrit modda Argon2 alanları sıfır olmalı".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Builds the canonical raw header (prefix + wrapped key).
    pub fn raw_with_wrapped_key(
        &self,
        wrapped_key: &[u8; WRAPPED_KEY_LEN],
    ) -> Result<Vec<u8>, Error> {
        let mut raw = self.prefix_bytes()?;
        raw.extend_from_slice(wrapped_key);
        Ok(raw)
    }

    /// Number of content chunks including the single empty final chunk used
    /// for zero-byte files.
    pub fn chunk_count(&self) -> u64 {
        if self.plaintext_len == 0 {
            1
        } else {
            self.plaintext_len.div_ceil(CHUNK_SIZE as u64)
        }
    }
}

impl ParsedHeader {
    /// Reads exactly one header from `reader`.
    pub fn read_from<R: Read>(reader: &mut R) -> Result<Self, Error> {
        let mut prefix = vec![0u8; HEADER_PREFIX_LEN];
        reader
            .read_exact(&mut prefix)
            .map_err(|_| Error::InvalidHeader("başlık eksik veya okunamadı".into()))?;

        let mode = ProtectionMode::from_u8(prefix[9])
            .ok_or_else(|| Error::InvalidHeader("bilinmeyen koruma yöntemi".into()))?;
        let extra = match mode {
            ProtectionMode::Passphrase => 0,
            ProtectionMode::Hybrid => HYBRID_EXTRA_LEN,
        };
        if extra > 0 {
            let old_len = prefix.len();
            prefix.resize(old_len + extra, 0);
            reader
                .read_exact(&mut prefix[old_len..])
                .map_err(|_| Error::InvalidHeader("hibrit başlık alanları eksik".into()))?;
        }

        let (header, consumed) = ContainerHeader::parse_prefix(&prefix)?;
        debug_assert_eq!(consumed, prefix.len());

        let mut wrapped_key = [0u8; WRAPPED_KEY_LEN];
        reader
            .read_exact(&mut wrapped_key)
            .map_err(|_| Error::InvalidHeader("sarmalanmış anahtar eksik".into()))?;

        let mut raw = prefix;
        raw.extend_from_slice(&wrapped_key);
        Ok(Self {
            header,
            wrapped_key,
            raw,
        })
    }

    /// Parses a raw header from an in-memory prefix. Returns `(parsed, consumed)`.
    pub fn from_bytes(bytes: &[u8]) -> Result<(Self, usize), Error> {
        let (header, prefix_len) = ContainerHeader::parse_prefix(bytes)?;
        let total = prefix_len + WRAPPED_KEY_LEN;
        if bytes.len() < total {
            return Err(Error::InvalidHeader("sarmalanmış anahtar eksik".into()));
        }
        let mut wrapped_key = [0u8; WRAPPED_KEY_LEN];
        wrapped_key.copy_from_slice(&bytes[prefix_len..total]);
        let raw = bytes[..total].to_vec();
        Ok((
            Self {
                header,
                wrapped_key,
                raw,
            },
            total,
        ))
    }

    /// Associated data for unwrapping the container file key.
    pub fn wrap_aad(&self) -> &[u8] {
        &self.raw[..self.raw.len() - WRAPPED_KEY_LEN]
    }
}

/// Associated data for a content chunk: full raw header, chunk index, final flag.
pub fn chunk_aad(header_raw: &[u8], chunk_index: u64, is_final: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header_raw.len() + 9);
    aad.extend_from_slice(header_raw);
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.push(u8::from(is_final));
    aad
}

/// Nonce for chunk `index`: base nonce with its last 8 bytes XORed with the index.
pub fn chunk_nonce(base_nonce: &[u8; NONCE_LEN], chunk_index: u64) -> [u8; NONCE_LEN] {
    let mut nonce = *base_nonce;
    let index = chunk_index.to_be_bytes();
    for (target, source) in nonce[4..].iter_mut().zip(index) {
        *target ^= source;
    }
    nonce
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("4 bytes"))
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(bytes[offset..offset + 8].try_into().expect("8 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passphrase_header() -> ContainerHeader {
        ContainerHeader {
            mode: ProtectionMode::Passphrase,
            plaintext_len: 12_345,
            base_nonce: [9u8; NONCE_LEN],
            salt: [3u8; SALT_LEN],
            argon_mem_kib: DEFAULT_ARGON_MEM_KIB,
            argon_iters: DEFAULT_ARGON_ITERS,
            hybrid: None,
        }
    }

    fn hybrid_header() -> ContainerHeader {
        ContainerHeader {
            mode: ProtectionMode::Hybrid,
            plaintext_len: MAX_FILE_SIZE,
            base_nonce: [1u8; NONCE_LEN],
            salt: [2u8; SALT_LEN],
            argon_mem_kib: 0,
            argon_iters: 0,
            hybrid: Some(HybridHeader {
                recipient_fingerprint: [4u8; FINGERPRINT_LEN],
                ephemeral_x25519: [5u8; X25519_KEY_LEN],
                mlkem_ciphertext: [6u8; MLKEM_CT_LEN],
            }),
        }
    }

    #[test]
    fn header_lengths_are_stable() {
        assert_eq!(
            ContainerHeader::total_len_for_mode(ProtectionMode::Passphrase),
            108
        );
        assert_eq!(
            ContainerHeader::total_len_for_mode(ProtectionMode::Hybrid),
            1260
        );
    }

    #[test]
    fn passphrase_header_roundtrips() {
        let header = passphrase_header();
        let raw = header
            .raw_with_wrapped_key(&[7u8; WRAPPED_KEY_LEN])
            .unwrap();
        assert_eq!(raw.len(), 108);
        let (parsed, consumed) = ParsedHeader::from_bytes(&raw).unwrap();
        assert_eq!(consumed, 108);
        assert_eq!(parsed.header, header);
        assert_eq!(parsed.wrapped_key, [7u8; WRAPPED_KEY_LEN]);
        assert_eq!(parsed.wrap_aad().len(), 60);
    }

    #[test]
    fn hybrid_header_roundtrips_through_reader() {
        let header = hybrid_header();
        let raw = header
            .raw_with_wrapped_key(&[8u8; WRAPPED_KEY_LEN])
            .unwrap();
        assert_eq!(raw.len(), 1260);
        let mut cursor = std::io::Cursor::new(raw.clone());
        let parsed = ParsedHeader::read_from(&mut cursor).unwrap();
        assert_eq!(parsed.header, header);
        assert_eq!(cursor.position(), 1260);
        assert_eq!(parsed.raw, raw);
    }

    #[test]
    fn rejects_wrong_magic_version_mode_and_flags() {
        let header = passphrase_header();
        let raw = header
            .raw_with_wrapped_key(&[0u8; WRAPPED_KEY_LEN])
            .unwrap();

        let mut bad = raw.clone();
        bad[0] = b'X';
        assert!(matches!(
            ParsedHeader::from_bytes(&bad),
            Err(Error::InvalidHeader(_))
        ));

        let mut bad = raw.clone();
        bad[8] = 2;
        assert!(matches!(
            ParsedHeader::from_bytes(&bad),
            Err(Error::InvalidHeader(_))
        ));

        let mut bad = raw.clone();
        bad[9] = 99;
        assert!(matches!(
            ParsedHeader::from_bytes(&bad),
            Err(Error::InvalidHeader(_))
        ));

        let mut bad = raw.clone();
        bad[11] = 1;
        assert!(matches!(
            ParsedHeader::from_bytes(&bad),
            Err(Error::InvalidHeader(_))
        ));
    }

    #[test]
    fn rejects_oversized_plaintext_and_dangerous_argon_parameters() {
        let mut header = passphrase_header();
        header.plaintext_len = MAX_FILE_SIZE + 1;
        assert!(matches!(
            header.prefix_bytes(),
            Err(Error::FileTooLarge(_, _))
        ));

        let mut header = passphrase_header();
        header.argon_mem_kib = u32::MAX;
        assert!(matches!(
            header.prefix_bytes(),
            Err(Error::InvalidHeader(_))
        ));

        let mut header = passphrase_header();
        header.argon_iters = 0;
        assert!(matches!(
            header.prefix_bytes(),
            Err(Error::InvalidHeader(_))
        ));

        let mut header = hybrid_header();
        header.argon_mem_kib = 1;
        assert!(matches!(
            header.prefix_bytes(),
            Err(Error::InvalidHeader(_))
        ));
    }

    #[test]
    fn chunk_nonce_and_aad_bind_index_and_final_flag() {
        let base = [0u8; NONCE_LEN];
        assert_ne!(chunk_nonce(&base, 0), chunk_nonce(&base, 1));
        assert_eq!(chunk_nonce(&base, 0), base);
        let aad0 = chunk_aad(b"header", 0, false);
        let aad1 = chunk_aad(b"header", 1, false);
        let final_aad = chunk_aad(b"header", 0, true);
        assert_ne!(aad0, aad1);
        assert_ne!(aad0, final_aad);
        assert_eq!(aad0.len(), 6 + 9);
    }

    #[test]
    fn chunk_counts_cover_empty_and_boundary_files() {
        let mut header = passphrase_header();
        header.plaintext_len = 0;
        assert_eq!(header.chunk_count(), 1);
        header.plaintext_len = CHUNK_SIZE as u64;
        assert_eq!(header.chunk_count(), 1);
        header.plaintext_len = CHUNK_SIZE as u64 + 1;
        assert_eq!(header.chunk_count(), 2);
        header.plaintext_len = MAX_FILE_SIZE;
        assert_eq!(header.chunk_count(), 100);
    }
}
