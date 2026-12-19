use std::fs;
use std::path::{Path, PathBuf};

use digcastle::crypto::format::{CHUNK_SIZE, TAG_LEN};
use digcastle::{
    decrypt_with_identity, decrypt_with_passphrase, default_decrypted_path, default_encrypted_path,
    encrypt_for_recipient, encrypt_with_passphrase, generate_recipient_keypair, inspect_container,
    verify_container_layout, verify_passphrase_container, ArgonParams, Error, ProtectionMode,
    RecipientIdentity, RecipientPublicKey, MAX_FILE_SIZE,
};
use tempfile::tempdir;

const TEST_PASSWORD: &str = "Dogru At Pil Hafiye 2026!";

fn test_params() -> ArgonParams {
    // Faster than production defaults while still exercising the real KDF.
    ArgonParams {
        mem_kib: 8192,
        iters: 1,
    }
}

fn pattern(len: usize) -> Vec<u8> {
    let mut state = 0x1234_5678u32;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        out.push((state >> 24) as u8);
    }
    out
}

fn encrypt_pw(input: &Path, output: &Path, password: &str) -> digcastle::OperationReport {
    encrypt_with_passphrase(input, output, password, test_params(), &mut |_, _| {})
        .expect("encryption should succeed")
}

fn decrypt_pw(
    input: &Path,
    output: &Path,
    password: &str,
) -> Result<digcastle::OperationReport, Error> {
    decrypt_with_passphrase(input, output, password, &mut |_, _| {})
}

fn temp_files_in(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .collect()
}

#[test]
fn passphrase_roundtrip_multichunk_with_progress() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("rapor.bin");
    let container = dir.path().join("rapor.bin.dcastle");
    let restored = dir.path().join("rapor-restored.bin");
    let data = pattern(2 * CHUNK_SIZE as usize + 12_345);
    fs::write(&input, &data).unwrap();

    let mut progress = Vec::new();
    let report = encrypt_with_passphrase(
        &input,
        &container,
        TEST_PASSWORD,
        test_params(),
        &mut |done, total| progress.push((done, total)),
    )
    .unwrap();
    assert_eq!(report.mode, ProtectionMode::Passphrase);
    assert_eq!(report.plaintext_len, data.len() as u64);
    assert_eq!(
        progress.last(),
        Some(&(data.len() as u64, data.len() as u64))
    );
    assert_eq!(progress.len(), 3);
    assert!(progress.windows(2).all(|w| w[0].0 < w[1].0));

    let raw = fs::read(&container).unwrap();
    assert_eq!(raw.len() as u64, report.container_len);
    assert_eq!(&raw[..8], b"DIGCSTL1");
    assert_eq!(raw[8], 1);
    assert_eq!(raw[9], 1);
    assert_eq!(
        raw.len(),
        108 + (CHUNK_SIZE as usize + 4 + TAG_LEN) * 2 + (12_345 + 4 + TAG_LEN)
    );
    assert!(!raw.windows(32).any(|window| window == &data[..32]));

    let info = inspect_container(&container).unwrap();
    assert_eq!(info.mode, ProtectionMode::Passphrase);
    assert_eq!(info.plaintext_len, data.len() as u64);
    assert_eq!(info.chunks, 3);
    assert_eq!(info.argon_mem_kib, 8192);
    assert_eq!(info.argon_iters, 1);
    assert_eq!(info.recipient_fingerprint, None);

    let mut dprogress = Vec::new();
    let dreport =
        decrypt_with_passphrase(&container, &restored, TEST_PASSWORD, &mut |done, total| {
            dprogress.push((done, total))
        })
        .unwrap();
    assert_eq!(dreport.output_path, restored);
    assert_eq!(
        dprogress.last(),
        Some(&(data.len() as u64, data.len() as u64))
    );
    assert_eq!(fs::read(&restored).unwrap(), data);
    assert!(!input.with_extension("dcastle.part").exists());
}

#[test]
fn empty_file_roundtrip() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("bos.txt");
    let container = dir.path().join("bos.txt.dcastle");
    let restored = dir.path().join("bos-restored.txt");
    fs::write(&input, b"").unwrap();
    encrypt_pw(&input, &container, TEST_PASSWORD);
    assert_eq!(
        fs::metadata(&container).unwrap().len(),
        108 + 4 + TAG_LEN as u64
    );
    decrypt_pw(&container, &restored, TEST_PASSWORD).unwrap();
    assert_eq!(fs::read(&restored).unwrap(), b"");
    let info = inspect_container(&container).unwrap();
    assert_eq!(info.chunks, 1);
    assert_eq!(info.plaintext_len, 0);
}

#[test]
fn exactly_one_chunk_is_final_and_roundtrips() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("tam.bin");
    let container = dir.path().join("tam.bin.dcastle");
    let restored = dir.path().join("tam-restored.bin");
    let data = pattern(CHUNK_SIZE as usize);
    fs::write(&input, &data).unwrap();
    encrypt_pw(&input, &container, TEST_PASSWORD);
    assert_eq!(
        fs::metadata(&container).unwrap().len(),
        108 + 4 + CHUNK_SIZE as u64 + TAG_LEN as u64
    );
    decrypt_pw(&container, &restored, TEST_PASSWORD).unwrap();
    assert_eq!(fs::read(&restored).unwrap(), data);
}

#[test]
fn wrong_password_is_rejected_and_leaves_no_output_or_temp_files() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("gizli.txt");
    let container = dir.path().join("gizli.txt.dcastle");
    let restored = dir.path().join("gizli-restored.txt");
    fs::write(&input, b"top secret").unwrap();
    encrypt_pw(&input, &container, TEST_PASSWORD);

    let result = decrypt_pw(&container, &restored, "Yanlis Parola 12345!");
    assert!(matches!(result, Err(Error::UnlockFailed)));
    assert!(!restored.exists());
    let leftovers: Vec<_> = temp_files_in(dir.path())
        .into_iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("part"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temporary files leaked: {leftovers:?}"
    );
}

#[test]
fn short_and_missing_password_rules() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("a.txt");
    let output = dir.path().join("a.dcastle");
    fs::write(&input, b"abc").unwrap();
    let short = encrypt_with_passphrase(&input, &output, "kisa", test_params(), &mut |_, _| {});
    assert!(matches!(short, Err(Error::PasswordTooShort)));
    assert!(!output.exists());

    // Decryption does not reveal whether an old-format password is too short;
    // it just attempts the unwrap and reports a uniform unlock failure.
    encrypt_pw(&input, &output, TEST_PASSWORD);
    let restored = dir.path().join("a-out.txt");
    assert!(matches!(
        decrypt_pw(&output, &restored, "kisa"),
        Err(Error::UnlockFailed)
    ));
    assert!(!restored.exists());
}

#[test]
fn existing_outputs_are_never_overwritten() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("belge.txt");
    let container = dir.path().join("belge.txt.dcastle");
    let restored = dir.path().join("belge-restored.txt");
    fs::write(&input, b"veri").unwrap();
    fs::write(&container, b"existing container").unwrap();
    let result = encrypt_with_passphrase(
        &input,
        &container,
        TEST_PASSWORD,
        test_params(),
        &mut |_, _| {},
    );
    assert!(matches!(result, Err(Error::OutputExists(_))));
    assert_eq!(fs::read(&container).unwrap(), b"existing container");

    fs::remove_file(&container).unwrap();
    encrypt_pw(&input, &container, TEST_PASSWORD);
    fs::write(&restored, b"keep me").unwrap();
    let result = decrypt_pw(&container, &restored, TEST_PASSWORD);
    assert!(matches!(result, Err(Error::OutputExists(_))));
    assert_eq!(fs::read(&restored).unwrap(), b"keep me");
}

#[test]
fn suggested_output_paths_do_not_clobber_originals() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("foto.jpg");
    let original = pattern(2048);
    fs::write(&input, &original).unwrap();
    let encrypted = default_encrypted_path(&input);
    assert_eq!(encrypted.file_name().unwrap(), "foto.jpg.dcastle");
    encrypt_pw(&input, &encrypted, TEST_PASSWORD);

    let decrypted = default_decrypted_path(&encrypted);
    assert_ne!(
        decrypted, input,
        "original file must never be overwritten by default"
    );
    assert_eq!(decrypted.file_name().unwrap(), "foto (2).jpg");
    decrypt_pw(&encrypted, &decrypted, TEST_PASSWORD).unwrap();
    assert_eq!(fs::read(&decrypted).unwrap(), original);
    assert_eq!(fs::read(&input).unwrap(), original);
}

#[test]
fn tampering_with_ciphertext_header_or_framing_is_detected() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("veri.bin");
    let container = dir.path().join("veri.bin.dcastle");
    let restored = dir.path().join("veri-out.bin");
    let data = pattern(2 * CHUNK_SIZE as usize + 77);
    fs::write(&input, &data).unwrap();
    encrypt_pw(&input, &container, TEST_PASSWORD);
    let good = fs::read(&container).unwrap();

    // Flip one bit in the final ciphertext/tag area.
    let mut corrupted = good.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0x80;
    fs::write(&container, &corrupted).unwrap();
    assert!(matches!(
        decrypt_pw(&container, &restored, TEST_PASSWORD),
        Err(Error::IntegrityFailed)
    ));
    assert!(!restored.exists());

    // A different, still-valid header magic is rejected before any crypto.
    let mut corrupted = good.clone();
    corrupted[0] = b'X';
    fs::write(&container, &corrupted).unwrap();
    assert!(matches!(
        decrypt_pw(&container, &restored, TEST_PASSWORD),
        Err(Error::InvalidHeader(_))
    ));
    assert!(!restored.exists());

    // Strip bytes from the end: authenticated final chunk is missing/truncated.
    let mut truncated = good.clone();
    truncated.truncate(good.len() - 8);
    fs::write(&container, &truncated).unwrap();
    assert!(matches!(
        decrypt_pw(&container, &restored, TEST_PASSWORD),
        Err(Error::Truncated)
    ));
    assert!(!restored.exists());

    // Append data after the authenticated container.
    let mut trailing = good.clone();
    trailing.extend_from_slice(b"extra");
    fs::write(&container, &trailing).unwrap();
    assert!(matches!(
        decrypt_pw(&container, &restored, TEST_PASSWORD),
        Err(Error::TrailingData)
    ));
    assert!(!restored.exists());

    // Swap the first two ciphertext chunks. Both are full-size, so lengths and
    // framing remain valid, but each chunk's AEAD AAD binds its index.
    let mut swapped = good.clone();
    let header_len = 108usize;
    let ct_len = CHUNK_SIZE as usize + TAG_LEN;
    let first_start = header_len + 4;
    let second_start = first_start + ct_len + 4;
    let first: Vec<u8> = swapped[first_start..first_start + ct_len].to_vec();
    let second: Vec<u8> = swapped[second_start..second_start + ct_len].to_vec();
    swapped[first_start..first_start + ct_len].copy_from_slice(&second);
    swapped[second_start..second_start + ct_len].copy_from_slice(&first);
    fs::write(&container, &swapped).unwrap();
    assert!(matches!(
        decrypt_pw(&container, &restored, TEST_PASSWORD),
        Err(Error::IntegrityFailed)
    ));
    assert!(!restored.exists());
    assert!(temp_files_in(dir.path())
        .iter()
        .all(|p| p.extension().and_then(|e| e.to_str()) != Some("part")));
}

#[test]
fn changing_header_argon_parameters_breaks_unlock() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("a.txt");
    let container = dir.path().join("a.txt.dcastle");
    let restored = dir.path().join("a-out.txt");
    fs::write(&input, b"secret").unwrap();
    encrypt_pw(&input, &container, TEST_PASSWORD);
    let mut raw = fs::read(&container).unwrap();
    raw[59] = raw[59].wrapping_add(1); // Argon2 iteration count lives at 56..60.
    fs::write(&container, &raw).unwrap();
    assert!(matches!(
        decrypt_pw(&container, &restored, TEST_PASSWORD),
        Err(Error::UnlockFailed)
    ));
    assert!(!restored.exists());
}

#[test]
fn hybrid_keypair_roundtrip_multichunk_and_wrong_identity_rejected() {
    let dir = tempdir().unwrap();
    let info = generate_recipient_keypair(&dir.path().join("alice")).unwrap();
    let recipient = RecipientPublicKey::load(&info.public_key_path).unwrap();
    let identity = RecipientIdentity::load(&info.private_key_path).unwrap();
    let other = RecipientIdentity::generate().unwrap().0;

    let input = dir.path().join("mahrem.bin");
    let container = dir.path().join("mahrem.bin.dcastle");
    let restored = dir.path().join("mahrem-restored.bin");
    let data = pattern(2 * CHUNK_SIZE as usize + 4321);
    fs::write(&input, &data).unwrap();

    let mut progress = Vec::new();
    let report = encrypt_for_recipient(&input, &container, &recipient, &mut |done, total| {
        progress.push((done, total));
    })
    .unwrap();
    assert_eq!(report.mode, ProtectionMode::Hybrid);
    assert_eq!(
        progress.last(),
        Some(&(data.len() as u64, data.len() as u64))
    );
    let raw = fs::read(&container).unwrap();
    assert_eq!(
        raw.len(),
        1260 + (CHUNK_SIZE as usize + 4 + TAG_LEN) * 2 + (4321 + 4 + TAG_LEN)
    );
    assert_eq!(&raw[..8], b"DIGCSTL1");
    assert_eq!(raw[9], 2);
    let info = inspect_container(&container).unwrap();
    assert_eq!(info.mode, ProtectionMode::Hybrid);
    assert_eq!(
        info.recipient_fingerprint,
        Some(info_recipient_fp(&recipient))
    );
    assert_eq!(&raw[60..92], recipient.fingerprint());

    // Passphrase API refuses a hybrid container without attempting Argon2.
    assert!(matches!(
        decrypt_pw(&container, &restored, TEST_PASSWORD),
        Err(Error::WrongUnlockMethod)
    ));
    // Wrong private key is rejected by fingerprint before any AEAD work.
    assert!(matches!(
        decrypt_with_identity(&container, &restored, &other, &mut |_, _| {}),
        Err(Error::WrongIdentity)
    ));
    assert!(!restored.exists());

    let mut dprogress = Vec::new();
    decrypt_with_identity(&container, &restored, &identity, &mut |done, total| {
        dprogress.push((done, total));
    })
    .unwrap();
    assert_eq!(fs::read(&restored).unwrap(), data);
    assert_eq!(
        dprogress.last(),
        Some(&(data.len() as u64, data.len() as u64))
    );
}

fn info_recipient_fp(public: &RecipientPublicKey) -> [u8; 32] {
    *public.fingerprint()
}

#[test]
fn hybrid_container_rejects_wrong_mode_tampering_and_trailing_bytes() {
    let dir = tempdir().unwrap();
    let info = generate_recipient_keypair(&dir.path().join("bob")).unwrap();
    let recipient = RecipientPublicKey::load(&info.public_key_path).unwrap();
    let identity = RecipientIdentity::load(&info.private_key_path).unwrap();
    let input = dir.path().join("not.bin");
    let container = dir.path().join("not.bin.dcastle");
    let restored = dir.path().join("not-out.bin");
    fs::write(&input, b"hybrid secret payload").unwrap();
    encrypt_for_recipient(&input, &container, &recipient, &mut |_, _| {}).unwrap();
    let good = fs::read(&container).unwrap();

    // Hybrid container cannot be opened with the passphrase path.
    assert!(matches!(
        decrypt_pw(&container, &restored, TEST_PASSWORD),
        Err(Error::WrongUnlockMethod)
    ));

    // Mutating the recipient fingerprint in the header invalidates identity match.
    let mut bad_fp = good.clone();
    bad_fp[60] ^= 1;
    fs::write(&container, &bad_fp).unwrap();
    assert!(matches!(
        decrypt_with_identity(&container, &restored, &identity, &mut |_, _| {}),
        Err(Error::WrongIdentity)
    ));

    // Mutating the ephemeral X25519 key makes the unwrap fail.
    let mut bad_eph = good.clone();
    bad_eph[100] ^= 1;
    fs::write(&container, &bad_eph).unwrap();
    assert!(matches!(
        decrypt_with_identity(&container, &restored, &identity, &mut |_, _| {}),
        Err(Error::UnlockFailed)
    ));

    // Flipping content breaks AEAD integrity.
    let mut bad_content = good.clone();
    let last = bad_content.len() - 1;
    bad_content[last] ^= 1;
    fs::write(&container, &bad_content).unwrap();
    assert!(matches!(
        decrypt_with_identity(&container, &restored, &identity, &mut |_, _| {}),
        Err(Error::IntegrityFailed)
    ));

    let mut trailing = good.clone();
    trailing.push(0);
    fs::write(&container, &trailing).unwrap();
    assert!(matches!(
        decrypt_with_identity(&container, &restored, &identity, &mut |_, _| {}),
        Err(Error::TrailingData)
    ));
    assert!(!restored.exists());

    // A passphrase container is likewise refused by the identity API.
    let pass_input = dir.path().join("plain.txt");
    let pass_container = dir.path().join("plain.txt.dcastle");
    fs::write(&pass_input, b"abc").unwrap();
    encrypt_pw(&pass_input, &pass_container, TEST_PASSWORD);
    assert!(matches!(
        decrypt_with_identity(&pass_container, &restored, &identity, &mut |_, _| {}),
        Err(Error::WrongUnlockMethod)
    ));
}

#[test]
fn files_above_limit_are_rejected_before_output_is_created() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("too-big.bin");
    let container = dir.path().join("too-big.bin.dcastle");
    let file = fs::File::create(&input).unwrap();
    file.set_len(MAX_FILE_SIZE + 1).unwrap();
    drop(file);

    let result = encrypt_with_passphrase(
        &input,
        &container,
        TEST_PASSWORD,
        test_params(),
        &mut |_, _| {},
    );
    match result {
        Err(Error::FileTooLarge(size, max)) => {
            assert_eq!(size, MAX_FILE_SIZE + 1);
            assert_eq!(max, MAX_FILE_SIZE);
        }
        other => panic!("expected FileTooLarge, got {other:?}"),
    }
    assert!(!container.exists());
}

#[test]
fn directories_and_empty_passwords_are_rejected() {
    let dir = tempdir().unwrap();
    let output = dir.path().join("out.dcastle");
    assert!(matches!(
        encrypt_with_passphrase(
            dir.path(),
            &output,
            TEST_PASSWORD,
            test_params(),
            &mut |_, _| {}
        ),
        Err(Error::NotAFile(_))
    ));
    let input = dir.path().join("a.txt");
    fs::write(&input, b"x").unwrap();
    assert!(matches!(
        encrypt_with_passphrase(&input, &output, "", test_params(), &mut |_, _| {}),
        Err(Error::PasswordTooShort)
    ));
    assert!(!output.exists());
}

#[test]
fn new_password_policy_is_enforced_for_encryption() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("policy.txt");
    let output = dir.path().join("policy.txt.dcastle");
    fs::write(&input, b"policy check").unwrap();

    let too_short: String = TEST_PASSWORD.chars().take(24).collect();
    assert!(matches!(
        encrypt_with_passphrase(&input, &output, &too_short, test_params(), &mut |_, _| {}),
        Err(Error::PasswordTooShort)
    ));
    assert!(!output.exists());

    let repetitive = "a".repeat(30);
    assert!(matches!(
        encrypt_with_passphrase(&input, &output, &repetitive, test_params(), &mut |_, _| {}),
        Err(Error::PasswordTooWeak)
    ));
    assert!(!output.exists());

    // A generated 40-character password satisfies the policy and round-trips.
    let generated = digcastle::generate_password().unwrap();
    assert_eq!(generated.chars().count(), 40);
    encrypt_pw(&input, &output, &generated);
    let restored = dir.path().join("policy-restored.txt");
    decrypt_pw(&output, &restored, &generated).unwrap();
    assert_eq!(fs::read(&restored).unwrap(), b"policy check");
}

#[test]
fn post_encryption_verification_checks_layout_and_all_aead_tags() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("verify.bin");
    let container = dir.path().join("verify.bin.dcastle");
    let data = pattern(2 * CHUNK_SIZE as usize + 17);
    fs::write(&input, &data).unwrap();
    encrypt_pw(&input, &container, TEST_PASSWORD);

    let layout = verify_container_layout(&container).unwrap();
    assert_eq!(layout.mode, ProtectionMode::Passphrase);
    assert_eq!(layout.plaintext_len, data.len() as u64);
    assert_eq!(layout.chunks, 3);

    let verified = verify_passphrase_container(&container, TEST_PASSWORD, &mut |_, _| {}).unwrap();
    assert!(verified.full_authentication);
    assert_eq!(verified.info.plaintext_len, data.len() as u64);
    assert!(matches!(
        verify_passphrase_container(&container, "Yanlis Parola 2026!", &mut |_, _| {}),
        Err(Error::UnlockFailed)
    ));

    // A bit flip leaves framing intact, so only full AEAD re-authentication
    // catches it.
    let good = fs::read(&container).unwrap();
    let mut flipped = good.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    fs::write(&container, &flipped).unwrap();
    assert!(verify_container_layout(&container).is_ok());
    assert!(matches!(
        verify_passphrase_container(&container, TEST_PASSWORD, &mut |_, _| {}),
        Err(Error::IntegrityFailed)
    ));

    let mut truncated = good.clone();
    truncated.truncate(good.len() - 5);
    fs::write(&container, &truncated).unwrap();
    assert!(matches!(
        verify_container_layout(&container),
        Err(Error::Truncated)
    ));

    let mut trailing = good;
    trailing.push(0);
    fs::write(&container, &trailing).unwrap();
    assert!(matches!(
        verify_container_layout(&container),
        Err(Error::TrailingData)
    ));
}

#[test]
fn hybrid_layout_verification_accepts_valid_and_rejects_truncated() {
    let dir = tempdir().unwrap();
    let (identity, recipient) = RecipientIdentity::generate().unwrap();
    let input = dir.path().join("hybrid-verify.bin");
    let container = dir.path().join("hybrid-verify.bin.dcastle");
    fs::write(&input, b"hybrid verification payload").unwrap();
    encrypt_for_recipient(&input, &container, &recipient, &mut |_, _| {}).unwrap();
    let info = verify_container_layout(&container).unwrap();
    assert_eq!(info.mode, ProtectionMode::Hybrid);
    assert_eq!(info.plaintext_len, 27);
    assert_eq!(
        identity.public_key().unwrap().fingerprint(),
        recipient.fingerprint()
    );

    let mut truncated = fs::read(&container).unwrap();
    truncated.truncate(truncated.len() - 1);
    fs::write(&container, &truncated).unwrap();
    assert!(matches!(
        verify_container_layout(&container),
        Err(Error::Truncated)
    ));
}

/// Full-size boundary test. Run explicitly with:
/// `cargo test --release --test roundtrip full_100mb_roundtrip -- --ignored --nocapture`
#[test]
#[ignore = "slow: exercises the full 100 MiB limit"]
fn full_100mb_roundtrip() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("yuzmb.bin");
    let container = dir.path().join("yuzmb.bin.dcastle");
    let restored = dir.path().join("yuzmb-restored.bin");
    let data = pattern(MAX_FILE_SIZE as usize);
    fs::write(&input, &data).unwrap();
    encrypt_pw(&input, &container, TEST_PASSWORD);
    assert_eq!(inspect_container(&container).unwrap().chunks, 100);
    decrypt_pw(&container, &restored, TEST_PASSWORD).unwrap();
    assert_eq!(fs::metadata(&restored).unwrap().len(), MAX_FILE_SIZE);
    assert_eq!(fs::read(&restored).unwrap(), data);
}
