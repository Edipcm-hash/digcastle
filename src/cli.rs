//! Command-line interface for automation and headless use.
//!
//! Run `digcastle-cli --help` for usage. Passwords are read from a hidden prompt
//! or from an explicitly named environment variable; they are never accepted as
//! command-line arguments (which would leak into shell history and process lists).

use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use crate::audit::{report_text, run_audit};
use crate::crypto::memory::harden_process;
use crate::{
    decrypt_with_identity, decrypt_with_passphrase, default_decrypted_path, default_encrypted_path,
    encrypt_for_recipient, encrypt_with_passphrase, format_bytes, generate_recipient_keypair,
    inspect_container, verify_container_layout, verify_passphrase_container, ArgonParams,
    ProtectionMode, RecipientIdentity, RecipientPublicKey, APP_NAME, APP_VERSION,
};

#[derive(Parser, Debug)]
#[command(
    name = "digcastle-cli",
    version = APP_VERSION,
    about = "DigCastle — hibrit post-kuantum dosya kasası ve salt-okunur sistem denetleyicisi",
    long_about = "DigCastle dosyaları yerel olarak şifreler. Parola modu Argon2id + AES-256-GCM kullanır; \
alıcı modu X25519 + ML-KEM-768 hibrit anahtar sarmalama ile çalışır. En fazla 100 MB dosya desteklenir. \
Masaüstü arayüzü için `digcastle` uygulamasını başlatın."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Bir dosyayı parola veya alıcı ortak anahtarıyla şifrele
    Encrypt {
        /// Şifrelenecek dosya (en fazla 100 MB)
        #[arg(short, long, value_name = "DOSYA")]
        input: PathBuf,
        /// Hedef kasa dosyası (varsayılan: yanına .dcastle eklenir; mevcutların üzerine yazılmaz)
        #[arg(short, long, value_name = "DOSYA")]
        output: Option<PathBuf>,
        /// Parolayı bu ortam değişkeninden oku (parolayı komut satırına yazmayın)
        #[arg(long, value_name = "DEGISKEN", conflicts_with = "recipient")]
        passphrase_env: Option<String>,
        /// Alıcının .dcpub ortak anahtar dosyası (parola yerine hibrit mod)
        #[arg(long, value_name = "DOSYA")]
        recipient: Option<PathBuf>,
    },
    /// Bir DigCastle kasasını aç
    Decrypt {
        /// Açılacak .dcastle dosyası
        #[arg(short, long, value_name = "DOSYA")]
        input: PathBuf,
        /// Düz metin hedefi (varsayılan: .dcastle uzantısını kaldırır; mevcutların üzerine yazmaz)
        #[arg(short, long, value_name = "DOSYA")]
        output: Option<PathBuf>,
        /// Parolayı bu ortam değişkeninden oku
        #[arg(long, value_name = "DEGISKEN", conflicts_with = "identity")]
        passphrase_env: Option<String>,
        /// Alıcının .dckey özel anahtar dosyası (hibrit mod)
        #[arg(long, value_name = "DOSYA")]
        identity: Option<PathBuf>,
    },
    /// Yeni bir hibrit alıcı anahtar çifti üret (.dckey özel + .dcpub ortak)
    Keygen {
        /// Özel anahtar için dosya yolu; .dckey yoksa eklenir, .dcpub otomatik türetilir
        #[arg(short, long, value_name = "DOSYA")]
        output: PathBuf,
    },
    /// Salt-okunur sistem güvenlik denetimini çalıştır
    Audit,
    /// Bir kasa dosyasının parola gerektirmeyen üst bilgisini göster
    Info {
        /// İncelenecek .dcastle dosyası
        #[arg(short, long, value_name = "DOSYA")]
        input: PathBuf,
    },
}

/// Runs the CLI and returns a process exit code.
pub fn run_cli() -> i32 {
    harden_process();
    let cli = Cli::parse();
    match execute(cli.command) {
        Ok(()) => 0,
        Err(message) => {
            eprintln!("Hata: {message}");
            1
        }
    }
}

fn execute(command: Commands) -> Result<(), String> {
    match command {
        Commands::Encrypt {
            input,
            output,
            passphrase_env,
            recipient,
        } => encrypt_command(
            &input,
            output.as_deref(),
            passphrase_env.as_deref(),
            recipient.as_deref(),
        ),
        Commands::Decrypt {
            input,
            output,
            passphrase_env,
            identity,
        } => decrypt_command(
            &input,
            output.as_deref(),
            passphrase_env.as_deref(),
            identity.as_deref(),
        ),
        Commands::Keygen { output } => {
            let info = generate_recipient_keypair(&output).map_err(|e| e.user_message())?;
            println!("Yeni alıcı anahtar çifti oluşturuldu.");
            println!(
                "  Özel anahtar (.dckey): {}",
                info.private_key_path.display()
            );
            println!(
                "  Ortak anahtar (.dcpub): {}",
                info.public_key_path.display()
            );
            println!("  Parmak izi: {}", info.fingerprint_hex);
            println!();
            println!("Özel anahtarı çevrimdışı ve güvenli bir yedekte saklayın; paylaşmayın.");
            println!("Ortak anahtarı sizinle şifreli iletişim kurmak isteyenlere verebilirsiniz.");
            Ok(())
        }
        Commands::Audit => {
            let checks = run_audit();
            print!("{}", report_text(&checks));
            Ok(())
        }
        Commands::Info { input } => {
            let info = inspect_container(&input).map_err(|e| e.user_message())?;
            print_container_info(&info, &input);
            Ok(())
        }
    }
}

fn encrypt_command(
    input: &std::path::Path,
    output: Option<&std::path::Path>,
    passphrase_env: Option<&str>,
    recipient: Option<&std::path::Path>,
) -> Result<(), String> {
    let output_path = output
        .map(PathBuf::from)
        .unwrap_or_else(|| default_encrypted_path(input));

    if let Some(recipient_path) = recipient {
        let recipient_key =
            RecipientPublicKey::load(recipient_path).map_err(|e| e.user_message())?;
        let report = encrypt_for_recipient(input, &output_path, &recipient_key, &mut |_, _| {})
            .map_err(|e| e.user_message())?;
        print_encrypt_report(&report);
        verify_container_layout(&report.output_path).map_err(|error| {
            format!(
                "Dosya yazıldı ancak şifreleme sonrası yapı doğrulaması başarısız: {}. Çıktı: {}",
                error.user_message(),
                report.output_path.display()
            )
        })?;
        println!("  Şifreleme sonrası doğrulama: kasa yapısı ve parça çerçeveleri doğrulandı.");
        return Ok(());
    }

    let password = read_password(passphrase_env, true)?;
    let report = encrypt_with_passphrase(
        input,
        &output_path,
        &password,
        ArgonParams::default(),
        &mut |_, _| {},
    )
    .map_err(|e| e.user_message())?;
    print_encrypt_report(&report);
    verify_passphrase_container(&report.output_path, password.as_str(), &mut |_, _| {}).map_err(
        |error| {
            format!(
                "Dosya yazıldı ancak şifreleme sonrası tam kimlik doğrulaması başarısız: {}. Çıktı: {}",
                error.user_message(),
                report.output_path.display()
            )
        },
    )?;
    println!("  Şifreleme sonrası doğrulama: tüm parçalar yeniden kimlik doğrulandı (AEAD).");
    Ok(())
}

fn decrypt_command(
    input: &std::path::Path,
    output: Option<&std::path::Path>,
    passphrase_env: Option<&str>,
    identity: Option<&std::path::Path>,
) -> Result<(), String> {
    let info = inspect_container(input).map_err(|e| e.user_message())?;
    let output_path = output
        .map(PathBuf::from)
        .unwrap_or_else(|| default_decrypted_path(input));

    match (info.mode, identity) {
        (ProtectionMode::Hybrid, Some(identity_path)) => {
            let identity_key =
                RecipientIdentity::load(identity_path).map_err(|e| e.user_message())?;
            let report = decrypt_with_identity(input, &output_path, &identity_key, &mut |_, _| {})
                .map_err(|e| e.user_message())?;
            print_decrypt_report(&report);
        }
        (ProtectionMode::Hybrid, None) => {
            return Err(
                "Bu dosya alıcı ortak anahtarıyla şifrelenmiş. `--identity <dosya.dckey>` seçeneği gerekli."
                    .into(),
            );
        }
        (ProtectionMode::Passphrase, Some(_)) => {
            return Err(
                "Bu dosya parola ile şifrelenmiş. `--identity` yerine parolayı gizli istemde girin."
                    .into(),
            );
        }
        (ProtectionMode::Passphrase, None) => {
            let password = read_password(passphrase_env, false)?;
            let report = decrypt_with_passphrase(input, &output_path, &password, &mut |_, _| {})
                .map_err(|e| e.user_message())?;
            print_decrypt_report(&report);
        }
    }
    Ok(())
}

fn read_password(env_name: Option<&str>, confirm: bool) -> Result<Zeroizing<String>, String> {
    if let Some(name) = env_name {
        if name.trim().is_empty() {
            return Err("--passphrase-env için boş olmayan bir ortam değişkeni adı verin.".into());
        }
        let value = std::env::var(name)
            .map_err(|_| format!("`{name}` ortam değişkeni bulunamadı veya UTF-8 değil."))?;
        return Ok(Zeroizing::new(value));
    }

    let first =
        rpassword::prompt_password("Parola: ").map_err(|e| format!("Parola okunamadı: {e}"))?;
    if confirm {
        let second = rpassword::prompt_password("Parolayı yeniden girin: ")
            .map_err(|e| format!("Parola okunamadı: {e}"))?;
        if first != second {
            return Err("Parolalar eşleşmiyor.".into());
        }
    }
    Ok(Zeroizing::new(first))
}

fn print_encrypt_report(report: &crate::OperationReport) {
    println!("Dosya şifrelendi.");
    println!("  Çıktı: {}", report.output_path.display());
    println!("  Yöntem: {}", report.mode.algorithm_label());
    println!(
        "  Boyut: {} → {}",
        format_bytes(report.plaintext_len),
        format_bytes(report.container_len)
    );
    println!("  Süre: {}", format_duration(report.elapsed));
}

fn print_decrypt_report(report: &crate::OperationReport) {
    println!("Kasa açıldı; tüm parçaların kimlik doğrulaması başarılı.");
    println!("  Çıktı: {}", report.output_path.display());
    println!("  Yöntem: {}", report.mode.algorithm_label());
    println!(
        "  Boyut: {} → {}",
        format_bytes(report.container_len),
        format_bytes(report.plaintext_len)
    );
    println!("  Süre: {}", format_duration(report.elapsed));
}

fn print_container_info(info: &crate::ContainerInfo, input: &std::path::Path) {
    println!("DigCastle kasası: {}", input.display());
    println!("  Biçim sürümü: 1");
    println!("  Koruma yöntemi: {}", info.mode.label());
    println!("  Şifre paketi: {}", info.mode.algorithm_label());
    println!(
        "  Düz metin boyutu: {} ({} bayt)",
        format_bytes(info.plaintext_len),
        info.plaintext_len
    );
    println!(
        "  Kasa boyutu: {} ({} bayt)",
        format_bytes(info.container_len),
        info.container_len
    );
    println!("  Parça: {} × 1 MiB", info.chunks);
    println!("  Başlık uzunluğu: {} bayt", info.header_len);
    if info.mode == ProtectionMode::Passphrase {
        println!(
            "  Argon2id: {} KiB bellek, {} tur",
            info.argon_mem_kib, info.argon_iters
        );
    }
    if let Some(fingerprint) = info.recipient_fingerprint {
        println!(
            "  Alıcı parmak izi: {}",
            crate::format_fingerprint_hex(&fingerprint)
        );
    }
    println!(
        "  Not: Bu bilgiler kimlik doğrulaması yapmadan okunur; parola veya özel anahtar gerekmez."
    );
}

fn format_duration(duration: Duration) -> String {
    if duration.as_secs() > 0 {
        format!("{:.2} sn", duration.as_secs_f64())
    } else {
        format!("{} ms", duration.as_millis())
    }
}

/// Kept for symmetry with the GUI binary and tests.
#[allow(dead_code)]
fn print_app_header() {
    println!("{} {}", APP_NAME, APP_VERSION);
}
