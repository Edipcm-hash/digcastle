//! Linux-specific read-only probes (Secure Boot, block-device encryption,
//! firewall state) plus shared Unix account/SSH checks.

use std::fs;
use std::path::Path;

use super::commands::run;
use super::{unix_common, AuditCheck, CheckStatus};
use crate::audit::unix_common::shadow_permissions_check;

pub(crate) fn os_description() -> String {
    if let Ok(text) = fs::read_to_string("/etc/os-release") {
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("PRETTY_NAME=") {
                let value = value.trim().trim_matches('"');
                if !value.is_empty() {
                    return value.to_string();
                }
            }
        }
    }
    format!("Linux ({})", std::env::consts::ARCH)
}

pub(crate) fn checks(checks: &mut Vec<AuditCheck>) {
    checks.push(secure_boot_check());
    checks.push(disk_encryption_check());
    checks.push(firewall_check());
    checks.push(unix_common::root_accounts_check());
    checks.push(shadow_permissions_check(
        Path::new("/etc/shadow"),
        "unix-shadow-permissions",
        "Parola veritabanı izinleri",
    ));
    checks.push(unix_common::ssh_root_login_check(Path::new(
        "/etc/ssh/sshd_config",
    )));
}

fn secure_boot_check() -> AuditCheck {
    let id = "linux-secure-boot";
    let title = "UEFI Secure Boot";
    let dir = Path::new("/sys/firmware/efi/efivars");
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => {
            return AuditCheck::new(
                id,
                title,
                CheckStatus::Unknown,
                "UEFI değişken klasörü okunamadı. Sistem Legacy BIOS ile açılıyor olabilir veya yetki yetersiz olabilir.",
                Some("UEFI firmware'de Secure Boot'u etkinleştirmeyi değerlendirin.".into()),
            );
        }
    };

    let mut variable_path = None;
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("SecureBoot-")
        {
            variable_path = Some(entry.path());
            break;
        }
    }
    let Some(path) = variable_path else {
        return AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            "SecureBoot UEFI değişkeni bulunamadı (Legacy BIOS, desteklemeyen firmware veya kısıtlı ortam).",
            Some("Donanım UEFI destekliyorsa firmware ayarlarından Secure Boot'u etkinleştirin.".into()),
        );
    };
    match fs::read(&path) {
        Ok(bytes) => match bytes.last().copied() {
            Some(1) => AuditCheck::new(
                id,
                title,
                CheckStatus::Pass,
                "UEFI Secure Boot etkin görünüyor (SecureBoot değişkeni = 1).",
                None,
            ),
            Some(0) => AuditCheck::new(
                id,
                title,
                CheckStatus::Warning,
                "UEFI Secure Boot kapalı görünüyor (SecureBoot değişkeni = 0).",
                Some("Firmware ayarlarından Secure Boot'u etkinleştirin; imzasız önyükleyici kullanıyorsanız önce uyumluluğu doğrulayın.".into()),
            ),
            _ => AuditCheck::new(
                id,
                title,
                CheckStatus::Unknown,
                "SecureBoot değişkeni beklenmeyen bir değer içeriyor.",
                None,
            ),
        },
        Err(error) => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            format!("SecureBoot değişkeni okunamadı: {error}"),
            Some("Denetimi root yetkisiyle çalıştırın.".into()),
        ),
    }
}

fn disk_encryption_check() -> AuditCheck {
    let id = "linux-disk-encryption";
    let title = "Disk şifreleme (dm-crypt/LUKS)";
    match run("lsblk", &["-nrpo", "TYPE"]) {
        Some(output) if output.success => {
            if output
                .stdout
                .lines()
                .any(|line| line.trim().eq_ignore_ascii_case("crypt"))
            {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Pass,
                    "En az bir dm-crypt/LUKS şifreli blok aygıtı algılandı. Bu kontrol tüm disklerin şifreli olduğunu kanıtlamaz.",
                    Some("Kök ve veri disklerinin tamamının şifreli olduğundan emin olun.".into()),
                )
            } else {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Warning,
                    "Şifreli (crypt) blok aygıtı algılanmadı. Kök disk veya veri diskleri şifresiz olabilir.",
                    Some("Tam disk şifrelemesi (LUKS2) için kurulum sırasında şifreli bölüm kullanmayı değerlendirin.".into()),
                )
            }
        }
        Some(output) => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            format!(
                "lsblk başarısız oldu (çıkış kodu sıfır değil): {}",
                truncate(&output.combined(), 180)
            ),
            None,
        ),
        None => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            "lsblk aracı bulunamadı; blok aygıtları hakkında bilgi toplanamadı.",
            None,
        ),
    }
}

fn firewall_check() -> AuditCheck {
    let id = "linux-firewall";
    let title = "Güvenlik duvarı";

    if let Some(output) = run("ufw", &["status"]) {
        let text = output.combined().to_ascii_lowercase();
        if text.contains("status: active") {
            return AuditCheck::new(
                id,
                title,
                CheckStatus::Pass,
                "UFW güvenlik duvarı etkin görünüyor (`ufw status`: active).",
                None,
            );
        }
        if text.contains("status: inactive") {
            return AuditCheck::new(
                id,
                title,
                CheckStatus::Warning,
                "UFW kurulu ancak etkin değil (`ufw status`: inactive).",
                Some("Gerekli portları açtıktan sonra `sudo ufw enable` ile etkinleştirin.".into()),
            );
        }
    }

    if let Some(output) = run("firewall-cmd", &["--state"]) {
        let text = output.combined().to_ascii_lowercase();
        if text.contains("running") {
            return AuditCheck::new(
                id,
                title,
                CheckStatus::Pass,
                "firewalld etkin görünüyor (`firewall-cmd --state`: running).",
                None,
            );
        }
        if text.contains("not running") {
            return AuditCheck::new(
                id,
                title,
                CheckStatus::Warning,
                "firewalld kurulu ancak çalışmıyor (`firewall-cmd --state`: not running).",
                Some(
                    "`sudo systemctl enable --now firewalld` ile etkinleştirmeyi değerlendirin."
                        .into(),
                ),
            );
        }
    }

    if let Some(output) = run("nft", &["list", "ruleset"]) {
        if output.success {
            let text = output.stdout.to_ascii_lowercase();
            if text.contains("chain ") {
                return AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Pass,
                    "nftables kuralları okundu; en az bir zincir tanımlı.",
                    None,
                );
            }
            return AuditCheck::new(
                id,
                title,
                CheckStatus::Warning,
                "nftables erişilebilir ancak kural kümesi boş görünüyor.",
                Some("İhtiyaç duyulan trafiği açıp diğerlerini reddeden bir güvenlik duvarı ilkesi tanımlayın.".into()),
            );
        }
        return AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            "nftables kuralları okunamadı (root yetkisi gerekebilir).",
            Some("Denetimi root yetkisiyle çalıştırın.".into()),
        );
    }

    AuditCheck::new(
        id,
        title,
        CheckStatus::Unknown,
        "Desteklenen bir güvenlik duvarı aracı (ufw, firewalld, nftables) bulunamadı veya durumu okunamadı.",
        Some("Kullandığınız dağıtımın güvenlik duvarı yöneticisini kurup etkinleştirmeyi değerlendirin.".into()),
    )
}

fn truncate(text: &str, max_chars: usize) -> String {
    let clean = text.replace(['\r', '\n'], " ");
    if clean.chars().count() <= max_chars {
        clean
    } else {
        let mut cut: String = clean.chars().take(max_chars).collect();
        cut.push('…');
        cut
    }
}
