//! macOS-specific read-only probes: FileVault, application firewall, SIP and
//! Gatekeeper, plus shared Unix account and SSH checks.

use std::path::Path;

use super::commands::run;
use super::{unix_common, AuditCheck, CheckStatus};
use crate::audit::unix_common::shadow_permissions_check;

pub(crate) fn os_description() -> String {
    match run("/usr/bin/sw_vers", &["-productVersion"]) {
        Some(output) if output.success && !output.stdout.is_empty() => {
            format!(
                "macOS {}",
                output.stdout.lines().next().unwrap_or("").trim()
            )
        }
        _ => format!("macOS ({})", std::env::consts::ARCH),
    }
}

pub(crate) fn checks(checks: &mut Vec<AuditCheck>) {
    checks.push(filevault_check());
    checks.push(firewall_check());
    checks.push(sip_check());
    checks.push(gatekeeper_check());
    checks.push(unix_common::root_accounts_check());
    checks.push(shadow_permissions_check(
        Path::new("/etc/master.passwd"),
        "macos-master-passwd-permissions",
        "Parola veritabanı izinleri",
    ));
    checks.push(unix_common::ssh_root_login_check(Path::new(
        "/etc/ssh/sshd_config",
    )));
}

fn command_failure_detail(output: &super::commands::CommandOutput) -> String {
    let text = output.combined().replace(['\r', '\n'], " ");
    let text: String = text.chars().take(170).collect();
    if text.trim().is_empty() {
        "komut çıktısı boş".into()
    } else {
        text
    }
}

fn filevault_check() -> AuditCheck {
    let id = "macos-filevault";
    let title = "FileVault disk şifreleme";
    match run("/usr/bin/fdesetup", &["status"]) {
        Some(output) => {
            let text = output.combined().to_ascii_lowercase();
            if text.contains("filevault is on") {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Pass,
                    "FileVault etkin görünüyor (`fdesetup status`).",
                    None,
                )
            } else if text.contains("filevault is off") {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Warning,
                    "FileVault kapalı görünüyor (`fdesetup status`). Disk, oturum kapalıyken şifresizdir.",
                    Some("Sistem Ayarları > Gizlilik ve Güvenlik > Dosya Kasası bölümünden FileVault'u açın ve kurtarma anahtarını güvenle saklayın.".into()),
                )
            } else {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Unknown,
                    format!(
                        "FileVault durumu anlaşılamadı: {}",
                        command_failure_detail(&output)
                    ),
                    Some(
                        "FileVault durumunu Terminal'de `fdesetup status` ile kontrol edin.".into(),
                    ),
                )
            }
        }
        None => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            "`/usr/bin/fdesetup` çalıştırılamadı.",
            None,
        ),
    }
}

fn firewall_check() -> AuditCheck {
    let id = "macos-firewall";
    let title = "Uygulama güvenlik duvarı";
    match run(
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        &["--getglobalstate"],
    ) {
        Some(output) => {
            let text = output.combined().to_ascii_lowercase();
            if text.contains("disabled") || text.contains("state = 0") {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Warning,
                    "macOS uygulama güvenlik duvarı kapalı görünüyor.",
                    Some("Sistem Ayarları > Ağ > Güvenlik Duvarı bölümünden etkinleştirin.".into()),
                )
            } else if text.contains("enabled")
                || text.contains("state = 1")
                || text.contains("state = 2")
            {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Pass,
                    "macOS uygulama güvenlik duvarı etkin görünüyor.",
                    None,
                )
            } else {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Unknown,
                    format!(
                        "Güvenlik duvarı durumu anlaşılamadı: {}",
                        command_failure_detail(&output)
                    ),
                    None,
                )
            }
        }
        None => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            "Güvenlik duvarı durum aracı çalıştırılamadı.",
            None,
        ),
    }
}

fn sip_check() -> AuditCheck {
    let id = "macos-sip";
    let title = "System Integrity Protection (SIP)";
    match run("/usr/bin/csrutil", &["status"]) {
        Some(output) => {
            let text = output.combined().to_ascii_lowercase();
            if text.contains("status: disabled") {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Warning,
                    "System Integrity Protection kapalı görünüyor.",
                    Some("Özel bir gereksinim yoksa Terminal'de kurtarma modundan `csrutil enable` ile SIP'yi etkinleştirin.".into()),
                )
            } else if text.contains("status: enabled") {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Pass,
                    "System Integrity Protection etkin görünüyor.",
                    None,
                )
            } else {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Unknown,
                    format!(
                        "SIP durumu anlaşılamadı: {}",
                        command_failure_detail(&output)
                    ),
                    None,
                )
            }
        }
        None => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            "`/usr/bin/csrutil` çalıştırılamadı.",
            None,
        ),
    }
}

fn gatekeeper_check() -> AuditCheck {
    let id = "macos-gatekeeper";
    let title = "Gatekeeper";
    match run("/usr/sbin/spctl", &["--status"]) {
        Some(output) => {
            let text = output.combined().to_ascii_lowercase();
            if text.contains("assessments disabled") {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Warning,
                    "Gatekeeper değerlendirmeleri kapalı görünüyor.",
                    Some("Sistem Ayarları > Gizlilik ve Güvenlik bölümünden Gatekeeper'ı etkinleştirin.".into()),
                )
            } else if text.contains("assessments enabled") {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Pass,
                    "Gatekeeper uygulama değerlendirmeleri etkin görünüyor.",
                    None,
                )
            } else {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Unknown,
                    format!(
                        "Gatekeeper durumu anlaşılamadı: {}",
                        command_failure_detail(&output)
                    ),
                    None,
                )
            }
        }
        None => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            "`/usr/sbin/spctl` çalıştırılamadı.",
            None,
        ),
    }
}
