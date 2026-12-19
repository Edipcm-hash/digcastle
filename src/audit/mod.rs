//! Read-only system security audit.
//!
//! Checks are deliberately conservative and never modify the system: no
//! firewall rule, account, disk setting, service or file is changed. Some
//! probes use fixed, trusted read-only OS commands; on Unix many checks need
//! root (euid 0), on Windows Administrator elevation. Missing tools or
//! insufficient privilege produce an `Unknown` result rather than a guess.

use std::fmt::Write as _;

mod commands;
#[cfg(unix)]
mod unix_common;

#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "macos")]
mod macos;

#[cfg(all(unix, not(target_os = "macos")))]
mod linux;

/// Result category for a single audit check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warning,
    Fail,
    Unknown,
    Info,
}

impl CheckStatus {
    /// Turkish label shown in the UI and CLI.
    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "Geçti",
            Self::Warning => "Uyarı",
            Self::Fail => "Kritik",
            Self::Unknown => "Bilinmiyor",
            Self::Info => "Bilgi",
        }
    }
}

/// One audit finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditCheck {
    pub id: &'static str,
    pub title: String,
    pub status: CheckStatus,
    pub detail: String,
    pub recommendation: Option<String>,
}

impl AuditCheck {
    pub(crate) fn new(
        id: &'static str,
        title: impl Into<String>,
        status: CheckStatus,
        detail: impl Into<String>,
        recommendation: Option<String>,
    ) -> Self {
        Self {
            id,
            title: title.into(),
            status,
            detail: detail.into(),
            recommendation,
        }
    }
}

/// Counts per status, used for the dashboard summary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuditSummary {
    pub passed: usize,
    pub warnings: usize,
    pub failed: usize,
    pub unknown: usize,
    pub info: usize,
    pub total: usize,
}

/// Computes dashboard counts.
pub fn summarize(checks: &[AuditCheck]) -> AuditSummary {
    let mut summary = AuditSummary {
        total: checks.len(),
        ..AuditSummary::default()
    };
    for check in checks {
        match check.status {
            CheckStatus::Pass => summary.passed += 1,
            CheckStatus::Warning => summary.warnings += 1,
            CheckStatus::Fail => summary.failed += 1,
            CheckStatus::Unknown => summary.unknown += 1,
            CheckStatus::Info => summary.info += 1,
        }
    }
    summary
}

/// Runs every check appropriate for the current operating system.
///
/// This function may spawn short-lived, read-only probe commands (for example
/// `ufw status`, `fdsetup status` equivalent, or a fixed PowerShell command on
/// Windows) and can take a few seconds. The GUI runs it on a worker thread.
pub fn run_audit() -> Vec<AuditCheck> {
    let mut checks = Vec::new();

    checks.push(environment_check());
    checks.push(privilege_check());

    #[cfg(target_os = "windows")]
    windows::checks(&mut checks);
    #[cfg(target_os = "macos")]
    macos::checks(&mut checks);
    #[cfg(all(unix, not(target_os = "macos")))]
    linux::checks(&mut checks);

    #[cfg(not(any(target_os = "windows", target_os = "macos", unix)))]
    checks.push(AuditCheck::new(
        "platform-unsupported",
        "Platform denetimleri",
        CheckStatus::Unknown,
        "Bu işletim sistemi için platforma özgü denetimler tanımlı değil.",
        None,
    ));

    checks
}

fn environment_check() -> AuditCheck {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x86-64",
        "aarch64" => "ARM64",
        other => other,
    };
    AuditCheck::new(
        "environment",
        "İşletim sistemi",
        CheckStatus::Info,
        format!("{} • {arch}", os_description()),
        None,
    )
}

fn privilege_check() -> AuditCheck {
    if is_elevated() {
        AuditCheck::new(
            "privilege",
            "Yönetici / root yetkisi",
            CheckStatus::Info,
            "Denetim yükseltilmiş yetkiyle (yönetici/root) çalışıyor. Tüm kontroller salt-okunur; hiçbir sistem ayarı değiştirilmez.",
            None,
        )
    } else {
        let recommendation = if cfg!(target_os = "windows") {
            "Denetimi yönetici olarak yeniden başlatın; aksi halde bazı sonuçlar 'Bilinmiyor' kalır."
        } else {
            "Tam görünürlük için uygulamayı terminalden `sudo` ile başlatın; günlük dosya işlemleri için normal kullanıcıya dönün."
        };
        AuditCheck::new(
            "privilege",
            "Yönetici / root yetkisi",
            CheckStatus::Warning,
            "Denetim standart kullanıcı yetkisiyle çalışıyor. Bazı sistem bilgileri okunamayabilir.",
            Some(recommendation.into()),
        )
    }
}

/// Whether the current process is elevated.
pub fn is_elevated() -> bool {
    #[cfg(target_os = "windows")]
    {
        windows::is_elevated()
    }
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and never fails.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        false
    }
}

/// Restarts the application as Administrator (Windows only; triggers a UAC prompt).
/// On other platforms this returns an explanatory error.
pub fn relaunch_as_admin() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        windows::relaunch_as_admin()
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(
            "Yeniden yükseltme yalnızca Windows'ta desteklenir. Uygulamayı `sudo` ile başlatın."
                .into(),
        )
    }
}

/// Plain-text report suitable for copying into a ticket or saving manually.
pub fn report_text(checks: &[AuditCheck]) -> String {
    let summary = summarize(checks);
    let mut out = String::new();
    let _ = writeln!(out, "DigCastle — Sistem Güvenlik Denetimi");
    let _ = writeln!(out, "========================================");
    let _ = writeln!(
        out,
        "Özet: {} geçti, {} uyarı, {} kritik, {} bilinmiyor, {} bilgi",
        summary.passed, summary.warnings, summary.failed, summary.unknown, summary.info
    );
    let _ = writeln!(
        out,
        "Kapsam: Salt-okunur yapılandırma kontrolleri. Bu rapor tam bir uyumluluk veya sızma testi değildir."
    );
    let _ = writeln!(out, "İşletim sistemi: {}", os_description());
    let _ = writeln!(out);
    for (index, check) in checks.iter().enumerate() {
        let _ = writeln!(
            out,
            "{}. [{}] {}",
            index + 1,
            check.status.label().to_uppercase(),
            check.title
        );
        for line in check.detail.lines() {
            let _ = writeln!(out, "   {line}");
        }
        if let Some(recommendation) = &check.recommendation {
            for line in recommendation.lines() {
                let _ = writeln!(out, "   Öneri: {line}");
            }
        }
        let _ = writeln!(out);
    }
    out
}

/// Human-readable OS name/version for the current platform.
pub fn os_description() -> String {
    #[cfg(target_os = "windows")]
    {
        windows::os_description()
    }
    #[cfg(target_os = "macos")]
    {
        macos::os_description()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux::os_description()
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        format!("{} {}", std::env::consts::OS, std::env::consts::ARCH)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(status: CheckStatus) -> AuditCheck {
        AuditCheck::new("x", "Başlık", status, "Ayrıntı", None)
    }

    #[test]
    fn summary_counts_every_status() {
        let checks = vec![
            sample(CheckStatus::Pass),
            sample(CheckStatus::Pass),
            sample(CheckStatus::Warning),
            sample(CheckStatus::Fail),
            sample(CheckStatus::Unknown),
            sample(CheckStatus::Info),
        ];
        let summary = summarize(&checks);
        assert_eq!(summary.total, 6);
        assert_eq!(summary.passed, 2);
        assert_eq!(summary.warnings, 1);
        assert_eq!(summary.failed, 1);
        assert_eq!(summary.unknown, 1);
        assert_eq!(summary.info, 1);
    }

    #[test]
    fn report_contains_status_title_detail_and_recommendation() {
        let checks = vec![AuditCheck::new(
            "x",
            "Test kontrolü",
            CheckStatus::Warning,
            "Ayrıntı satırı",
            Some("Öneri satırı".into()),
        )];
        let text = report_text(&checks);
        assert!(text.contains("[UYARI] Test kontrolü"));
        assert!(text.contains("Ayrıntı satırı"));
        assert!(text.contains("Öneri: Öneri satırı"));
        assert!(text.contains("1 uyarı"));
    }
}
