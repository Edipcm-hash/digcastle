//! Windows-specific read-only probes: Secure Boot, BitLocker, firewall and UAC.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::RegKey;

use super::commands::{run, CommandOutput};
use super::{AuditCheck, CheckStatus};

const CURRENT_VERSION_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

pub(crate) fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: all pointers refer to valid, initialised local variables; the
    // token handle is closed on every path after a successful open.
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub(crate) fn os_description() -> String {
    let product = reg_string(CURRENT_VERSION_KEY, "ProductName");
    let display_version = reg_string(CURRENT_VERSION_KEY, "DisplayVersion")
        .or_else(|| reg_string(CURRENT_VERSION_KEY, "ReleaseId"))
        .or_else(|| reg_string(CURRENT_VERSION_KEY, "CurrentVersion"));
    let build = reg_string(CURRENT_VERSION_KEY, "CurrentBuildNumber");
    let ubr = reg_dword(CURRENT_VERSION_KEY, "UBR");

    let mut name = product.unwrap_or_else(|| "Windows".into());
    if let Some(build) = build.as_deref().and_then(|b| b.parse::<u32>().ok()) {
        if build >= 22000 && name.starts_with("Windows 10") {
            name = name.replacen("Windows 10", "Windows 11", 1);
        }
    }
    match (display_version, build, ubr) {
        (Some(version), Some(build), Some(ubr)) => {
            format!("{name} {version} (derleme {build}.{ubr})")
        }
        (Some(version), Some(build), None) => format!("{name} {version} (derleme {build})"),
        (Some(version), None, _) => format!("{name} {version}"),
        (None, Some(build), Some(ubr)) => format!("{name} (derleme {build}.{ubr})"),
        _ => name,
    }
}

pub(crate) fn checks(checks: &mut Vec<AuditCheck>) {
    checks.push(secure_boot_check());
    checks.push(bitlocker_check());
    checks.push(firewall_check());
    checks.push(uac_check());
    checks.push(defender_check());
}

fn secure_boot_check() -> AuditCheck {
    let id = "windows-secure-boot";
    let title = "UEFI Secure Boot";
    match reg_dword(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled") {
        Some(1) => AuditCheck::new(
            id,
            title,
            CheckStatus::Pass,
            "UEFI Secure Boot etkin görünüyor.",
            None,
        ),
        Some(0) => AuditCheck::new(
            id,
            title,
            CheckStatus::Warning,
            "UEFI Secure Boot kapalı görünüyor. Önyükleme zinciri firmware tarafından doğrulanmıyor.",
            Some("Anakart firmware ayarlarından Secure Boot'u etkinleştirin; uyumluluğu önce test edin.".into()),
        ),
        Some(_) => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            "Secure Boot kayıt değeri beklenmeyen bir değer içeriyor.",
            None,
        ),
        None => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            "Secure Boot durum kaydı bulunamadı veya okunamadı. Sistem Legacy BIOS kullanıyor olabilir.",
            Some("Donanım UEFI destekliyorsa firmware ayarlarından Secure Boot'u etkinleştirmeyi değerlendirin.".into()),
        ),
    }
}

fn bitlocker_check() -> AuditCheck {
    let id = "windows-bitlocker";
    let title = "BitLocker disk şifreleme";
    let script = "$ErrorActionPreference='Stop'; $v = Get-BitLockerVolume -MountPoint $env:SystemDrive; [int]$v.ProtectionStatus";
    match run_powershell(script) {
        Some(output) if output.success => match parse_bitlocker_status(&output.stdout) {
            Some(1) => AuditCheck::new(
                id,
                title,
                CheckStatus::Pass,
                "Sistem sürücüsünde BitLocker koruması etkin görünüyor.",
                None,
            ),
            Some(0) => AuditCheck::new(
                id,
                title,
                CheckStatus::Warning,
                "Sistem sürücüsünde BitLocker koruması kapalı görünüyor.",
                Some("Windows Ayarları > Gizlilik ve güvenlik > Cihaz şifrelemesi veya BitLocker yönetimi üzerinden etkinleştirin; kurtarma anahtarını güvenle saklayın.".into()),
            ),
            Some(other) => AuditCheck::new(
                id,
                title,
                CheckStatus::Unknown,
                format!("BitLocker koruma durumu beklenmeyen bir değer döndürdü ({other})."),
                None,
            ),
            None => AuditCheck::new(
                id,
                title,
                CheckStatus::Unknown,
                format!(
                    "BitLocker durumu ayrıştırılamadı: {}",
                    truncate(&output.combined(), 160)
                ),
                None,
            ),
        },
        Some(output) => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            format!(
                "BitLocker durumu okunamadı (yönetici yetkisi veya BitLocker özelliği gerekebilir): {}",
                truncate(&output.combined(), 160)
            ),
            Some("Denetimi yönetici olarak çalıştırın.".into()),
        ),
        None => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            "PowerShell çalıştırılamadığı için BitLocker durumu okunamadı.",
            None,
        ),
    }
}

fn firewall_check() -> AuditCheck {
    let id = "windows-firewall";
    let title = "Windows Güvenlik Duvarı";
    let script = "$ErrorActionPreference='Stop'; $p = Get-NetFirewallProfile; Write-Output (('{0}/{1}' -f @($p | Where-Object { $_.Enabled }).Count, @($p).Count))";
    match run_powershell(script) {
        Some(output) if output.success => match parse_firewall_fraction(&output.stdout) {
            Some((enabled, total)) if total > 0 && enabled == total => AuditCheck::new(
                id,
                title,
                CheckStatus::Pass,
                format!("Etkin profiller: {enabled}/{total}. Tüm Windows Güvenlik Duvarı profilleri açık."),
                None,
            ),
            Some((enabled, total)) if total > 0 => AuditCheck::new(
                id,
                title,
                CheckStatus::Warning,
                format!("Etkin profiller: {enabled}/{total}. En az bir profil kapalı."),
                Some("Windows Güvenlik Duvarı ayarlarından etki alanı, özel ve genel profillerin tümünü etkinleştirin.".into()),
            ),
            _ => AuditCheck::new(
                id,
                title,
                CheckStatus::Unknown,
                format!(
                    "Güvenlik duvarı profilleri ayrıştırılamadı: {}",
                    truncate(&output.combined(), 160)
                ),
                None,
            ),
        },
        Some(output) => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            format!(
                "Güvenlik duvarı profilleri okunamadı: {}",
                truncate(&output.combined(), 160)
            ),
            Some("Denetimi yönetici olarak çalıştırın.".into()),
        ),
        None => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            "PowerShell çalıştırılamadığı için güvenlik duvarı durumu okunamadı.",
            None,
        ),
    }
}

fn uac_check() -> AuditCheck {
    let id = "windows-uac";
    let title = "Kullanıcı Hesabı Denetimi (UAC)";
    match reg_dword(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA",
    ) {
        Some(1) => AuditCheck::new(
            id,
            title,
            CheckStatus::Pass,
            "UAC etkin görünüyor (EnableLUA = 1). Yönetici işlemleri onay ister.",
            None,
        ),
        Some(0) => AuditCheck::new(
            id,
            title,
            CheckStatus::Warning,
            "UAC kapalı görünüyor (EnableLUA = 0). Yönetici işlemleri onay istemeden çalışabilir.",
            Some("Windows Ayarları > Güvenlik ve güncelleme > Windows Güvenliği > Hesap koruması bölümünden UAC'yi açın.".into()),
        ),
        Some(_) => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            "UAC kayıt değeri beklenmeyen bir değer içeriyor.",
            None,
        ),
        None => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            "UAC kayıt değeri okunamadı.",
            None,
        ),
    }
}

fn defender_check() -> AuditCheck {
    let id = "windows-defender-realtime";
    let title = "Microsoft Defender gerçek zamanlı koruma";
    let script = "$ErrorActionPreference='Stop'; (Get-MpComputerStatus).RealTimeProtectionEnabled.ToString().ToLowerInvariant()";
    match run_powershell(script) {
        Some(output) if output.success => match parse_bool_text(&output.stdout) {
            Some(true) => AuditCheck::new(
                id,
                title,
                CheckStatus::Pass,
                "Microsoft Defender gerçek zamanlı koruması etkin görünüyor.",
                None,
            ),
            Some(false) => AuditCheck::new(
                id,
                title,
                CheckStatus::Warning,
                "Microsoft Defender gerçek zamanlı koruması kapalı görünüyor.",
                Some("Windows Güvenliği > Virüs ve tehdit koruması bölümünden gerçek zamanlı korumayı etkinleştirin veya kurum onaylı bir güvenlik ürünü kullanın.".into()),
            ),
            None => AuditCheck::new(
                id,
                title,
                CheckStatus::Unknown,
                format!(
                    "Defender durumu ayrıştırılamadı: {}",
                    truncate(&output.combined(), 160)
                ),
                None,
            ),
        },
        Some(output) => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            format!(
                "Defender durumu okunamadı (Defender kaldırılmış, üçüncü taraf ürün kullanılıyor veya yetki yetersiz olabilir): {}",
                truncate(&output.combined(), 150)
            ),
            None,
        ),
        None => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            "PowerShell çalıştırılamadığı için Defender durumu okunamadı.",
            None,
        ),
    }
}

fn run_powershell(script: &str) -> Option<CommandOutput> {
    run(
        "powershell.exe",
        &[
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ],
    )
}

fn reg_dword(path: &str, value: &str) -> Option<u32> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(path).ok()?;
    key.get_value::<u32, _>(value).ok()
}

fn reg_string(path: &str, value: &str) -> Option<String> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(path).ok()?;
    key.get_value::<String, _>(value).ok()
}

fn parse_bitlocker_status(text: &str) -> Option<u8> {
    text.lines()
        .rev()
        .find_map(|line| line.trim().parse::<u8>().ok())
}

fn parse_firewall_fraction(text: &str) -> Option<(usize, usize)> {
    for line in text.lines().rev() {
        let line = line.trim();
        let Some((enabled, total)) = line.split_once('/') else {
            continue;
        };
        if let (Ok(enabled), Ok(total)) = (
            enabled.trim().parse::<usize>(),
            total.trim().parse::<usize>(),
        ) {
            if enabled <= total {
                return Some((enabled, total));
            }
        }
    }
    None
}

fn parse_bool_text(text: &str) -> Option<bool> {
    let normalized = text.trim().to_ascii_lowercase();
    match normalized.lines().last().unwrap_or("").trim() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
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

pub(crate) fn relaunch_as_admin() -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe =
        std::env::current_exe().map_err(|error| format!("Uygulama yolu bulunamadı: {error}"))?;
    let verb = wide(OsStr::new("runas"));
    let file = wide(exe.as_os_str());

    // SAFETY: both wide strings are NUL-terminated and live for the duration of
    // the call. ShellExecuteW does not retain the pointers after returning.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if result as isize > 32 {
        Ok(())
    } else {
        Err(format!(
            "Yönetici olarak başlatma isteği gönderilemedi (kod {}). UAC istemini iptal etmiş olabilirsiniz.",
            result as isize
        ))
    }
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bitlocker_numeric_output() {
        assert_eq!(parse_bitlocker_status("1\r\n"), Some(1));
        assert_eq!(parse_bitlocker_status("warning text\r\n0"), Some(0));
        assert_eq!(parse_bitlocker_status("On"), None);
    }

    #[test]
    fn parses_firewall_fraction_from_noisy_output() {
        assert_eq!(parse_firewall_fraction("3/3\n"), Some((3, 3)));
        assert_eq!(parse_firewall_fraction("noise\r\n0/3\r\n"), Some((0, 3)));
        assert_eq!(parse_firewall_fraction("4/3"), None);
        assert_eq!(parse_firewall_fraction("abc"), None);
    }

    #[test]
    fn parses_defender_boolean_text() {
        assert_eq!(parse_bool_text("True\r\n"), Some(true));
        assert_eq!(parse_bool_text("false"), Some(false));
        assert_eq!(parse_bool_text("1"), Some(true));
        assert_eq!(parse_bool_text("not available"), None);
    }

    #[test]
    fn truncation_respects_character_boundaries() {
        let text = "ğ".repeat(200);
        let cut = truncate(&text, 10);
        assert_eq!(cut.chars().count(), 11);
        assert!(cut.ends_with('…'));
    }
}
