//! Read-only account and OpenSSH configuration inspection shared by Unix targets.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::{AuditCheck, CheckStatus};

/// Extracts usernames with UID 0 from an `/etc/passwd`-style file.
pub(crate) fn uid_zero_accounts(passwd: &str) -> Vec<String> {
    let mut accounts = Vec::new();
    for line in passwd.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 7 && fields[2] == "0" && !fields[0].is_empty() {
            accounts.push(fields[0].to_string());
        }
    }
    accounts
}

/// Returns the first `PermitRootLogin` value found in the supplied config
/// fragments, stripping comments and normalising to lowercase.
pub(crate) fn first_permit_root_login(fragments: &[String]) -> Option<String> {
    for fragment in fragments {
        for raw_line in fragment.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut tokens = line.split_whitespace();
            let keyword = tokens.next().unwrap_or("");
            if keyword.eq_ignore_ascii_case("PermitRootLogin") {
                if let Some(value) = tokens.next() {
                    return Some(value.trim_matches('"').to_ascii_lowercase());
                }
            }
        }
    }
    None
}

/// Reads the main sshd config plus `sshd_config.d/*.conf` (drop-ins first,
/// matching the common layout where the Include sits near the top). This is a
/// best-effort static inspection; it does not evaluate Match blocks or every
/// possible Include pattern.
fn read_sshd_fragments(path: &Path) -> Option<Vec<String>> {
    let main = fs::read_to_string(path).ok()?;
    let mut fragments = Vec::new();

    let dropin_dir = path
        .parent()
        .map(|parent| parent.join("sshd_config.d"))
        .unwrap_or_else(|| PathBuf::from("/etc/ssh/sshd_config.d"));
    if let Ok(entries) = fs::read_dir(&dropin_dir) {
        let mut files: Vec<_> = entries
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|candidate| candidate.extension().and_then(|ext| ext.to_str()) == Some("conf"))
            .collect();
        files.sort();
        for file in files {
            if let Ok(text) = fs::read_to_string(file) {
                fragments.push(text);
            }
        }
    }

    fragments.push(main);
    Some(fragments)
}

pub(crate) fn root_accounts_check() -> AuditCheck {
    let id = "unix-root-accounts";
    let title = "UID 0 (root) hesapları";
    match fs::read_to_string("/etc/passwd") {
        Ok(text) => {
            let accounts = uid_zero_accounts(&text);
            if accounts.is_empty() {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Unknown,
                    "/etc/passwd içinde UID 0 hesabı bulunamadı; beklenmedik bir yapılandırma olabilir.",
                    None,
                )
            } else if accounts == ["root"] {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Pass,
                    "Tam yetkili UID 0 hesabı yalnızca 'root'. Ek root eşdeğeri hesap yok.",
                    None,
                )
            } else {
                AuditCheck::new(
                    id,
                    title,
                    CheckStatus::Warning,
                    format!(
                        "UID 0 yetkisine sahip birden fazla hesap var: {}.",
                        accounts.join(", ")
                    ),
                    Some(
                        "Gereksiz root eşdeğeri hesapları kaldırın; günlük işler için yetkisiz kullanıcı kullanın."
                            .into(),
                    ),
                )
            }
        }
        Err(error) => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            format!("/etc/passwd okunamadı: {error}"),
            None,
        ),
    }
}

pub(crate) fn shadow_permissions_check(path: &Path, id: &'static str, title: &str) -> AuditCheck {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return AuditCheck::new(
                id,
                title,
                CheckStatus::Unknown,
                format!("{} bulunamadı; bu sistemde farklı bir parola veritabanı kullanılıyor olabilir.", path.display()),
                None,
            );
        }
        Err(error) => {
            return AuditCheck::new(
                id,
                title,
                CheckStatus::Unknown,
                format!("{} bilgisi okunamadı: {error}", path.display()),
                None,
            );
        }
    };

    let mode = metadata.permissions().mode() & 0o777;
    let world_bits = mode & 0o007;
    let group_write = mode & 0o020;
    if world_bits != 0 || group_write != 0 {
        AuditCheck::new(
            id,
            title,
            CheckStatus::Fail,
            format!(
                "{} izinleri {:04o}. Diğer kullanıcıların erişimi veya grup yazma izni var; parola özetleri riske girebilir.",
                path.display(),
                mode
            ),
            Some(format!(
                "Dosya izinlerini kısıtlayın (ör. `chmod 0640 {}` ve doğru grup sahipliği).",
                path.display()
            )),
        )
    } else {
        AuditCheck::new(
            id,
            title,
            CheckStatus::Pass,
            format!(
                "{} izinleri {:04o}; diğer kullanıcıların erişimi ve grup yazma izni yok.",
                path.display(),
                mode
            ),
            None,
        )
    }
}

pub(crate) fn ssh_root_login_check(config_path: &Path) -> AuditCheck {
    let id = "ssh-root-login";
    let title = "SSH root girişi";
    let Some(fragments) = read_sshd_fragments(config_path) else {
        return AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            format!(
                "{} okunamadı; OpenSSH sunucusu kurulu olmayabilir veya yetki yetersiz olabilir.",
                config_path.display()
            ),
            None,
        );
    };

    match first_permit_root_login(&fragments).as_deref() {
        Some("yes") => AuditCheck::new(
            id,
            title,
            CheckStatus::Warning,
            "Okunan yapılandırmada `PermitRootLogin yes` bulundu; root parola veya anahtarla SSH oturumu açabilir.",
            Some(
                "`PermitRootLogin no` veya en azından `prohibit-password` ayarlayın; yönetim için ayrı kullanıcı ve anahtar kullanın."
                    .into(),
            ),
        ),
        Some("no") => AuditCheck::new(
            id,
            title,
            CheckStatus::Pass,
            "`PermitRootLogin no`: root hesabıyla SSH girişi okunan yapılandırmada kapalı.",
            None,
        ),
        Some("prohibit-password") | Some("without-password") => AuditCheck::new(
            id,
            title,
            CheckStatus::Pass,
            "`PermitRootLogin prohibit-password`: root SSH girişi parolayla kapalı; yalnızca anahtarla mümkün.",
            Some("Tercihen root için SSH girişini tamamen kapatıp ayrı yönetici hesabı kullanın.".into()),
        ),
        Some("forced-commands-only") => AuditCheck::new(
            id,
            title,
            CheckStatus::Pass,
            "`PermitRootLogin forced-commands-only`: root SSH girişi yalnızca zorunlu komutlarla sınırlı.",
            None,
        ),
        Some(other) => AuditCheck::new(
            id,
            title,
            CheckStatus::Unknown,
            format!("Tanınmayan `PermitRootLogin {other}` değeri okundu."),
            Some("Değeri `no` veya `prohibit-password` olarak ayarlayın.".into()),
        ),
        None => AuditCheck::new(
            id,
            title,
            CheckStatus::Info,
            "Okunan yapılandırmada açık `PermitRootLogin` kuralı yok. OpenSSH varsayılanı `prohibit-password` (yalnızca anahtar) kabul eder.",
            None,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uid_zero_parser_handles_comments_and_aliases() {
        let passwd = "# comment\nroot:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/a:/bin/sh\ntoor:x:0:0::/root:/bin/sh\n";
        assert_eq!(uid_zero_accounts(passwd), vec!["root", "toor"]);
        assert!(uid_zero_accounts("").is_empty());
    }

    #[test]
    fn ssh_root_login_uses_first_value_and_ignores_comments() {
        let fragments = vec![
            "# PermitRootLogin yes\nPermitRootLogin no # inline comment\n".to_string(),
            "PermitRootLogin yes\n".to_string(),
        ];
        assert_eq!(first_permit_root_login(&fragments).as_deref(), Some("no"));
        assert_eq!(first_permit_root_login(&[]), None);
        let fragments = vec!["# PermitRootLogin yes\n".to_string()];
        assert_eq!(first_permit_root_login(&fragments), None);
        let fragments = vec!["PermitRootLogin \"prohibit-password\"\n".to_string()];
        assert_eq!(
            first_permit_root_login(&fragments).as_deref(),
            Some("prohibit-password")
        );
    }
}
