//! Short-lived clipboard guard for copied passwords.
//!
//! egui writes clipboard text too, but cannot read it back to decide whether it
//! is safe to clear. This small guard uses `arboard` to remember only a SHA-256
//! digest of the copied secret and clears the clipboard after 30 seconds *only
//! if it still contains that same text*. User clipboard contents are never
//! overwritten by the timer.

use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// How long a copied password may remain on the clipboard before cleanup.
pub const CLIPBOARD_CLEAR_SECONDS: u64 = 30;

/// Non-reversible marker for one copied password plus its cleanup deadline.
#[derive(Clone)]
pub struct ClipboardGuard {
    digest: [u8; 32],
    pub clear_at: Instant,
}

impl ClipboardGuard {
    pub fn new(secret: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"DigCastle/clipboard-guard/v1");
        hasher.update(secret.as_bytes());
        Self {
            digest: hasher.finalize().into(),
            clear_at: Instant::now() + Duration::from_secs(CLIPBOARD_CLEAR_SECONDS),
        }
    }

    pub fn is_due(&self, now: Instant) -> bool {
        now >= self.clear_at
    }

    pub fn remaining_seconds(&self, now: Instant) -> u64 {
        let remaining = self.clear_at.saturating_duration_since(now);
        (remaining.as_millis() as u64).div_ceil(1000)
    }

    fn matches(&self, text: &str) -> bool {
        let mut hasher = Sha256::new();
        hasher.update(b"DigCastle/clipboard-guard/v1");
        hasher.update(text.as_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        digest == self.digest
    }
}

/// Copies `secret` to the operating-system clipboard and returns its guard.
pub fn copy_secret(secret: &str) -> Result<ClipboardGuard, String> {
    let mut clipboard =
        arboard::Clipboard::new().map_err(|error| format!("pano açılamadı: {error}"))?;
    clipboard
        .set_text(secret.to_owned())
        .map_err(|error| format!("panoya yazılamadı: {error}"))?;
    Ok(ClipboardGuard::new(secret))
}

/// Clears the clipboard if it still contains the guarded password.
///
/// Returns `Ok(true)` when the guard's text was cleared, `Ok(false)` when the
/// clipboard was empty or now holds unrelated content (which is left alone).
pub fn clear_if_unchanged(guard: &ClipboardGuard) -> Result<bool, String> {
    let mut clipboard =
        arboard::Clipboard::new().map_err(|error| format!("pano açılamadı: {error}"))?;
    let mut current = match clipboard.get_text() {
        Ok(text) => text,
        Err(arboard::Error::ContentNotAvailable) => return Ok(false),
        Err(error) => return Err(format!("pano okunamadı: {error}")),
    };
    let unchanged = guard.matches(&current);
    current.zeroize();
    if unchanged {
        clipboard
            .clear()
            .map_err(|error| format!("pano temizlenemedi: {error}"))?;
        Ok(true)
    } else {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_matches_only_the_same_secret() {
        let guard = ClipboardGuard::new("Dogru At Pil Hafiye 2026!");
        assert!(guard.matches("Dogru At Pil Hafiye 2026!"));
        assert!(!guard.matches("Dogru At Pil Hafiye 2026"));
        assert!(!guard.matches("baska bir pano metni"));
    }

    #[test]
    fn countdown_expires_and_rounds_up() {
        let mut guard = ClipboardGuard::new("gecici test sirri");
        let now = Instant::now();
        guard.clear_at = now + Duration::from_millis(1_500);
        assert!(!guard.is_due(now));
        assert_eq!(guard.remaining_seconds(now), 2);
        guard.clear_at = now;
        assert!(guard.is_due(now));
        assert_eq!(guard.remaining_seconds(now), 0);
    }
}
