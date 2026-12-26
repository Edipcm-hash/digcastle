<div align="center">
  <img src="docs/screenshots/banner.png" alt="DigCastle — post-quantum file vault & security audit" width="100%">
</div>

![Rust](https://img.shields.io/badge/Rust-1.90%2B-orange?style=flat-square&logo=rust&logoColor=white)
![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-blue?style=flat-square)
![Version](https://img.shields.io/badge/version-1.3.0-EEBC65?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)

[🇹🇷 Türkçe](#tr) · [🇬🇧 English](#en) · [⬇️ Windows 1.3.0](https://github.com/Edipcm-hash/digcastle/releases/latest)

<a id="tr"></a>
## 🇹🇷 Türkçe

**DigCastle**, Windows / macOS / Linux üzerinde çalışan Rust ile yazılmış yerel bir dosya kasası ve salt-okunur sistem güvenlik denetleyicisidir. 100 MB'a kadar dosyaları hibrit post-kuantum kriptografiyle şifreler; bulut, hesap veya telemetri yoktur.

- **Hibrit şifreleme:** X25519 + ML-KEM-768 → HKDF-SHA-256 → AES-256-GCM. Parola modunda Argon2id (256 MiB, 4 tur).
- **Güçlü parola politikası:** En az 25 karakter; 40 karakterlik rastgele öneri, isteğe bağlı USB'ye parola kaydı.
- **Oturum hijyeni:** Panoya kopyalanan parola 30 saniye sonra otomatik temizlenir; açık parolalar 15 saniye sonra gizlenir; Ctrl/Cmd+L veya kenar çubuğu düğmesiyle oturum anında kilitlenir.
- **Sweet-neon arayüz:** Sweet Paranoia esintili mor/neon palet, renkli çizgi ikonlar, adım adım yönlendirme ve sekme başına kaydırma hafızası.
- **Şifreleme sonrası otomatik denetim:** Tüm AEAD etiketleri yeniden doğrulanır; ardından salt-okunur sistem güvenlik denetimi çalışır.
- **Bellek sertleştirmesi:** `mlock` / `VirtualLock` ile kilitli anahtar tamponları, volatile sıfırlama, kısıtlı çekirdek dökümleri.
- **Güvenli çıktı:** Mevcut dosyaların üzerine yazmaz; hata durumunda geçici dosyayı siler.

[![Windows 1.3.0 paketini indir](https://img.shields.io/badge/Windows%201.3.0%20paketi-EEBC65?style=for-the-badge&logo=windows&logoColor=16202F)](https://github.com/Edipcm-hash/digcastle/releases/latest)

**Hızlı başlangıç:** Paketi indirin, açın ve `digcastle.exe` dosyasını çalıştırın. Kaynaktan derleme: `cargo build --release --locked --bin digcastle --bin digcastle-cli` (Rust 1.90+).

| Şifrele | Şifreleme sonrası otomatik denetim |
| --- | --- |
| ![Şifrele ekranı](docs/screenshots/encrypt.png) | ![Şifreleme sonrası denetim](docs/screenshots/post_audit.png) |

[Anahtarlar](docs/screenshots/keys.png) · [Sistem denetimi](docs/screenshots/audit.png) · [Güvenlik modeli](docs/screenshots/security.png) · [Kasa biçimi](docs/FORMAT.md) · [Tehdit modeli](docs/THREAT_MODEL.md) · [MIT Lisansı](LICENSE)

> **Sınırlar:** "Askeri seviye" sertifikası değildir; bağımsız denetimden geçmemiştir. Parola modu parolanın gücüne bağlıdır. Bellek koruması root/çekirdek/DMA/soğuk önyüklemeye karşı garanti vermez. USB'ye parola kaydı düz metindir; USB'yi güvenli saklayın. Ayrıntılar [Tehdit Modeli](docs/THREAT_MODEL.md) belgesinde.

<a id="en"></a>
## 🇬🇧 English

**DigCastle** is a local-first Rust file vault and read-only system security auditor for Windows, macOS and Linux. It encrypts files up to 100 MB with hybrid post-quantum cryptography — no cloud, accounts or telemetry.

- **Hybrid encryption:** X25519 + ML-KEM-768 → HKDF-SHA-256 → AES-256-GCM; Argon2id (256 MiB, 4 passes) in passphrase mode.
- **Hardened passphrases:** 25+ character policy, a 40-character random generator and optional password export to a user-selected USB folder.
- **Session hygiene:** copied passwords are removed from the clipboard after 30 seconds, revealed passwords auto-hide after 15 seconds, and Ctrl/Cmd+L or the sidebar button locks the session instantly.
- **Sweet-neon interface:** a Sweet Paranoia–inspired violet/neon palette, colourful line icons, step-by-step guidance and per-tab scroll memory.
- **Automatic checks after encryption:** every AEAD tag is re-verified, followed by a read-only system security audit.
- **Memory hygiene:** page-locked key buffers (`mlock` / `VirtualLock`), zeroization and restricted core dumps.
- **Safe output:** never overwrites existing files and removes temporary files on failure.

[![Download Windows 1.3.0](https://img.shields.io/badge/Download%20Windows%201.3.0-EEBC65?style=for-the-badge&logo=windows&logoColor=16202F)](https://github.com/Edipcm-hash/digcastle/releases/latest)

**Quick start:** download the package, extract it and run `digcastle.exe`. Build from source with `cargo build --release --locked --bin digcastle --bin digcastle-cli` (Rust 1.90+).

| Encrypt | Automatic post-encryption audit |
| --- | --- |
| ![Encrypt screen](docs/screenshots/encrypt.png) | ![Post-encryption audit](docs/screenshots/post_audit.png) |

[Keys](docs/screenshots/keys.png) · [System audit](docs/screenshots/audit.png) · [Security model](docs/screenshots/security.png) · [File format](docs/FORMAT.md) · [Threat model](docs/THREAT_MODEL.md) · [MIT License](LICENSE)

> **Limits:** this is not a "military-grade" certified product and has not been independently audited. Passphrase mode depends on password strength. Memory hardening does not protect against root/kernel access, DMA or cold boot. The USB password record is plaintext — keep the drive safe. Detailed format and threat-model documents are currently in Turkish.

<sub>Visual direction inspired by niivu's Sweet Paranoia icon/theme family; DigCastle's icons and vector artwork are original.</sub>

<div align="center">
  <sub>DigCastle v1.3.0 · MIT · Built with Rust · Fonts: Barlow &amp; IBM Plex Mono (OFL)</sub>
</div>
