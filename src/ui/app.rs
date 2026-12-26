//! Application state, background tasks and the eframe update loop.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, vec2, Align, Align2, Area, CentralPanel, Color32, CornerRadius, Frame, Id, Key, Label,
    Layout, Margin, Order, RichText, ScrollArea, Sense, SidePanel, Spinner, Stroke, Ui,
};
use rfd::FileDialog;
use zeroize::{Zeroize, Zeroizing};

use crate::audit::{run_audit, AuditCheck};
use crate::crypto::engine::{
    decrypt_with_identity, decrypt_with_passphrase, default_decrypted_path, default_encrypted_path,
    encrypt_for_recipient, encrypt_with_passphrase, inspect_container, verify_container_layout,
    verify_passphrase_container, ArgonParams, ContainerInfo,
};
use crate::crypto::memory::{harden_process, page_lock_available};
use crate::{
    assess_password, export_password_record, generate_password, generate_recipient_keypair,
    inspect_identity_file, ContainerVerification, ProtectionMode, RecipientIdentity,
    RecipientPublicKey, GENERATED_PASSWORD_CHARS, MAX_FILE_SIZE, MIN_NEW_PASSWORD_CHARS,
};

use super::clipboard::{self, ClipboardGuard, CLIPBOARD_CLEAR_SECONDS};
use super::theme::{self, *};
use super::widgets::*;
use super::worker::*;

/// Revealed passwords are hidden again after this many seconds.
pub const PASSWORD_REVEAL_SECONDS: u64 = 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Encrypt,
    Decrypt,
    Keys,
    Audit,
    Security,
}

pub struct EncryptState {
    pub input: Option<PathBuf>,
    pub output: Option<PathBuf>,
    pub file_size: Option<u64>,
    pub protection: ProtectionMode,
    pub recipient_path: Option<PathBuf>,
    pub recipient: Option<RecipientPublicKey>,
    pub recipient_error: Option<String>,
    pub password: String,
    pub confirm: String,
    pub show_password: bool,
    pub reveal_until: Option<Instant>,
    pub result: Option<OperationSuccess>,
    pub error: Option<String>,
    /// Persistent confirmation/error for an explicit plaintext export to USB.
    pub usb_notice: Option<(bool, String)>,
    /// Checks performed automatically after a successful encryption.
    pub post_audit: PostEncryptAudit,
}

#[derive(Clone, Debug, Default)]
pub struct PostEncryptAudit {
    pub verification: Option<ContainerVerification>,
    pub system_checks: Vec<AuditCheck>,
    pub system_done: bool,
    pub system_error: Option<String>,
}

impl Default for EncryptState {
    fn default() -> Self {
        Self {
            input: None,
            output: None,
            file_size: None,
            protection: ProtectionMode::Passphrase,
            recipient_path: None,
            recipient: None,
            recipient_error: None,
            password: String::new(),
            confirm: String::new(),
            show_password: false,
            reveal_until: None,
            result: None,
            error: None,
            usb_notice: None,
            post_audit: PostEncryptAudit::default(),
        }
    }
}

impl EncryptState {
    pub(super) fn zeroize_passwords(&mut self) {
        self.password.zeroize();
        self.confirm.zeroize();
        self.show_password = false;
        self.reveal_until = None;
        self.usb_notice = None;
    }

    pub(super) fn set_password_visibility(&mut self, show: bool) {
        self.show_password = show;
        self.reveal_until = if show {
            Some(Instant::now() + Duration::from_secs(PASSWORD_REVEAL_SECONDS))
        } else {
            None
        };
    }

    pub(super) fn hide_passwords(&mut self) {
        self.show_password = false;
        self.reveal_until = None;
    }

    pub(super) fn reveal_seconds_remaining(&self, now: Instant) -> u64 {
        self.reveal_until
            .map(|deadline| {
                (deadline.saturating_duration_since(now).as_millis() as u64).div_ceil(1000)
            })
            .unwrap_or(0)
    }
}

#[derive(Default)]
pub struct DecryptState {
    pub input: Option<PathBuf>,
    pub output: Option<PathBuf>,
    pub info: Option<ContainerInfo>,
    pub info_error: Option<String>,
    pub identity_path: Option<PathBuf>,
    pub identity_fp: Option<[u8; 32]>,
    pub identity_error: Option<String>,
    pub password: String,
    pub show_password: bool,
    pub reveal_until: Option<Instant>,
    pub result: Option<OperationSuccess>,
    pub error: Option<String>,
}

#[derive(Default)]
pub struct KeysState {
    pub result: Option<KeygenOutcome>,
    pub error: Option<String>,
}

#[derive(Default)]
pub struct AuditState {
    pub checks: Vec<AuditCheck>,
    pub has_run: bool,
    pub running: bool,
    pub error: Option<String>,
}

pub struct Toast {
    pub text: String,
    pub expires: Instant,
}

#[derive(Clone, Debug)]
pub struct PasswordStrength {
    pub label: &'static str,
    pub color: Color32,
    pub fraction: f32,
    pub hint: &'static str,
    pub policy_ok: bool,
}

/// UI wrapper around the shared password policy: colourized and normalised for
/// the strength meter. The policy itself lives in `crypto::passwords` so the
/// GUI, CLI and engine enforce identical rules.
pub fn password_strength(password: &str) -> PasswordStrength {
    let assessment = assess_password(password);
    let color = match assessment.score {
        0..=3 => {
            if password.is_empty() {
                MUTED
            } else {
                RED
            }
        }
        4..=5 => AMBER,
        _ => GREEN,
    };
    PasswordStrength {
        label: assessment.label,
        color,
        fraction: assessment.fraction(),
        hint: assessment.hint,
        policy_ok: assessment.policy_ok,
    }
}

pub struct DigCastleApp {
    pub tab: Tab,
    pub encrypt: EncryptState,
    pub decrypt: DecryptState,
    pub keys: KeysState,
    pub audit: AuditState,
    pub busy: Option<BusyState>,
    rx: Option<Receiver<WorkerMessage>>,
    pub lock_available: bool,
    pub toast: Option<Toast>,
    /// Cleanup timer for a password copied to the system clipboard.
    pub clipboard_guard: Option<ClipboardGuard>,
}

impl DigCastleApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::install(&cc.egui_ctx);
        let _ = harden_process();
        let lock_available = page_lock_available();
        Self {
            tab: Tab::Encrypt,
            encrypt: EncryptState::default(),
            decrypt: DecryptState::default(),
            keys: KeysState::default(),
            audit: AuditState::default(),
            busy: None,
            rx: None,
            lock_available,
            toast: None,
            clipboard_guard: None,
        }
    }

    // ------------------------------------------------------------------
    // Worker plumbing
    // ------------------------------------------------------------------

    fn launch<F>(&mut self, ctx: &egui::Context, kind: BusyKind, detail: &str, job: F)
    where
        F: FnOnce(Reporter) -> WorkerResult + Send + 'static,
    {
        let (tx, rx) = mpsc::channel();
        let reporter = Reporter::new(tx.clone(), ctx.clone());
        let repaint_ctx = ctx.clone();
        thread::spawn(move || {
            let result = job(reporter);
            let _ = tx.send(WorkerMessage::Finished(result));
            repaint_ctx.request_repaint();
        });
        self.rx = Some(rx);
        self.busy = Some(BusyState {
            kind,
            progress: None,
            detail: detail.to_owned(),
        });
    }

    fn poll_worker(&mut self, ctx: &egui::Context) {
        let mut messages = Vec::new();
        let mut disconnected = false;
        if let Some(rx) = &self.rx {
            loop {
                match rx.try_recv() {
                    Ok(message) => messages.push(message),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }

        let mut finished = None;
        for message in messages {
            match message {
                WorkerMessage::Progress { done, total } => {
                    if let Some(busy) = &mut self.busy {
                        busy.progress = Some(if total > 0 {
                            (done as f64 / total as f64).clamp(0.0, 1.0) as f32
                        } else {
                            0.0
                        });
                    }
                }
                WorkerMessage::Stage { detail } => {
                    if let Some(busy) = &mut self.busy {
                        busy.detail = detail;
                        busy.progress = None;
                    }
                }
                WorkerMessage::Finished(result) => {
                    finished = Some(result);
                    break;
                }
            }
        }

        if let Some(result) = finished {
            self.rx = None;
            self.busy = None;
            self.apply_result(result, ctx);
        } else if disconnected && self.busy.is_some() {
            self.rx = None;
            if let Some(busy) = self.busy.take() {
                self.apply_failure(
                    busy.kind,
                    "Arka plan görevi beklenmedik biçimde sonlandı. Lütfen yeniden deneyin.".into(),
                );
            }
        }
    }

    fn apply_result(&mut self, result: WorkerResult, ctx: &egui::Context) {
        match result {
            WorkerResult::Encrypted {
                success,
                verification,
            } => {
                self.encrypt.password.zeroize();
                self.encrypt.confirm.zeroize();
                self.encrypt.hide_passwords();
                self.encrypt.error = None;
                self.encrypt.result = Some(success);
                self.encrypt.post_audit = PostEncryptAudit {
                    verification: Some(verification),
                    system_checks: Vec::new(),
                    system_done: false,
                    system_error: None,
                };
                self.start_post_audit(ctx);
            }
            WorkerResult::Decrypted(success) => {
                self.decrypt.password.zeroize();
                self.decrypt.hide_password();
                self.decrypt.error = None;
                self.decrypt.result = Some(success);
            }
            WorkerResult::AuditDone(checks) => {
                self.audit.checks = checks;
                self.audit.has_run = true;
                self.audit.running = false;
                self.audit.error = None;
            }
            WorkerResult::PostAuditDone(checks) => {
                if self.encrypt.result.is_some() {
                    self.encrypt.post_audit.system_checks = checks.clone();
                    self.encrypt.post_audit.system_done = true;
                    self.encrypt.post_audit.system_error = None;
                }
                self.audit.checks = checks;
                self.audit.has_run = true;
                self.audit.running = false;
                self.audit.error = None;
            }
            WorkerResult::KeygenDone(outcome) => {
                self.keys.error = None;
                self.encrypt.recipient = Some(outcome.public_key.clone());
                self.encrypt.recipient_path = Some(outcome.info.public_key_path.clone());
                self.encrypt.recipient_error = None;
                self.encrypt.error = None;
                self.keys.result = Some(outcome);
            }
            WorkerResult::Failed { kind, message } => self.apply_failure(kind, message),
        }
    }

    fn apply_failure(&mut self, kind: BusyKind, message: String) {
        match kind {
            BusyKind::Encrypt => {
                self.encrypt.error = Some(message);
                self.encrypt.result = None;
            }
            BusyKind::Decrypt => {
                self.decrypt.error = Some(message);
                self.decrypt.result = None;
            }
            BusyKind::Audit => {
                self.audit.running = false;
                self.audit.error = Some(message);
            }
            BusyKind::PostAudit => {
                self.audit.running = false;
                self.audit.error = Some(message.clone());
                if self.encrypt.result.is_some() {
                    self.encrypt.post_audit.system_done = true;
                    self.encrypt.post_audit.system_error = Some(message);
                }
            }
            BusyKind::Keygen => {
                self.keys.error = Some(message);
            }
        }
    }

    // ------------------------------------------------------------------
    // Actions
    // ------------------------------------------------------------------

    pub fn switch_tab(&mut self, tab: Tab, ctx: &egui::Context) {
        self.tab = tab;
        if tab == Tab::Audit && !self.audit.has_run && !self.audit.running && self.busy.is_none() {
            self.start_audit(ctx);
        }
    }

    pub fn set_encrypt_input(&mut self, path: PathBuf) {
        self.encrypt.zeroize_passwords();
        self.encrypt.result = None;
        self.encrypt.error = None;
        self.encrypt.post_audit = PostEncryptAudit::default();
        self.encrypt.input = None;
        self.encrypt.output = None;
        self.encrypt.file_size = None;

        match fs::metadata(&path) {
            Ok(metadata) if metadata.is_file() => {
                self.encrypt.file_size = Some(metadata.len());
                self.encrypt.output = Some(default_encrypted_path(&path));
                self.encrypt.input = Some(path);
            }
            Ok(_) => {
                self.encrypt.error = Some(
                    "Yalnızca normal dosyalar şifrelenebilir; klasör veya aygıt seçilemez.".into(),
                );
            }
            Err(error) => {
                self.encrypt.error = Some(format!("Dosya okunamadı: {error}"));
            }
        }
    }

    pub fn set_decrypt_input(&mut self, path: PathBuf) {
        self.decrypt.password.zeroize();
        self.decrypt.hide_password();
        self.decrypt.result = None;
        self.decrypt.error = None;
        self.decrypt.info = None;
        self.decrypt.info_error = None;
        self.decrypt.output = None;
        self.decrypt.input = Some(path.clone());

        match inspect_container(&path) {
            Ok(info) => {
                self.decrypt.output = Some(default_decrypted_path(&path));
                self.decrypt.info = Some(info);
            }
            Err(error) => {
                self.decrypt.info_error = Some(error.user_message());
            }
        }
    }

    pub fn set_recipient_key(&mut self, path: PathBuf) {
        self.encrypt.result = None;
        self.encrypt.error = None;
        match RecipientPublicKey::load(&path) {
            Ok(key) => {
                self.encrypt.recipient = Some(key);
                self.encrypt.recipient_path = Some(path);
                self.encrypt.recipient_error = None;
            }
            Err(error) => {
                self.encrypt.recipient = None;
                self.encrypt.recipient_path = None;
                self.encrypt.recipient_error = Some(error.user_message());
            }
        }
    }

    pub fn select_identity_key(&mut self, path: PathBuf) {
        self.decrypt.result = None;
        self.decrypt.error = None;
        match inspect_identity_file(&path) {
            Ok(fingerprint) => {
                self.decrypt.identity_fp = Some(fingerprint);
                self.decrypt.identity_path = Some(path);
                self.decrypt.identity_error = None;
            }
            Err(error) => {
                self.decrypt.identity_fp = None;
                self.decrypt.identity_path = None;
                self.decrypt.identity_error = Some(error.user_message());
            }
        }
    }

    pub fn reset_encrypt(&mut self) {
        self.encrypt.zeroize_passwords();
        self.encrypt.input = None;
        self.encrypt.output = None;
        self.encrypt.file_size = None;
        self.encrypt.result = None;
        self.encrypt.error = None;
        self.encrypt.post_audit = PostEncryptAudit::default();
    }

    pub fn reset_decrypt(&mut self) {
        self.decrypt.password.zeroize();
        self.decrypt.hide_password();
        self.decrypt.input = None;
        self.decrypt.output = None;
        self.decrypt.info = None;
        self.decrypt.info_error = None;
        self.decrypt.result = None;
        self.decrypt.error = None;
    }

    pub fn pick_encrypt_file(&mut self) {
        if self.busy.is_some() {
            return;
        }
        if let Some(path) = FileDialog::new()
            .set_title("Şifrelenecek dosyayı seç")
            .pick_file()
        {
            self.set_encrypt_input(path);
        }
    }

    pub fn pick_decrypt_file(&mut self) {
        if self.busy.is_some() {
            return;
        }
        if let Some(path) = FileDialog::new()
            .set_title("Açılacak DigCastle kasasını seç")
            .add_filter("DigCastle kasası", &["dcastle"])
            .pick_file()
        {
            self.set_decrypt_input(path);
        }
    }

    pub fn pick_recipient_key(&mut self) {
        if self.busy.is_some() {
            return;
        }
        if let Some(path) = FileDialog::new()
            .set_title("Alıcı ortak anahtarını seç")
            .add_filter("DigCastle ortak anahtarı", &["dcpub"])
            .pick_file()
        {
            self.set_recipient_key(path);
        }
    }

    pub fn pick_identity_key(&mut self) {
        if self.busy.is_some() {
            return;
        }
        if let Some(path) = FileDialog::new()
            .set_title("Alıcı özel anahtarını seç")
            .add_filter("DigCastle özel anahtarı", &["dckey"])
            .pick_file()
        {
            self.select_identity_key(path);
        }
    }

    pub fn pick_keygen_path(&mut self, ctx: &egui::Context) {
        if self.busy.is_some() {
            return;
        }
        if let Some(path) = FileDialog::new()
            .set_title("Özel anahtarı kaydet")
            .add_filter("DigCastle özel anahtarı", &["dckey"])
            .set_file_name("digcastle-anahtar.dckey")
            .save_file()
        {
            self.start_keygen(path, ctx);
        }
    }

    pub fn start_encrypt(&mut self, ctx: &egui::Context) {
        if self.busy.is_some() {
            return;
        }
        self.encrypt.error = None;
        let Some(input) = self.encrypt.input.clone() else {
            self.encrypt.error = Some("Önce şifrelenecek bir dosya seçin.".into());
            return;
        };
        let Some(mut output) = self.encrypt.output.clone() else {
            self.encrypt.error = Some("Çıktı yolu belirlenemedi; dosyayı yeniden seçin.".into());
            return;
        };
        let Some(size) = self.encrypt.file_size else {
            self.encrypt.error = Some("Dosya bilgisi okunamadı; dosyayı yeniden seçin.".into());
            return;
        };
        if size > MAX_FILE_SIZE {
            self.encrypt.error = Some(format!(
                "Bu dosya 100 MB sınırını aşıyor ({size} bayt). En fazla {MAX_FILE_SIZE} bayt olabilir."
            ));
            return;
        }
        if output.exists() {
            // GUI outputs are chosen automatically. If a file with the suggested
            // name appeared (for example after switching protection mode), pick
            // the next free numbered name instead of asking the user to restart.
            output = default_encrypted_path(&input);
            self.encrypt.output = Some(output.clone());
        }
        self.encrypt.result = None;
        self.encrypt.post_audit = PostEncryptAudit::default();

        match self.encrypt.protection {
            ProtectionMode::Passphrase => {
                let password = std::mem::take(&mut self.encrypt.password);
                let mismatch = password != self.encrypt.confirm;
                let strength = password_strength(&password);
                self.encrypt.confirm.zeroize();
                self.encrypt.hide_passwords();

                let validation_error = if password.chars().count() < MIN_NEW_PASSWORD_CHARS {
                    Some(format!(
                        "Parola en az {MIN_NEW_PASSWORD_CHARS} karakter olmalı. Uzun bir parola cümlesi iyi bir seçimdir."
                    ))
                } else if password.len() > 1024 {
                    Some("Parola en fazla 1024 bayt olabilir.".into())
                } else if !strength.policy_ok {
                    Some(
                        "Parola politikası karşılanmıyor: en az 25 karakter ve yeterli çeşitlilik gerekli. Tekrar eden veya çok basit bir parola kullanmayın."
                            .into(),
                    )
                } else if mismatch {
                    Some("Parolalar eşleşmiyor. İki alana da aynı parolayı girin.".into())
                } else {
                    None
                };
                if let Some(message) = validation_error {
                    let mut password = password;
                    password.zeroize();
                    self.encrypt.error = Some(message);
                    return;
                }

                let input_for_job = input.clone();
                let output_for_job = output.clone();
                self.launch(
                    ctx,
                    BusyKind::Encrypt,
                    BusyKind::Encrypt.detail(),
                    move |reporter| {
                        // Wipes the worker's copy on every exit path, including
                        // an unexpected panic unwind.
                        let password = Zeroizing::new(password);
                        let result = encrypt_with_passphrase(
                            &input_for_job,
                            &output_for_job,
                            password.as_str(),
                            ArgonParams::default(),
                            &mut |done, total| reporter.progress(done, total),
                        );
                        match result {
                            Ok(report) => {
                                reporter.stage(
                                    "Kasa bütünlüğü doğrulanıyor: tüm parçalar parolayla yeniden kimlik doğrulanıyor.",
                                );
                                match verify_passphrase_container(
                                    &report.output_path,
                                    password.as_str(),
                                    &mut |done, total| reporter.progress(done, total),
                                ) {
                                    Ok(verification) => WorkerResult::Encrypted {
                                        success: OperationSuccess {
                                            input_path: input_for_job,
                                            output_path: report.output_path,
                                            plaintext_len: report.plaintext_len,
                                            container_len: report.container_len,
                                            mode: report.mode,
                                            elapsed_ms: report.elapsed.as_millis() as u64,
                                        },
                                        verification,
                                    },
                                    Err(error) => WorkerResult::Failed {
                                        kind: BusyKind::Encrypt,
                                        message: format!(
                                            "Dosya yazıldı ancak şifreleme sonrası tam kimlik doğrulaması başarısız: {}. Çıktı: {}",
                                            error.user_message(),
                                            report.output_path.display()
                                        ),
                                    },
                                }
                            }
                            Err(error) => WorkerResult::Failed {
                                kind: BusyKind::Encrypt,
                                message: error.user_message(),
                            },
                        }
                    },
                );
            }
            ProtectionMode::Hybrid => {
                let Some(recipient) = self.encrypt.recipient.clone() else {
                    self.encrypt.error =
                        Some("Bu yöntem için bir alıcı ortak anahtarı (.dcpub) seçin.".into());
                    return;
                };
                self.encrypt.zeroize_passwords();
                let input_for_job = input.clone();
                let output_for_job = output.clone();
                self.launch(
                    ctx,
                    BusyKind::Encrypt,
                    BusyKind::Encrypt.detail(),
                    move |reporter| {
                        let result = encrypt_for_recipient(
                            &input_for_job,
                            &output_for_job,
                            &recipient,
                            &mut |done, total| reporter.progress(done, total),
                        );
                        match result {
                            Ok(report) => {
                                reporter.stage(
                                    "Kasa yapısı doğrulanıyor: başlık, parça çerçeveleri ve dosya boyu kontrol ediliyor.",
                                );
                                match verify_container_layout(&report.output_path) {
                                    Ok(info) => WorkerResult::Encrypted {
                                        success: OperationSuccess {
                                            input_path: input_for_job,
                                            output_path: report.output_path,
                                            plaintext_len: report.plaintext_len,
                                            container_len: report.container_len,
                                            mode: report.mode,
                                            elapsed_ms: report.elapsed.as_millis() as u64,
                                        },
                                        verification: ContainerVerification {
                                            info,
                                            full_authentication: false,
                                        },
                                    },
                                    Err(error) => WorkerResult::Failed {
                                        kind: BusyKind::Encrypt,
                                        message: format!(
                                            "Dosya yazıldı ancak şifreleme sonrası yapı doğrulaması başarısız: {}. Çıktı: {}",
                                            error.user_message(),
                                            report.output_path.display()
                                        ),
                                    },
                                }
                            }
                            Err(error) => WorkerResult::Failed {
                                kind: BusyKind::Encrypt,
                                message: error.user_message(),
                            },
                        }
                    },
                );
            }
        }
    }

    pub fn start_decrypt(&mut self, ctx: &egui::Context) {
        if self.busy.is_some() {
            return;
        }
        self.decrypt.error = None;
        let Some(input) = self.decrypt.input.clone() else {
            self.decrypt.error = Some("Önce açılacak bir kasa dosyası seçin.".into());
            return;
        };
        let Some(mut output) = self.decrypt.output.clone() else {
            self.decrypt.error = Some("Kasa başlığı okunamadı; dosyayı yeniden seçin.".into());
            return;
        };
        let Some(info) = self.decrypt.info.clone() else {
            self.decrypt.error = Some("Kasa başlığı okunamadı; dosyayı yeniden seçin.".into());
            return;
        };
        if output.exists() {
            output = default_decrypted_path(&input);
            self.decrypt.output = Some(output.clone());
        }
        self.decrypt.result = None;

        match info.mode {
            ProtectionMode::Passphrase => {
                let mut password = std::mem::take(&mut self.decrypt.password);
                self.decrypt.hide_password();
                if password.is_empty() {
                    password.zeroize();
                    self.decrypt.error = Some("Bu kasayı açmak için parolayı girin.".into());
                    return;
                }
                if password.len() > 1024 {
                    password.zeroize();
                    self.decrypt.error = Some("Parola en fazla 1024 bayt olabilir.".into());
                    return;
                }
                let input_for_job = input.clone();
                let output_for_job = output.clone();
                self.launch(
                    ctx,
                    BusyKind::Decrypt,
                    BusyKind::Decrypt.detail(),
                    move |reporter| {
                        let password = Zeroizing::new(password);
                        let result = decrypt_with_passphrase(
                            &input_for_job,
                            &output_for_job,
                            password.as_str(),
                            &mut |done, total| reporter.progress(done, total),
                        );
                        match result {
                            Ok(report) => WorkerResult::Decrypted(OperationSuccess {
                                input_path: input_for_job,
                                output_path: report.output_path,
                                plaintext_len: report.plaintext_len,
                                container_len: report.container_len,
                                mode: report.mode,
                                elapsed_ms: report.elapsed.as_millis() as u64,
                            }),
                            Err(error) => WorkerResult::Failed {
                                kind: BusyKind::Decrypt,
                                message: error.user_message(),
                            },
                        }
                    },
                );
            }
            ProtectionMode::Hybrid => {
                self.decrypt.zeroize_password();
                let Some(identity_path) = self.decrypt.identity_path.clone() else {
                    self.decrypt.error =
                        Some("Bu kasa bir alıcı anahtarıyla şifrelenmiş. Eşleşen .dckey dosyasını seçin.".into());
                    return;
                };
                let Some(identity_fp) = self.decrypt.identity_fp else {
                    self.decrypt.error =
                        Some("Seçilen özel anahtar okunamadı; yeniden seçin.".into());
                    return;
                };
                if info.recipient_fingerprint != Some(identity_fp) {
                    self.decrypt.error =
                        Some("Seçilen özel anahtar bu kasanın alıcısıyla eşleşmiyor.".into());
                    return;
                }
                let input_for_job = input.clone();
                let output_for_job = output.clone();
                self.launch(
                    ctx,
                    BusyKind::Decrypt,
                    BusyKind::Decrypt.detail(),
                    move |reporter| {
                        let result = RecipientIdentity::load(&identity_path).and_then(|identity| {
                            decrypt_with_identity(
                                &input_for_job,
                                &output_for_job,
                                &identity,
                                &mut |done, total| reporter.progress(done, total),
                            )
                        });
                        match result {
                            Ok(report) => WorkerResult::Decrypted(OperationSuccess {
                                input_path: input_for_job,
                                output_path: report.output_path,
                                plaintext_len: report.plaintext_len,
                                container_len: report.container_len,
                                mode: report.mode,
                                elapsed_ms: report.elapsed.as_millis() as u64,
                            }),
                            Err(error) => WorkerResult::Failed {
                                kind: BusyKind::Decrypt,
                                message: error.user_message(),
                            },
                        }
                    },
                );
            }
        }
    }

    pub fn start_audit(&mut self, ctx: &egui::Context) {
        if self.busy.is_some() || self.audit.running {
            return;
        }
        self.audit.error = None;
        self.audit.running = true;
        self.launch(
            ctx,
            BusyKind::Audit,
            BusyKind::Audit.detail(),
            move |_reporter| WorkerResult::AuditDone(run_audit()),
        );
    }

    /// Automatically runs the read-only system audit after a container has
    /// been written and AEAD/structure-verified.
    pub fn start_post_audit(&mut self, ctx: &egui::Context) {
        if self.busy.is_some() {
            return;
        }
        self.audit.error = None;
        self.audit.running = true;
        self.launch(
            ctx,
            BusyKind::PostAudit,
            BusyKind::PostAudit.detail(),
            move |_reporter| WorkerResult::PostAuditDone(run_audit()),
        );
    }

    pub fn generate_password_suggestion(&mut self) {
        match generate_password() {
            Ok(password) => {
                self.encrypt.password.zeroize();
                self.encrypt.confirm.zeroize();
                self.encrypt.password = password.clone();
                self.encrypt.confirm = password;
                // Let the informed user see what was generated, but only for
                // a short window; they can hide it early or save it to USB.
                self.encrypt.set_password_visibility(true);
                self.encrypt.error = None;
                self.encrypt.usb_notice = None;
                self.show_toast(format!(
                    "{GENERATED_PASSWORD_CHARS} karakterlik rastgele parola üretildi. {PASSWORD_REVEAL_SECONDS} saniye görünür; USB'ye kaydedip gizleyebilirsin."
                ));
            }
            Err(error) => {
                self.encrypt.error = Some(format!(
                    "Rastgele parola üretilemedi: {}",
                    error.user_message()
                ));
            }
        }
    }

    pub fn copy_password_to_clipboard(&mut self, ctx: &egui::Context) {
        if self.encrypt.password.is_empty() {
            return;
        }
        match clipboard::copy_secret(&self.encrypt.password) {
            Ok(guard) => {
                self.clipboard_guard = Some(guard);
                self.show_toast(format!(
                    "Parola panoya kopyalandı. Pano {CLIPBOARD_CLEAR_SECONDS} saniye içinde otomatik temizlenecek; yine de gizli tut."
                ));
            }
            Err(_) => {
                // Fallback for environments where arboard cannot access the
                // clipboard: egui can still write it, but cleanup is manual.
                self.clipboard_guard = None;
                ctx.copy_text(self.encrypt.password.clone());
                self.show_toast(
                    "Parola panoya kopyalandı. Otomatik pano temizliği bu ortamda kullanılamıyor; işin bitince panoyu elle temizle.",
                );
            }
        }
    }

    /// Zeroes visible secrets, clears forms and removes a still-guarded
    /// password from the clipboard. Used by the sidebar button and the
    /// Ctrl/Cmd+L shortcut.
    pub fn lock_session(&mut self, ctx: &egui::Context) {
        if self.busy.is_some() {
            self.show_toast("İşlem sürerken oturum kilitlenemez.");
            return;
        }
        let clipboard_cleared = self.clear_guarded_clipboard();
        self.encrypt.zeroize_passwords();
        self.decrypt.zeroize_password();
        self.encrypt = EncryptState::default();
        self.decrypt = DecryptState::default();
        self.tab = Tab::Encrypt;
        self.toast = None;
        let message = if clipboard_cleared == Some(true) {
            "Oturum kilitlendi: parolalar, formlar ve pano temizlendi."
        } else {
            "Oturum kilitlendi: parolalar ve formlar temizlendi."
        };
        self.show_toast(message);
        ctx.send_viewport_cmd(egui::ViewportCommand::Title(
            "DigCastle — Post-Kuantum Kasa".into(),
        ));
    }

    /// Clears a still-guarded clipboard password. Returns `Some(true)` when
    /// the clipboard was cleared, `Some(false)` when it already held different
    /// content, or `None` when there was no guard / clipboard access failed.
    fn clear_guarded_clipboard(&mut self) -> Option<bool> {
        let guard = self.clipboard_guard.take()?;
        clipboard::clear_if_unchanged(&guard).ok()
    }

    /// Periodic tick: cleanup of copied passwords and auto-hide of revealed
    /// password fields.
    fn tick_security_timers(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        if let Some(guard) = self.clipboard_guard.clone() {
            if guard.is_due(now) {
                self.clipboard_guard = None;
                match clipboard::clear_if_unchanged(&guard) {
                    Ok(true) => self.show_toast("Pano güvenlik için otomatik temizlendi."),
                    Ok(false) => {}
                    Err(_) => {
                        self.show_toast("Pano otomatik temizlenemedi; panoyu elle temizleyin.");
                    }
                }
            }
        }

        if self.encrypt.show_password
            && self
                .encrypt
                .reveal_until
                .map(|deadline| now >= deadline)
                .unwrap_or(true)
        {
            self.encrypt.hide_passwords();
        }
        if self.decrypt.show_password
            && self
                .decrypt
                .reveal_until
                .map(|deadline| now >= deadline)
                .unwrap_or(true)
        {
            self.decrypt.hide_password();
        }

        if self.clipboard_guard.is_some()
            || self.encrypt.show_password
            || self.decrypt.show_password
        {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        let lock_requested = ctx.input(|input| {
            input.key_pressed(Key::L) && input.modifiers.command && !input.modifiers.shift
        });
        if lock_requested && self.busy.is_none() {
            self.lock_session(ctx);
        }
        if ctx.input(|input| input.key_pressed(Key::Escape)) {
            self.encrypt.hide_passwords();
            self.decrypt.hide_password();
        }
    }

    /// Opens a native folder picker and writes the plaintext password record
    /// into the folder the user explicitly selected (typically a USB drive).
    pub fn pick_usb_folder_and_export(&mut self) {
        if self.encrypt.password.is_empty() {
            self.encrypt.error =
                Some("USB'ye kaydetmek için önce bir parola girin veya rastgele önerin.".into());
            return;
        }
        let Some(folder) = FileDialog::new()
            .set_title("Parola kaydı için USB belleğin klasörünü seç")
            .pick_folder()
        else {
            return;
        };
        self.export_password_to_folder(&folder);
    }

    pub fn export_password_to_folder(&mut self, folder: &Path) {
        let target_name = self
            .encrypt
            .output
            .as_ref()
            .and_then(|path| path.file_name())
            .and_then(|name| name.to_str());
        match export_password_record(folder, &self.encrypt.password, target_name) {
            Ok(path) => {
                self.encrypt.error = None;
                self.encrypt.usb_notice = Some((
                    true,
                    format!("Parola USB'ye kaydedildi: {}", path.display()),
                ));
                self.show_toast(
                    "Parola kaydı USB'ye yazıldı. Bu dosya parolayı düz metin içerir; USB'yi güvenle sakla.",
                );
            }
            Err(error) => {
                self.encrypt.usb_notice = Some((
                    false,
                    format!("Parola USB'ye kaydedilemedi: {}", error.user_message()),
                ));
            }
        }
    }

    pub fn start_keygen(&mut self, path: PathBuf, ctx: &egui::Context) {
        if self.busy.is_some() {
            return;
        }
        self.keys.error = None;
        self.keys.result = None;
        self.launch(
            ctx,
            BusyKind::Keygen,
            BusyKind::Keygen.detail(),
            move |_reporter| {
                let result = generate_recipient_keypair(&path).and_then(|info| {
                    let public_key = RecipientPublicKey::load(&info.public_key_path)?;
                    Ok(KeygenOutcome { info, public_key })
                });
                match result {
                    Ok(outcome) => WorkerResult::KeygenDone(outcome),
                    Err(error) => WorkerResult::Failed {
                        kind: BusyKind::Keygen,
                        message: error.user_message(),
                    },
                }
            },
        );
    }

    pub fn show_toast(&mut self, text: impl Into<String>) {
        self.toast = Some(Toast {
            text: text.into(),
            expires: Instant::now() + Duration::from_secs(3),
        });
    }

    // ------------------------------------------------------------------
    // Drag & drop and overlays
    // ------------------------------------------------------------------

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|input| {
            input
                .raw
                .dropped_files
                .iter()
                .filter_map(|file| file.path.clone())
                .collect()
        });
        if dropped.is_empty() {
            return;
        }
        if self.busy.is_some() {
            self.show_toast("İşlem sürerken yeni dosya yüklenemez.");
            return;
        }

        for path in dropped {
            let extension = path
                .extension()
                .and_then(|ext| ext.to_str())
                .map(|ext| ext.to_ascii_lowercase());
            match extension.as_deref() {
                Some("dcpub") => {
                    self.set_recipient_key(path);
                    if self.encrypt.recipient.is_some() {
                        self.tab = Tab::Encrypt;
                        self.show_toast("Ortak anahtar yüklendi. Şimdi dosyanı seçebilirsin.");
                    } else {
                        self.tab = Tab::Encrypt;
                        self.show_toast("Ortak anahtar yüklenemedi; ayrıntı ekranda.");
                    }
                }
                Some("dckey") => {
                    self.select_identity_key(path);
                    self.tab = Tab::Decrypt;
                    if self.decrypt.identity_fp.is_some() {
                        self.show_toast("Özel anahtar yüklendi; yalnızca bu cihazda kalır.");
                    } else {
                        self.show_toast("Özel anahtar yüklenemedi; ayrıntı ekranda.");
                    }
                }
                Some("dcastle") => {
                    self.set_decrypt_input(path);
                    self.tab = Tab::Decrypt;
                }
                _ => {
                    if self.tab == Tab::Decrypt {
                        self.set_decrypt_input(path);
                    } else {
                        self.set_encrypt_input(path);
                        self.tab = Tab::Encrypt;
                    }
                }
            }
        }
    }

    fn expire_toast(&mut self) {
        if let Some(toast) = &self.toast {
            if Instant::now() >= toast.expires {
                self.toast = None;
            }
        }
    }

    fn render_overlays(&mut self, ctx: &egui::Context) {
        if let Some(toast) = &self.toast {
            Area::new(Id::new("digcastle_toast"))
                .anchor(Align2::CENTER_BOTTOM, [0.0, -24.0])
                .order(Order::Foreground)
                .interactable(false)
                .show(ctx, |ui| {
                    Frame::new()
                        .fill(CARD_ACTIVE)
                        .stroke(Stroke::new(1.0_f32, tint(CYAN, 130)))
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::symmetric(18, 11))
                        .show(ui, |ui| {
                            ui.set_max_width(520.0);
                            ui.add(
                                Label::new(
                                    RichText::new(&toast.text).font(medium(12.8)).color(TEXT),
                                )
                                .wrap(),
                            );
                        });
                });
        }

        let dragging_files = ctx.input(|input| !input.raw.hovered_files.is_empty());
        if dragging_files {
            Area::new(Id::new("digcastle_drop_overlay"))
                .anchor(Align2::CENTER_TOP, [0.0, 22.0])
                .order(Order::Foreground)
                .interactable(false)
                .show(ctx, |ui| {
                    Frame::new()
                        .fill(CARD_ACTIVE)
                        .stroke(Stroke::new(1.5_f32, CYAN))
                        .corner_radius(CornerRadius::same(14))
                        .inner_margin(Margin::symmetric(22, 12))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("Bırak ve devam et")
                                    .font(semibold(15.0))
                                    .color(TEXT),
                            );
                            ui.label(
                                RichText::new(
                                    "Dosya türüne göre şifreleme veya açma ekranına alınır.",
                                )
                                .font(regular(11.8))
                                .color(MUTED),
                            );
                        });
                });
        }
    }

    // ------------------------------------------------------------------
    // Shared chrome
    // ------------------------------------------------------------------

    fn render_sidebar(&mut self, ctx: &egui::Context) {
        SidePanel::left("digcastle_sidebar")
            .exact_width(254.0)
            .resizable(false)
            .frame(
                Frame::new()
                    .fill(SIDEBAR)
                    .inner_margin(Margin::symmetric(17, 22)),
            )
            .show(ctx, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    paint_logo(ui, 44.0);
                    ui.add_space(2.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(RichText::new("DigCastle").font(semibold(23.0)).color(TEXT));
                        ui.label(
                            RichText::new("POST-KUANTUM KASA")
                                .font(medium(9.2))
                                .color(GOLD),
                        );
                    });
                });

                ui.add_space(28.0);
                ui.label(
                    RichText::new("ÇALIŞMA ALANI")
                        .font(medium(9.8))
                        .color(MUTED_DIM),
                );
                ui.add_space(5.0);

                let tabs = [
                    (Tab::Encrypt, "Şifrele", GOLD, NavIcon::Lock),
                    (Tab::Decrypt, "Şifreyi Çöz", CYAN, NavIcon::Unlock),
                    (Tab::Keys, "Anahtarlar", PINK, NavIcon::Key),
                    (Tab::Audit, "Sistem Denetimi", LIME, NavIcon::ShieldCheck),
                    (Tab::Security, "Güvenlik Modeli", VIOLET, NavIcon::Eye),
                ];
                for (tab, label, accent, icon) in tabs {
                    if nav_button(ui, label, self.tab == tab, accent, icon).clicked() {
                        self.switch_tab(tab, ui.ctx());
                    }
                    ui.add_space(3.0);
                }

                ui.add_space(22.0);
                Frame::new()
                    .fill(CARD_DEEP)
                    .stroke(Stroke::new(1.0_f32, BORDER_SOFT))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let (dot, _) = ui.allocate_exact_size(vec2(10.0, 18.0), Sense::hover());
                            let color = if self.lock_available { GREEN } else { AMBER };
                            ui.painter().circle_filled(
                                egui::pos2(dot.left() + 4.0, dot.center().y),
                                3.8,
                                color,
                            );
                            ui.label(
                                RichText::new("Bellek sertleştirme")
                                    .font(semibold(12.2))
                                    .color(TEXT),
                            );
                        });
                        ui.add_space(3.0);
                        let detail = if self.lock_available {
                            "Anahtarlar kilitli sayfalarda tutulur; serbest bırakılmadan önce sıfırlanır."
                        } else {
                            "Sayfa kilidi bu ortamda sınırlı; anahtarlar yine de kullanımdan sonra sıfırlanır."
                        };
                        ui.add(
                            Label::new(RichText::new(detail).font(regular(11.2)).color(MUTED))
                                .wrap(),
                        );
                        ui.add_space(8.0);
                        hline(ui);
                        ui.add_space(7.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Azami dosya").font(regular(11.0)).color(MUTED_DIM));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new("100 MB")
                                        .font(medium(11.5))
                                        .color(TEXT_SOFT),
                                );
                            });
                        });
                    });

                ui.add_space(10.0);
                let lock_clicked = secondary_button(
                    ui,
                    "Oturumu kilitle",
                    Some(ui.available_width()),
                    self.busy.is_none(),
                )
                .on_hover_text(
                    "Parola alanlarını, formları ve kopyalanan parolayı panodan temizler (Ctrl/Cmd+L)",
                )
                .clicked();
                if let Some(guard) = &self.clipboard_guard {
                    let remaining = guard.remaining_seconds(Instant::now()).max(1);
                    ui.add_space(7.0);
                    ui.horizontal(|ui| {
                        let (dot, _) = ui.allocate_exact_size(vec2(8.0, 16.0), Sense::hover());
                        ui.painter().circle_filled(
                            egui::pos2(dot.left() + 3.0, dot.center().y),
                            3.0,
                            CYAN,
                        );
                        ui.add(
                            Label::new(
                                RichText::new(format!(
                                    "Pano {remaining} sn içinde temizlenecek"
                                ))
                                .font(regular(10.5))
                                .color(CYAN),
                            )
                            .wrap(),
                        );
                    });
                }
                if lock_clicked {
                    self.lock_session(ui.ctx());
                }

                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    ui.label(
                        RichText::new(format!("Sürüm {}  •  Yerel çalışır", crate::APP_VERSION))
                            .font(regular(10.5))
                            .color(MUTED_DIM),
                    );
                    ui.add_space(3.0);
                    ui.label(
                        RichText::new("Telemetri yok  •  Bulut yok  •  Arka kapı yok")
                            .font(regular(10.5))
                            .color(MUTED_DIM),
                    );
                });
            });
    }

    fn render_busy_banner(&self, ui: &mut Ui) {
        let Some(busy) = &self.busy else {
            return;
        };
        Frame::new()
            .fill(CARD_DEEP)
            .stroke(Stroke::new(1.0_f32, tint(CYAN, 85)))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::symmetric(16, 12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.add(Spinner::new().color(CYAN).size(19.0));
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(
                            RichText::new(busy.kind.label())
                                .font(semibold(13.5))
                                .color(TEXT),
                        );
                        ui.add(
                            Label::new(
                                RichText::new(&busy.detail).font(regular(11.5)).color(MUTED),
                            )
                            .wrap(),
                        );
                    });
                    if let Some(progress) = busy.progress {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("{}%", (progress * 100.0).round() as u32))
                                    .font(mono(12.0))
                                    .color(CYAN),
                            );
                        });
                    }
                });
                if let Some(progress) = busy.progress {
                    ui.add_space(8.0);
                    progress_bar(ui, progress, CYAN, 6.0);
                }
            });
        ui.add_space(16.0);
    }

    pub fn reveal_path(&mut self, path: &Path) {
        if let Err(error) = reveal_in_folder(path) {
            self.show_toast(format!("Klasör açılamadı: {error}"));
        }
    }
}

impl Drop for DigCastleApp {
    fn drop(&mut self) {
        if let Some(guard) = self.clipboard_guard.take() {
            let _ = clipboard::clear_if_unchanged(&guard);
        }
        self.encrypt.password.zeroize();
        self.encrypt.confirm.zeroize();
        self.decrypt.password.zeroize();
    }
}

impl eframe::App for DigCastleApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tick_security_timers(ctx);
        self.handle_shortcuts(ctx);
        self.poll_worker(ctx);
        self.handle_dropped_files(ctx);
        self.expire_toast();

        self.render_sidebar(ctx);

        CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(BG)
                    .inner_margin(Margin::symmetric(34, 20)),
            )
            .show(ctx, |ui| {
                ScrollArea::vertical()
                    .id_salt(format!("digcastle_main_scroll_{:?}", self.tab))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let hide_busy_banner = self.tab == Tab::Audit
                            && self
                                .busy
                                .as_ref()
                                .map(|busy| busy.kind == BusyKind::Audit)
                                .unwrap_or(false)
                            || self.tab == Tab::Encrypt
                                && self.encrypt.result.is_some()
                                && self
                                    .busy
                                    .as_ref()
                                    .map(|busy| busy.kind == BusyKind::PostAudit)
                                    .unwrap_or(false);
                        if !hide_busy_banner {
                            self.render_busy_banner(ui);
                        }
                        match self.tab {
                            Tab::Encrypt => self.render_encrypt(ui),
                            Tab::Decrypt => self.render_decrypt(ui),
                            Tab::Keys => self.render_keys(ui),
                            Tab::Audit => self.render_audit(ui),
                            Tab::Security => self.render_security(ui),
                        }
                        ui.add_space(8.0);
                    });
            });

        self.render_overlays(ctx);

        if self.busy.is_some() || self.toast.is_some() {
            ctx.request_repaint_after(Duration::from_millis(80));
        }
    }
}

impl DecryptState {
    pub(super) fn zeroize_password(&mut self) {
        self.password.zeroize();
        self.hide_password();
    }

    pub(super) fn set_password_visibility(&mut self, show: bool) {
        self.show_password = show;
        self.reveal_until = if show {
            Some(Instant::now() + Duration::from_secs(PASSWORD_REVEAL_SECONDS))
        } else {
            None
        };
    }

    pub(super) fn hide_password(&mut self) {
        self.show_password = false;
        self.reveal_until = None;
    }

    pub(super) fn reveal_seconds_remaining(&self, now: Instant) -> u64 {
        self.reveal_until
            .map(|deadline| {
                (deadline.saturating_duration_since(now).as_millis() as u64).div_ceil(1000)
            })
            .unwrap_or(0)
    }
}

/// Opens the operating system's file manager with the given file selected,
/// falling back to opening its parent directory.
pub fn reveal_in_folder(path: &Path) -> Result<(), String> {
    use std::process::Command;

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let argument = format!("/select,\"{}\"", path.display());
        Command::new("explorer.exe")
            .raw_arg(argument)
            .spawn()
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg("-R")
            .arg(path)
            .spawn()
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let directory = path.parent().unwrap_or_else(|| Path::new("."));
        Command::new("xdg-open")
            .arg(directory)
            .spawn()
            .map(|_| ())
            .map_err(|error| error.to_string())
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = path;
        Err("Bu platformda klasör gösterme desteklenmiyor.".into())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{password_strength, DecryptState, EncryptState};

    #[test]
    fn password_strength_rejects_trivial_and_accepts_long_mixed() {
        assert_eq!(password_strength("").label, "Zayıf");
        assert_eq!(password_strength("").fraction, 0.0);
        assert!(!password_strength(&"a".repeat(24)).policy_ok);
        assert!(!password_strength(&"a".repeat(30)).policy_ok);
        assert!(password_strength("Dogru At Pil Hafiye 2026!").policy_ok);
        assert!(password_strength("correct horse battery staple").policy_ok);
    }

    #[test]
    fn revealed_passwords_get_a_deadline_and_hide_helpers_clear_it() {
        let now = Instant::now();
        let mut encrypt = EncryptState::default();
        encrypt.set_password_visibility(true);
        assert!(encrypt.show_password);
        assert!(encrypt.reveal_until.is_some());
        assert!(encrypt.reveal_seconds_remaining(now) <= 15);
        assert!(encrypt.reveal_seconds_remaining(now) >= 14);
        encrypt.hide_passwords();
        assert!(!encrypt.show_password);
        assert!(encrypt.reveal_until.is_none());

        let mut decrypt = DecryptState::default();
        decrypt.password.push_str("gecici-parola");
        decrypt.set_password_visibility(true);
        decrypt.reveal_until = Some(now - Duration::from_millis(1));
        assert_eq!(decrypt.reveal_seconds_remaining(now), 0);
        decrypt.zeroize_password();
        assert!(!decrypt.show_password);
        assert!(decrypt.reveal_until.is_none());
        assert!(decrypt.password.is_empty());
    }
}
