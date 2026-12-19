//! Background task messages and state used by the GUI.

use std::path::PathBuf;

use eframe::egui;

use crate::audit::AuditCheck;
use crate::{ContainerVerification, KeyFileInfo, ProtectionMode, RecipientPublicKey};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BusyKind {
    Encrypt,
    Decrypt,
    Audit,
    PostAudit,
    Keygen,
}

impl BusyKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Encrypt => "Dosya şifreleniyor",
            Self::Decrypt => "Kasa açılıyor",
            Self::Audit => "Sistem denetleniyor",
            Self::PostAudit => "Şifreleme sonrası güvenlik denetimi",
            Self::Keygen => "Anahtar çifti üretiliyor",
        }
    }

    pub fn detail(self) -> &'static str {
        match self {
            Self::Encrypt => "Veriler 1 MB'lık parçalar halinde şifreleniyor.",
            Self::Decrypt => "Parçaların kimlik doğrulaması yapılıyor.",
            Self::Audit => "Salt-okunur sistem kontrolleri çalışıyor; bu birkaç saniye sürebilir.",
            Self::PostAudit => {
                "Kasa doğrulandı; sistem güvenlik göstergeleri otomatik olarak denetleniyor."
            }
            Self::Keygen => "X25519 ve ML-KEM-768 anahtarları güvenli rastgelelikle üretiliyor.",
        }
    }
}

#[derive(Clone, Debug)]
pub struct BusyState {
    pub kind: BusyKind,
    pub progress: Option<f32>,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct OperationSuccess {
    pub input_path: PathBuf,
    pub output_path: PathBuf,
    pub plaintext_len: u64,
    pub container_len: u64,
    pub mode: ProtectionMode,
    pub elapsed_ms: u64,
}

#[derive(Clone, Debug)]
pub struct KeygenOutcome {
    pub info: KeyFileInfo,
    pub public_key: RecipientPublicKey,
}

pub enum WorkerResult {
    Encrypted {
        success: OperationSuccess,
        verification: ContainerVerification,
    },
    Decrypted(OperationSuccess),
    AuditDone(Vec<AuditCheck>),
    PostAuditDone(Vec<AuditCheck>),
    KeygenDone(KeygenOutcome),
    Failed {
        kind: BusyKind,
        message: String,
    },
}

pub enum WorkerMessage {
    Progress { done: u64, total: u64 },
    Stage { detail: String },
    Finished(WorkerResult),
}

/// Sends progress updates back to the UI thread and wakes egui.
#[derive(Clone)]
pub struct Reporter {
    tx: std::sync::mpsc::Sender<WorkerMessage>,
    ctx: egui::Context,
}

impl Reporter {
    pub fn new(tx: std::sync::mpsc::Sender<WorkerMessage>, ctx: egui::Context) -> Self {
        Self { tx, ctx }
    }

    pub fn progress(&self, done: u64, total: u64) {
        let _ = self.tx.send(WorkerMessage::Progress { done, total });
        self.ctx.request_repaint();
    }

    pub fn stage(&self, detail: impl Into<String>) {
        let _ = self.tx.send(WorkerMessage::Stage {
            detail: detail.into(),
        });
        self.ctx.request_repaint();
    }
}
