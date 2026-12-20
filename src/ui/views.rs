//! Screen renderers for DigCastle's five main sections.

use std::path::Path;
use std::time::Instant;

use eframe::egui::{
    self, vec2, Align, Align2, Color32, CornerRadius, Frame, Label, Layout, Margin, RichText,
    Sense, Stroke, StrokeKind, TextEdit, Ui,
};

use crate::audit::{self, report_text, summarize, AuditCheck};
use crate::crypto::format::ProtectionMode;
use crate::{format_bytes, format_fingerprint_hex, MAX_FILE_SIZE};

use super::app::{password_strength, DigCastleApp, PostEncryptAudit, Tab};
use super::theme::*;
use super::widgets::*;
use super::worker::OperationSuccess;

// ---------------------------------------------------------------------------
// Small formatting helpers
// ---------------------------------------------------------------------------

fn file_name_string(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

fn parent_string(path: &Path) -> String {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(|parent| parent.display().to_string())
        .unwrap_or_else(|| "geçerli klasör".into())
}

fn format_elapsed(ms: u64) -> String {
    if ms >= 1000 {
        format!("{:.1} sn", ms as f64 / 1000.0).replace('.', ",")
    } else if ms == 0 {
        "< 1 ms".into()
    } else {
        format!("{ms} ms")
    }
}

fn file_badge(ui: &mut Ui, file_name: &str, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(44.0, 44.0), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(11), tint(color, 24));
    painter.rect_stroke(
        rect.shrink(0.7),
        CornerRadius::same(11),
        Stroke::new(1.0_f32, tint(color, 78)),
        StrokeKind::Inside,
    );
    let label = match file_name.rsplit_once('.') {
        Some((_, ext)) if !ext.is_empty() && ext.len() <= 4 && ext.len() < file_name.len() => {
            ext.to_ascii_uppercase()
        }
        _ => "FILE".to_owned(),
    };
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        mono(10.2),
        color,
    );
}

fn path_box(ui: &mut Ui, title: &str, path: &Path, accent: Color32) {
    Frame::new()
        .fill(INPUT_BG)
        .stroke(Stroke::new(1.0_f32, BORDER_SOFT))
        .corner_radius(CornerRadius::same(11))
        .inner_margin(Margin::symmetric(14, 11))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (dot, _) = ui.allocate_exact_size(vec2(9.0, 16.0), Sense::hover());
                ui.painter().circle_filled(
                    egui::pos2(dot.left() + 3.5, dot.center().y),
                    3.2,
                    accent,
                );
                ui.label(RichText::new(title).font(medium(10.0)).color(MUTED_DIM));
            });
            ui.add_space(2.0);
            ui.add(
                Label::new(
                    RichText::new(path.display().to_string())
                        .font(mono(11.4))
                        .color(TEXT_SOFT),
                )
                .wrap(),
            );
        });
}

fn metric(ui: &mut Ui, label: &str, value: &str, color: Color32) {
    ui.label(RichText::new(label).font(medium(9.6)).color(MUTED_DIM));
    ui.add_space(1.0);
    ui.label(RichText::new(value).font(semibold(19.0)).color(color));
}

fn detail_row(ui: &mut Ui, label: &str, value: &str, value_color: Color32) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).font(regular(12.0)).color(MUTED));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add(Label::new(RichText::new(value).font(regular(12.3)).color(value_color)).wrap());
        });
    });
}

fn big_check(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(54.0, 54.0), Sense::hover());
    let painter = ui.painter_at(rect);
    let center = rect.center();
    painter.circle_filled(center, 26.0, tint(color, 30));
    painter.circle_stroke(center, 26.0, Stroke::new(1.4_f32, tint(color, 150)));
    let stroke = Stroke::new(2.4_f32, color);
    painter.line_segment(
        [center + vec2(-10.0, 1.0), center + vec2(-3.0, 8.0)],
        stroke,
    );
    painter.line_segment(
        [center + vec2(-3.0, 8.0), center + vec2(12.0, -8.0)],
        stroke,
    );
}

// ---------------------------------------------------------------------------
// Encryption
// ---------------------------------------------------------------------------

impl DigCastleApp {
    pub(super) fn render_encrypt(&mut self, ui: &mut Ui) {
        if let Some(success) = self.encrypt.result.clone() {
            self.render_encrypt_success(ui, &success);
            return;
        }

        view_header(
            ui,
            "Dosyanı şifrele",
            "Dosyan cihazından ayrılmaz. Parola veya alıcı anahtarıyla, en fazla 100 MB'lık herhangi bir dosyayı kilitle.",
        );

        let enabled = self.busy.is_none();
        let mut pick_file = false;
        let mut clear_input = false;

        step_header(ui, "1", "Dosyanı seç");
        ui.add_space(8.0);
        if let Some(input) = self.encrypt.input.clone() {
            let size = self.encrypt.file_size.unwrap_or(0);
            let too_big = size > MAX_FILE_SIZE;
            let size_text = if too_big {
                format!("{size} bayt")
            } else {
                format_bytes(size)
            };
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(
                    1.0_f32,
                    if too_big { red_tint(140) } else { BORDER },
                ))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(16))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        file_badge(ui, &file_name_string(&input), if too_big { RED } else { CYAN });
                        ui.add_space(2.0);
                        ui.vertical(|ui| {
                            ui.set_width((ui.available_width() - 178.0).max(140.0));
                            ui.add(
                                Label::new(
                                    RichText::new(file_name_string(&input))
                                        .font(semibold(15.0))
                                        .color(TEXT),
                                )
                                .truncate(),
                            );
                            ui.add(
                                Label::new(
                                    RichText::new(format!(
                                        "{}  •  {}",
                                        size_text,
                                        parent_string(&input)
                                    ))
                                    .font(regular(11.4))
                                    .color(MUTED),
                                )
                                .truncate(),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if secondary_button(ui, "Kaldır", Some(72.0), enabled).clicked() {
                                clear_input = true;
                            }
                            if secondary_button(ui, "Değiştir", Some(86.0), enabled).clicked() {
                                pick_file = true;
                            }
                        });
                    });
                    if too_big {
                        ui.add_space(8.0);
                        ui.add(
                            Label::new(
                                RichText::new(format!(
                                    "Bu dosya 100 MB sınırını aşıyor ({size} bayt). En fazla {MAX_FILE_SIZE} bayt olabilir."
                                ))
                                .font(regular(12.2))
                                .color(RED),
                            )
                            .wrap(),
                        );
                    }
                });
        } else if drop_zone(
            ui,
            "Dosyanı buraya sürükle veya seçmek için tıkla",
            "Herhangi bir dosya türü  •  en fazla 100 MB",
            "Dosya seçme penceresi açılır; hiçbir veri cihazdan çıkmaz",
        )
        .clicked()
            && enabled
        {
            pick_file = true;
        }

        ui.add_space(15.0);
        step_header(ui, "2", "Koruma yöntemini seç");
        ui.add_space(6.0);
        let gap = 12.0;
        let card_width = ((ui.available_width() - gap) / 2.0).max(220.0);
        let mut new_mode = None;
        ui.horizontal(|ui| {
            if choice_card(
                ui,
                card_width,
                self.encrypt.protection == ProtectionMode::Passphrase,
                "Parola ile",
                "Kimseyle anahtar paylaşmadan kilitle. Uzun ve benzersiz bir parola cümlesi seç.",
                "ARGON2ID + AES-256-GCM",
            )
            .clicked()
                && enabled
            {
                new_mode = Some(ProtectionMode::Passphrase);
            }
            ui.add_space(gap);
            if choice_card(
                ui,
                card_width,
                self.encrypt.protection == ProtectionMode::Hybrid,
                "Alıcı anahtarıyla",
                "Yalnızca özel anahtarın sahibi açabilir. Ortak anahtarı paylaşmak güvenlidir.",
                "X25519 + ML-KEM-768 + AES-256-GCM",
            )
            .clicked()
                && enabled
            {
                new_mode = Some(ProtectionMode::Hybrid);
            }
        });
        if let Some(mode) = new_mode {
            if mode != self.encrypt.protection {
                self.encrypt.zeroize_passwords();
                self.encrypt.protection = mode;
                self.encrypt.result = None;
                self.encrypt.error = None;
                self.encrypt.post_audit = PostEncryptAudit::default();
            }
        }

        ui.add_space(10.0);
        match self.encrypt.protection {
            ProtectionMode::Passphrase => self.render_encrypt_password(ui, enabled),
            ProtectionMode::Hybrid => self.render_encrypt_recipient(ui, enabled),
        }

        ui.add_space(15.0);
        step_header(ui, "3", "Kaydet ve kilitle");
        ui.add_space(6.0);
        if let Some(output) = self.encrypt.output.clone() {
            path_box(ui, "KASA DOSYASI", &output, GOLD);
        } else {
            soft_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("Dosya seçildiğinde hedef adı otomatik belirlenir.")
                        .font(regular(12.5))
                        .color(MUTED),
                );
            });
        }
        ui.add_space(7.0);
        caption(
            ui,
            "Mevcut dosyaların üzerine asla yazılmaz. Şifreleme bittikten sonra kasa bütünlüğü ve sistem güvenlik denetimleri otomatik yapılır.",
        );
        ui.add_space(9.0);

        if let Some(error) = self.encrypt.error.clone() {
            error_banner(ui, &error);
            ui.add_space(9.0);
        }

        let can_start = enabled
            && self.encrypt.input.is_some()
            && self
                .encrypt
                .file_size
                .map(|size| size <= MAX_FILE_SIZE)
                .unwrap_or(false)
            && self.encrypt.output.is_some()
            && match self.encrypt.protection {
                ProtectionMode::Passphrase => {
                    !self.encrypt.password.is_empty() && !self.encrypt.confirm.is_empty()
                }
                ProtectionMode::Hybrid => self.encrypt.recipient.is_some(),
            };
        let mut start = false;
        if primary_button(ui, "Dosyayı şifrele", Some(ui.available_width()), can_start).clicked()
        {
            start = true;
        }
        if pick_file {
            self.pick_encrypt_file();
        }
        if clear_input {
            self.encrypt.zeroize_passwords();
            self.encrypt.input = None;
            self.encrypt.output = None;
            self.encrypt.file_size = None;
            self.encrypt.error = None;
            self.encrypt.result = None;
            self.encrypt.post_audit = PostEncryptAudit::default();
        }
        if start {
            self.start_encrypt(ui.ctx());
        }
    }

    fn render_encrypt_password(&mut self, ui: &mut Ui, enabled: bool) {
        let mut request_random = false;
        let mut request_copy = false;
        let mut request_usb = false;
        Frame::new()
            .fill(CARD)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .corner_radius(CornerRadius::same(16))
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                let toggle_label = if self.encrypt.show_password {
                    format!(
                        "Gizle ({} sn)",
                        self.encrypt
                            .reveal_seconds_remaining(Instant::now())
                            .max(1)
                    )
                } else {
                    "Göster".to_owned()
                };
                let mut changed = false;
                ui.columns(2, |cols| {
                    cols[0].horizontal(|ui| {
                        ui.set_min_height(28.0);
                        ui.label(
                            RichText::new("Parola")
                                .font(medium(12.2))
                                .color(TEXT_SOFT),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if tiny_button(ui, &toggle_label).clicked() {
                                let show = !self.encrypt.show_password;
                                self.encrypt.set_password_visibility(show);
                            }
                            if tiny_button(ui, "Rastgele öner")
                                .on_hover_text(
                                    "40 karakterlik, büyük/küçük harf, rakam ve simge içeren kriptografik rastgele parola üretir",
                                )
                                .clicked()
                                && enabled
                            {
                                request_random = true;
                            }
                        });
                    });
                    if cols[0]
                        .add_enabled(
                            enabled,
                            TextEdit::singleline(&mut self.encrypt.password)
                                .password(!self.encrypt.show_password)
                                .hint_text("En az 25 karakterlik güçlü bir parola")
                                .font(regular(15.0))
                                .margin(Margin::symmetric(12, 9))
                                .desired_width(f32::INFINITY),
                        )
                        .changed()
                    {
                        changed = true;
                    }

                    cols[1].horizontal(|ui| {
                        ui.set_min_height(28.0);
                        ui.label(
                            RichText::new("Parolayı doğrula")
                                .font(medium(12.2))
                                .color(TEXT_SOFT),
                        );
                    });
                    if cols[1]
                        .add_enabled(
                            enabled,
                            TextEdit::singleline(&mut self.encrypt.confirm)
                                .password(!self.encrypt.show_password)
                                .hint_text("Parolayı yeniden girin")
                                .font(regular(15.0))
                                .margin(Margin::symmetric(12, 9))
                                .desired_width(f32::INFINITY),
                        )
                        .changed()
                    {
                        changed = true;
                    }
                });
                if changed {
                    self.encrypt.error = None;
                    self.encrypt.usb_notice = None;
                }

                let strength = password_strength(&self.encrypt.password);
                if !self.encrypt.password.is_empty() {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("Parola gücü: {}", strength.label))
                                .font(medium(11.8))
                                .color(strength.color),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if tiny_button(ui, "USB'ye kaydet")
                                .on_hover_text(
                                    "Parolayı seçtiğin USB klasörüne düz metin bir kayıt dosyası olarak yazar",
                                )
                                .clicked()
                                && enabled
                            {
                                request_usb = true;
                            }
                            if tiny_button(ui, "Kopyala")
                                .on_hover_text("Parolayı panoya kopyalar")
                                .clicked()
                                && enabled
                            {
                                request_copy = true;
                            }
                        });
                    });
                    ui.add_space(3.0);
                    progress_bar(ui, strength.fraction, strength.color, 5.0);
                    ui.add_space(4.0);
                    ui.add(
                        Label::new(
                            RichText::new(strength.hint)
                                .font(regular(11.3))
                                .color(MUTED),
                        )
                        .wrap(),
                    );
                } else {
                    ui.add_space(5.0);
                    caption(
                        ui,
                        "En az 25 karakter gerekir. İstersen \"Rastgele öner\" ile 40 karakterlik güçlü bir parola üret ve USB'ne kaydet.",
                    );
                }

                if !self.encrypt.confirm.is_empty() {
                    ui.add_space(3.0);
                    if self.encrypt.confirm == self.encrypt.password {
                        ui.label(
                            RichText::new("Parolalar eşleşiyor")
                                .font(regular(11.6))
                                .color(GREEN),
                        );
                    } else {
                        ui.label(
                            RichText::new("Parolalar henüz eşleşmiyor")
                                .font(regular(11.6))
                                .color(AMBER),
                        );
                    }
                }
                if let Some((ok, message)) = self.encrypt.usb_notice.clone() {
                    ui.add_space(7.0);
                    if ok {
                        success_banner(ui, &message);
                    } else {
                        error_banner(ui, &message);
                    }
                }
                ui.add_space(7.0);
                ui.add(
                    Label::new(
                        RichText::new(
                            "Parolan bu cihazdan çıkmaz ve kasaya yazılmaz. Anahtar türetimi Argon2id ile 256 MiB bellek ve 4 tur kullanır. USB'ye kaydetme yalnızca senin seçtiğin klasöre düz metin bir kayıt yazar; bu dosyayı güvenle sakla.",
                        )
                        .font(regular(11.3))
                        .color(MUTED),
                    )
                    .wrap(),
                );
            });
        if request_random && enabled {
            self.generate_password_suggestion();
            return;
        }
        if request_copy && enabled {
            self.copy_password_to_clipboard(ui.ctx());
        }
        if request_usb && enabled {
            self.pick_usb_folder_and_export();
        }
    }

    fn render_encrypt_recipient(&mut self, ui: &mut Ui, enabled: bool) {
        let mut pick_key = false;
        let mut clear_key = false;
        Frame::new()
            .fill(CARD)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .corner_radius(CornerRadius::same(16))
            .inner_margin(Margin::same(20))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                if let (Some(path), Some(recipient)) =
                    (self.encrypt.recipient_path.clone(), self.encrypt.recipient.clone())
                {
                    ui.horizontal(|ui| {
                        file_badge(ui, "public key", GREEN);
                        ui.add_space(2.0);
                        ui.vertical(|ui| {
                            ui.set_width((ui.available_width() - 180.0).max(140.0));
                            ui.add(
                                Label::new(
                                    RichText::new(file_name_string(&path))
                                        .font(semibold(14.8))
                                        .color(TEXT),
                                )
                                .truncate(),
                            );
                            ui.label(
                                RichText::new("Ortak anahtar yüklendi")
                                    .font(regular(11.5))
                                    .color(GREEN),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if secondary_button(ui, "Kaldır", Some(72.0), enabled).clicked() {
                                clear_key = true;
                            }
                            if secondary_button(ui, "Değiştir", Some(86.0), enabled).clicked() {
                                pick_key = true;
                            }
                        });
                    });
                    ui.add_space(11.0);
                    ui.label(
                        RichText::new("ALICI PARMAK İZİ")
                            .font(medium(9.6))
                            .color(MUTED_DIM),
                    );
                    ui.add_space(2.0);
                    mono_text(ui, &recipient.fingerprint_hex(), 11.5, CYAN);
                    ui.add_space(7.0);
                    caption(
                        ui,
                        "Bu parmak izini güvendiğin bir kanaldan doğrula. Şifrelemek için yalnızca ortak anahtar gerekir.",
                    );
                } else {
                    ui.add(
                        Label::new(
                            RichText::new(
                                "Dosya, yalnızca ortak anahtarın sahibi olan kişi tarafından açılabilir. Bir kez seçtiğin anahtarı tekrar kullanabilirsin.",
                            )
                            .font(regular(13.0))
                            .color(TEXT_SOFT),
                        )
                        .wrap(),
                    );
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if secondary_button(ui, "Ortak anahtar seç (.dcpub)", None, enabled).clicked()
                        {
                            pick_key = true;
                        }
                        ui.add_space(4.0);
                        if secondary_button(ui, "Anahtar oluştur", None, enabled).clicked() {
                            self.tab = Tab::Keys;
                        }
                    });
                    ui.add_space(8.0);
                    caption(
                        ui,
                        "Yalnızca .dcpub dosyasını paylaşın; .dckey dosyanız gizli kalmalıdır.",
                    );
                }
                if let Some(error) = self.encrypt.recipient_error.clone() {
                    ui.add_space(10.0);
                    error_banner(ui, &error);
                }
            });
        if pick_key {
            self.pick_recipient_key();
        }
        if clear_key {
            self.encrypt.recipient = None;
            self.encrypt.recipient_path = None;
            self.encrypt.recipient_error = None;
        }
    }

    fn render_encrypt_success(&mut self, ui: &mut Ui, success: &OperationSuccess) {
        view_header(
            ui,
            "Kasa hazır",
            "Dosyan şifrelendi; kasa bütünlüğü doğrulandı ve şifreleme sonrası güvenlik denetimleri başlatıldı.",
        );
        let mut reveal = false;
        let mut another = false;
        let mut open_now = false;
        Frame::new()
            .fill(Color32::from_rgb(12, 31, 42))
            .stroke(Stroke::new(1.0_f32, green_tint(110)))
            .corner_radius(CornerRadius::same(18))
            .inner_margin(Margin::same(26))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                big_check(ui, GREEN);
                ui.add_space(12.0);
                ui.label(
                    RichText::new("Dosya şifrelendi")
                        .font(semibold(25.0))
                        .color(TEXT),
                );
                ui.add_space(3.0);
                ui.add(
                    Label::new(
                        RichText::new(format!(
                            "{} artık bir DigCastle kasası. İçerik yalnızca doğru anahtarla açılabilir.",
                            file_name_string(&success.input_path)
                        ))
                        .font(regular(13.2))
                        .color(MUTED),
                    )
                    .wrap(),
                );
                ui.add_space(16.0);
                Frame::new()
                    .fill(INPUT_BG)
                    .stroke(Stroke::new(1.0_f32, BORDER_SOFT))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(16))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        detail_row(ui, "Girdi", &file_name_string(&success.input_path), TEXT_SOFT);
                        ui.add_space(6.0);
                        detail_row(
                            ui,
                            "Koruma",
                            success.mode.algorithm_label(),
                            if success.mode == ProtectionMode::Hybrid { CYAN } else { GOLD },
                        );
                        ui.add_space(6.0);
                        detail_row(
                            ui,
                            "Boyut",
                            &format!(
                                "{} » {}",
                                format_bytes(success.plaintext_len),
                                format_bytes(success.container_len)
                            ),
                            TEXT_SOFT,
                        );
                        ui.add_space(6.0);
                        detail_row(ui, "Süre", &format_elapsed(success.elapsed_ms), TEXT_SOFT);
                        ui.add_space(10.0);
                        ui.add(
                            Label::new(
                                RichText::new("KASA DOSYASI")
                                    .font(medium(9.6))
                                    .color(MUTED_DIM),
                            )
                            .selectable(false),
                        );
                        ui.add_space(3.0);
                        mono_text(
                            ui,
                            &success.output_path.display().to_string(),
                            11.5,
                            TEXT_SOFT,
                        );
                    });
                if let Some((ok, message)) = self.encrypt.usb_notice.clone() {
                    ui.add_space(12.0);
                    if ok {
                        info_banner(ui, &message);
                    } else {
                        warning_banner(ui, "Parola USB'ye kaydedilemedi", &message);
                    }
                } else {
                    ui.add_space(9.0);
                    ui.add(
                        Label::new(
                            RichText::new(
                                "Parolanı güvenli bir yere kaydetmediysen bu kasa açılamaz. DigCastle başarıdan sonra parolayı bellekte tutmaz.",
                            )
                            .font(regular(11.4))
                            .color(MUTED),
                        )
                        .wrap(),
                    );
                }
                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    if primary_button(ui, "Klasörde göster", Some(176.0), true).clicked() {
                        reveal = true;
                    }
                    if secondary_button(ui, "Yeni dosya şifrele", Some(168.0), true).clicked() {
                        another = true;
                    }
                });
                ui.add_space(7.0);
                if secondary_button(ui, "Bu kasayı şimdi aç", None, true).clicked() {
                    open_now = true;
                }
            });
        ui.add_space(14.0);
        self.render_post_encrypt_audit(ui);
        if reveal {
            self.reveal_path(&success.output_path);
        }
        if another {
            self.reset_encrypt();
        }
        if open_now {
            self.set_decrypt_input(success.output_path.clone());
            self.tab = Tab::Decrypt;
        }
    }

    fn render_post_encrypt_audit(&mut self, ui: &mut Ui) {
        let Some(verification) = self.encrypt.post_audit.verification.clone() else {
            return;
        };
        let post = self.encrypt.post_audit.clone();
        let mut open_audit = false;
        let mut retry = false;

        Frame::new()
            .fill(Color32::from_rgb(13, 25, 43))
            .stroke(Stroke::new(1.0_f32, cyan_tint(70)))
            .corner_radius(CornerRadius::same(18))
            .inner_margin(Margin::same(20))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (dot, _) = ui.allocate_exact_size(vec2(14.0, 22.0), Sense::hover());
                    ui.painter().circle_filled(
                        egui::pos2(dot.left() + 4.5, dot.center().y),
                        4.5,
                        GREEN,
                    );
                    ui.label(
                        RichText::new("Şifreleme sonrası güvenlik denetimi")
                            .font(semibold(16.0))
                            .color(TEXT),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        tag(ui, "OTOMATİK", CYAN);
                    });
                });
                ui.add_space(10.0);

                let verification_text = if verification.full_authentication {
                    format!(
                        "Kasa bütünlüğü — TAM DOĞRULAMA: {} parça, parola ile yeniden açılarak AEAD etiketleri doğrulandı. Düz metin diske yazılmadı.",
                        verification.info.chunks
                    )
                } else {
                    format!(
                        "Kasa yapısı — {} parça, {}-baytlık başlık, parça çerçeveleri ve tam dosya boyu doğrulandı. İçerik etiketleri alıcının özel anahtarıyla açarken ayrıca doğrulanır.",
                        verification.info.chunks, verification.info.header_len
                    )
                };
                success_banner(ui, &verification_text);
                ui.add_space(10.0);

                if post.system_done {
                    if let Some(error) = &post.system_error {
                        warning_banner(ui, "Sistem denetimi tamamlanamadı", error);
                        if secondary_button(ui, "Denetimi yeniden dene", None, true).clicked() {
                            retry = true;
                        }
                    } else {
                        let summary = summarize(&post.system_checks);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Sistem güvenlik göstergeleri")
                                    .font(semibold(13.5))
                                    .color(TEXT),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "{} geçti  •  {} uyarı  •  {} kritik  •  {} bilinmiyor",
                                        summary.passed,
                                        summary.warnings,
                                        summary.failed,
                                        summary.unknown
                                    ))
                                    .font(regular(11.3))
                                    .color(MUTED),
                                );
                            });
                        });
                        ui.add_space(5.0);
                        for check in &post.system_checks {
                            let (accent, _) = status_color(check.status);
                            ui.horizontal(|ui| {
                                let (dot, _) =
                                    ui.allocate_exact_size(vec2(12.0, 19.0), Sense::hover());
                                ui.painter().circle_filled(
                                    egui::pos2(dot.left() + 3.5, dot.center().y),
                                    3.4,
                                    accent,
                                );
                                ui.label(
                                    RichText::new(&check.title)
                                        .font(regular(12.2))
                                        .color(TEXT_SOFT),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(check.status.label())
                                            .font(medium(11.0))
                                            .color(accent),
                                    );
                                });
                            });
                        }
                        ui.add_space(6.0);
                        if tiny_button(ui, "Tüm denetim raporunu aç").clicked() {
                            open_audit = true;
                        }
                    }
                } else {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().color(CYAN).size(15.0));
                        ui.add(
                            Label::new(
                                RichText::new("Sistem güvenlik denetimi arka planda çalışıyor…")
                                    .font(regular(12.2))
                                    .color(TEXT_SOFT),
                            )
                            .wrap(),
                        );
                    });
                }
                ui.add_space(6.0);
                caption(
                    ui,
                    "Bu kontroller salt-okunur sistem göstergeleridir; bağımsız güvenlik sertifikasyonu değildir. Ayrıntılar Sistem Denetimi sekmesinde.",
                );
            });

        if open_audit {
            self.tab = Tab::Audit;
        }
        if retry {
            self.start_post_audit(ui.ctx());
        }
    }

    // ------------------------------------------------------------------
    // Decryption
    // ------------------------------------------------------------------

    pub(super) fn render_decrypt(&mut self, ui: &mut Ui) {
        if let Some(success) = self.decrypt.result.clone() {
            self.render_decrypt_success(ui, &success);
            return;
        }

        view_header(
            ui,
            "Kasayı aç",
            "Şifreli dosyanı seç; doğru parolayı veya eşleşen özel anahtarı gir. Parola ve anahtarın cihazından çıkmaz.",
        );

        let enabled = self.busy.is_none();
        let mut pick_file = false;
        let mut clear_file = false;

        step_header(ui, "1", "Kasa dosyanı seç");
        ui.add_space(8.0);
        if let Some(input) = self.decrypt.input.clone() {
            let info = self.decrypt.info.clone();
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(16))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        file_badge(ui, &file_name_string(&input), GOLD);
                        ui.add_space(2.0);
                        ui.vertical(|ui| {
                            ui.set_width((ui.available_width() - 178.0).max(140.0));
                            ui.add(
                                Label::new(
                                    RichText::new(file_name_string(&input))
                                        .font(semibold(15.0))
                                        .color(TEXT),
                                )
                                .truncate(),
                            );
                            let subtitle = match &info {
                                Some(info) => format!(
                                    "{}  •  {}",
                                    format_bytes(info.container_len),
                                    parent_string(&input)
                                ),
                                None => {
                                    format!("Kasa başlığı okunamadı  •  {}", parent_string(&input))
                                }
                            };
                            ui.add(
                                Label::new(
                                    RichText::new(subtitle).font(regular(11.4)).color(MUTED),
                                )
                                .truncate(),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if secondary_button(ui, "Kaldır", Some(72.0), enabled).clicked() {
                                clear_file = true;
                            }
                            if secondary_button(ui, "Değiştir", Some(86.0), enabled).clicked() {
                                pick_file = true;
                            }
                        });
                    });
                });
        } else if drop_zone(
            ui,
            "Kasa dosyasını buraya sürükle veya seçmek için tıkla",
            "DigCastle .dcastle dosyaları",
            "Parola veya alıcı anahtarı bu adımda istenmez",
        )
        .clicked()
            && enabled
        {
            pick_file = true;
        }

        if let Some(error) = self.decrypt.info_error.clone() {
            ui.add_space(10.0);
            error_banner(ui, &error);
        }

        if let Some(info) = self.decrypt.info.clone() {
            ui.add_space(10.0);
            render_container_info(ui, &info);
        }

        ui.add_space(15.0);
        step_header(ui, "2", "Kilidi aç");
        ui.add_space(6.0);
        let mut pick_identity = false;
        let mut clear_identity = false;
        let mut expected_fp = None;

        if let Some(info) = self.decrypt.info.clone() {
            match info.mode {
                ProtectionMode::Passphrase => {
                    Frame::new()
                        .fill(CARD)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .corner_radius(CornerRadius::same(16))
                        .inner_margin(Margin::same(20))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            let toggle_label = if self.decrypt.show_password {
                                format!(
                                    "Gizle ({} sn)",
                                    self.decrypt
                                        .reveal_seconds_remaining(Instant::now())
                                        .max(1)
                                )
                            } else {
                                "Göster".to_owned()
                            };
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Parola")
                                        .font(medium(12.2))
                                        .color(TEXT_SOFT),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if tiny_button(ui, &toggle_label).clicked() {
                                        let show = !self.decrypt.show_password;
                                        self.decrypt.set_password_visibility(show);
                                    }
                                });
                            });
                            let response = ui.add_enabled(
                                enabled,
                                TextEdit::singleline(&mut self.decrypt.password)
                                    .password(!self.decrypt.show_password)
                                    .hint_text("Bu kasanın parolası")
                                    .font(regular(15.0))
                                    .margin(Margin::symmetric(12, 10))
                                    .desired_width(f32::INFINITY),
                            );
                            if response.changed() {
                                self.decrypt.error = None;
                            }
                            ui.add_space(8.0);
                            caption(
                                ui,
                                "Parola yalnızca bu cihazda denenir. Yanlışsa hiçbir çıktı oluşturulmaz; geçici dosya silinir.",
                            );
                        });
                }
                ProtectionMode::Hybrid => {
                    expected_fp = info.recipient_fingerprint;
                    let identity_path = self.decrypt.identity_path.clone();
                    let identity_fp = self.decrypt.identity_fp;
                    Frame::new()
                        .fill(CARD)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .corner_radius(CornerRadius::same(16))
                        .inner_margin(Margin::same(20))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            if let (Some(path), Some(fingerprint)) = (identity_path, identity_fp) {
                                ui.horizontal(|ui| {
                                    file_badge(ui, "private key", CYAN);
                                    ui.add_space(2.0);
                                    ui.vertical(|ui| {
                                        ui.set_width((ui.available_width() - 180.0).max(140.0));
                                        ui.add(
                                            Label::new(
                                                RichText::new(file_name_string(&path))
                                                    .font(semibold(14.8))
                                                    .color(TEXT),
                                            )
                                            .truncate(),
                                        );
                                        ui.label(
                                            RichText::new("Özel anahtar bu cihazda")
                                                .font(regular(11.5))
                                                .color(GREEN),
                                        );
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if secondary_button(ui, "Kaldır", Some(72.0), enabled)
                                            .clicked()
                                        {
                                            clear_identity = true;
                                        }
                                        if secondary_button(ui, "Değiştir", Some(86.0), enabled)
                                            .clicked()
                                        {
                                            pick_identity = true;
                                        }
                                    });
                                });
                                ui.add_space(11.0);
                                ui.label(
                                    RichText::new("ANAHTAR PARMAK İZİ")
                                        .font(medium(9.6))
                                        .color(MUTED_DIM),
                                );
                                ui.add_space(2.0);
                                mono_text(ui, &format_fingerprint_hex(&fingerprint), 11.5, CYAN);
                                ui.add_space(10.0);
                                if expected_fp == Some(fingerprint) {
                                    success_banner(ui, "Bu kasa seçilen anahtarla açılabilir.");
                                } else {
                                    error_banner(
                                        ui,
                                        "Bu özel anahtar, kasanın alıcısıyla eşleşmiyor. Doğru .dckey dosyasını seçin.",
                                    );
                                }
                            } else {
                                ui.add(
                                    Label::new(
                                        RichText::new(
                                            "Bu kasa bir alıcı anahtarıyla şifrelenmiş. Açmak için kasanın alıcısına ait .dckey dosyasını seç.",
                                        )
                                        .font(regular(13.0))
                                        .color(TEXT_SOFT),
                                    )
                                    .wrap(),
                                );
                                ui.add_space(12.0);
                                if secondary_button(ui, "Özel anahtar seç (.dckey)", None, enabled)
                                    .clicked()
                                {
                                    pick_identity = true;
                                }
                                if let Some(expected) = expected_fp {
                                    ui.add_space(10.0);
                                    ui.label(
                                        RichText::new("KASANIN ALICISI")
                                            .font(medium(9.6))
                                            .color(MUTED_DIM),
                                    );
                                    ui.add_space(2.0);
                                    mono_text(ui, &format_fingerprint_hex(&expected), 11.3, MUTED);
                                    caption(
                                        ui,
                                        "Parmak izi, seçeceğin özel anahtarın ortak kısmıyla aynı olmalıdır.",
                                    );
                                }
                            }
                            if let Some(error) = self.decrypt.identity_error.clone() {
                                ui.add_space(10.0);
                                error_banner(ui, &error);
                            }
                        });
                }
            }
        } else {
            soft_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("Geçerli bir kasa başlığı okunduktan sonra parola veya alıcı anahtarı istenir.")
                        .font(regular(12.7))
                        .color(MUTED),
                );
            });
        }

        ui.add_space(15.0);
        step_header(ui, "3", "Hedefi doğrula ve aç");
        ui.add_space(6.0);
        if let Some(output) = self.decrypt.output.clone() {
            path_box(ui, "AÇILACAK DOSYA", &output, GREEN);
        } else {
            soft_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("Hedef adı, kasa başlığı okunduktan sonra otomatik belirlenir.")
                        .font(regular(12.5))
                        .color(MUTED),
                );
            });
        }
        ui.add_space(7.0);
        caption(
            ui,
            "Mevcut dosyaların üzerine asla yazılmaz. Tüm parçalar doğrulanmadan hedef dosya oluşmaz.",
        );
        ui.add_space(9.0);

        if let Some(error) = self.decrypt.error.clone() {
            error_banner(ui, &error);
            ui.add_space(9.0);
        }

        let info_mode = self.decrypt.info.as_ref().map(|info| info.mode);
        let can_start = enabled
            && self.decrypt.info.is_some()
            && self.decrypt.output.is_some()
            && match info_mode {
                Some(ProtectionMode::Passphrase) => !self.decrypt.password.is_empty(),
                Some(ProtectionMode::Hybrid) => {
                    expected_fp.is_some() && expected_fp == self.decrypt.identity_fp
                }
                None => false,
            };
        let mut start = false;
        if primary_button(ui, "Kasayı aç", Some(ui.available_width()), can_start).clicked() {
            start = true;
        }
        if pick_file {
            self.pick_decrypt_file();
        }
        if clear_file {
            self.decrypt.zeroize_password();
            self.decrypt.input = None;
            self.decrypt.output = None;
            self.decrypt.info = None;
            self.decrypt.info_error = None;
            self.decrypt.result = None;
            self.decrypt.error = None;
        }
        if pick_identity {
            self.pick_identity_key();
        }
        if clear_identity {
            self.decrypt.identity_path = None;
            self.decrypt.identity_fp = None;
            self.decrypt.identity_error = None;
            self.decrypt.error = None;
        }
        if start {
            self.start_decrypt(ui.ctx());
        }
    }

    fn render_decrypt_success(&mut self, ui: &mut Ui, success: &OperationSuccess) {
        view_header(
            ui,
            "Kasa açıldı",
            "Tüm parçaların kimlik doğrulaması başarılı. Düz metin dosyası güvenle kaydedildi.",
        );
        let mut reveal = false;
        let mut another = false;
        let mut encrypt_new = false;
        Frame::new()
            .fill(Color32::from_rgb(12, 31, 42))
            .stroke(Stroke::new(1.0_f32, green_tint(110)))
            .corner_radius(CornerRadius::same(18))
            .inner_margin(Margin::same(26))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                big_check(ui, GREEN);
                ui.add_space(12.0);
                ui.label(
                    RichText::new("İçerik doğrulandı ve açıldı")
                        .font(semibold(24.0))
                        .color(TEXT),
                );
                ui.add_space(3.0);
                ui.add(
                    Label::new(
                        RichText::new(format!(
                            "{} dosyası orijinal haliyle geri yüklendi.",
                            file_name_string(&success.output_path)
                        ))
                        .font(regular(13.2))
                        .color(MUTED),
                    )
                    .wrap(),
                );
                ui.add_space(16.0);
                Frame::new()
                    .fill(INPUT_BG)
                    .stroke(Stroke::new(1.0_f32, BORDER_SOFT))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(16))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        detail_row(
                            ui,
                            "Kaynak kasa",
                            &file_name_string(&success.input_path),
                            TEXT_SOFT,
                        );
                        ui.add_space(6.0);
                        detail_row(
                            ui,
                            "Koruma",
                            success.mode.algorithm_label(),
                            if success.mode == ProtectionMode::Hybrid {
                                CYAN
                            } else {
                                GOLD
                            },
                        );
                        ui.add_space(6.0);
                        detail_row(
                            ui,
                            "Boyut",
                            &format!(
                                "{} » {}",
                                format_bytes(success.container_len),
                                format_bytes(success.plaintext_len)
                            ),
                            TEXT_SOFT,
                        );
                        ui.add_space(6.0);
                        detail_row(ui, "Süre", &format_elapsed(success.elapsed_ms), TEXT_SOFT);
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new("AÇILAN DOSYA")
                                .font(medium(9.6))
                                .color(MUTED_DIM),
                        );
                        ui.add_space(3.0);
                        mono_text(
                            ui,
                            &success.output_path.display().to_string(),
                            11.5,
                            TEXT_SOFT,
                        );
                    });
                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    if primary_button(ui, "Klasörde göster", Some(176.0), true).clicked() {
                        reveal = true;
                    }
                    if secondary_button(ui, "Başka kasa aç", Some(156.0), true).clicked() {
                        another = true;
                    }
                });
                ui.add_space(7.0);
                if secondary_button(ui, "Yeni bir dosya şifrele", None, true).clicked() {
                    encrypt_new = true;
                }
            });
        if reveal {
            self.reveal_path(&success.output_path);
        }
        if another {
            self.reset_decrypt();
        }
        if encrypt_new {
            self.reset_encrypt();
            self.tab = Tab::Encrypt;
        }
    }

    // ------------------------------------------------------------------
    // Keys
    // ------------------------------------------------------------------

    pub(super) fn render_keys(&mut self, ui: &mut Ui) {
        view_header(
            ui,
            "Anahtarlar",
            "Hibrit alıcı anahtarlarıyla dosyayı açacak kişiyi seç. Ortak anahtar paylaşılabilir; özel anahtar yalnızca sende kalır.",
        );
        let enabled = self.busy.is_none();
        let mut generate = false;
        let mut use_key = false;
        let mut reveal: Option<std::path::PathBuf> = None;

        if let Some(outcome) = self.keys.result.clone() {
            Frame::new()
                .fill(Color32::from_rgb(12, 31, 42))
                .stroke(Stroke::new(1.0_f32, green_tint(110)))
                .corner_radius(CornerRadius::same(18))
                .inner_margin(Margin::same(22))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        big_check(ui, GREEN);
                        ui.add_space(4.0);
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("Anahtar çiftin hazır")
                                    .font(semibold(21.0))
                                    .color(TEXT),
                            );
                            ui.label(
                                RichText::new("Bir ortak anahtar ve onun gizli eşi oluşturuldu.")
                                    .font(regular(12.6))
                                    .color(MUTED),
                            );
                        });
                    });
                    ui.add_space(14.0);
                    ui.label(
                        RichText::new("PARMAK İZİ")
                            .font(medium(9.6))
                            .color(MUTED_DIM),
                    );
                    ui.add_space(2.0);
                    mono_text(ui, &outcome.info.fingerprint_hex, 11.8, CYAN);
                    ui.add_space(12.0);
                    path_box(ui, "ORTAK ANAHTAR (.DCPUB) — PAYLAŞILABİLİR", &outcome.info.public_key_path, GREEN);
                    ui.add_space(8.0);
                    path_box(ui, "ÖZEL ANAHTAR (.DCKEY) — GİZLİ TUT", &outcome.info.private_key_path, AMBER);
                    ui.add_space(10.0);
                    warning_banner(
                        ui,
                        "Özel anahtarını yedekle ve kimseyle paylaşma",
                        "Bu .dckey dosyasını kaybedersen bu anahtarla şifrelenmiş hiçbir dosya geri açılamaz. DigCastle parola veya anahtar kurtarma hizmeti sunmaz.",
                    );
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if primary_button(ui, "Bu anahtarla şifrele", Some(194.0), enabled).clicked()
                        {
                            use_key = true;
                        }
                        if secondary_button(ui, "Klasörde göster", Some(156.0), enabled).clicked()
                        {
                            reveal = Some(outcome.info.public_key_path.clone());
                        }
                    });
                });
            ui.add_space(16.0);
        }

        Frame::new()
            .fill(CARD)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .corner_radius(CornerRadius::same(16))
            .inner_margin(Margin::same(22))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.columns(2, |cols| {
                    cols[0].label(
                        RichText::new("Yeni bir alıcı kimliği")
                            .font(semibold(19.0))
                            .color(TEXT),
                    );
                    cols[0].add_space(5.0);
                    cols[0].add(
                        Label::new(
                            RichText::new(
                                "Bir .dckey + .dcpub çifti oluştur. Ortak anahtarı sana dosya göndermek isteyenlere verebilirsin; dosyaları yalnızca özel anahtarın açar.",
                            )
                            .font(regular(12.8))
                            .color(TEXT_SOFT),
                        )
                        .wrap(),
                    );
                    cols[0].add_space(12.0);
                    let key_button_width = cols[0].available_width();
                    if primary_button(
                        &mut cols[0],
                        "Anahtar çifti oluştur",
                        Some(key_button_width),
                        enabled,
                    )
                    .clicked()
                    {
                        generate = true;
                    }
                    cols[0].add_space(8.0);
                    cols[0].add(
                        Label::new(
                            RichText::new("Kaydetme konumunu ve adı sen seçersin.")
                                .font(regular(11.2))
                                .color(MUTED_DIM),
                        )
                        .wrap(),
                    );

                    cols[1].add_space(2.0);
                    for (number, title, body) in [
                        ("1", "Alıcı anahtarı üret", "Gizli .dckey ve paylaşılabilir .dcpub oluşur."),
                        ("2", "Ortak anahtarla şifrele", "Gönderen kişi yalnızca .dcpub dosyasına ihtiyaç duyar."),
                        ("3", "Özel anahtarla aç", "Yalnızca .dckey sahibi içeriği geri açabilir."),
                    ] {
                        cols[1].horizontal(|ui| {
                            Frame::new()
                                .fill(gold_tint(24))
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(Margin::symmetric(8, 3))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(number)
                                            .font(semibold(11.5))
                                            .color(GOLD),
                                    );
                                });
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                ui.label(
                                    RichText::new(title)
                                        .font(medium(12.8))
                                        .color(TEXT),
                                );
                                ui.add(
                                    Label::new(RichText::new(body).font(regular(11.3)).color(MUTED))
                                        .wrap(),
                                );
                            });
                        });
                        cols[1].add_space(8.0);
                    }
                });
            });

        if let Some(error) = self.keys.error.clone() {
            ui.add_space(10.0);
            error_banner(ui, &error);
        }

        ui.add_space(16.0);
        ui.columns(2, |cols| {
            Frame::new()
                .fill(Color32::from_rgb(13, 25, 43))
                .stroke(Stroke::new(1.0_f32, green_tint(55)))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(16))
                .show(&mut cols[0], |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("ORTAK ANAHTAR")
                            .font(medium(9.8))
                            .color(GREEN),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(".dcpub")
                            .font(semibold(18.0))
                            .color(TEXT),
                    );
                    ui.add_space(4.0);
                    ui.add(
                        Label::new(
                            RichText::new("Paylaşmak güvenlidir. Başkaları bu anahtarla sana dosya şifreleyebilir; senin dosyalarını açamaz.")
                                .font(regular(11.8))
                                .color(MUTED),
                        )
                        .wrap(),
                    );
                });
            Frame::new()
                .fill(Color32::from_rgb(13, 25, 43))
                .stroke(Stroke::new(1.0_f32, amber_tint(65)))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(16))
                .show(&mut cols[1], |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("ÖZEL ANAHTAR")
                            .font(medium(9.8))
                            .color(AMBER),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(".dckey")
                            .font(semibold(18.0))
                            .color(TEXT),
                    );
                    ui.add_space(4.0);
                    ui.add(
                        Label::new(
                            RichText::new("Asla paylaşma. Bu dosyanın bir kopyası, anahtarına bağlı tüm kasaları açabilir; güvenli bir yedekte sakla.")
                                .font(regular(11.8))
                                .color(MUTED),
                        )
                        .wrap(),
                    );
                });
        });

        if generate {
            self.pick_keygen_path(ui.ctx());
        }
        if use_key {
            if let Some(outcome) = self.keys.result.clone() {
                self.encrypt.recipient = Some(outcome.public_key.clone());
                self.encrypt.recipient_path = Some(outcome.info.public_key_path.clone());
                self.encrypt.recipient_error = None;
                self.encrypt.protection = ProtectionMode::Hybrid;
                self.encrypt.zeroize_passwords();
                self.encrypt.result = None;
                self.encrypt.error = None;
                self.tab = Tab::Encrypt;
            }
        }
        if let Some(path) = reveal {
            self.reveal_path(&path);
        }
    }

    // ------------------------------------------------------------------
    // Audit
    // ------------------------------------------------------------------

    pub(super) fn render_audit(&mut self, ui: &mut Ui) {
        view_header(
            ui,
            "Sistem Denetimi",
            "Yönetici/root görünürlüğüyle salt-okunur kontroller. Hiçbir güvenlik ayarı, hesap veya dosya izni otomatik değiştirilmez.",
        );

        let summary = summarize(&self.audit.checks);
        let mut run_clicked = false;
        let mut copy_clicked = false;
        #[cfg(target_os = "windows")]
        let mut elevate_clicked = false;
        let enabled = self.busy.is_none();

        Frame::new()
            .fill(CARD)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .corner_radius(CornerRadius::same(15))
            .inner_margin(Margin::same(18))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        let title = if self.audit.has_run {
                            "Son tarama özeti"
                        } else {
                            "Denetime hazır"
                        };
                        ui.label(RichText::new(title).font(semibold(14.5)).color(TEXT));
                        let subtitle = if self.audit.has_run {
                            format!(
                                "{} kontrol • {} geçti • {} uyarı • {} kritik • {} bilinmiyor",
                                summary.total,
                                summary.passed,
                                summary.warnings,
                                summary.failed,
                                summary.unknown
                            )
                        } else {
                            "Yetki, önyükleme, disk şifreleme ve güvenlik duvarı gibi temel göstergeler kontrol edilir.".into()
                        };
                        ui.add(
                            Label::new(RichText::new(subtitle).font(regular(11.8)).color(MUTED))
                                .wrap(),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if primary_button(
                            ui,
                            if self.audit.has_run {
                                "Yeniden tara"
                            } else {
                                "Denetimi çalıştır"
                            },
                            Some(152.0),
                            enabled,
                        )
                        .clicked()
                        {
                            run_clicked = true;
                        }
                        #[cfg(target_os = "windows")]
                        if !audit::is_elevated()
                            && secondary_button(ui, "Yönetici olarak yeniden başlat", Some(218.0), enabled)
                                .clicked()
                        {
                            elevate_clicked = true;
                        }
                    });
                });
                if !audit::is_elevated() && !cfg!(target_os = "windows") {
                    ui.add_space(9.0);
                    info_banner(
                        ui,
                        "Tam görünürlük için uygulamayı terminalden `sudo` ile başlatabilirsin. Günlük dosya işlemleri için normal kullanıcı hesabına dön.",
                    );
                }
            });

        if let Some(error) = self.audit.error.clone() {
            ui.add_space(10.0);
            error_banner(ui, &error);
        }

        ui.add_space(16.0);
        if self.audit.running {
            Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .corner_radius(CornerRadius::same(15))
                .inner_margin(Margin::same(22))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().color(CYAN).size(22.0));
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("Güvenlik göstergeleri okunuyor")
                                    .font(semibold(15.0))
                                    .color(TEXT),
                            );
                            ui.add(
                                Label::new(
                                    RichText::new(
                                        "Windows yönetim araçları veya Unix komutları yanıt veriyor. Bu birkaç saniye sürebilir.",
                                    )
                                    .font(regular(12.0))
                                    .color(MUTED),
                                )
                                .wrap(),
                            );
                        });
                    });
                });
        } else if self.audit.checks.is_empty() {
            soft_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("Henüz bir denetim çalıştırılmadı. Başlamak için yukarıdaki düğmeyi kullan.")
                        .font(regular(12.8))
                        .color(MUTED),
                );
            });
        } else {
            Frame::new()
                .fill(Color32::from_rgb(13, 25, 43))
                .stroke(Stroke::new(1.0_f32, BORDER_SOFT))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(16))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.columns(5, |cols| {
                        metric_tile(&mut cols[0], "GEÇTİ", summary.passed, GREEN);
                        metric_tile(&mut cols[1], "UYARI", summary.warnings, AMBER);
                        metric_tile(&mut cols[2], "KRİTİK", summary.failed, RED);
                        metric_tile(&mut cols[3], "BİLİNMİYOR", summary.unknown, MUTED);
                        metric_tile(&mut cols[4], "BİLGİ", summary.info, CYAN);
                    });
                });
            ui.add_space(18.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("BULGULAR")
                        .font(medium(10.4))
                        .color(MUTED_DIM),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if tiny_button(ui, "Raporu kopyala").clicked() {
                        copy_clicked = true;
                    }
                });
            });
            ui.add_space(6.0);
            for check in &self.audit.checks {
                render_audit_check(ui, check);
            }
            ui.add_space(6.0);
            caption(
                ui,
                "Salt-okunur kapsam: Bu rapor yapılandırma göstergeleri sunar; tam uyumluluk denetimi, sızma testi, antivirüs veya rootkit temizliği değildir. Bir öneriyi uygulamadan önce sisteminize uygunluğunu doğrulayın.",
            );
        }

        if run_clicked {
            self.start_audit(ui.ctx());
        }
        if copy_clicked {
            let report = report_text(&self.audit.checks);
            ui.ctx().copy_text(report);
            self.show_toast("Denetim raporu panoya kopyalandı.");
        }
        #[cfg(target_os = "windows")]
        if elevate_clicked {
            match audit::relaunch_as_admin() {
                Ok(()) => {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
                Err(error) => {
                    self.audit.error = Some(error);
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Security model
    // ------------------------------------------------------------------

    pub(super) fn render_security(&mut self, ui: &mut Ui) {
        view_header(
            ui,
            "Güvenlik Modeli",
            "DigCastle'nin neyi nasıl koruduğunu ve neyi koruyamadığını açıkça gör. Güvenlik iddiası değil, mühendislik sınırı.",
        );

        Frame::new()
            .fill(Color32::from_rgb(13, 28, 46))
            .stroke(Stroke::new(1.0_f32, BORDER_SOFT))
            .corner_radius(CornerRadius::same(15))
            .inner_margin(Margin::same(18))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("Tek bakışta")
                        .font(semibold(15.0))
                        .color(TEXT),
                );
                ui.add_space(6.0);
                for text in [
                    "Hibrit anahtar sarmalama: X25519 + ML-KEM-768 » HKDF-SHA-256",
                    "İçerik şifreleme: AES-256-GCM, 1 MB'lık kimlik doğrulanmış parçalar",
                    "Parola modu: Argon2id (256 MiB bellek, 4 tur) + AES-256-GCM",
                    "Yeni kasalarda en az 25 karakterlik güçlü parola politikası",
                    "Azami düz metin: 100 MB • Yerel çalışır • Telemetri yoktur",
                ] {
                    bullet_row(ui, CYAN, text);
                }
            });
        ui.add_space(14.0);

        security_section(
            ui,
            "Kuantum sonrası hibrit kriptografi",
            "Alıcı modunda her dosya için rastgele bir 256 bit dosya anahtarı üretilir. Bu anahtar, alıcının X25519 ve ML-KEM-768 ortak anahtarlarına karşı yapılan iki anahtar anlaşmasından HKDF-SHA-256 ile türetilen bir anahtarla AES-256-GCM kullanılarak sarılır. X25519 ve ML-KEM-768 aynı anda çözülmedikçe dosya anahtarı elde edilemez.",
            &[
                "X25519, klasik eliptik eğri saldırılarına karşı; ML-KEM-768 (FIPS 203) ise kuantum saldırılarına karşı katkı sağlar. Biri zayıflasa bile diğerinin koruması hedeflenir.",
                "Parola modunda dosya anahtarı, Argon2id ile paroladan türetilen anahtarla sarılır. Bu modda güvenlik, parolanın uzunluğuna ve benzersizliğine bağlıdır; kuantum sonrası iddia, parola gücünden bağımsız değildir.",
                "Üst bilgi, alıcı parmak izi, geçici açık anahtar, ML-KEM şifreli metni, tuz ve parola maliyet parametreleri anahtar sarmalama ve parça kimlik doğrulamasına bağlanır.",
            ],
            CYAN,
        );
        warning_banner(
            ui,
            "Dürüst güvenlik iddiası",
            "Hiçbir şifreleme yöntemi 'mutlak kırılamaz' değildir. 'Askeri seviye' veya 'sertifikalı' ifadeleri bağımsız akreditasyon gerektirir; DigCastle bunları iddia etmez. Bilinen, standart yapı taşlarını sertleştirilmiş bir profille birleştirir; bağımsız bir kriptografik denetimden geçmemiştir. Yüksek riskli kullanımda uzman incelemesi alın.",
        );
        ui.add_space(14.0);

        security_section(
            ui,
            "Sertleştirilmiş çalışma profili",
            "Yeni sürüm, günlük kullanımı zorlaştırmadan güvenlik tabanını yükseltir:",
            &[
                "Parola politikası: yeni kasalarda en az 25 karakter, yeterli karakter çeşitliliği ve tekrar sınırı. Eski v1 kasaları daha kısa parolalarla açılmaya devam eder.",
                "Rastgele öneri: işletim sistemi RNG'siyle 40 karakterlik, büyük/küçük harf, rakam ve simge içeren benzersiz parola. İstenirse aynı ekrandan kopyalanabilir veya seçilen USB klasörüne açıkça etiketli düz metin kayıt olarak yazılabilir.",
                "Parola türetimi: yeni kasalarda Argon2id varsayılanı 256 MiB bellek ve 4 tur (başlıkta saklanır; eski parametrelerle açma sürer).",
                "Şifreleme sonrası: parola modunda tüm AEAD etiketleri parola bellekteyken yeniden doğrulanır (düz metin diske yazılmaz); hibrit modda başlık, çerçeve ve boyut doğrulanır. Ardından sistem güvenlik denetimi otomatik çalışır.",
            ],
            CYAN,
        );
        ui.add_space(14.0);

        security_section(
            ui,
            "Bellek koruması — ve sınırı",
            "Anahtarlar ve türetilmiş sırlar, mümkün olduğunda işletim sisteminden ayrılmış sayfalarda tutulur; serbest bırakılmadan önce üzerlerine yazılarak sıfırlanır.",
            &[
                "Windows'ta VirtualAlloc + VirtualLock, Unix'te mmap + mlock kullanılır. Kilit başarısız olsa bile bellek sıfırlanarak serbest bırakılır.",
                "Unix'te çekirdek dökümleri kapatılır; Linux'ta ayrıca yetkisiz hata ayıklayıcı eklenmesini zorlaştıran PR_SET_DUMPABLE=0 uygulanır. Windows'ta ölümcül hata pencereleri bastırılır.",
                "Parolalar günlüğe yazılmaz. İşlem başlarken arayüzdeki parola alanı temizlenir ve arka plan iş parçacığı işini bitirince kendi kopyasını sıfırlar. Arayüz alanının işletim sistemi tarafından kopyalanmış olabileceği metin tamponları için mutlak garanti verilemez.",
            ],
            GREEN,
        );
        warning_banner(
            ui,
            "Bunlara karşı garanti yok",
            "Root/yönetici yetkisi, çekirdek veya hipervizör erişimi, DMA, soğuk önyükleme, donanım anahtarı çıkarımı, tuş kaydedici, ekran yakalama veya ele geçirilmiş işletim sistemi bu uygulamanın savunma sınırının dışındadır. Anahtarlar kullanım sırasında işlem belleğinde bulunmak zorundadır.",
        );
        ui.add_space(14.0);

        security_section(
            ui,
            "Bütünlük, gizlilik ve güvenli çıktı",
            "Her parça, başlığın tamamı, parça sırası ve son-parça bayrağıyla AEAD ilişkili verisine bağlanır. Tek bir bitin değişmesi, parçaların yeri değişmesi, kesilmesi veya sona veri eklenmesi açmayı reddettirir.",
            &[
                "Şifreli dosyalar önce hedef klasördeki özel bir geçici dosyaya yazılır; tüm parçalar doğrulandıktan sonra atomik olarak hedefe taşınır.",
                "Mevcut hedeflerin üzerine asla yazılmaz. Başarısız şifreleme veya açma işlemi geçici dosyayı siler.",
                "Kasa dosyası orijinal dosya adını saklamaz. Yine de düz metin boyutu, koruma yöntemi ve hibrit modda alıcı parmak izi görünürdür; bunlar üst veri sızıntısı olarak değerlendirilmelidir.",
            ],
            GOLD,
        );
        ui.add_space(14.0);

        security_section(
            ui,
            "Sistem denetimi, kapsam ve sınırlar",
            "Sistem Denetimi ekranı; işletim sistemi, yetki düzeyi, güvenli önyükleme, disk şifreleme, güvenlik duvarı, UAC/SIP/Gatekeeper ve Unix hesap/SSH göstergelerini salt-okunur biçimde inceler.",
            &[
                "Hiçbir ayarı değiştirmez, kullanıcı oluşturmaz, yetki yükseltmez veya güvenlik duvarı kuralı eklemez. Windows'ta 'Yönetici olarak yeniden başlat' düğmesi yalnızca UAC onayıyla yeni bir süreç başlatır.",
                "Bazı kontroller yönetici/root yetkisi, ilgili araçların kurulu olması veya sistemin UEFI kullanmasına bağlı olarak 'Bilinmiyor' dönebilir.",
                "Bu ekran bir antivirüs, rootkit temizleyici, sızma testi veya uyumluluk sertifikasyonu değildir. Öneriler genel en iyi uygulamalardır; uygulamadan önce kendi ortamınızda doğrulayın.",
            ],
            VIOLET,
        );
        ui.add_space(14.0);

        security_section(
            ui,
            "Sorumlu kullanım",
            "DigCastle kendi dosyalarınızı ve size ait sistemleri korumak için bir araçtır. Başkalarının erişimini engellemek, yetkisiz erişim elde etmek veya zararlı yazılım geliştirmek için kullanılmamalıdır.",
            &[
                "Parolanızı veya .dckey dosyanızı kaybederseniz veriler kurtarılamaz. DigCastle arka kapı, anahtar emaneti veya parola sıfırlama içermez.",
                "Kritik verilerin şifreli kopyalarını ve özel anahtarlarınızı ayrı, çevrimdışı yedeklerde tutun. Yedeklerin de şifreli olduğundan emin olun.",
            ],
            RED,
        );
        ui.add_space(8.0);
        caption(
            ui,
            &format!(
                "{} {} • Kaynak kodu açık, bağımlılıkları Cargo.lock ile sabitlenmiş Rust uygulaması.",
                crate::APP_NAME,
                crate::APP_VERSION
            ),
        );
    }
}

// ---------------------------------------------------------------------------
// Free-standing audit helpers
// ---------------------------------------------------------------------------

fn metric_tile(ui: &mut Ui, label: &str, value: usize, color: Color32) {
    ui.vertical(|ui| {
        ui.label(
            RichText::new(value.to_string())
                .font(semibold(25.0))
                .color(color),
        );
        ui.label(RichText::new(label).font(medium(9.4)).color(MUTED));
    });
}

fn render_audit_check(ui: &mut Ui, check: &AuditCheck) {
    let (accent, _) = status_color(check.status);
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(17))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (dot_rect, _) = ui.allocate_exact_size(vec2(14.0, 20.0), Sense::hover());
                ui.painter().circle_filled(
                    egui::pos2(dot_rect.left() + 4.5, dot_rect.center().y),
                    4.4,
                    accent,
                );
                ui.label(RichText::new(&check.title).font(semibold(15.0)).color(TEXT));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    status_badge(ui, check.status);
                });
            });
            ui.add_space(5.0);
            ui.add(
                Label::new(
                    RichText::new(&check.detail)
                        .font(regular(12.9))
                        .color(TEXT_SOFT),
                )
                .wrap(),
            );
            if let Some(recommendation) = &check.recommendation {
                ui.add_space(10.0);
                Frame::new()
                    .fill(INPUT_BG)
                    .corner_radius(CornerRadius::same(9))
                    .inner_margin(Margin::symmetric(12, 9))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new("ÖNERİ").font(medium(9.4)).color(GOLD));
                        ui.add_space(2.0);
                        ui.add(
                            Label::new(
                                RichText::new(recommendation)
                                    .font(regular(12.2))
                                    .color(MUTED),
                            )
                            .wrap(),
                        );
                    });
            }
        });
    ui.add_space(10.0);
}

fn render_container_info(ui: &mut Ui, info: &crate::ContainerInfo) {
    Frame::new()
        .fill(Color32::from_rgb(13, 25, 43))
        .stroke(Stroke::new(1.0_f32, BORDER_SOFT))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                tag(
                    ui,
                    info.mode.label(),
                    if info.mode == ProtectionMode::Hybrid {
                        CYAN
                    } else {
                        GOLD
                    },
                );
                ui.label(
                    RichText::new(info.mode.algorithm_label())
                        .font(mono(9.8))
                        .color(MUTED),
                );
            });
            ui.add_space(9.0);
            ui.columns(3, |cols| {
                metric(
                    &mut cols[0],
                    "DÜZ METİN",
                    &format_bytes(info.plaintext_len),
                    TEXT,
                );
                metric(
                    &mut cols[1],
                    "KASA DOSYASI",
                    &format_bytes(info.container_len),
                    TEXT,
                );
                metric(
                    &mut cols[2],
                    "PARÇA",
                    &format!("{} × 1 MB", info.chunks),
                    TEXT,
                );
            });
            if let Some(fingerprint) = info.recipient_fingerprint {
                ui.add_space(10.0);
                ui.label(
                    RichText::new("ALICI PARMAK İZİ")
                        .font(medium(9.5))
                        .color(MUTED_DIM),
                );
                ui.add_space(2.0);
                mono_text(ui, &format_fingerprint_hex(&fingerprint), 11.2, CYAN);
            }
            ui.add_space(8.0);
            let note = if info.mode == ProtectionMode::Passphrase {
                format!(
                    "Argon2id: {} MiB bellek, {} tur  •  Üst bilgi kimlik doğrulaması için parola gerekir.",
                    info.argon_mem_kib / 1024,
                    info.argon_iters
                )
            } else {
                "Alıcı modu: X25519 + ML-KEM-768 hibrit sarmalama. Açmak için eşleşen .dckey gerekir."
                    .into()
            };
            caption(ui, &note);
        });
}

fn security_section(ui: &mut Ui, title: &str, intro: &str, bullets: &[&str], accent: Color32) {
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(CornerRadius::same(16))
        .inner_margin(Margin::same(20))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (bar, _) = ui.allocate_exact_size(vec2(4.0, 21.0), Sense::hover());
                ui.painter().rect_filled(bar, CornerRadius::same(2), accent);
                ui.add_space(3.0);
                ui.label(RichText::new(title).font(semibold(17.0)).color(TEXT));
            });
            ui.add_space(7.0);
            ui.add(Label::new(RichText::new(intro).font(regular(13.0)).color(TEXT_SOFT)).wrap());
            ui.add_space(8.0);
            for bullet in bullets {
                bullet_row(ui, accent, bullet);
                ui.add_space(3.0);
            }
        });
    ui.add_space(12.0);
}
