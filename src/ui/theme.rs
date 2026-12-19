//! Visual identity for DigCastle: colors, fonts, spacing and egui style.

use std::sync::Arc;

use eframe::egui::{
    self, Color32, FontData, FontDefinitions, FontFamily, FontId, Stroke, TextStyle, Visuals,
};

pub const BG: Color32 = Color32::from_rgb(8, 15, 27);
pub const SIDEBAR: Color32 = Color32::from_rgb(11, 20, 35);
pub const CARD: Color32 = Color32::from_rgb(17, 30, 49);
pub const CARD_HOVER: Color32 = Color32::from_rgb(23, 40, 65);
pub const CARD_ACTIVE: Color32 = Color32::from_rgb(24, 48, 66);
pub const INPUT_BG: Color32 = Color32::from_rgb(10, 20, 35);
pub const BORDER: Color32 = Color32::from_rgb(36, 55, 84);
pub const BORDER_SOFT: Color32 = Color32::from_rgb(28, 44, 68);
pub const TEXT: Color32 = Color32::from_rgb(235, 242, 251);
pub const TEXT_SOFT: Color32 = Color32::from_rgb(196, 210, 228);
pub const MUTED: Color32 = Color32::from_rgb(142, 160, 184);
pub const MUTED_DIM: Color32 = Color32::from_rgb(95, 116, 143);
pub const GOLD: Color32 = Color32::from_rgb(238, 188, 101);
pub const CYAN: Color32 = Color32::from_rgb(82, 214, 232);
pub const GREEN: Color32 = Color32::from_rgb(92, 216, 162);
pub const RED: Color32 = Color32::from_rgb(255, 113, 130);
pub const AMBER: Color32 = Color32::from_rgb(247, 191, 98);
pub const VIOLET: Color32 = Color32::from_rgb(177, 155, 255);

pub fn tint(color: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
}

pub fn gold_tint(alpha: u8) -> Color32 {
    tint(GOLD, alpha)
}

pub fn cyan_tint(alpha: u8) -> Color32 {
    tint(CYAN, alpha)
}

pub fn green_tint(alpha: u8) -> Color32 {
    tint(GREEN, alpha)
}

pub fn red_tint(alpha: u8) -> Color32 {
    tint(RED, alpha)
}

pub fn amber_tint(alpha: u8) -> Color32 {
    tint(AMBER, alpha)
}

pub fn regular(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn medium(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("medium".into()))
}

pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semibold".into()))
}

pub fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

/// Installs embedded fonts and the dark theme on the egui context.
pub fn install(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    fonts.font_data.insert(
        "Barlow".to_owned(),
        Arc::new(FontData::from_static(include_bytes!(
            "../../assets/fonts/Barlow-Regular.ttf"
        ))),
    );
    fonts.font_data.insert(
        "BarlowMedium".to_owned(),
        Arc::new(FontData::from_static(include_bytes!(
            "../../assets/fonts/Barlow-Medium.ttf"
        ))),
    );
    fonts.font_data.insert(
        "BarlowSemiBold".to_owned(),
        Arc::new(FontData::from_static(include_bytes!(
            "../../assets/fonts/Barlow-SemiBold.ttf"
        ))),
    );
    fonts.font_data.insert(
        "PlexMono".to_owned(),
        Arc::new(FontData::from_static(include_bytes!(
            "../../assets/fonts/IBM-PlexMono-Regular.ttf"
        ))),
    );

    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "Barlow".to_owned());
    fonts
        .families
        .entry(FontFamily::Monospace)
        .or_default()
        .insert(0, "PlexMono".to_owned());
    fonts.families.insert(
        FontFamily::Name("medium".into()),
        vec![
            "BarlowMedium".to_owned(),
            "Barlow".to_owned(),
            "NotoEmoji-Regular".to_owned(),
            "emoji-icon-font".to_owned(),
        ],
    );
    fonts.families.insert(
        FontFamily::Name("semibold".into()),
        vec![
            "BarlowSemiBold".to_owned(),
            "Barlow".to_owned(),
            "NotoEmoji-Regular".to_owned(),
            "emoji-icon-font".to_owned(),
        ],
    );
    ctx.set_fonts(fonts);

    let mut style = (*ctx.style()).clone();
    style.text_styles.insert(TextStyle::Body, regular(14.5));
    style.text_styles.insert(TextStyle::Button, medium(14.5));
    style.text_styles.insert(TextStyle::Small, regular(11.5));
    style.text_styles.insert(TextStyle::Heading, semibold(28.0));
    style.text_styles.insert(TextStyle::Monospace, mono(13.0));
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(14.0, 8.0);
    style.spacing.window_margin = egui::Margin::same(16);
    style.spacing.menu_margin = egui::Margin::same(10);
    style.visuals = dark_visuals();
    ctx.set_style(style);
}

fn dark_visuals() -> Visuals {
    let mut visuals = Visuals::dark();
    visuals.dark_mode = true;
    visuals.override_text_color = Some(TEXT);
    visuals.panel_fill = BG;
    visuals.window_fill = CARD;
    visuals.faint_bg_color = CARD;
    visuals.extreme_bg_color = INPUT_BG;
    visuals.code_bg_color = INPUT_BG;
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.hyperlink_color = CYAN;
    visuals.selection.bg_fill = tint(CYAN, 70);
    visuals.selection.stroke = Stroke::new(1.0_f32, CYAN);

    visuals.widgets.noninteractive.bg_fill = CARD;
    visuals.widgets.noninteractive.weak_bg_fill = CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT);

    visuals.widgets.inactive.bg_fill = CARD;
    visuals.widgets.inactive.weak_bg_fill = CARD;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT);

    visuals.widgets.hovered.bg_fill = CARD_HOVER;
    visuals.widgets.hovered.weak_bg_fill = CARD_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, tint(CYAN, 130));
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT);

    visuals.widgets.active.bg_fill = Color32::from_rgb(27, 51, 76);
    visuals.widgets.active.weak_bg_fill = Color32::from_rgb(27, 51, 76);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, CYAN);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT);

    visuals.widgets.open.bg_fill = CARD_HOVER;
    visuals.widgets.open.weak_bg_fill = CARD_HOVER;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, tint(CYAN, 150));
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, TEXT);

    visuals
}
