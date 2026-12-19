//! Reusable visual widgets built on top of egui primitives.

use eframe::egui::{
    self, vec2, Align, Align2, Button, Color32, CornerRadius, CursorIcon, FontId, Frame, Label,
    Layout, Margin, Pos2, Rect, Response, RichText, Sense, Stroke, StrokeKind, Ui, UiBuilder, Vec2,
};

use super::theme::*;
use crate::audit::CheckStatus;

pub fn soft_frame() -> Frame {
    Frame::new()
        .fill(Color32::from_rgb(13, 25, 43))
        .stroke(Stroke::new(1.0_f32, BORDER_SOFT))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(18))
}

pub fn view_header(ui: &mut Ui, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).font(semibold(29.0)).color(TEXT));
    ui.add_space(3.0);
    ui.add(
        Label::new(RichText::new(subtitle).font(regular(13.8)).color(MUTED))
            .wrap()
            .halign(Align::LEFT),
    );
    ui.add_space(14.0);
}

pub fn step_header(ui: &mut Ui, number: &str, title: &str) {
    ui.horizontal(|ui| {
        Frame::new()
            .fill(gold_tint(28))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(9, 4))
            .show(ui, |ui| {
                ui.label(RichText::new(number).font(semibold(13.0)).color(GOLD));
            });
        ui.add_space(2.0);
        ui.label(RichText::new(title).font(semibold(17.0)).color(TEXT));
    });
}

pub fn primary_button(ui: &mut Ui, text: &str, width: Option<f32>, enabled: bool) -> Response {
    let fill = if enabled {
        GOLD
    } else {
        Color32::from_rgb(37, 50, 70)
    };
    let fg = if enabled {
        Color32::from_rgb(12, 21, 35)
    } else {
        MUTED
    };
    let button = Button::new(RichText::new(text).font(semibold(15.0)).color(fg))
        .fill(fill)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(11))
        .min_size(vec2(width.unwrap_or(0.0), 46.0));
    let response = ui.add_enabled(enabled, button);
    if enabled {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    }
}

pub fn secondary_button(ui: &mut Ui, text: &str, width: Option<f32>, enabled: bool) -> Response {
    let fill = if enabled {
        Color32::from_rgb(21, 38, 61)
    } else {
        Color32::from_rgb(16, 27, 44)
    };
    let fg = if enabled { TEXT } else { MUTED_DIM };
    let button = Button::new(RichText::new(text).font(medium(13.8)).color(fg))
        .fill(fill)
        .stroke(Stroke::new(
            1.0_f32,
            if enabled { BORDER } else { BORDER_SOFT },
        ))
        .corner_radius(CornerRadius::same(10))
        .min_size(vec2(width.unwrap_or(0.0), 38.0));
    let response = ui.add_enabled(enabled, button);
    if enabled {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    }
}

pub fn tiny_button(ui: &mut Ui, text: &str) -> Response {
    let button = Button::new(RichText::new(text).font(medium(12.0)).color(TEXT_SOFT))
        .fill(Color32::from_rgb(18, 33, 54))
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(CornerRadius::same(8))
        .min_size(vec2(0.0, 30.0));
    ui.add(button).on_hover_cursor(CursorIcon::PointingHand)
}

pub fn tag(ui: &mut Ui, text: &str, color: Color32) {
    Frame::new()
        .fill(tint(color, 24))
        .stroke(Stroke::new(1.0_f32, tint(color, 70)))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(9, 4))
        .show(ui, |ui| {
            ui.add(
                Label::new(RichText::new(text).font(medium(10.8)).color(color)).selectable(false),
            );
        });
}

pub fn status_badge(ui: &mut Ui, status: CheckStatus) {
    let (fg, bg) = match status {
        CheckStatus::Pass => (GREEN, green_tint(28)),
        CheckStatus::Warning => (AMBER, amber_tint(28)),
        CheckStatus::Fail => (RED, red_tint(28)),
        CheckStatus::Unknown => (MUTED, tint(MUTED, 24)),
        CheckStatus::Info => (CYAN, cyan_tint(24)),
    };
    Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.add(
                Label::new(
                    RichText::new(status.label().to_uppercase())
                        .font(medium(10.3))
                        .color(fg),
                )
                .selectable(false),
            );
        });
}

pub fn status_color(status: CheckStatus) -> (Color32, Color32) {
    match status {
        CheckStatus::Pass => (GREEN, green_tint(26)),
        CheckStatus::Warning => (AMBER, amber_tint(26)),
        CheckStatus::Fail => (RED, red_tint(26)),
        CheckStatus::Unknown => (MUTED, tint(MUTED, 24)),
        CheckStatus::Info => (CYAN, cyan_tint(24)),
    }
}

pub fn progress_bar(ui: &mut Ui, fraction: f32, color: Color32, height: f32) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
    let radius = CornerRadius::same((height * 0.5).round().clamp(1.0, 8.0) as u8);
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, radius, Color32::from_rgb(24, 40, 62));
    let fraction = fraction.clamp(0.0, 1.0);
    if fraction > 0.0 {
        let fill = Rect::from_min_size(rect.min, vec2((width * fraction).max(height), height));
        painter.rect_filled(fill, radius, color);
    }
}

/// A selectable card used for the two protection modes.
pub fn choice_card(
    ui: &mut Ui,
    width: f32,
    selected: bool,
    title: &str,
    description: &str,
    algorithm: &str,
) -> Response {
    let height = 110.0;
    let (rect, response) = ui.allocate_exact_size(vec2(width, height), Sense::click());
    let response = response.on_hover_cursor(CursorIcon::PointingHand);

    if ui.is_rect_visible(rect) {
        let hovered = response.hovered();
        let painter = ui.painter_at(rect);
        painter.rect_filled(
            rect,
            CornerRadius::same(14),
            if selected {
                CARD_ACTIVE
            } else if hovered {
                CARD_HOVER
            } else {
                CARD
            },
        );
        painter.rect_stroke(
            rect.shrink(0.8),
            CornerRadius::same(14),
            Stroke::new(
                if selected { 1.6_f32 } else { 1.0_f32 },
                if selected {
                    GOLD
                } else if hovered {
                    tint(CYAN, 135)
                } else {
                    BORDER
                },
            ),
            StrokeKind::Inside,
        );

        let child_rect =
            Rect::from_min_max(rect.min + vec2(16.0, 11.0), rect.max - vec2(16.0, 8.0));
        let mut child = ui.new_child(
            UiBuilder::new()
                .max_rect(child_rect)
                .layout(Layout::top_down(Align::Min)),
        );
        child.set_clip_rect(rect);
        child.spacing_mut().item_spacing = vec2(4.0, 3.0);
        child.add(
            Label::new(RichText::new(title).font(semibold(16.5)).color(TEXT)).selectable(false),
        );
        child.add(
            Label::new(RichText::new(description).font(regular(12.2)).color(MUTED))
                .wrap()
                .selectable(false),
        );
        child.add(
            Label::new(RichText::new(algorithm).font(mono(9.5)).color(if selected {
                GOLD
            } else {
                MUTED_DIM
            }))
            .wrap()
            .selectable(false),
        );

        let center = Pos2::new(rect.right() - 21.0, rect.top() + 21.0);
        painter.circle_stroke(
            center,
            7.0,
            Stroke::new(1.4_f32, if selected { GOLD } else { MUTED_DIM }),
        );
        if selected {
            painter.circle_filled(center, 3.4, GOLD);
        }
    }
    response
}

/// A large clickable drop zone used when no file has been selected.
pub fn drop_zone(ui: &mut Ui, title: &str, subtitle: &str, hint: &str) -> Response {
    let width = ui.available_width();
    let height = 110.0;
    let (rect, response) = ui.allocate_exact_size(vec2(width, height), Sense::click());
    let response = response.on_hover_cursor(CursorIcon::PointingHand);

    if ui.is_rect_visible(rect) {
        let hovered = response.hovered();
        let painter = ui.painter_at(rect);
        painter.rect_filled(
            rect,
            CornerRadius::same(16),
            if hovered {
                CARD_HOVER
            } else {
                Color32::from_rgb(14, 26, 45)
            },
        );
        painter.rect_stroke(
            rect.shrink(0.8),
            CornerRadius::same(16),
            Stroke::new(
                if hovered { 1.5_f32 } else { 1.0_f32 },
                if hovered { tint(CYAN, 150) } else { BORDER },
            ),
            StrokeKind::Inside,
        );

        let icon_center = Pos2::new(rect.center().x, rect.top() + 27.0);
        painter.circle_stroke(icon_center, 14.0, Stroke::new(1.4_f32, CYAN));
        painter.line_segment(
            [icon_center + vec2(0.0, -6.5), icon_center + vec2(0.0, 6.5)],
            Stroke::new(1.8_f32, CYAN),
        );
        painter.line_segment(
            [icon_center + vec2(-6.5, 0.0), icon_center + vec2(6.5, 0.0)],
            Stroke::new(1.8_f32, CYAN),
        );

        painter.text(
            Pos2::new(rect.center().x, rect.top() + 55.0),
            Align2::CENTER_CENTER,
            title,
            semibold(15.0),
            TEXT,
        );
        painter.text(
            Pos2::new(rect.center().x, rect.top() + 75.0),
            Align2::CENTER_CENTER,
            subtitle,
            regular(12.0),
            MUTED,
        );
        painter.text(
            Pos2::new(rect.center().x, rect.top() + 94.0),
            Align2::CENTER_CENTER,
            hint,
            regular(10.8),
            MUTED_DIM,
        );
    }
    response
}

/// Navigation row for the sidebar. Returns the click response.
pub fn nav_button(ui: &mut Ui, index: &str, label: &str, active: bool) -> Response {
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(vec2(width, 44.0), Sense::click());
    let response = response.on_hover_cursor(CursorIcon::PointingHand);

    if ui.is_rect_visible(rect) {
        let painter = ui.painter_at(rect);
        let hovered = response.hovered();
        let fill = if active {
            CARD_ACTIVE
        } else if hovered {
            Color32::from_rgb(17, 31, 52)
        } else {
            Color32::TRANSPARENT
        };
        painter.rect_filled(rect, CornerRadius::same(10), fill);
        if active {
            let bar = Rect::from_min_size(
                Pos2::new(rect.left() + 1.0, rect.center().y - 12.0),
                vec2(3.0, 24.0),
            );
            painter.rect_filled(bar, CornerRadius::same(2), GOLD);
        }
        painter.text(
            Pos2::new(rect.left() + 15.0, rect.center().y),
            Align2::LEFT_CENTER,
            index,
            mono(10.5),
            if active { GOLD } else { MUTED_DIM },
        );
        painter.text(
            Pos2::new(rect.left() + 45.0, rect.center().y),
            Align2::LEFT_CENTER,
            label,
            medium(15.0),
            if active || hovered { TEXT } else { TEXT_SOFT },
        );
    }
    response
}

/// Miniature vector castle used in the sidebar brand block.
pub fn paint_logo(ui: &mut Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    let painter = ui.painter_at(rect);
    let radius = CornerRadius::same((size * 0.25).round() as u8);
    painter.rect_filled(rect, radius, Color32::from_rgb(17, 32, 54));
    painter.rect_stroke(
        rect.shrink(1.0),
        radius,
        Stroke::new((size * 0.025).max(1.0), tint(GOLD, 180)),
        StrokeKind::Inside,
    );

    let x = rect.left();
    let y = rect.top();
    let gold = GOLD;
    let block = |x0: f32, y0: f32, x1: f32, y1: f32, r: f32| {
        let r = CornerRadius::same(r.round().clamp(1.0, 6.0) as u8);
        painter.rect_filled(
            Rect::from_min_max(
                Pos2::new(x + size * x0, y + size * y0),
                Pos2::new(x + size * x1, y + size * y1),
            ),
            r,
            gold,
        );
    };

    // Side towers + crenellations.
    block(0.20, 0.43, 0.37, 0.80, 1.5);
    block(0.63, 0.43, 0.80, 0.80, 1.5);
    for x0 in [0.20_f32, 0.272, 0.344] {
        block(x0, 0.37, x0 + 0.065, 0.46, 0.9);
    }
    for x0 in [0.63_f32, 0.702, 0.774] {
        block(x0, 0.37, x0 + 0.065, 0.46, 0.9);
    }
    // Central keep + crenellations.
    block(0.36, 0.28, 0.64, 0.80, 1.8);
    for x0 in [0.345_f32, 0.462, 0.578] {
        block(x0, 0.22, x0 + 0.085, 0.32, 1.0);
    }
    // Doorway and cyan keyhole.
    let door = Rect::from_min_max(
        Pos2::new(x + size * 0.445, y + size * 0.55),
        Pos2::new(x + size * 0.555, y + size * 0.80),
    );
    painter.rect_filled(
        door,
        CornerRadius::same((size * 0.07).round() as u8),
        Color32::from_rgb(8, 19, 34),
    );
    let key_center = Pos2::new(x + size * 0.50, y + size * 0.65);
    painter.circle_filled(key_center, size * 0.038, CYAN);
    let key_stem = Rect::from_min_max(
        Pos2::new(x + size * 0.486, y + size * 0.668),
        Pos2::new(x + size * 0.514, y + size * 0.74),
    );
    painter.rect_filled(key_stem, CornerRadius::same(1), CYAN);
}

pub fn error_banner(ui: &mut Ui, message: &str) {
    Frame::new()
        .fill(red_tint(20))
        .stroke(Stroke::new(1.0_f32, red_tint(90)))
        .corner_radius(CornerRadius::same(11))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(
                Label::new(
                    RichText::new(message)
                        .font(regular(13.0))
                        .color(Color32::from_rgb(255, 186, 196)),
                )
                .wrap(),
            );
        });
}

pub fn success_banner(ui: &mut Ui, message: &str) {
    Frame::new()
        .fill(green_tint(18))
        .stroke(Stroke::new(1.0_f32, green_tint(80)))
        .corner_radius(CornerRadius::same(11))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(
                Label::new(
                    RichText::new(message)
                        .font(regular(13.0))
                        .color(Color32::from_rgb(165, 238, 207)),
                )
                .wrap(),
            );
        });
}

pub fn info_banner(ui: &mut Ui, message: &str) {
    Frame::new()
        .fill(cyan_tint(14))
        .stroke(Stroke::new(1.0_f32, cyan_tint(65)))
        .corner_radius(CornerRadius::same(11))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(
                Label::new(
                    RichText::new(message)
                        .font(regular(12.8))
                        .color(Color32::from_rgb(176, 226, 234)),
                )
                .wrap(),
            );
        });
}

pub fn warning_banner(ui: &mut Ui, title: &str, message: &str) {
    Frame::new()
        .fill(amber_tint(16))
        .stroke(Stroke::new(1.0_f32, amber_tint(80)))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(15))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).font(semibold(13.5)).color(AMBER));
            ui.add_space(2.0);
            ui.add(Label::new(RichText::new(message).font(regular(12.7)).color(TEXT_SOFT)).wrap());
        });
}

pub fn bullet_row(ui: &mut Ui, color: Color32, text: &str) {
    ui.horizontal(|ui| {
        let (dot_rect, _) = ui.allocate_exact_size(vec2(12.0, 19.0), Sense::hover());
        let center = Pos2::new(dot_rect.left() + 4.0, dot_rect.center().y + 0.5);
        ui.painter().circle_filled(center, 2.5, color);
        ui.add(
            Label::new(RichText::new(text).font(regular(13.0)).color(TEXT_SOFT))
                .wrap()
                .halign(Align::LEFT),
        );
    });
}

pub fn caption(ui: &mut Ui, text: &str) {
    ui.add(
        Label::new(RichText::new(text).font(regular(11.8)).color(MUTED_DIM))
            .wrap()
            .halign(Align::LEFT),
    );
}

pub fn mono_text(ui: &mut Ui, text: &str, size: f32, color: Color32) {
    ui.add(
        Label::new(
            RichText::new(text)
                .font(FontId::new(size, egui::FontFamily::Monospace))
                .color(color),
        )
        .wrap(),
    );
}

pub fn hline(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::ZERO, BORDER_SOFT);
}
