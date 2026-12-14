use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, Margin, Stroke, TextStyle};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ThemeMode {
    Dark,
    Light,
}

impl ThemeMode {
    pub(crate) fn toggle(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::Dark,
        }
    }

    pub(crate) fn palette(self) -> Palette {
        match self {
            Self::Dark => Palette::dark(),
            Self::Light => Palette::light(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Palette {
    pub(crate) canvas: Color32,
    pub(crate) card: Color32,
    pub(crate) subtle: Color32,
    pub(crate) control: Color32,
    pub(crate) control_hover: Color32,
    pub(crate) control_active: Color32,
    pub(crate) border: Color32,
    pub(crate) border_strong: Color32,
    pub(crate) text: Color32,
    pub(crate) text_muted: Color32,
    pub(crate) accent: Color32,
    pub(crate) accent_fill: Color32,
    pub(crate) accent_bg: Color32,
    pub(crate) on_accent: Color32,
    pub(crate) warn: Color32,
    pub(crate) warn_bg: Color32,
    pub(crate) danger: Color32,
    pub(crate) danger_bg: Color32,
    pub(crate) neutral_badge: Color32,
    pub(crate) neutral_badge_bg: Color32,
}

impl Palette {
    pub(crate) const fn dark() -> Self {
        Self {
            canvas: Color32::from_rgb(15, 20, 25),
            card: Color32::from_rgb(22, 29, 36),
            subtle: Color32::from_rgb(28, 37, 46),
            control: Color32::from_rgb(33, 44, 55),
            control_hover: Color32::from_rgb(43, 56, 70),
            control_active: Color32::from_rgb(51, 67, 84),
            border: Color32::from_rgb(41, 52, 64),
            border_strong: Color32::from_rgb(63, 79, 96),
            text: Color32::from_rgb(232, 238, 244),
            text_muted: Color32::from_rgb(144, 159, 174),
            accent: Color32::from_rgb(52, 211, 153),
            accent_fill: Color32::from_rgb(10, 132, 95),
            accent_bg: Color32::from_rgb(15, 45, 36),
            on_accent: Color32::from_rgb(245, 252, 249),
            warn: Color32::from_rgb(251, 191, 36),
            warn_bg: Color32::from_rgb(48, 36, 12),
            danger: Color32::from_rgb(248, 113, 113),
            danger_bg: Color32::from_rgb(48, 21, 26),
            neutral_badge: Color32::from_rgb(156, 170, 184),
            neutral_badge_bg: Color32::from_rgb(35, 44, 54),
        }
    }

    pub(crate) const fn light() -> Self {
        Self {
            canvas: Color32::from_rgb(243, 246, 249),
            card: Color32::from_rgb(255, 255, 255),
            subtle: Color32::from_rgb(236, 241, 246),
            control: Color32::from_rgb(238, 242, 247),
            control_hover: Color32::from_rgb(225, 232, 240),
            control_active: Color32::from_rgb(212, 222, 232),
            border: Color32::from_rgb(214, 222, 230),
            border_strong: Color32::from_rgb(176, 189, 202),
            text: Color32::from_rgb(18, 25, 33),
            text_muted: Color32::from_rgb(86, 101, 117),
            accent: Color32::from_rgb(8, 118, 84),
            accent_fill: Color32::from_rgb(10, 132, 95),
            accent_bg: Color32::from_rgb(224, 245, 237),
            on_accent: Color32::from_rgb(255, 255, 255),
            warn: Color32::from_rgb(154, 103, 0),
            warn_bg: Color32::from_rgb(255, 243, 214),
            danger: Color32::from_rgb(185, 28, 28),
            danger_bg: Color32::from_rgb(254, 234, 234),
            neutral_badge: Color32::from_rgb(82, 96, 110),
            neutral_badge_bg: Color32::from_rgb(231, 236, 242),
        }
    }
}

pub(crate) fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let p = mode.palette();
    let mut visuals = match mode {
        ThemeMode::Dark => egui::Visuals::dark(),
        ThemeMode::Light => egui::Visuals::light(),
    };
    visuals.override_text_color = Some(p.text);
    visuals.panel_fill = p.canvas;
    visuals.window_fill = p.card;
    visuals.faint_bg_color = p.subtle;
    visuals.extreme_bg_color = match mode {
        ThemeMode::Dark => Color32::from_rgb(12, 17, 22),
        ThemeMode::Light => Color32::from_rgb(255, 255, 255),
    };
    visuals.window_stroke = Stroke::new(1.0_f32, p.border_strong);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.selection.bg_fill = p.accent_fill;
    visuals.selection.stroke = Stroke::new(1.0_f32, p.on_accent);
    visuals.hyperlink_color = p.accent;
    visuals.warn_fg_color = p.warn;
    visuals.error_fg_color = p.danger;

    let r = CornerRadius::same(6);
    visuals.widgets.noninteractive.bg_fill = p.card;
    visuals.widgets.noninteractive.weak_bg_fill = p.subtle;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.noninteractive.corner_radius = r;

    visuals.widgets.inactive.bg_fill = p.control;
    visuals.widgets.inactive.weak_bg_fill = p.control;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.inactive.corner_radius = r;

    visuals.widgets.hovered.bg_fill = p.control_hover;
    visuals.widgets.hovered.weak_bg_fill = p.control_hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.border_strong);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.2_f32, p.text);
    visuals.widgets.hovered.corner_radius = r;
    visuals.widgets.hovered.expansion = 0.0;

    visuals.widgets.active.bg_fill = p.control_active;
    visuals.widgets.active.weak_bg_fill = p.control_active;
    visuals.widgets.active.bg_stroke = Stroke::new(1.2_f32, p.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.2_f32, p.text);
    visuals.widgets.active.corner_radius = r;
    visuals.widgets.active.expansion = 0.0;

    visuals.widgets.open.bg_fill = p.control_hover;
    visuals.widgets.open.weak_bg_fill = p.control_hover;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, p.text);
    visuals.widgets.open.corner_radius = r;

    let (egui_theme, pref) = match mode {
        ThemeMode::Dark => (egui::Theme::Dark, egui::ThemePreference::Dark),
        ThemeMode::Light => (egui::Theme::Light, egui::ThemePreference::Light),
    };
    ctx.set_theme(pref);
    ctx.set_visuals_of(egui_theme, visuals);

    let mut style = (*ctx.style_of(egui_theme)).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.interact_size = egui::vec2(32.0, 28.0);
    style.spacing.window_margin = Margin::same(14);
    style.text_styles.insert(
        TextStyle::Heading,
        FontId::new(17.5, FontFamily::Proportional),
    );
    style
        .text_styles
        .insert(TextStyle::Body, FontId::new(13.5, FontFamily::Proportional));
    style.text_styles.insert(
        TextStyle::Button,
        FontId::new(13.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        FontId::new(13.0, FontFamily::Monospace),
    );
    style.text_styles.insert(
        TextStyle::Small,
        FontId::new(12.0, FontFamily::Proportional),
    );
    ctx.set_style_of(egui_theme, style);
}

pub(crate) fn card_frame(p: Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
}

pub(crate) fn accent_card_frame(p: Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.5_f32, p.accent))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(16))
}

pub(crate) fn subtle_frame(p: Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.subtle)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 8))
}

pub(crate) fn status_pill(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, fg.gamma_multiply(0.35)))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(fg).strong().size(12.0));
        });
}

pub(crate) fn status_pill_with_dot(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, fg.gamma_multiply(0.35)))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let (rect, _) = ui.allocate_exact_size(egui::vec2(7.0, 14.0), egui::Sense::hover());
                ui.painter().circle_filled(rect.center(), 3.2, fg);
                ui.label(egui::RichText::new(text).color(fg).strong().size(12.0));
            });
        });
}

pub(crate) fn compact_button(p: Palette, label: &str) -> egui::Button<'static> {
    egui::Button::new(
        egui::RichText::new(label.to_string())
            .color(p.text)
            .size(12.0),
    )
    .fill(p.control)
    .stroke(Stroke::new(1.0_f32, p.border))
    .corner_radius(CornerRadius::same(5))
    .min_size(egui::vec2(0.0, 24.0))
}

pub(crate) fn mono_pill(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, fg.gamma_multiply(0.35)))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(fg).monospace().size(12.0));
        });
}

pub(crate) fn primary_button(p: Palette, label: &str) -> egui::Button<'static> {
    egui::Button::new(
        egui::RichText::new(label.to_string())
            .color(p.on_accent)
            .strong(),
    )
    .fill(p.accent_fill)
    .stroke(Stroke::new(1.0_f32, p.accent))
    .corner_radius(CornerRadius::same(6))
    .min_size(egui::vec2(0.0, 32.0))
}

pub(crate) fn danger_button(p: Palette, label: &str) -> egui::Button<'static> {
    egui::Button::new(
        egui::RichText::new(label.to_string())
            .color(p.danger)
            .strong(),
    )
    .fill(p.danger_bg)
    .stroke(Stroke::new(1.0_f32, p.danger.gamma_multiply(0.6)))
    .corner_radius(CornerRadius::same(6))
    .min_size(egui::vec2(0.0, 30.0))
}

pub(crate) fn secondary_button(p: Palette, label: &str) -> egui::Button<'static> {
    egui::Button::new(egui::RichText::new(label.to_string()).color(p.text))
        .fill(p.control)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(6))
        .min_size(egui::vec2(0.0, 30.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_toggles_and_exposes_distinct_dark_and_light_palettes() {
        assert_eq!(ThemeMode::Dark.toggle(), ThemeMode::Light);
        assert_eq!(ThemeMode::Light.toggle(), ThemeMode::Dark);
        let dark = ThemeMode::Dark.palette();
        let light = ThemeMode::Light.palette();
        assert_ne!(dark.canvas, light.canvas);
        assert_ne!(dark.text, light.text);
        assert_ne!(dark.danger, light.danger);
    }
}
