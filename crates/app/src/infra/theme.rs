//! Theme (ARCHITECTURE §13.2, §12.12). The setting is the user's choice; `System` follows the OS.
//!
//! One accent, blue, for everything chosen, on or selected (the chosen tab, kind,
//! segment, toggles that are on, the primary button, `selection`). Green is for state only
//! (state dots, RX text). The colors are named constants here so the screens use the same values;
//! [`palette`] picks the dark or light set for a `Visuals`.
//!
//! Four text sizes only ([`TEXT_SMALL`], [`TEXT_BODY`], [`TEXT_MONO`],
//! [`TEXT_HEADING`]), set as the egui `TextStyle`s.
//!
//! One shape: every widget has the same corner radius ([`CORNER_RADIUS`]), and an
//! input field has a visible 1 px border in the light theme too ([`INPUT_BORDER_LIGHT`]; the
//! accent while focused).

use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, Stroke, TextStyle};
use eframe::egui::{ThemePreference, Visuals};

use super::settings::ThemeSetting;

// ---------------------------------------------------------------------------------------------
// Colors (ARCHITECTURE §12.12)
// ---------------------------------------------------------------------------------------------

/// Accent fill (chosen tab, chosen segment, toggle on, primary button, `selection.bg_fill`), light.
pub const ACCENT_FILL_LIGHT: Color32 = Color32::from_rgb(0xDB, 0xEA, 0xFE);
/// Accent text and border on [`ACCENT_FILL_LIGHT`], and the focused input border, light.
pub const ACCENT_TEXT_LIGHT: Color32 = Color32::from_rgb(0x1D, 0x4E, 0xD8);
/// Accent fill under the mouse, light.
pub const ACCENT_HOVER_LIGHT: Color32 = Color32::from_rgb(0xBF, 0xDB, 0xFE);
/// Accent fill, dark.
pub const ACCENT_FILL_DARK: Color32 = Color32::from_rgb(0x1E, 0x3A, 0x8A);
/// Accent text and border, dark.
pub const ACCENT_TEXT_DARK: Color32 = Color32::from_rgb(0x93, 0xC5, 0xFD);
/// Accent fill under the mouse, dark.
pub const ACCENT_HOVER_DARK: Color32 = Color32::from_rgb(0x1E, 0x40, 0xAF);

/// Background of the selected log row, light. Only the background: the row's text colors stay.
pub const LOG_SELECTED_LIGHT: Color32 = Color32::from_rgb(0xEF, 0xF6, 0xFF);
/// Background of the selected log row, dark.
pub const LOG_SELECTED_DARK: Color32 = Color32::from_rgb(0x17, 0x25, 0x54);

/// Warning text (and the border and text of a chosen "danger" segment), light.
pub const WARN_TEXT_LIGHT: Color32 = Color32::from_rgb(0xB4, 0x53, 0x09);
/// Warning text, dark.
pub const WARN_TEXT_DARK: Color32 = Color32::from_rgb(0xFB, 0xBF, 0x24);
/// Error text, light (red, ARCHITECTURE §12.12; red 700).
pub const ERROR_TEXT_LIGHT: Color32 = Color32::from_rgb(0xB9, 0x1C, 0x1C);
/// Error text, dark (red 400).
pub const ERROR_TEXT_DARK: Color32 = Color32::from_rgb(0xF8, 0x71, 0x71);

/// Background of a warning band, light (amber 50).
pub const WARN_FILL_LIGHT: Color32 = Color32::from_rgb(0xFF, 0xFB, 0xEB);
/// Background of a warning band, dark (amber 950).
pub const WARN_FILL_DARK: Color32 = Color32::from_rgb(0x45, 0x1A, 0x03);
/// Background of an information band, light: the selected-log-row blue.
pub const INFO_FILL_LIGHT: Color32 = LOG_SELECTED_LIGHT;
/// Background of an information band, dark.
pub const INFO_FILL_DARK: Color32 = LOG_SELECTED_DARK;

/// Border of an input field (and of the other framed widgets at rest), light: 1 px.
pub const INPUT_BORDER_LIGHT: Color32 = Color32::from_rgb(0xCB, 0xD5, 0xE1);

/// State colors, the same in both themes: open and listening.
pub const STATE_GREEN: Color32 = Color32::from_rgb(0x22, 0xC5, 0x5E);
/// Connecting or opening.
pub const STATE_YELLOW: Color32 = Color32::from_rgb(0xEA, 0xB3, 0x08);
/// Failed, error.
pub const STATE_RED: Color32 = Color32::from_rgb(0xEF, 0x44, 0x44);
/// Closed, finished.
pub const STATE_GRAY: Color32 = Color32::from_rgb(0x9C, 0xA3, 0xAF);

// ---------------------------------------------------------------------------------------------
// Text sizes and shape (ARCHITECTURE §12.12)
// ---------------------------------------------------------------------------------------------

/// Secondary text: column headings, field errors, warnings, hints. Nothing is smaller.
pub const TEXT_SMALL: f32 = 11.0;
/// Body text and buttons.
pub const TEXT_BODY: f32 = 13.0;
/// Monospace: log, dump and input.
pub const TEXT_MONO: f32 = 12.5;
/// Window titles.
pub const TEXT_HEADING: f32 = 15.0;

/// Corner radius of every widget, tab and band.
pub const CORNER_RADIUS: u8 = 4;

/// The colors of one theme (ARCHITECTURE §12.12), for the widgets that paint themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    pub accent_fill: Color32,
    pub accent_text: Color32,
    pub accent_hover: Color32,
    pub log_selected: Color32,
    pub warn_text: Color32,
    pub error_text: Color32,
    pub warn_fill: Color32,
    pub info_fill: Color32,
}

/// The dark or light colors, by `visuals.dark_mode`.
pub fn palette(visuals: &Visuals) -> Palette {
    if visuals.dark_mode {
        Palette {
            accent_fill: ACCENT_FILL_DARK,
            accent_text: ACCENT_TEXT_DARK,
            accent_hover: ACCENT_HOVER_DARK,
            log_selected: LOG_SELECTED_DARK,
            warn_text: WARN_TEXT_DARK,
            error_text: ERROR_TEXT_DARK,
            warn_fill: WARN_FILL_DARK,
            info_fill: INFO_FILL_DARK,
        }
    } else {
        Palette {
            accent_fill: ACCENT_FILL_LIGHT,
            accent_text: ACCENT_TEXT_LIGHT,
            accent_hover: ACCENT_HOVER_LIGHT,
            log_selected: LOG_SELECTED_LIGHT,
            warn_text: WARN_TEXT_LIGHT,
            error_text: ERROR_TEXT_LIGHT,
            warn_fill: WARN_FILL_LIGHT,
            info_fill: INFO_FILL_LIGHT,
        }
    }
}

/// The egui preference for a setting.
fn preference(theme: ThemeSetting) -> ThemePreference {
    match theme {
        ThemeSetting::System => ThemePreference::System,
        ThemeSetting::Dark => ThemePreference::Dark,
        ThemeSetting::Light => ThemePreference::Light,
    }
}

/// The four text sizes as egui text styles (ARCHITECTURE §12.12).
fn text_styles(style: &mut egui::Style) {
    style.text_styles = [
        (
            TextStyle::Small,
            FontId::new(TEXT_SMALL, FontFamily::Proportional),
        ),
        (
            TextStyle::Body,
            FontId::new(TEXT_BODY, FontFamily::Proportional),
        ),
        (
            TextStyle::Button,
            FontId::new(TEXT_BODY, FontFamily::Proportional),
        ),
        (
            TextStyle::Monospace,
            FontId::new(TEXT_MONO, FontFamily::Monospace),
        ),
        (
            TextStyle::Heading,
            FontId::new(TEXT_HEADING, FontFamily::Proportional),
        ),
    ]
    .into();
}

/// Accent, state text colors and widget shape of one theme (ARCHITECTURE §12.12).
fn visuals(v: &mut Visuals) {
    let p = palette(v);
    v.selection.bg_fill = p.accent_fill;
    v.selection.stroke = Stroke::new(1.0, p.accent_text);
    v.warn_fg_color = p.warn_text;
    v.error_fg_color = p.error_text;
    if !v.dark_mode {
        // B10: the light theme's fields had no border at rest. Buttons, combo boxes and check
        // boxes share this state, so they get the same thin border.
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, INPUT_BORDER_LIGHT);
    }
    let radius = CornerRadius::same(CORNER_RADIUS);
    for w in [
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = radius;
    }
}

/// Sets dark, light or system theme, and for both themes the accent, the text sizes and the
/// widget shape of ARCHITECTURE §12.12.
pub fn apply(ctx: &egui::Context, theme: ThemeSetting) {
    ctx.set_theme(preference(theme));
    for t in [egui::Theme::Dark, egui::Theme::Light] {
        ctx.style_mut_of(t, |style| {
            text_styles(style);
            visuals(&mut style.visuals);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_map_to_preferences() {
        assert_eq!(preference(ThemeSetting::System), ThemePreference::System);
        assert_eq!(preference(ThemeSetting::Dark), ThemePreference::Dark);
        assert_eq!(preference(ThemeSetting::Light), ThemePreference::Light);
    }

    #[test]
    fn apply_sets_the_theme_and_accent() {
        let ctx = egui::Context::default();
        apply(&ctx, ThemeSetting::Dark);
        assert_eq!(ctx.options(|o| o.theme_preference), ThemePreference::Dark);
        assert_eq!(ctx.theme(), egui::Theme::Dark);
        let dark = ctx.style_of(egui::Theme::Dark).visuals.selection.bg_fill;
        apply(&ctx, ThemeSetting::Light);
        assert_eq!(ctx.options(|o| o.theme_preference), ThemePreference::Light);
        assert_eq!(ctx.theme(), egui::Theme::Light);
        let light = ctx.style_of(egui::Theme::Light).visuals.selection.bg_fill;
        assert_ne!(dark, light);
        apply(&ctx, ThemeSetting::System);
        assert_eq!(ctx.options(|o| o.theme_preference), ThemePreference::System);
    }

    /// The accent is blue in both themes, with the given values; no green is left
    /// (ARCHITECTURE §12.12).
    #[test]
    fn the_accent_is_the_design_blue() {
        let ctx = egui::Context::default();
        apply(&ctx, ThemeSetting::Dark);
        let dark = ctx.style_of(egui::Theme::Dark).visuals.clone();
        let light = ctx.style_of(egui::Theme::Light).visuals.clone();
        assert_eq!(dark.selection.bg_fill, Color32::from_rgb(0x1E, 0x3A, 0x8A));
        assert_eq!(
            dark.selection.stroke.color,
            Color32::from_rgb(0x93, 0xC5, 0xFD)
        );
        assert_eq!(light.selection.bg_fill, Color32::from_rgb(0xDB, 0xEA, 0xFE));
        assert_eq!(
            light.selection.stroke.color,
            Color32::from_rgb(0x1D, 0x4E, 0xD8)
        );
        assert_eq!(
            palette(&dark).accent_hover,
            Color32::from_rgb(0x1E, 0x40, 0xAF)
        );
        assert_eq!(
            palette(&light).accent_hover,
            Color32::from_rgb(0xBF, 0xDB, 0xFE)
        );
        assert_eq!(
            palette(&dark).log_selected,
            Color32::from_rgb(0x17, 0x25, 0x54)
        );
        assert_eq!(
            palette(&light).log_selected,
            Color32::from_rgb(0xEF, 0xF6, 0xFF)
        );
        assert_eq!(dark.warn_fg_color, Color32::from_rgb(0xFB, 0xBF, 0x24));
        assert_eq!(light.warn_fg_color, Color32::from_rgb(0xB4, 0x53, 0x09));
        for v in [&dark, &light] {
            let c = v.selection.bg_fill;
            assert!(c.b() > c.g() && c.b() > c.r(), "blue, not green: {c:?}");
        }
        // The light theme's input border is visible at rest; focus uses the accent.
        assert_eq!(
            light.widgets.inactive.bg_stroke,
            Stroke::new(1.0, INPUT_BORDER_LIGHT)
        );
        assert_eq!(light.selection.stroke.width, 1.0);
    }

    /// Four text sizes, none under 11, and one corner radius (ARCHITECTURE §12.12).
    #[test]
    fn four_text_sizes_and_one_shape() {
        let ctx = egui::Context::default();
        apply(&ctx, ThemeSetting::Light);
        for t in [egui::Theme::Dark, egui::Theme::Light] {
            let style = ctx.style_of(t);
            let size = |s: TextStyle| style.text_styles[&s].size;
            assert_eq!(size(TextStyle::Small), 11.0);
            assert_eq!(size(TextStyle::Body), 13.0);
            assert_eq!(size(TextStyle::Button), 13.0);
            assert_eq!(size(TextStyle::Monospace), 12.5);
            assert_eq!(size(TextStyle::Heading), 15.0);
            assert_eq!(
                style.text_styles[&TextStyle::Monospace].family,
                FontFamily::Monospace
            );
            assert!(style.text_styles.values().all(|f| f.size >= TEXT_SMALL));
            let w = &style.visuals.widgets;
            for v in [&w.inactive, &w.hovered, &w.active, &w.open] {
                assert_eq!(v.corner_radius, CornerRadius::same(CORNER_RADIUS));
            }
        }
    }
}
