//! Theme (ARCHITECTURE §13.2, §12.12). The setting is the user's choice; `System` follows the OS.
//!
//! The colours common to the Worker series, the four text sizes and the widget shape are in
//! `worker_ui::theme`. SockWorker gives it its accent, blue, for everything chosen, on or selected
//! (the chosen tab, kind, segment, toggles that are on, the primary button, `selection`). Green is
//! for state only (state dots, RX text).

use eframe::egui::{self, Color32, ThemePreference};
use worker_ui::theme::{Accent, ThemeColor};

use super::settings::ThemeSetting;

// ---------------------------------------------------------------------------------------------
// Colors (ARCHITECTURE §12.12)
// ---------------------------------------------------------------------------------------------

/// Fill of the primary button (blue 700), light.
pub const ACCENT_SOLID_LIGHT: Color32 = Color32::from_rgb(0x1D, 0x4E, 0xD8);
/// Fill of the primary button, dark: a lighter blue.
pub const ACCENT_SOLID_DARK: Color32 = Color32::from_rgb(0x2F, 0x6B, 0xEB);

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
/// Also the background of an information band.
pub const LOG_SELECTED_LIGHT: Color32 = Color32::from_rgb(0xEF, 0xF6, 0xFF);
/// Background of the selected log row (and of an information band), dark.
pub const LOG_SELECTED_DARK: Color32 = Color32::from_rgb(0x17, 0x25, 0x54);

/// SockWorker's accent, for `worker_ui::theme::apply`. Its faint tint (`soft`: the selected log
/// row, an information band) is the selected-log-row blue.
pub const SOCK_ACCENT: Accent = Accent {
    solid: ThemeColor::new(ACCENT_SOLID_LIGHT, ACCENT_SOLID_DARK),
    fill: ThemeColor::new(ACCENT_FILL_LIGHT, ACCENT_FILL_DARK),
    text: ThemeColor::new(ACCENT_TEXT_LIGHT, ACCENT_TEXT_DARK),
    hover: ThemeColor::new(ACCENT_HOVER_LIGHT, ACCENT_HOVER_DARK),
    soft: ThemeColor::new(LOG_SELECTED_LIGHT, LOG_SELECTED_DARK),
};

/// The egui preference for a setting.
pub fn preference(theme: ThemeSetting) -> ThemePreference {
    match theme {
        ThemeSetting::System => ThemePreference::System,
        ThemeSetting::Dark => ThemePreference::Dark,
        ThemeSetting::Light => ThemePreference::Light,
    }
}

/// Sets dark, light or system theme, and for both themes SockWorker's accent and the text sizes
/// and widget shape of the series (ARCHITECTURE §12.12).
pub fn apply(ctx: &egui::Context, theme: ThemeSetting) {
    worker_ui::theme::apply(ctx, preference(theme), SOCK_ACCENT);
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::Stroke;
    use worker_ui::theme::{INPUT_BORDER_LIGHT, palette};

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
        let accent = worker_ui::theme::accent(&ctx);
        assert_eq!(
            palette(&dark, accent).accent_hover,
            Color32::from_rgb(0x1E, 0x40, 0xAF)
        );
        assert_eq!(
            palette(&light, accent).accent_hover,
            Color32::from_rgb(0xBF, 0xDB, 0xFE)
        );
        assert_eq!(
            palette(&dark, accent).accent_soft,
            Color32::from_rgb(0x17, 0x25, 0x54)
        );
        assert_eq!(
            palette(&light, accent).accent_soft,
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
        assert_eq!(light.selection.stroke.width, 2.0);
    }

    /// How far SockWorker's accent is in hue from the state green: the smaller of the light and
    /// dark fills. The series' least distance is not decided yet; until then this records today's
    /// value (light fill `#DBEAFE` 214.3° against `#22C55E` 142.1°).
    #[test]
    fn the_accent_hue_is_apart_from_state_green() {
        let d = worker_ui::test_support::accent_hue_distance(&SOCK_ACCENT).expect("not a grey");
        eprintln!("SockWorker accent hue distance from state green: {d:.1}°");
        assert!((d - 72.2).abs() < 0.1, "{d}");
    }
}
