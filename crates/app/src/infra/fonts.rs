//! Fonts (ARCHITECTURE §13.1). `worker_ui::fonts::install` reads the OS fonts from disk (egui's
//! built-in fonts are off) and adds the lucide subsets last: worker-ui's own, then SockWorker's
//! (the icons only SockWorker draws). What it found goes to the diagnostic log.

use eframe::egui;

use super::diaglog;

/// SockWorker's lucide subset font (generated from `icon-font.json`, docs/BUILDING.md).
const PRODUCT_ICONS_TTF: &[u8] = include_bytes!("../../assets/lucide-subset.ttf");

/// Loads the OS fonts and the lucide subsets into `ctx` (missing files are skipped with a warning
/// in the diagnostic log).
pub fn install(ctx: &egui::Context) {
    let report = worker_ui::fonts::install(ctx, Some(PRODUCT_ICONS_TTF));
    for w in &report.warnings {
        diaglog::warn(w);
    }
    diaglog::info(&report.summary);
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{FontFamily, FontId};
    use worker_ui::fonts::ICON_FAMILY;
    use worker_ui::test_support::run_frame;

    use crate::infra::icons::Icon;

    /// Real egui: SockWorker's icons resolve in the icon family and in both text families.
    #[test]
    fn icons_resolve_in_every_family() {
        let ctx = egui::Context::default();
        install(&ctx);
        let mut checked = 0;
        let _ = run_frame(&ctx, |ui| {
            for family in [
                FontFamily::Name(ICON_FAMILY.into()),
                FontFamily::Proportional,
                FontFamily::Monospace,
            ] {
                let id = FontId::new(14.0, family.clone());
                for icon in Icon::ALL {
                    let ok = ui.ctx().fonts_mut(|f| f.has_glyph(&id, icon.char()));
                    assert!(ok, "{} missing in {family}", icon.lucide_name());
                    checked += 1;
                }
            }
        });
        assert_eq!(checked, 3 * Icon::ALL.len());
    }
}
