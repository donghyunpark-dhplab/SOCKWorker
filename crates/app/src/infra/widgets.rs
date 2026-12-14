//! Small helpers over egui widgets.

use eframe::egui::{Response, Ui, Widget};

/// The extra opacity of a button that is disabled inside a disabled window.
const BEHIND_CARD_DISABLED_OPACITY: f32 = 0.55;

/// `Ui::add_enabled`, except that a widget that is disabled inside a disabled `ui` (the window
/// behind a card) is faded once more. egui fades a disabled area only once, so a button that was
/// disabled before looked like the enabled ones behind the card.
pub fn add_enabled(ui: &mut Ui, enabled: bool, widget: impl Widget) -> Response {
    if !enabled && !ui.is_enabled() {
        ui.scope(|ui| {
            ui.multiply_opacity(BEHIND_CARD_DISABLED_OPACITY);
            ui.add_enabled(false, widget)
        })
        .inner
    } else {
        ui.add_enabled(enabled, widget)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui;

    /// Behind a card (the window disabled) a button that was disabled looks more faded than one
    /// that was enabled, so the two do not look alike.
    #[test]
    fn a_disabled_button_behind_a_card_is_fainter_than_an_enabled_one() {
        fn walk(shape: &egui::Shape, best: &mut u8) {
            match shape {
                egui::Shape::Rect(r) => *best = (*best).max(r.stroke.color.a()),
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, best)),
                _ => {}
            }
        }
        // The strongest border colour alpha of the shapes the button drew.
        let alpha_of = |enabled: bool| {
            let ctx = egui::Context::default();
            crate::infra::fonts::install(&ctx);
            crate::infra::theme::apply(&ctx, crate::infra::settings::ThemeSetting::Light);
            let mut out = None;
            for _ in 0..2 {
                let mut frame = ctx.run_ui(egui::RawInput::default(), |ui| {
                    ui.disable();
                    add_enabled(ui, enabled, egui::Button::new("Revert"));
                });
                frame.textures_delta.clear();
                out = Some(frame);
            }
            let mut best = 0u8;
            for c in &out.unwrap().shapes {
                walk(&c.shape, &mut best);
            }
            best
        };
        let (enabled, disabled) = (alpha_of(true), alpha_of(false));
        assert!(enabled > 0);
        assert!(disabled < enabled, "{disabled} vs {enabled}");
    }
}
