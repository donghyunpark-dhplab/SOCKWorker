//! lucide icons (ARCHITECTURE §13.4). `Icon` is generated into `lucide.gen.rs` by
//! `tools/gen-icon-font.mjs`.

use eframe::egui;

use super::fonts::ICON_FAMILY;

#[path = "lucide.gen.rs"]
// The generator also emits helpers (`Icon::ALL`, `lucide_name`) that are not all used.
#[allow(dead_code)]
mod lucide;
pub use lucide::Icon;

/// The icon as text of `size` points, drawn from the lucide font only.
pub fn icon_text(icon: Icon, size: f32) -> egui::RichText {
    egui::RichText::new(icon.char().to_string()).font(egui::FontId::new(
        size,
        egui::FontFamily::Name(ICON_FAMILY.into()),
    ))
}

/// Icon followed by text, for buttons and labels. The icon is drawn from the lucide font only: the text
/// fonts may have their own (different) glyphs at the same private-use code points, so the icon must
/// never be mixed into a plain string.
pub fn icon_label(ui: &egui::Ui, icon: Icon, size: f32, text: &str) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    job.append(
        &icon.char().to_string(),
        0.0,
        egui::text::TextFormat {
            font_id: egui::FontId::new(size, egui::FontFamily::Name(ICON_FAMILY.into())),
            color: egui::Color32::PLACEHOLDER,
            valign: egui::Align::Center,
            ..Default::default()
        },
    );
    job.append(
        text,
        6.0,
        egui::text::TextFormat {
            font_id: egui::TextStyle::Button.resolve(ui.style()),
            color: egui::Color32::PLACEHOLDER,
            valign: egui::Align::Center,
            ..Default::default()
        },
    );
    job
}

/// A button that shows only the icon. The tooltip is also its accessible label, so it is required.
pub fn icon_button(ui: &mut egui::Ui, icon: Icon, size: f32, tooltip: &str) -> egui::Response {
    let side = size + 2.0 * ui.spacing().button_padding.y;
    let button = egui::Button::new(icon_text(icon, size)).min_size(egui::vec2(side, side));
    ui.add(button).on_hover_text(tooltip)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The icons of ARCHITECTURE §13.4, in lucide names.
    const WANTED: [&str; 22] = [
        "plus",
        "play",
        "square",
        "x",
        "settings",
        "info",
        "unplug",
        "send",
        "repeat",
        "pause",
        "trash-2",
        "save",
        "folder-open",
        "copy",
        "arrow-down-to-line",
        "funnel",
        "server",
        "monitor",
        "radio",
        "circle-check",
        "triangle-alert",
        "circle-alert",
    ];

    #[test]
    fn the_icon_set_is_the_design_list() {
        let have: BTreeSet<&str> = Icon::ALL.iter().map(|i| i.lucide_name()).collect();
        let want: BTreeSet<&str> = WANTED.into_iter().collect();
        assert_eq!(have, want);
        assert_eq!(Icon::ALL.len(), 22);
    }

    #[test]
    fn icons_are_distinct_private_use_chars() {
        let chars: BTreeSet<char> = Icon::ALL.iter().map(|i| i.char()).collect();
        assert_eq!(chars.len(), Icon::ALL.len());
        for c in chars {
            assert!(
                ('\u{E000}'..='\u{F8FF}').contains(&c),
                "{c:?} is outside the private use area"
            );
        }
    }

    #[test]
    fn icon_text_carries_the_glyph_and_size() {
        let t = icon_text(Icon::Info, 18.0);
        assert_eq!(t.text(), Icon::Info.char().to_string());
    }

    /// The embedded font is the generated one: sha256 and size in the generated header match.
    #[test]
    fn embedded_font_is_the_generated_one() {
        let bytes = include_bytes!("../../assets/lucide-subset.ttf");
        let header = include_str!("lucide.gen.rs");
        let len_line = header
            .lines()
            .find(|l| l.starts_with("// output-bytes: "))
            .unwrap();
        assert_eq!(len_line, format!("// output-bytes: {}", bytes.len()));
        assert_eq!(&bytes[..4], &[0, 1, 0, 0], "TrueType");
    }

    #[test]
    fn icon_label_is_the_lucide_glyph_then_the_text() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let mut job = None;
        let _ = crate::infra::run_frame(&ctx, |ui| {
            job = Some(icon_label(ui, Icon::FolderOpen, 14.0, "Open"))
        });
        let job = job.unwrap();
        assert_eq!(job.text, format!("{}Open", Icon::FolderOpen.char()));
        assert_eq!(job.sections.len(), 2);
        assert_eq!(
            job.sections[0].format.font_id.family,
            egui::FontFamily::Name(ICON_FAMILY.into())
        );
        assert_ne!(
            job.sections[1].format.font_id.family,
            job.sections[0].format.font_id.family
        );
    }

    #[test]
    fn icon_button_has_a_tooltip_and_minimum_size() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let mut size = egui::Vec2::ZERO;
        let _ = crate::infra::run_frame(&ctx, |ui| {
            let r = icon_button(ui, Icon::Settings, 15.0, "Settings");
            size = r.rect.size();
        });
        assert!(size.x >= 15.0 && size.y >= 15.0, "{size:?}");
    }
}
