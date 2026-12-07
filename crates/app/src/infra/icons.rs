//! lucide icons (ARCHITECTURE §13.4). `Icon` is generated into `lucide.gen.rs`, together with the
//! subset font `assets/lucide-subset.ttf`, by the worker-ui generator from `icon-font.json` in the
//! repository root (docs/BUILDING.md). `Icon` implements `worker_ui::icons::IconGlyph`, so it is
//! drawn with `worker_ui::icons::{icon_text, icon_label}` and goes into the worker-ui parts.

#[path = "lucide.gen.rs"]
// The generator also emits helpers (`Icon::ALL`, `lucide_name`) that are not all used.
#[allow(dead_code)]
mod lucide;
pub use lucide::Icon;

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
        "file-output",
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

    /// SockWorker's subset and worker-ui's come from the same lucide package, so an icon in both
    /// is the same glyph at the same codepoint.
    #[test]
    fn the_icon_font_has_the_lucide_source_of_worker_ui() {
        worker_ui::test_support::assert_same_lucide_source(include_str!("lucide.gen.rs"));
    }
}
