// GENERATED FILE — do not edit by hand. Regenerate with:
//   node tools/gen-icon-font.mjs --source <lucide-static package folder>
//
// source-package: lucide-static 1.82.0 (npm), font/lucide.ttf
// source-sha256: ea5e58bc0c46660e3cb17be23634aa1289d376196d1ee20d596e070d4a435a40
// output: crates/app/assets/lucide-subset.ttf
// output-sha256: c4ecfdd7300108d3a22e42f152187e0fe8f255f82ae5e2b03c6e20d5e2b09052
// output-bytes: 8664
// licence: ISC, some icons MIT (Feather); crates/app/assets/LICENSE-lucide.txt
// icons (22; variant = lucide name, codepoint):
//   CircleAlert = circle-alert U+E077
//   Copy = copy U+E09E
//   Funnel = funnel U+E0DC
//   Info = info U+E0F9
//   Monitor = monitor U+E11D
//   Pause = pause U+E12E
//   Play = play U+E13C
//   Plus = plus U+E13D
//   Radio = radio U+E142
//   Repeat = repeat U+E146
//   Save = save U+E14D
//   Send = send U+E152
//   Server = server U+E153
//   Settings = settings U+E154
//   Square = square U+E167
//   Trash2 = trash-2 U+E18E
//   TriangleAlert = triangle-alert U+E193
//   X = x U+E1B2
//   CircleCheck = circle-check U+E226
//   FolderOpen = folder-open U+E247
//   ArrowDownToLine = arrow-down-to-line U+E455
//   Unplug = unplug U+E45D

/// Lucide icons in the embedded subset font.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Icon {
    CircleAlert,
    Copy,
    Funnel,
    Info,
    Monitor,
    Pause,
    Play,
    Plus,
    Radio,
    Repeat,
    Save,
    Send,
    Server,
    Settings,
    Square,
    Trash2,
    TriangleAlert,
    X,
    CircleCheck,
    FolderOpen,
    ArrowDownToLine,
    Unplug,
}

impl Icon {
    pub const ALL: [Icon; 22] = [
        Icon::CircleAlert,
        Icon::Copy,
        Icon::Funnel,
        Icon::Info,
        Icon::Monitor,
        Icon::Pause,
        Icon::Play,
        Icon::Plus,
        Icon::Radio,
        Icon::Repeat,
        Icon::Save,
        Icon::Send,
        Icon::Server,
        Icon::Settings,
        Icon::Square,
        Icon::Trash2,
        Icon::TriangleAlert,
        Icon::X,
        Icon::CircleCheck,
        Icon::FolderOpen,
        Icon::ArrowDownToLine,
        Icon::Unplug,
    ];

    /// Codepoint of the glyph in the subset font (lucide's own codepoint).
    pub const fn char(self) -> char {
        match self {
            Icon::CircleAlert => '\u{E077}',
            Icon::Copy => '\u{E09E}',
            Icon::Funnel => '\u{E0DC}',
            Icon::Info => '\u{E0F9}',
            Icon::Monitor => '\u{E11D}',
            Icon::Pause => '\u{E12E}',
            Icon::Play => '\u{E13C}',
            Icon::Plus => '\u{E13D}',
            Icon::Radio => '\u{E142}',
            Icon::Repeat => '\u{E146}',
            Icon::Save => '\u{E14D}',
            Icon::Send => '\u{E152}',
            Icon::Server => '\u{E153}',
            Icon::Settings => '\u{E154}',
            Icon::Square => '\u{E167}',
            Icon::Trash2 => '\u{E18E}',
            Icon::TriangleAlert => '\u{E193}',
            Icon::X => '\u{E1B2}',
            Icon::CircleCheck => '\u{E226}',
            Icon::FolderOpen => '\u{E247}',
            Icon::ArrowDownToLine => '\u{E455}',
            Icon::Unplug => '\u{E45D}',
        }
    }

    /// lucide icon name (glyph name in the font).
    pub const fn lucide_name(self) -> &'static str {
        match self {
            Icon::CircleAlert => "circle-alert",
            Icon::Copy => "copy",
            Icon::Funnel => "funnel",
            Icon::Info => "info",
            Icon::Monitor => "monitor",
            Icon::Pause => "pause",
            Icon::Play => "play",
            Icon::Plus => "plus",
            Icon::Radio => "radio",
            Icon::Repeat => "repeat",
            Icon::Save => "save",
            Icon::Send => "send",
            Icon::Server => "server",
            Icon::Settings => "settings",
            Icon::Square => "square",
            Icon::Trash2 => "trash-2",
            Icon::TriangleAlert => "triangle-alert",
            Icon::X => "x",
            Icon::CircleCheck => "circle-check",
            Icon::FolderOpen => "folder-open",
            Icon::ArrowDownToLine => "arrow-down-to-line",
            Icon::Unplug => "unplug",
        }
    }
}
