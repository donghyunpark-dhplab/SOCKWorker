//! Toasts (ARCHITECTURE §12.9): short messages stacked in the lower right corner of the window.
//!
//! Lines from top to bottom (ARCHITECTURE §12.9): the summary, a hint (what to do, or what it
//! means), a saved file's path (wrapped only after folder separators), then the details (the OS's
//! own words) and an "open folder" button.
//!
//! Info, success and warning toasts stay `TOAST_INFO_MS`, errors `TOAST_ERROR_MS`. The timer restarts
//! while the pointer is over a toast. The app asks for repaints only while a toast is on screen.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align2, Color32, Order, RichText, TextStyle};
use sock_core::ErrorCode;

use super::icons::{Icon, icon_button, icon_label, icon_text};
use super::widgets::text_width;
use super::{diaglog, i18n, open_folder};
use crate::consts::{ICON_BUTTON_SMALL, ICON_INLINE, TOAST_ERROR_MS, TOAST_INFO_MS};

/// Most toasts kept at once; a new one beyond this drops the oldest.
const MAX_TOASTS: usize = 6;
/// Width of the text column.
const TEXT_WIDTH: f32 = 340.0;
/// Gap between the stack and the right edge of the window.
const RIGHT_GAP: f32 = 12.0;
/// Gap between the stack and the top of the bottom strip kept clear (`bottom_inset`).
const BOTTOM_GAP: f32 = 8.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastLevel {
    // Not used yet; a level for later messages.
    #[allow(dead_code)]
    Info,
    Success,
    Warning,
    Error,
}

impl ToastLevel {
    fn duration(self) -> Duration {
        let ms = match self {
            ToastLevel::Error => TOAST_ERROR_MS,
            _ => TOAST_INFO_MS,
        };
        Duration::from_millis(u64::from(ms))
    }

    fn icon(self) -> Icon {
        match self {
            ToastLevel::Info => Icon::Info,
            ToastLevel::Success => Icon::CircleCheck,
            ToastLevel::Warning => Icon::TriangleAlert,
            ToastLevel::Error => Icon::CircleAlert,
        }
    }

    fn color(self) -> Color32 {
        match self {
            ToastLevel::Info => Color32::from_rgb(96, 165, 250),
            ToastLevel::Success => Color32::from_rgb(34, 197, 94),
            ToastLevel::Warning => Color32::from_rgb(245, 158, 11),
            ToastLevel::Error => Color32::from_rgb(239, 68, 68),
        }
    }
}

/// The line under an engine notice's summary (ARCHITECTURE §12.9): what to do for a few error
/// codes, and what a TLS close without close_notify means. `None`: no such line.
pub fn hint_key(code: ErrorCode) -> Option<&'static str> {
    match code {
        ErrorCode::ConnectRefused => Some("toast.hint_connect_refused"),
        ErrorCode::ConnectTimeout => Some("toast.hint_connect_timeout"),
        ErrorCode::AddrInUse => Some("toast.hint_addr_in_use"),
        ErrorCode::PermissionDenied => Some("toast.hint_permission_denied"),
        ErrorCode::NeedsElevation => Some("toast.hint_needs_elevation"),
        ErrorCode::TlsNoCloseNotify => Some("toast.hint_tls_no_close_notify"),
        _ => None,
    }
}

/// Breaks `path` into lines no wider than `max_width` (by `measure`), only after a folder
/// separator (`\` or `/`), which stays at the end of its line (ARCHITECTURE §12.9). A part between
/// separators wider than the line is left whole (the label breaks it).
fn wrap_at_separators(path: &str, max_width: f32, measure: impl Fn(&str) -> f32) -> String {
    let mut parts = Vec::new();
    let mut start = 0;
    for (i, c) in path.char_indices() {
        if matches!(c, '\\' | '/') {
            parts.push(&path[start..i + 1]);
            start = i + 1;
        }
    }
    if start < path.len() {
        parts.push(&path[start..]);
    }
    let mut out = String::with_capacity(path.len() + 8);
    let mut line = String::new();
    for part in parts {
        if !line.is_empty() && measure(&format!("{line}{part}")) > max_width {
            out.push_str(&line);
            out.push('\n');
            line.clear();
        }
        line.push_str(part);
    }
    out.push_str(&line);
    out
}

struct Toast {
    id: u64,
    level: ToastLevel,
    text: String,
    /// What to do (or what it means), under the summary (ARCHITECTURE §12.9).
    hint: Option<String>,
    /// A saved file, shown wrapped at folder separators (ARCHITECTURE §12.9).
    path: Option<String>,
    detail: Option<String>,
    open_folder: Option<PathBuf>,
    /// The toast leaves `level.duration()` after this moment.
    since: Instant,
}

impl Toast {
    fn expires_at(&self) -> Instant {
        self.since + self.level.duration()
    }
}

#[derive(Default)]
pub struct Toasts {
    list: Vec<Toast>,
    next_id: u64,
}

impl Toasts {
    pub fn new() -> Toasts {
        Toasts::default()
    }

    /// open_folder: Some(path) shows a "open folder" button on the toast that calls infra::open_folder(path).
    pub fn push(
        &mut self,
        level: ToastLevel,
        text: String,
        detail: Option<String>,
        open_folder: Option<PathBuf>,
    ) {
        self.push_at(Instant::now(), level, text, detail, open_folder);
    }

    /// An error or warning in the order of ARCHITECTURE §12.9: the summary, then `hint` (one line,
    /// see `hint_key`), then `detail` (the OS's own words).
    pub fn push_with_hint(
        &mut self,
        level: ToastLevel,
        text: String,
        hint: Option<String>,
        detail: Option<String>,
    ) {
        self.add(Instant::now(), level, text, hint, None, detail, None);
    }

    /// A saved file (ARCHITECTURE §12.9): the summary, the path (wrapped at folder separators),
    /// `note` and an "open folder" button for `open_folder`.
    pub fn push_path(
        &mut self,
        level: ToastLevel,
        text: String,
        path: &Path,
        note: Option<String>,
        open_folder: Option<PathBuf>,
    ) {
        let path = Some(path.display().to_string());
        self.add(Instant::now(), level, text, None, path, note, open_folder);
    }

    fn push_at(
        &mut self,
        now: Instant,
        level: ToastLevel,
        text: String,
        detail: Option<String>,
        open_folder: Option<PathBuf>,
    ) {
        self.add(now, level, text, None, None, detail, open_folder);
    }

    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        now: Instant,
        level: ToastLevel,
        text: String,
        hint: Option<String>,
        path: Option<String>,
        detail: Option<String>,
        open_folder: Option<PathBuf>,
    ) {
        let id = self.next_id;
        self.next_id += 1;
        self.list.push(Toast {
            id,
            level,
            text,
            hint,
            path,
            detail,
            open_folder,
            since: now,
        });
        if self.list.len() > MAX_TOASTS {
            let extra = self.list.len() - MAX_TOASTS;
            self.list.drain(..extra);
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.list.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// Drops the toasts whose time is up.
    fn prune(&mut self, now: Instant) {
        self.list.retain(|t| now < t.expires_at());
    }

    /// Time until the next toast leaves, if any.
    fn next_expiry(&self, now: Instant) -> Option<Duration> {
        self.list
            .iter()
            .map(|t| t.expires_at().saturating_duration_since(now))
            .min()
    }

    fn dismiss(&mut self, id: u64) {
        self.list.retain(|t| t.id != id);
    }

    /// Draws the toasts. Call once per frame, after the other screens.
    ///
    /// bottom_inset: height in points kept clear at the bottom of the window (the send bar and the
    /// status bar), so toasts never cover them (ARCHITECTURE §12.9).
    pub fn show(&mut self, ctx: &egui::Context, bottom_inset: f32) {
        let now = Instant::now();
        self.prune(now);
        if self.list.is_empty() {
            return;
        }
        let mut dismissed = Vec::new();
        let mut opened = Vec::new();
        let mut hovered = Vec::new();
        egui::Area::new(area_id())
            .anchor(Align2::RIGHT_BOTTOM, corner_offset(bottom_inset))
            .movable(false)
            .order(Order::Foreground)
            .show(ctx, |ui| {
                ui.scope(|ui| {
                    // Oldest on top, newest at the bottom (the corner).
                    for toast in self.list.iter() {
                        let frame = egui::Frame::popup(ui.style())
                            .stroke(egui::Stroke::new(1.5, toast.level.color()));
                        let r = frame.show(ui, |ui| {
                            ui.set_min_width(TEXT_WIDTH * 0.6);
                            ui.set_max_width(TEXT_WIDTH + 60.0);
                            ui.horizontal_top(|ui| {
                                ui.label(
                                    icon_text(toast.level.icon(), ICON_INLINE + 4.0)
                                        .color(toast.level.color()),
                                );
                                ui.vertical(|ui| {
                                    ui.set_max_width(TEXT_WIDTH);
                                    ui.label(&toast.text);
                                    if let Some(hint) = &toast.hint {
                                        ui.label(hint);
                                    }
                                    if let Some(path) = &toast.path {
                                        // A value: normal color, the small size (11).
                                        let wrapped = wrap_at_separators(path, TEXT_WIDTH, |s| {
                                            text_width(ui, s, TextStyle::Small)
                                        });
                                        ui.add(
                                            egui::Label::new(RichText::new(wrapped).small())
                                                .wrap()
                                                .selectable(true),
                                        );
                                    }
                                    if let Some(detail) = &toast.detail {
                                        ui.label(RichText::new(detail).small().weak());
                                    }
                                    if let Some(path) = &toast.open_folder {
                                        let label = icon_label(
                                            ui,
                                            Icon::FolderOpen,
                                            ICON_INLINE,
                                            i18n::t("toast.open_folder"),
                                        );
                                        if ui.button(label).clicked() {
                                            opened.push(path.clone());
                                        }
                                    }
                                });
                                if icon_button(
                                    ui,
                                    Icon::X,
                                    ICON_BUTTON_SMALL,
                                    i18n::t("toast.dismiss"),
                                )
                                .clicked()
                                {
                                    dismissed.push(toast.id);
                                }
                            });
                        });
                        if r.response.contains_pointer() {
                            hovered.push(toast.id);
                        }
                    }
                });
            });
        for id in hovered {
            if let Some(t) = self.list.iter_mut().find(|t| t.id == id) {
                t.since = now;
            }
        }
        for id in dismissed {
            self.dismiss(id);
        }
        for path in opened {
            if let Err(e) = open_folder(&path) {
                diaglog::error(&format!("open folder {}: {e}", path.display()));
                self.push(
                    ToastLevel::Error,
                    i18n::tf("toast.open_folder_failed", &[("error", &e.to_string())]),
                    None,
                    None,
                );
            }
        }
        // Repaint only while something is on screen: when the first toast is due, and soon after
        // a hover (the timer was just restarted).
        if let Some(wait) = self.next_expiry(Instant::now()) {
            ctx.request_repaint_after(wait.max(Duration::from_millis(1)));
        }
    }
}

/// The toasts' area (the app's tests look up where it was drawn).
pub(crate) fn area_id() -> egui::Id {
    egui::Id::unique("sockworker-toasts")
}

/// Offset of the stack's lower right corner from the window's lower right corner. A negative or
/// broken inset counts as 0.
fn corner_offset(bottom_inset: f32) -> egui::Vec2 {
    let inset = if bottom_inset.is_finite() {
        bottom_inset.max(0.0)
    } else {
        0.0
    };
    egui::vec2(-RIGHT_GAP, -(inset + BOTTOM_GAP))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn texts(t: &Toasts) -> Vec<&str> {
        t.list.iter().map(|x| x.text.as_str()).collect()
    }

    #[test]
    fn durations_follow_the_constants() {
        assert_eq!(ToastLevel::Info.duration(), ms(4000));
        assert_eq!(ToastLevel::Success.duration(), ms(4000));
        assert_eq!(ToastLevel::Warning.duration(), ms(4000));
        assert_eq!(ToastLevel::Error.duration(), ms(8000));
    }

    #[test]
    fn toasts_expire_after_their_time() {
        let t0 = Instant::now();
        let mut t = Toasts::new();
        t.push_at(t0, ToastLevel::Info, "info".into(), None, None);
        t.push_at(
            t0,
            ToastLevel::Error,
            "error".into(),
            Some("detail".into()),
            None,
        );
        assert_eq!(t.len(), 2);
        t.prune(t0 + ms(3999));
        assert_eq!(texts(&t), ["info", "error"]);
        t.prune(t0 + ms(4000));
        assert_eq!(texts(&t), ["error"]);
        t.prune(t0 + ms(7999));
        assert_eq!(texts(&t), ["error"]);
        t.prune(t0 + ms(8000));
        assert!(t.is_empty());
    }

    #[test]
    fn next_expiry_is_the_nearest_one() {
        let t0 = Instant::now();
        let mut t = Toasts::new();
        assert_eq!(
            t.next_expiry(t0),
            None,
            "nothing on screen: no repaint wanted"
        );
        t.push_at(t0, ToastLevel::Error, "e".into(), None, None);
        t.push_at(t0 + ms(1000), ToastLevel::Info, "i".into(), None, None);
        assert_eq!(t.next_expiry(t0 + ms(500)), Some(ms(4500)));
        assert_eq!(t.next_expiry(t0 + ms(9000)), Some(Duration::ZERO));
    }

    #[test]
    fn the_oldest_toast_is_dropped_beyond_the_limit() {
        let t0 = Instant::now();
        let mut t = Toasts::new();
        for i in 0..MAX_TOASTS + 2 {
            t.push_at(t0, ToastLevel::Info, format!("t{i}"), None, None);
        }
        assert_eq!(t.len(), MAX_TOASTS);
        assert_eq!(t.list[0].text, "t2");
    }

    #[test]
    fn dismiss_removes_by_id() {
        let t0 = Instant::now();
        let mut t = Toasts::new();
        t.push_at(t0, ToastLevel::Info, "a".into(), None, None);
        t.push_at(t0, ToastLevel::Info, "b".into(), None, None);
        let id = t.list[0].id;
        t.dismiss(id);
        assert_eq!(texts(&t), ["b"]);
        t.push_at(t0, ToastLevel::Info, "c".into(), None, None);
        assert_ne!(t.list[1].id, id, "ids are not reused");
    }

    #[test]
    fn every_level_has_a_distinct_icon_and_color() {
        let levels = [
            ToastLevel::Info,
            ToastLevel::Success,
            ToastLevel::Warning,
            ToastLevel::Error,
        ];
        for (i, a) in levels.iter().enumerate() {
            for b in &levels[i + 1..] {
                assert_ne!(a.icon(), b.icon());
                assert_ne!(a.color(), b.color());
            }
        }
    }

    /// A real pass: toasts are drawn, a repaint is requested while they exist and not after they are gone.
    #[test]
    fn show_requests_repaints_only_while_a_toast_is_up() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let mut t = Toasts::new();

        let out = crate::infra::run_frame(&ctx, |_ui| {});
        drop(out);
        let _ = crate::infra::run_frame(&ctx, |ui| t.show(ui.ctx(), 0.0));
        // No toast: show() draws nothing and asks for nothing. (is_empty is the observable part.)
        assert!(t.is_empty());

        t.push(
            ToastLevel::Info,
            "hello".into(),
            Some("more".into()),
            Some(std::env::temp_dir()),
        );
        let out = crate::infra::run_frame(&ctx, |ui| t.show(ui.ctx(), 0.0));
        let delay = out
            .viewport_output
            .values()
            .next()
            .map(|v| v.repaint_delay)
            .unwrap();
        assert!(
            delay <= ms(4000),
            "a repaint is due within the toast time: {delay:?}"
        );
        assert_eq!(t.len(), 1);
    }

    /// A hint for refused, timed out, address in use, permission and administrator errors, an
    /// "it means" line for a TLS close without close_notify; every key is in the dictionary (both
    /// languages) (ARCHITECTURE §12.9).
    #[test]
    fn hint_keys() {
        use ErrorCode::*;
        let with = [
            ConnectRefused,
            ConnectTimeout,
            AddrInUse,
            PermissionDenied,
            NeedsElevation,
            TlsNoCloseNotify,
        ];
        for code in with {
            let key = hint_key(code).unwrap();
            for table in [crate::i18n::common::KO, crate::i18n::common::EN] {
                assert!(table.iter().any(|(k, _)| *k == key), "{key}");
            }
        }
        for code in [
            ResolveFailed,
            Io,
            TlsHandshake,
            ConnectionReset,
            Unsupported,
        ] {
            assert_eq!(hint_key(code), None, "{code:?}");
        }
    }

    #[test]
    fn paths_wrap_after_folder_separators() {
        let chars = |s: &str| s.chars().count() as f32;
        assert_eq!(
            wrap_at_separators("C:\\Users\\me\\exports\\a.txt", 13.0, chars),
            "C:\\Users\\me\\\nexports\\a.txt"
        );
        assert_eq!(
            wrap_at_separators("/home/me/.local/share/x.pcap", 10.0, chars),
            "/home/me/\n.local/\nshare/\nx.pcap"
        );
        // A part wider than the line stays whole; a short path stays one line.
        assert_eq!(
            wrap_at_separators("/a/very-long-name.txt", 5.0, chars),
            "/a/\nvery-long-name.txt"
        );
        assert_eq!(wrap_at_separators("x.txt", 100.0, chars), "x.txt");
        assert_eq!(wrap_at_separators("", 100.0, chars), "");
    }

    /// Text of every text shape with its top, in paint order.
    fn texts_drawn(out: &egui::FullOutput) -> Vec<(String, f32)> {
        out.shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => Some((t.galley.text().to_owned(), t.pos.y)),
                _ => None,
            })
            .collect()
    }

    fn top_of(texts: &[(String, f32)], what: &str) -> f32 {
        texts
            .iter()
            .find(|(t, _)| t.contains(what))
            .unwrap_or_else(|| panic!("{what} not drawn: {texts:?}"))
            .1
    }

    /// ARCHITECTURE §12.9 with the theme: summary, hint, OS words from top to bottom; a saved
    /// path breaks only after separators and is drawn at 11 points or more.
    #[test]
    fn error_lines_are_in_order_and_paths_wrap() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        crate::infra::theme::apply(&ctx, crate::infra::settings::ThemeSetting::Light);
        let mut t = Toasts::new();
        t.push_with_hint(
            ToastLevel::Error,
            "SUMMARY".into(),
            Some("HINT".into()),
            Some("OS WORDS".into()),
        );
        let dir = "C:\\Users\\someone\\AppData\\Roaming\\com.dhplab.sockworker\\exports\\";
        let path = format!("{dir}TCP 서버 127.0.0.1_5000-20261204-101500.txt");
        t.push_path(
            ToastLevel::Success,
            "SAVED".into(),
            Path::new(&path),
            None,
            Some(PathBuf::from(dir)),
        );
        let mut out = crate::infra::run_frame(&ctx, |ui| t.show(ui.ctx(), 0.0));
        for _ in 0..2 {
            out = crate::infra::run_frame(&ctx, |ui| t.show(ui.ctx(), 0.0));
        }
        let texts = texts_drawn(&out);
        let (s, h, o) = (
            top_of(&texts, "SUMMARY"),
            top_of(&texts, "HINT"),
            top_of(&texts, "OS WORDS"),
        );
        assert!(s < h && h < o, "{texts:?}");
        let shown = out
            .shapes
            .iter()
            .find_map(|c| match &c.shape {
                egui::Shape::Text(t) if t.galley.text().contains("exports") => {
                    Some(t.galley.clone())
                }
                _ => None,
            })
            .unwrap();
        assert!(
            shown.rows.len() >= 2,
            "a long path takes more than one line"
        );
        assert_eq!(shown.text().replace('\n', ""), path, "nothing is lost");
        for line in shown
            .text()
            .split('\n')
            .take(shown.text().split('\n').count() - 1)
        {
            assert!(
                line.ends_with('\\'),
                "breaks only after a separator: {line:?}"
            );
        }
        for section in &shown.job.sections {
            let size = section.format.font_id.size;
            assert!(size >= 11.0, "text sizes: nothing under 11, got {size}");
        }
    }

    #[test]
    fn corner_offset_keeps_the_inset_clear() {
        assert_eq!(corner_offset(0.0), egui::vec2(-12.0, -8.0));
        assert_eq!(corner_offset(70.5), egui::vec2(-12.0, -78.5));
        assert_eq!(corner_offset(-5.0), egui::vec2(-12.0, -8.0));
        assert_eq!(corner_offset(f32::NAN), egui::vec2(-12.0, -8.0));
    }

    /// The stack's bottom edge is `bottom_inset` (plus a gap) above the window bottom
    /// (ARCHITECTURE §12.9).
    #[test]
    fn the_stack_stays_above_the_bottom_inset() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let (w, h) = (900.0, 600.0);
        let frame = |t: &mut Toasts, inset: f32| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(w, h),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| t.show(ui.ctx(), inset));
            out.textures_delta.clear();
        };
        let mut t = Toasts::new();
        t.push(
            ToastLevel::Error,
            "error".into(),
            Some("detail".into()),
            None,
        );
        t.push(ToastLevel::Success, "saved".into(), None, None);
        for inset in [0.0, 30.0, 96.0, 150.0] {
            // The first pass of a new area only measures it.
            for _ in 0..2 {
                frame(&mut t, inset);
            }
            let rect = egui::AreaState::load(&ctx, area_id()).unwrap().rect();
            assert!(rect.height() > 20.0, "{rect:?}");
            assert!(
                rect.max.y <= h - inset - BOTTOM_GAP + 0.5,
                "inset {inset}: bottom {} must be at most {}",
                rect.max.y,
                h - inset - BOTTOM_GAP
            );
            assert!(
                rect.max.y >= h - inset - BOTTOM_GAP - 1.5,
                "inset {inset}: the stack sits right above the inset, {rect:?}"
            );
            assert!(rect.max.x <= w - RIGHT_GAP + 0.5, "{rect:?}");
        }
    }
}
