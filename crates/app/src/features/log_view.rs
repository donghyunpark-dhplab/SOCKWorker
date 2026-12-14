//! Log screen (ARCHITECTURE §12.5).
//!
//! Layout, top to bottom: the bar (view mode and filters on the left; pause, auto-scroll, clear and
//! export on the right), the column headings and the rows (only the rows on screen are turned into
//! text), and the collapsible, resizable hex dump of the selected entry at the bottom.
//!
//! Widgets do not change the model while they are drawn: they collect `Cmd`s, which `apply` runs
//! once the part of the screen that produced them is done.

use std::net::SocketAddr;
use std::ops::Range;

use eframe::egui::{
    self, Align, Align2, CentralPanel, Color32, FontId, Id, Panel, Popup, Rect, RichText,
    ScrollArea, Sense, TextStyle, UiBuilder, collapsing_header::CollapsingState, pos2,
    text::LayoutJob, text::TextWrapping, vec2,
};
use sock_core::codec::{hex_dump_lines, to_hex, to_text_escaped};
use sock_core::export::ExportFormat;
use sock_core::limits::HEX_DUMP_WIDTH;
use sock_core::logbuf::{LogEntry, LogEvent};
use sock_core::{CloseReason, ConnId, Direction, SessionKind};
use worker_ui::fold::fold_icon;
use worker_ui::icons::{ICON_SMALL, ICON_XLARGE, icon_label, icon_text};
use worker_ui::table::paint_selected_row;
use worker_ui::table::{Column, ColumnHeadings, Columns, HEADER_HEIGHT, ROW_HEIGHT};
use worker_ui::toggle_button::{ToggleButton, toggle_button};
use worker_ui::toolbar::{BAR_SEP, bar_rows, row_width};
use worker_ui::value::fit_value;
use worker_ui::widgets::{Choice, DOT_SIDE, segmented};

use super::Action;
use super::sessions::Dot;
use crate::consts::LOG_ROW_PREVIEW_BYTES;
use crate::infra::i18n::{t, tf};
use crate::infra::icons::Icon;
use crate::infra::localtime::format_time;
use crate::model::{ConnFilter, ConnModel, DirFilter, SessionModel, ViewMode};

/// Left padding of a row and gap between columns (points).
const PAD_X: f32 = 6.0;
const COL_GAP: f32 = 14.0;
/// Vertical padding above and below the text of a row (points).
const PAD_Y: f32 = 2.0;
/// Column widths in monospace characters.
const TIME_CHARS: usize = 12; // "10:21:03.120"
const DIR_CHARS: usize = 2; // "RX"
const LEN_CHARS: usize = 7; // up to MAX_SEND_BYTES
/// The peer column is as wide as the widest peer on screen and before (it never shrinks while the
/// session lives, so scrolling does not move the columns), at least its heading, at most the max
/// (it fits its content, ARCHITECTURE §12.5).
const PEER_CHARS_MIN: usize = 0;
const PEER_CHARS_MAX: usize = 48;
/// The length column of a ping row (ARCHITECTURE §12.6): a ping row carries no data.
const LEN_NONE: &str = "–";
/// The state dot of a connection row (ARCHITECTURE §12.6): painted like the tab's dot
/// (`worker_ui::widgets::paint_dot`: a square of this side, a circle of 0.4 of it).
const EVENT_DOT_SIDE: f32 = DOT_SIDE;
/// Dump panel height (points).
const DUMP_DEFAULT_H: f32 = 170.0;
const DUMP_MIN_H: f32 = 70.0;
/// Room between the dump's header and its body, which are one area with no line between them.
const DUMP_HEADER_GAP: f32 = 4.0;

/// Something a widget asked for; run by `apply` after the widget's part of the frame.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cmd {
    Mode(ViewMode),
    Dir(DirFilter),
    Conn(ConnFilter),
    Pause,
    Resume,
    Autoscroll(bool),
    Clear,
    Save(ExportFormat),
    /// Capture sessions (ARCHITECTURE §7.2).
    SavePcap,
    Select(u64),
    CopyText(u64),
    CopyHex(u64),
}

/// Draws the log. Returns where the hex dump was drawn, open or folded to its header row (toasts
/// keep clear of it, ARCHITECTURE §12.9).
///
/// `block` is true while a dialog is open: the log's tool bar, the hex dump and the rows each
/// disable themselves in the first line of their closure (SRF-2). The caller's `Ui` stays enabled,
/// as a disabled one would draw these panels' fills half transparent.
pub fn show(
    ui: &mut egui::Ui,
    s: &mut SessionModel,
    actions: &mut Vec<Action>,
    block: bool,
) -> Rect {
    let mut cmds = Vec::new();
    Panel::top("sockworker_log_bar")
        .resizable(false)
        .show(ui, |ui| {
            if block {
                ui.disable();
            }
            bar(ui, s, &mut cmds)
        });
    let jump_to_bottom = apply(cmds.drain(..), s, actions);

    // A paused log says so above its rows, with how many entries it hides.
    if let Some(text) = super::status::paused_text(s) {
        Panel::top("sockworker_log_paused")
            .resizable(false)
            .show_separator_line(false)
            .show(ui, |ui| {
                if block {
                    ui.disable();
                }
                ui.label(RichText::new(text).weak());
            });
    }

    let dump = dump_panel(ui, s, block);

    CentralPanel::no_frame().show(ui, |ui| {
        if block {
            ui.disable();
        }
        rows_ui(ui, s, jump_to_bottom, &mut cmds)
    });
    apply(cmds.drain(..), s, actions);
    dump
}

/// Runs the commands. Returns whether the rows should move to the bottom this frame.
fn apply(cmds: impl Iterator<Item = Cmd>, s: &mut SessionModel, actions: &mut Vec<Action>) -> bool {
    let mut jump = false;
    for cmd in cmds {
        match cmd {
            Cmd::Mode(m) => s.view.mode = m,
            Cmd::Dir(d) => {
                if s.view.dir != d {
                    s.view.dir = d;
                    s.view.refilter(&s.log);
                }
            }
            Cmd::Conn(c) => {
                if s.view.conn != c {
                    s.view.conn = c;
                    s.view.refilter(&s.log);
                }
            }
            Cmd::Pause => s.view.paused_at = s.log.last_seq(),
            Cmd::Resume => {
                s.view.paused_at = None;
                jump = true;
            }
            Cmd::Autoscroll(on) => {
                s.view.autoscroll = on;
                jump |= on;
            }
            Cmd::Clear => actions.push(Action::ClearLog(s.id)),
            Cmd::Save(f) => actions.push(Action::SaveLog(s.id, f)),
            Cmd::SavePcap => actions.push(Action::SavePcap(s.id)),
            Cmd::Select(seq) => s.view.selected = Some(seq),
            Cmd::CopyText(seq) => {
                if let Some(e) = s.log.get(seq) {
                    // A ping or packet row copies its summary, a connection row its sentence in
                    // the current language (ARCHITECTURE §12.6).
                    let text = match (&e.event, &e.summary) {
                        (Some(event), _) => event_text(&s.kind, event),
                        (None, Some(summary)) => summary.clone(),
                        (None, None) => to_text_escaped(&e.bytes),
                    };
                    actions.push(Action::Copy(text));
                }
            }
            Cmd::CopyHex(seq) => {
                if let Some(e) = s.log.get(seq) {
                    actions.push(Action::Copy(to_hex(&e.bytes)));
                }
            }
        }
    }
    jump
}

// ---------------------------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------------------------

/// The first `LOG_ROW_PREVIEW_BYTES` bytes, and whether anything was cut off.
fn preview(bytes: &[u8]) -> (&[u8], bool) {
    if bytes.len() > LOG_ROW_PREVIEW_BYTES {
        (&bytes[..LOG_ROW_PREVIEW_BYTES], true)
    } else {
        (bytes, false)
    }
}

/// Row content in text (`to_text_escaped`) or hex (`to_hex`), `…` appended when cut off.
fn preview_string(bytes: &[u8], hex: bool) -> String {
    let (head, cut) = preview(bytes);
    let mut out = if hex {
        to_hex(head)
    } else {
        to_text_escaped(head)
    };
    if cut {
        out.push('…');
    }
    out
}

/// The content lines of a row: one for Text and Hex, two (text above hex) for Both.
fn content_lines(bytes: &[u8], mode: ViewMode) -> Vec<String> {
    match mode {
        ViewMode::Text => vec![preview_string(bytes, false)],
        ViewMode::Hex => vec![preview_string(bytes, true)],
        ViewMode::Both => vec![preview_string(bytes, false), preview_string(bytes, true)],
    }
}

/// The content lines of a log row. A ping or packet row (ARCHITECTURE §12.6) shows its summary in
/// place of the text: Text gives the summary, Hex the bytes in hex (the summary when there are
/// none), Both the summary above the hex.
fn entry_lines(e: &LogEntry, mode: ViewMode) -> Vec<String> {
    let Some(summary) = &e.summary else {
        return content_lines(&e.bytes, mode);
    };
    let hex = || {
        if e.bytes.is_empty() {
            summary.clone()
        } else {
            preview_string(&e.bytes, true)
        }
    };
    match mode {
        ViewMode::Text => vec![summary.clone()],
        ViewMode::Hex => vec![hex()],
        ViewMode::Both => vec![summary.clone(), preview_string(&e.bytes, true)],
    }
}

/// The sentence of a connection row in the current language (ARCHITECTURE §12.6). A client's
/// "connected" names its local address; a server's does not. A failure is the error's text without
/// its final period, as in the status bar's "Failed · {error}" (`status::state_text`).
pub(crate) fn event_text(kind: &SessionKind, event: &LogEvent) -> String {
    match event {
        LogEvent::Opened { local } => {
            if matches!(kind, SessionKind::TcpClient(_) | SessionKind::TlsClient(_)) {
                tf("log.event_opened_client", &[("local", &local.to_string())])
            } else {
                t("log.event_opened").to_owned()
            }
        }
        LogEvent::Closed(CloseReason::ByPeer) => t("log.event_closed_by_peer").to_owned(),
        LogEvent::Closed(CloseReason::ByUser) => t("log.event_closed_by_user").to_owned(),
        LogEvent::Closed(CloseReason::Failed(e)) => tf(
            "log.event_closed_failed",
            &[("error", t(e.code.key()).trim_end_matches('.'))],
        ),
        LogEvent::ConnectFailed(e) => tf(
            "log.event_connect_failed",
            &[("error", t(e.code.key()).trim_end_matches('.'))],
        ),
    }
}

/// The content lines of a connection row: its sentence in every view mode, then empty lines up to
/// the mode's lines per row.
fn event_lines(kind: &SessionKind, event: &LogEvent, mode: ViewMode) -> Vec<String> {
    let mut lines = vec![event_text(kind, event)];
    lines.resize(lines_per_row(mode), String::new());
    lines
}

/// The dot of a connection row (ARCHITECTURE §12.6): green connected, gray closed by
/// either side, red closed on an error.
fn event_dot(event: &LogEvent) -> Dot {
    match event {
        LogEvent::Opened { .. } => Dot::Open,
        LogEvent::Closed(CloseReason::ByPeer | CloseReason::ByUser) => Dot::Closed,
        LogEvent::Closed(CloseReason::Failed(_)) | LogEvent::ConnectFailed(_) => Dot::Failed,
    }
}

/// Whether the direction of the row is known: a packet from a backend that cannot tell has
/// `dir_known` false and shows "?" (ARCHITECTURE §12.6).
fn dir_known(e: &LogEntry) -> bool {
    e.packet.is_none_or(|p| p.dir_known)
}

/// The direction column of a row.
fn entry_dir(e: &LogEntry) -> &'static str {
    if dir_known(e) { dir_short(e.dir) } else { "?" }
}

/// Whether the kind has connections, so the connection filter is shown.
fn has_conns(kind: &SessionKind) -> bool {
    matches!(
        kind,
        SessionKind::TcpClient(_)
            | SessionKind::TcpServer(_)
            | SessionKind::TlsClient(_)
            | SessionKind::TlsServer(_)
    )
}

/// One content line, cut at `max_width` with `…` at the end when it does not fit.
fn content_job(line: String, font: FontId, color: Color32, max_width: f32) -> LayoutJob {
    let mut job = LayoutJob::simple_singleline(line, font, color);
    job.wrap = TextWrapping::truncate_at_width(max_width);
    job
}

/// Lines per row in a view mode.
fn lines_per_row(mode: ViewMode) -> usize {
    match mode {
        ViewMode::Both => 2,
        ViewMode::Text | ViewMode::Hex => 1,
    }
}

/// The peer column: `#conn address` for TCP, the address only for UDP (no connection), and the
/// IP only when the port is 0 (ping, raw IP and capture rows; ARCHITECTURE §12.5).
fn peer_string(conn: Option<ConnId>, peer: SocketAddr) -> String {
    match conn {
        Some(c) => format!("#{} {peer}", c.0),
        // No peer: a failed connect to a host name (ARCHITECTURE §12.6).
        None if peer.port() == 0 && peer.ip().is_unspecified() => LEN_NONE.to_owned(),
        None if peer.port() == 0 => peer.ip().to_string(),
        None => peer.to_string(),
    }
}

/// The length column: the exact byte count, "–" for a ping row and a connection row
/// (ARCHITECTURE §12.6).
fn len_text(ping: bool, e: &LogEntry) -> String {
    // A row with a summary and no data (a ping run's end, a TLS handshake) has no length either.
    if ping
        || e.event.is_some()
        || (e.summary.is_some() && e.packet.is_none() && e.bytes.is_empty())
    {
        LEN_NONE.to_owned()
    } else {
        e.bytes.len().to_string()
    }
}

fn dir_short(dir: Direction) -> &'static str {
    match dir {
        Direction::Rx => t("log.rx"),
        Direction::Tx => t("log.tx"),
    }
}

/// Choices of the connection filter: All, the open connections in opening order, and the chosen
/// connection at the end if it is no longer open (its rows are still in the log).
fn conn_choices(conns: &[ConnModel], current: ConnFilter) -> Vec<ConnFilter> {
    let mut out = Vec::with_capacity(conns.len() + 2);
    out.push(ConnFilter::All);
    out.extend(conns.iter().map(|c| ConnFilter::Conn(c.id)));
    if let ConnFilter::Conn(id) = current
        && !conns.iter().any(|c| c.id == id)
    {
        out.push(current);
    }
    out
}

fn conn_label(choice: ConnFilter, conns: &[ConnModel], num: &dyn Fn(ConnId) -> ConnId) -> String {
    match choice {
        ConnFilter::All => t("log.conn_all").to_owned(),
        ConnFilter::Conn(id) => match conns.iter().find(|c| c.id == id) {
            Some(c) => peer_string(Some(num(c.id)), c.peer),
            None => tf("log.conn_closed", &[("id", &num(id).0.to_string())]),
        },
    }
}

fn dir_label(d: DirFilter) -> &'static str {
    match d {
        DirFilter::All => t("log.dir_all"),
        DirFilter::Rx => t("log.dir_rx"),
        DirFilter::Tx => t("log.dir_tx"),
    }
}

/// Number of `hex_dump_lines` lines of `len` bytes.
fn dump_line_count(len: usize) -> usize {
    len.div_ceil(HEX_DUMP_WIDTH)
}

/// Lines `range` of `hex_dump_lines(bytes)`, made from those bytes only (a selected chunk can be
/// large; only the lines on screen are built).
fn dump_lines(bytes: &[u8], range: Range<usize>) -> Vec<String> {
    let start = range.start.saturating_mul(HEX_DUMP_WIDTH).min(bytes.len());
    let end = range.end.saturating_mul(HEX_DUMP_WIDTH).min(bytes.len());
    if start >= end {
        return Vec::new();
    }
    hex_dump_lines(&bytes[start..end])
        .into_iter()
        .enumerate()
        .map(|(i, line)| {
            // The first 8 characters are the offset within the slice; put the real one there.
            format!("{:08X}{}", start + i * HEX_DUMP_WIDTH, &line[8..])
        })
        .collect()
}

/// Peer column width in characters, from the widest peer seen so far.
fn peer_chars(widest_seen: usize) -> usize {
    widest_seen.clamp(PEER_CHARS_MIN, PEER_CHARS_MAX)
}

/// The selected entry, or None when nothing is selected or it is gone from the log
/// (ARCHITECTURE §11.2).
fn selected_entry(s: &SessionModel) -> Option<&LogEntry> {
    s.view.selected.and_then(|seq| s.log.get(seq))
}

/// Id of a row, stable across frames.
fn row_id(session: sock_core::SessionId, seq: u64) -> Id {
    Id::unique(("sockworker_log_row", session.0, seq))
}

// ---------------------------------------------------------------------------------------------
// Bar
// ---------------------------------------------------------------------------------------------

/// One group of the bar: widgets that stay together on one row, so no button text is ever folded
/// or cut (ARCHITECTURE §12.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Group {
    /// Text / hex / both, a segment control (ARCHITECTURE §12.12).
    View,
    /// Filter icon, "direction" and its combo box.
    Dir,
    /// "Connection" and its combo box (TCP and TLS only).
    Conn,
    Pause,
    Resume,
    Autoscroll,
    Clear,
    Save,
}

impl Group {
    /// A separator goes before the group when another group is before it on its row.
    fn sep(self) -> bool {
        matches!(self, Group::Dir)
    }
}

/// The two blocks of the bar (ARCHITECTURE §12.5): the view and the filters on the left, the
/// actions on the right.
fn bar_blocks(s: &SessionModel) -> (Vec<Group>, Vec<Group>) {
    let mut left = vec![Group::View, Group::Dir];
    // UDP, ping, raw IP and capture have no connections (ARCHITECTURE §1.4), so the connection
    // filter is only for TCP and TLS.
    if has_conns(&s.kind) {
        left.push(Group::Conn);
    }
    let mut right = match s.view.paused_at {
        None => vec![Group::Pause],
        Some(_) => vec![Group::Resume],
    };
    right.extend([Group::Autoscroll, Group::Clear, Group::Save]);
    (left, right)
}

/// The width a group takes, measured in an invisible pass (nothing is painted or clicked).
fn measure_group(ui: &mut egui::Ui, s: &SessionModel, g: Group) -> f32 {
    let origin = ui.next_widget_position();
    let builder = UiBuilder::new()
        .id_salt(("sockworker_log_bar_measure", g as u8))
        .max_rect(Rect::from_min_size(origin, vec2(4000.0, 200.0)))
        .layout(egui::Layout::left_to_right(Align::Center))
        .invisible()
        .sizing_pass();
    let mut child = ui.new_child(builder);
    let _ = draw_group(&mut child, s, g);
    child.min_rect().width()
}

/// The bar (ARCHITECTURE §12.5): one row when everything fits, otherwise the view and filters,
/// then the actions on the right, each block on as few rows as it needs and no group alone on a
/// row. Where it breaks does not depend on the session (nor the pause state): the rows are decided from the widest
/// bar there is (the connection filter shown, and the wider of pause and resume), so every kind
/// of session and both pause states have the same number of rows in the same log width
/// (TBR-1, U-30, U-38). A kind without the connection filter leaves its place empty.
fn bar(ui: &mut egui::Ui, s: &SessionModel, cmds: &mut Vec<Cmd>) {
    let (left, right) = bar_blocks(s);
    let gap = ui.spacing().item_spacing.x;
    let avail = ui.available_width();

    // The widest bar: its groups at the places they have in every bar.
    let ref_left_groups = [Group::View, Group::Dir, Group::Conn];
    let ref_left: Vec<(f32, bool)> = ref_left_groups
        .iter()
        .map(|g| (measure_group(ui, s, *g), g.sep()))
        .collect();
    let pause = measure_group(ui, s, Group::Pause);
    let resume = measure_group(ui, s, Group::Resume);
    let ref_right_groups = [Group::Pause, Group::Autoscroll, Group::Clear, Group::Save];
    let ref_right: Vec<(f32, bool)> = ref_right_groups
        .iter()
        .map(|g| {
            let w = match g {
                Group::Pause => pause.max(resume),
                _ => measure_group(ui, s, *g),
            };
            (w, g.sep())
        })
        .collect();
    // Where the bar breaks depends on the window, not on the session: the width a session with
    // the left panel gets (the narrowest log width at this window width; a session without the
    // panel is as wide as that plus the panel). The widgets are drawn in the real width.
    let ref_avail = if super::panel::has_left_panel(&s.kind) {
        avail
    } else {
        avail - super::panel::left_panel_width(ui)
    };
    let rows = bar_rows(&ref_left, &ref_right, ref_avail, gap);

    // The widths the groups of this session really take, for the right block's place.
    let width_of = |g: Group| match g {
        Group::Pause => pause,
        Group::Resume => resume,
        _ => {
            let at = ref_left_groups
                .iter()
                .position(|r| *r == g)
                .map(|i| ref_left[i].0);
            at.or_else(|| {
                ref_right_groups
                    .iter()
                    .position(|r| *r == g)
                    .map(|i| ref_right[i].0)
            })
            .unwrap_or(0.0)
        }
    };
    let clip = |r: &Range<usize>, len: usize| r.start.min(len)..r.end.min(len);
    for row in rows {
        let (l, r) = (clip(&row.left, left.len()), clip(&row.right, right.len()));
        if l.is_empty() && r.is_empty() {
            continue;
        }
        ui.horizontal(|ui| {
            for i in l.clone() {
                if left[i].sep() && i > l.start {
                    ui.add(egui::Separator::default().spacing(BAR_SEP));
                }
                cmds.extend(draw_group(ui, s, left[i]));
            }
            if r.is_empty() {
                return;
            }
            let items: Vec<(f32, bool)> = right[r.clone()]
                .iter()
                .map(|g| (width_of(*g), g.sep()))
                .collect();
            let left_items: Vec<(f32, bool)> = left[l.clone()]
                .iter()
                .map(|g| (width_of(*g), g.sep()))
                .collect();
            let used = if l.is_empty() {
                0.0
            } else {
                row_width(&left_items, gap) + gap
            };
            ui.add_space((avail - used - row_width(&items, gap)).max(0.0).floor());
            for i in r.clone() {
                if right[i].sep() && i > r.start {
                    ui.add(egui::Separator::default().spacing(BAR_SEP));
                }
                cmds.extend(draw_group(ui, s, right[i]));
            }
        });
    }
}

/// The widgets of one group; the command a click asked for.
fn draw_group(ui: &mut egui::Ui, s: &SessionModel, g: Group) -> Option<Cmd> {
    let has_log = !s.log.is_empty();
    let mut cmd = None;
    match g {
        Group::View => {
            let tip = t("log.view_tip");
            let choices = [
                Choice::new(ViewMode::Text, t("log.view_text")).tooltip(tip),
                Choice::new(ViewMode::Hex, t("log.view_hex")).tooltip(tip),
                Choice::new(ViewMode::Both, t("log.view_both")).tooltip(tip),
            ];
            let mut mode = s.view.mode;
            let seg = segmented(ui, ("sockworker_log_view", s.id.0), &mut mode, &choices);
            if seg.response.changed() {
                cmd = Some(Cmd::Mode(mode));
            }
        }
        Group::Dir => {
            ui.label(icon_text(Icon::Funnel, ICON_SMALL))
                .on_hover_text(t("log.filter"));
            ui.label(t("log.dir"));
            egui::ComboBox::from_id_salt(("sockworker_log_dir", s.id.0))
                .selected_text(dir_label(s.view.dir))
                .show_ui(ui, |ui| {
                    worker_ui::widgets::menu_items(ui);
                    for d in [DirFilter::All, DirFilter::Rx, DirFilter::Tx] {
                        if ui.selectable_label(s.view.dir == d, dir_label(d)).clicked() {
                            cmd = Some(Cmd::Dir(d));
                        }
                    }
                });
        }
        Group::Conn => {
            ui.label(t("log.conn"));
            egui::ComboBox::from_id_salt(("sockworker_log_conn", s.id.0))
                .selected_text(conn_label(s.view.conn, &s.conns, &|c| s.conn_no(c)))
                .show_ui(ui, |ui| {
                    worker_ui::widgets::menu_items(ui);
                    for c in conn_choices(&s.conns, s.view.conn) {
                        if ui
                            .selectable_label(
                                s.view.conn == c,
                                conn_label(c, &s.conns, &|c| s.conn_no(c)),
                            )
                            .clicked()
                        {
                            cmd = Some(Cmd::Conn(c));
                        }
                    }
                });
        }
        Group::Pause => {
            let job = icon_label(ui, Icon::Pause, ICON_SMALL, t("log.pause"));
            // Disabled buttons tell why (ARCHITECTURE §12.5).
            if crate::infra::widgets::add_enabled(
                ui,
                s.log.last_seq().is_some(),
                egui::Button::new(job),
            )
            .on_hover_text(t("log.pause_tip"))
            .on_disabled_hover_text(t("log.nothing_logged"))
            .clicked()
            {
                cmd = Some(Cmd::Pause);
            }
        }
        Group::Resume => {
            // Paused is a toggle that is on: the accent (ARCHITECTURE §12.12).
            if toggle_button(
                ui,
                ToggleButton::new(true, t("log.resume"), t("log.resume_tip")).icon(Icon::Play),
            )
            .clicked()
            {
                cmd = Some(Cmd::Resume);
            }
        }
        Group::Autoscroll => {
            if toggle_button(
                ui,
                ToggleButton::new(
                    s.view.autoscroll,
                    t("log.autoscroll"),
                    t("log.autoscroll_tip"),
                )
                .icon(Icon::ArrowDownToLine),
            )
            .clicked()
            {
                cmd = Some(Cmd::Autoscroll(!s.view.autoscroll));
            }
        }
        Group::Clear => {
            let job = icon_label(ui, Icon::Trash2, ICON_SMALL, t("log.clear"));
            if crate::infra::widgets::add_enabled(ui, has_log, egui::Button::new(job))
                .on_hover_text(t("log.clear_tip"))
                .on_disabled_hover_text(t("log.nothing_logged"))
                .clicked()
            {
                cmd = Some(Cmd::Clear);
            }
        }
        Group::Save => {
            // A plain button with a popup instead of `menu_button` in a disabled scope: the scope
            // got only the rest of the row and folded the text, and gave no tooltip.
            let job = icon_label(ui, Icon::FileOutput, ICON_SMALL, t("log.save"));
            let resp = crate::infra::widgets::add_enabled(ui, has_log, egui::Button::new(job))
                .on_hover_text(t("log.save_tip"))
                .on_disabled_hover_text(t("log.nothing_logged"));
            Popup::menu(&resp).show(|ui| {
                worker_ui::widgets::menu_items(ui);
                for (format, key) in [
                    (ExportFormat::Text, "log.save_text"),
                    (ExportFormat::Hex, "log.save_hex"),
                ] {
                    if ui.button(t(key)).clicked() {
                        cmd = Some(Cmd::Save(format));
                        ui.close();
                    }
                }
                if matches!(s.kind, SessionKind::Capture(_))
                    && ui
                        .button(t("log.save_pcap"))
                        .on_hover_text(t("log.save_pcap_tip"))
                        .clicked()
                {
                    cmd = Some(Cmd::SavePcap);
                    ui.close();
                }
                // Rows dropped by the cap are not in the file (ARCHITECTURE §7.2).
                let evicted = s.log.evicted();
                if evicted > 0 {
                    let key = count_key(evicted, "log.save_evicted", "log.save_evicted_one");
                    ui.label(
                        egui::RichText::new(tf(key, &[("count", &evicted.to_string())]))
                            .color(ui.visuals().warn_fg_color)
                            .small(),
                    );
                }
            });
        }
    }
    cmd
}

/// The key of a count text: `one` when `n` is 1, otherwise `many` (ARCHITECTURE §13.3).
fn count_key(n: u64, many: &'static str, one: &'static str) -> &'static str {
    if n == 1 { one } else { many }
}

// ---------------------------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------------------------

/// The columns of a row, in order (`columns`).
const COL_TIME: usize = 0;
const COL_DIR: usize = 1;
const COL_PEER: usize = 2;
const COL_LEN: usize = 3;
const COL_CONTENT: usize = 4;

/// Where the columns are, relative to the left of a row (`worker_ui::table::Columns`). `cw`: width
/// of a monospace character. `headings`: the widths of the five headings (a column is never
/// narrower than its heading). Time, direction and length have a known range and are as wide as
/// their largest value (the length up to `LEN_CHARS`); the peer is as wide as the widest peer seen;
/// the content takes the rest. The length is right-aligned with its heading (ARCHITECTURE §12.5).
fn columns(cw: f32, peer_chars: usize, headings: &[f32]) -> Columns {
    let col = |chars: usize, i: usize, align: Align| Column {
        value_width: chars as f32 * cw,
        heading_width: headings.get(i).copied().unwrap_or(0.0),
        align,
    };
    Columns::new(
        PAD_X,
        COL_GAP,
        &[
            col(TIME_CHARS, COL_TIME, Align::Min),
            col(DIR_CHARS, COL_DIR, Align::Min),
            col(peer_chars, COL_PEER, Align::Min),
            col(LEN_CHARS, COL_LEN, Align::Max),
            col(0, COL_CONTENT, Align::Min),
        ],
    )
}

/// RX and TX colours that read on the current theme.
fn dir_color(dir: Direction, dark: bool) -> Color32 {
    match (dir, dark) {
        (Direction::Rx, true) => Color32::from_rgb(74, 222, 128), // green 400
        (Direction::Rx, false) => Color32::from_rgb(21, 128, 61), // green 700
        (Direction::Tx, true) => Color32::from_rgb(96, 165, 250), // blue 400
        (Direction::Tx, false) => Color32::from_rgb(29, 78, 216), // blue 700
    }
}

fn rows_ui(ui: &mut egui::Ui, s: &mut SessionModel, jump_to_bottom: bool, cmds: &mut Vec<Cmd>) {
    let mono = TextStyle::Monospace.resolve(ui.style());
    let (cw, line_h) = ui
        .ctx()
        .fonts_mut(|f| (f.glyph_width(&mono, '0'), f.row_height(&mono)));

    let peer_mem = Id::unique(("sockworker_log_peer_chars", s.id.0));
    let widest_seen: usize = ui.data(|d| d.get_temp(peer_mem)).unwrap_or(0);

    // Headings (`worker_ui::table::ColumnHeadings`): in the secondary size (11 with the theme) and
    // the label color, aligned like their values (the length to the right; ARCHITECTURE §12.5,
    // §12.12). Their room first, painted once the rows have set the peer column. No line under
    // them: the headings and the rows are one area. The content of a ping session is in the ping
    // tool's own (English) output format, and its heading says so (ARCHITECTURE §12.5).
    let content_key = if matches!(s.kind, SessionKind::Ping(_)) {
        "log.col_content_ping"
    } else {
        "log.col_content"
    };
    let heads = ColumnHeadings::new(
        ui,
        &[
            t("log.col_time"),
            t("log.col_dir"),
            t("log.col_peer"),
            t("log.col_len"),
            t(content_key),
        ],
    );
    let heading_w = heads.widths();
    let (_, head_rect) = ui.allocate_space(vec2(ui.available_width(), HEADER_HEIGHT));
    // The headings in the middle of the heading row's height (HEADER_HEIGHT, LOG-6). No line under
    // them: the headings and the rows are one area.
    let heading_text =
        Rect::from_center_size(head_rect.center(), vec2(head_rect.width(), heads.height()));
    let paint_headings = |ui: &egui::Ui, cols: &Columns| {
        heads.paint(ui, heading_text, cols);
    };

    let mode = s.view.mode;
    let autoscroll = s.view.autoscroll;
    let sid = s.id;
    let selected = selected_entry(s).map(|e| e.seq);
    let summary_seqs = s.view.summary_seqs.clone();
    let conn_nums = s.conn_numbers();
    let log_is_empty = s.log.is_empty();
    let ping = matches!(s.kind, SessionKind::Ping(_));
    let kind = &s.kind;
    let log = &s.log;
    let rows = s.view.rows(log);

    if rows.is_empty() {
        paint_headings(ui, &columns(cw, peer_chars(widest_seen), &heading_w));
        empty_hint(ui, log_is_empty);
        return;
    }

    let lines = lines_per_row(mode);
    // A table row is `ROW_HEIGHT` high at least (LOG-6); the lines sit in the middle of it.
    let row_h = (lines as f32 * line_h + 2.0 * PAD_Y).max(ROW_HEIGHT);
    let pad_y = ((row_h - lines as f32 * line_h) / 2.0).floor();
    let drop = mono_drop(ui);
    let total = rows.len();
    let mut area = ScrollArea::vertical()
        .id_salt(("sockworker_log_rows", sid.0))
        .auto_shrink(false)
        .content_margin(0.0)
        .stick_to_bottom(autoscroll);
    if jump_to_bottom {
        // Clamped to the end by the scroll area.
        area = area.vertical_scroll_offset(total as f32 * row_h + row_h);
    }

    let visuals = ui.visuals().clone();
    let bar_w = ui.spacing().scroll.bar_width;
    let mut widest = widest_seen;
    let mut cols_drawn = None;
    let out = ui
        .scope(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            area.show_rows(ui, row_h, total, |ui, range| {
                // The peer column fits the widest peer on screen and before (ARCHITECTURE §12.5).
                let peers: Vec<String> = range
                    .clone()
                    .map(|i| {
                        log.get(rows[i]).map_or_else(String::new, |e| {
                            peer_string(e.conn.map(|c| conn_nums.no(c)), e.peer)
                        })
                    })
                    .collect();
                widest = peers
                    .iter()
                    .map(|p| p.chars().count())
                    .fold(widest, usize::max);
                let cols = columns(cw, peer_chars(widest), &heading_w);
                cols_drawn = Some(cols.clone());
                for (i, peer) in range.zip(peers) {
                    let seq = rows[i];
                    let (_, rect) = ui.allocate_space(vec2(ui.available_width(), row_h));
                    let Some(e) = log.get(seq) else {
                        continue; // `rows` drops evicted seqs, so this does not happen
                    };
                    let resp = ui.interact(rect, row_id(sid, seq), Sense::click());

                    // The selected row: the faint accent tint and a 2 px accent bar at its left;
                    // its text colors stay (COL-2, ARCHITECTURE §12.12).
                    let is_selected = selected == Some(seq);
                    let p = ui.painter_at(rect);
                    if is_selected {
                        paint_selected_row(ui, rect);
                    } else if resp.hovered() {
                        p.rect_filled(rect, 0.0, visuals.widgets.hovered.weak_bg_fill);
                    } else if i % 2 == 1 {
                        p.rect_filled(rect, 0.0, visuals.faint_bg_color);
                    }

                    // Data in the strong colour (COL-3).
                    let text_color = visuals.strong_text_color();
                    let x0 = rect.left();
                    let y = rect.top() + pad_y;
                    // The monospace text of a line, put where the body text of the row would be.
                    let ty = y + drop;
                    p.text(
                        pos2(x0 + cols.left(COL_TIME), ty),
                        Align2::LEFT_TOP,
                        format_time(e.at),
                        mono.clone(),
                        text_color,
                    );
                    if let Some(event) = &e.event {
                        // A connection row: its state dot in the direction column, centred on the
                        // first line (ARCHITECTURE §12.6).
                        let center = pos2(
                            x0 + cols.left(COL_DIR) + EVENT_DOT_SIDE / 2.0,
                            y + line_h / 2.0,
                        );
                        p.circle_filled(center, EVENT_DOT_SIDE * 0.4, event_dot(event).color());
                    } else {
                        // A ping run's summary row has no direction: "–" (GM-31).
                        let summary = summary_seqs.contains(&seq);
                        let dir_col = if dir_known(e) && !summary {
                            dir_color(e.dir, visuals.dark_mode)
                        } else {
                            visuals.weak_text_color()
                        };
                        p.text(
                            pos2(x0 + cols.left(COL_DIR), ty),
                            Align2::LEFT_TOP,
                            if summary { LEN_NONE } else { entry_dir(e) },
                            mono.clone(),
                            dir_col,
                        );
                    }
                    // A peer wider than its column ends with "…" and shows whole in a tooltip
                    // (FRM-7, U-31); the column's upper end is `peer_chars` wide.
                    let peer_rect = Rect::from_min_max(
                        pos2(x0 + cols.left(COL_PEER), rect.top()),
                        pos2(x0 + cols.right(COL_PEER), rect.bottom()),
                    )
                    .intersect(rect);
                    let peer_galley = fit_value(
                        ui,
                        egui::RichText::new(peer.as_str()).monospace(),
                        cols.right(COL_PEER) - cols.left(COL_PEER),
                    );
                    if peer_galley.elided {
                        ui.interact(peer_rect, row_id(sid, seq).with("peer"), Sense::hover())
                            .on_hover_text(peer.as_str());
                    }
                    p.with_clip_rect(peer_rect).galley(
                        pos2(x0 + cols.left(COL_PEER), ty),
                        peer_galley,
                        text_color,
                    );
                    p.text(
                        pos2(x0 + cols.right(COL_LEN), ty),
                        Align2::RIGHT_TOP,
                        len_text(ping, e),
                        mono.clone(),
                        text_color,
                    );
                    // Cut to the visible width, with `…` when cut. The floating scroll bar may
                    // cover the right edge, so stop before it.
                    let content_w = rect.right() - (x0 + cols.left(COL_CONTENT)) - PAD_X - bar_w;
                    if content_w > 0.0 {
                        // A connection row: its sentence in the label color (normal text), the
                        // same in every view mode (ARCHITECTURE §12.6).
                        let lines = match &e.event {
                            Some(event) => event_lines(kind, event, mode),
                            None => entry_lines(e, mode),
                        };
                        for (k, line) in lines.into_iter().enumerate() {
                            let galley = p.layout_job(content_job(
                                line,
                                mono.clone(),
                                text_color,
                                content_w,
                            ));
                            p.galley(
                                pos2(x0 + cols.left(COL_CONTENT), ty + k as f32 * line_h),
                                galley,
                                text_color,
                            );
                        }
                    }

                    if resp.clicked() || resp.secondary_clicked() {
                        cmds.push(Cmd::Select(seq));
                    }
                    resp.context_menu(|ui| {
                        worker_ui::widgets::menu_items(ui);
                        let job = icon_label(ui, Icon::Copy, ICON_SMALL, t("log.copy_text"));
                        if ui.button(job).clicked() {
                            cmds.push(Cmd::CopyText(seq));
                            ui.close();
                        }
                        let job = icon_label(ui, Icon::Copy, ICON_SMALL, t("log.copy_hex"));
                        if ui.button(job).clicked() {
                            cmds.push(Cmd::CopyHex(seq));
                            ui.close();
                        }
                    });
                }
            })
        })
        .inner;

    let cols = cols_drawn.unwrap_or_else(|| columns(cw, peer_chars(widest), &heading_w));
    paint_headings(ui, &cols);
    if widest > widest_seen {
        ui.data_mut(|d| d.insert_temp(peer_mem, widest));
    }

    // Auto-scroll keeps the rows at the bottom; scrolling away from it turns auto-scroll off so the
    // button always tells the truth.
    let max_offset = out.content_size.y - out.inner_rect.height();
    if autoscroll
        && !jump_to_bottom
        && max_offset > 0.5
        && out.state.clamped_offset().y < max_offset - 1.0
    {
        cmds.push(Cmd::Autoscroll(false));
    }
}

/// The monospace digits sit at another height in their line box than the body text's (Consolas
/// about 3 px higher, a Linux font lower), so a log row would look off beside the headings and the
/// other panels (LOG-6). The difference of the two fonts' digit centres from their line box
/// centres, in whole pixels, tells how far to move the monospace text (as RouteWorker's table).
fn mono_drop(ui: &egui::Ui) -> f32 {
    let ink_offset = |font: FontId| -> f32 {
        ui.fonts_mut(|f| {
            let galley = f.layout_no_wrap("0123456789".to_owned(), font, Color32::WHITE);
            let rect = galley.rect;
            let shape = egui::epaint::TextShape::new(egui::Pos2::ZERO, galley, Color32::WHITE);
            shape.visual_bounding_rect().center().y - rect.center().y
        })
    };
    let plain = ink_offset(TextStyle::Body.resolve(ui.style()));
    let mono = ink_offset(TextStyle::Monospace.resolve(ui.style()));
    (plain - mono).round().clamp(-6.0, 6.0)
}

fn empty_hint(ui: &mut egui::Ui, log_is_empty: bool) {
    let weak = ui.visuals().weak_text_color();
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() / 3.0).max(8.0));
        if !log_is_empty {
            ui.label(icon_text(Icon::Funnel, ICON_XLARGE).color(weak));
        }
        let key = if log_is_empty {
            "log.empty"
        } else {
            "log.empty_filtered"
        };
        ui.label(egui::RichText::new(t(key)).color(weak));
    });
}

// ---------------------------------------------------------------------------------------------
// Dump
// ---------------------------------------------------------------------------------------------

/// The dump panel, open or folded to its header. Returns where it was drawn (only its header row
/// while folded). The header and the body are one area: no line between them, only the panel's
/// edge above (ARCHITECTURE §12.5).
fn dump_panel(ui: &mut egui::Ui, s: &SessionModel, block: bool) -> Rect {
    let state_id = Id::unique(("sockworker_log_dump", s.id.0));
    let mut state = CollapsingState::load_with_default_open(ui.ctx(), state_id, true);
    let entry = selected_entry(s);
    // The summary row of a ping run has no direction (GM-31).
    let summary = entry.is_some_and(|e| s.view.summary_seqs.contains(&e.seq));
    let rect = if state.is_open() {
        Panel::bottom("sockworker_log_dump_open")
            .resizable(true)
            .default_size(DUMP_DEFAULT_H)
            .min_size(DUMP_MIN_H)
            .show(ui, |ui| {
                if block {
                    ui.disable();
                }
                dump_header(ui, &mut state, s, entry, summary);
                ui.add_space(DUMP_HEADER_GAP);
                dump_body(ui, s, entry);
            })
            .response
            .rect
    } else {
        Panel::bottom("sockworker_log_dump_closed")
            .resizable(false)
            .show(ui, |ui| {
                if block {
                    ui.disable();
                }
                dump_header(ui, &mut state, s, entry, summary)
            })
            .response
            .rect
    };
    state.store(ui.ctx());
    rect
}

fn dump_header(
    ui: &mut egui::Ui,
    state: &mut CollapsingState,
    s: &SessionModel,
    entry: Option<&LogEntry>,
    summary: bool,
) {
    let kind = &s.kind;
    ui.horizontal(|ui| {
        // The chevron and the title fold and unfold the dump (`worker_ui::fold::fold_icon`: a
        // lucide chevron in the title's colour, not egui's triangle).
        let open = state.is_open();
        let toggle = ui
            .scope_builder(
                UiBuilder::new()
                    .id_salt("sockworker_log_dump_toggle")
                    .sense(Sense::click()),
                |ui| {
                    ui.horizontal(|ui| {
                        let color = ui.visuals().text_color();
                        let chevron = icon_text(fold_icon(open), ICON_SMALL).color(color);
                        ui.add(egui::Label::new(chevron).selectable(false));
                        ui.add(
                            egui::Label::new(egui::RichText::new(t("log.dump")).strong())
                                .selectable(false),
                        );
                    });
                },
            )
            .response;
        let enabled = toggle.enabled();
        toggle.widget_info(|| {
            egui::WidgetInfo::labeled(egui::Role::DisclosureTriangle, enabled, t("log.dump"))
        });
        if toggle.clicked() {
            state.toggle(ui);
        }
        if let Some(e) = entry {
            let n = e.bytes.len();
            let len = n.to_string();
            let peer = peer_string(e.conn.map(|c| s.conn_no(c)), e.peer);
            let time = format_time(e.at);
            // A ping row has no data, so no length; a connection row has neither a length nor a
            // direction (ARCHITECTURE §12.6).
            let key = if e.event.is_some() {
                "log.dump_entry_event"
            } else if matches!(kind, SessionKind::Ping(_)) {
                "log.dump_entry_ping"
            } else {
                count_key(n as u64, "log.dump_entry", "log.dump_entry_one")
            };
            ui.label(
                egui::RichText::new(tf(
                    key,
                    &[
                        ("time", &time),
                        ("dir", if summary { LEN_NONE } else { entry_dir(e) }),
                        ("peer", &peer),
                        ("len", &len),
                    ],
                ))
                .color(ui.visuals().weak_text_color()),
            );
        }
    });
}

/// A note under the summary of the selected row:
/// - a raw IP IPv6 receive has no IPv6 header (ARCHITECTURE §9.3);
/// - a packet cut to the snaplen tells its length on the wire;
/// - a packet of unknown direction says so.
fn entry_note(kind: &SessionKind, e: &LogEntry) -> Option<String> {
    let mut notes = Vec::new();
    if let SessionKind::RawIp(c) = kind
        && c.family == sock_core::IpFamily::V6
        && e.dir == Direction::Rx
    {
        notes.push(t("log.raw_v6_no_header").to_owned());
    }
    if let Some(p) = e.packet {
        if usize::try_from(p.orig_len).is_ok_and(|n| n > e.bytes.len()) {
            notes.push(tf(
                "log.packet_cut",
                &[
                    ("orig", &p.orig_len.to_string()),
                    ("len", &e.bytes.len().to_string()),
                ],
            ));
        }
        if !p.dir_known {
            notes.push(t("log.dir_unknown").to_owned());
        }
    }
    (!notes.is_empty()).then(|| notes.join(" · "))
}

fn dump_body(ui: &mut egui::Ui, s: &SessionModel, entry: Option<&LogEntry>) {
    let weak = ui.visuals().weak_text_color();
    let Some(e) = entry else {
        ui.label(egui::RichText::new(t("log.dump_none")).color(weak));
        return;
    };
    if let Some(event) = &e.event {
        // Like a ping row: the sentence, and nothing to dump (ARCHITECTURE §12.6).
        ui.label(egui::RichText::new(event_text(&s.kind, event)).monospace());
        return;
    }
    if let Some(summary) = &e.summary {
        ui.label(egui::RichText::new(summary).monospace());
    }
    if let Some(note) = entry_note(&s.kind, e) {
        ui.label(egui::RichText::new(note).color(weak).small());
    }
    if e.bytes.is_empty() && e.summary.is_some() {
        return; // a ping row has nothing to dump
    }
    if e.bytes.is_empty() {
        ui.label(egui::RichText::new(t("log.dump_zero")).color(weak));
        return;
    }
    let line_h = ui.text_style_height(&TextStyle::Monospace);
    let total = dump_line_count(e.bytes.len());
    ScrollArea::both()
        .id_salt(("sockworker_log_dump_rows", s.id.0, e.seq))
        .auto_shrink(false)
        .show_rows(ui, line_h, total, |ui, range| {
            for line in dump_lines(&e.bytes, range) {
                ui.add(
                    egui::Label::new(egui::RichText::new(line).monospace())
                        .wrap_mode(egui::TextWrapMode::Extend),
                );
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::log::{EN, KO};
    use crate::infra::theme::SOCK_ACCENT;
    use crate::model::Model;
    use sock_core::{
        ConnId, DataChunk, Event, SessionId, SessionState, TcpServerConfig, UdpConfig,
    };
    use std::time::{Duration, Instant, SystemTime};
    use worker_ui::test_support::run_frame;
    use worker_ui::theme::palette;

    const CAP: usize = 64 << 20;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn server_kind() -> SessionKind {
        SessionKind::TcpServer(TcpServerConfig {
            bind: addr(5000),
            max_clients: 100,
            nodelay: false,
            ttl: None,
        })
    }

    fn udp_kind() -> SessionKind {
        SessionKind::Udp(UdpConfig {
            bind: addr(6000),
            broadcast: false,
            ttl: None,
        })
    }

    fn chunk(id: SessionId, conn: Option<u64>, dir: Direction, bytes: &[u8]) -> DataChunk {
        DataChunk {
            session: id,
            conn: conn.map(ConnId),
            peer: addr(50311),
            dir,
            at: SystemTime::UNIX_EPOCH + Duration::from_millis(1_234),
            bytes: bytes.to_vec(),
        }
    }

    /// A model with one open TCP server session.
    fn model_with(kind: SessionKind, cap: usize) -> (Model, SessionId) {
        let mut m = Model::new(cap);
        let _ = m.open_session(kind);
        let id = m.active.unwrap();
        m.apply(Event::SessionState {
            session: id,
            state: SessionState::Open { local: addr(5000) },
            at: SystemTime::UNIX_EPOCH,
        });
        (m, id)
    }

    fn push(m: &mut Model, id: SessionId, chunks: Vec<DataChunk>) {
        let _ = id;
        m.apply(Event::Data(chunks));
    }

    fn conn_model(id: u64, port: u16) -> ConnModel {
        ConnModel {
            id: ConnId(id),
            peer: addr(port),
            local: addr(5000),
            opened_at: SystemTime::UNIX_EPOCH,
            counters: Default::default(),
            tls: None,
        }
    }

    fn ctx() -> egui::Context {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        ctx
    }

    fn screen() -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(1100.0, 720.0))),
            ..Default::default()
        }
    }

    /// One frame with input; the texture changes are dropped like in `test_support::run_frame`.
    fn frame_with(
        ctx: &egui::Context,
        input: egui::RawInput,
        s: &mut crate::model::SessionModel,
        actions: &mut Vec<Action>,
    ) -> egui::FullOutput {
        let mut out = ctx.run_ui(input, |ui| {
            show(ui, s, actions, false);
        });
        out.textures_delta.clear();
        out
    }

    fn texts(out: &egui::FullOutput) -> Vec<(String, Rect)> {
        fn walk(shape: &egui::Shape, out: &mut Vec<(String, Rect)>) {
            match shape {
                egui::Shape::Text(t) => {
                    out.push((t.galley.text().to_owned(), shape.visual_bounding_rect()))
                }
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, out)),
                _ => {}
            }
        }
        let mut v = Vec::new();
        for c in &out.shapes {
            walk(&c.shape, &mut v);
        }
        v
    }

    /// Both language texts of a `log.*` key (another test may switch the language).
    fn both(key: &str) -> [&'static str; 2] {
        let find = |list: &[(&'static str, &'static str)]| {
            list.iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| *v)
                .unwrap()
        };
        [find(KO), find(EN)]
    }

    fn has_text(out: &egui::FullOutput, needle: &str) -> bool {
        texts(out).iter().any(|(t, _)| t.contains(needle))
    }

    fn has_key_text(out: &egui::FullOutput, key: &str) -> bool {
        both(key).iter().any(|n| has_text(out, n))
    }

    fn rect_of_key(out: &egui::FullOutput, key: &str) -> Option<Rect> {
        let wanted = both(key);
        texts(out)
            .into_iter()
            .find(|(t, _)| wanted.iter().any(|w| t.ends_with(w)))
            .map(|(_, r)| r)
    }

    /// For a test that finds a button in one frame and points at it in later frames: holds the
    /// language lock (`set_lang_test_lock`) for the whole test and starts in English. Without it
    /// another test may switch the process-wide language in between; the bar's labels change
    /// width, the buttons move, and the pointer lands beside the button (seen: "log.pause" at
    /// x 776..826 in English was at 715..782 in Korean when the hover arrived).
    fn lang_held() -> std::sync::MutexGuard<'static, ()> {
        use crate::infra::i18n::{Lang, set_lang, set_lang_test_lock};
        let guard = set_lang_test_lock();
        set_lang(Lang::En);
        guard
    }

    /// Clicks at `pos` over two frames (press, release), then draws one more frame.
    fn click(
        ctx: &egui::Context,
        pos: egui::Pos2,
        button: egui::PointerButton,
        s: &mut crate::model::SessionModel,
        actions: &mut Vec<Action>,
    ) -> egui::FullOutput {
        let ev = |pressed| egui::Event::PointerButton {
            pos,
            button,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let mut i = screen();
        i.events = vec![egui::Event::PointerMoved(pos), ev(true)];
        frame_with(ctx, i, s, actions);
        let mut i = screen();
        i.events = vec![ev(false)];
        frame_with(ctx, i, s, actions);
        frame_with(ctx, screen(), s, actions)
    }

    // ---- pure helpers ----

    #[test]
    fn preview_keeps_short_content_whole() {
        let b = vec![0x41; LOG_ROW_PREVIEW_BYTES];
        assert_eq!(preview(&b), (&b[..], false));
        assert_eq!(preview_string(&b, false), "A".repeat(LOG_ROW_PREVIEW_BYTES));
        assert!(!preview_string(&b, true).ends_with('…'));
    }

    #[test]
    fn preview_cuts_long_content_and_adds_ellipsis() {
        let b = vec![0x41; LOG_ROW_PREVIEW_BYTES + 1];
        let (head, cut) = preview(&b);
        assert_eq!(head.len(), LOG_ROW_PREVIEW_BYTES);
        assert!(cut);
        let text = preview_string(&b, false);
        assert_eq!(text, format!("{}…", "A".repeat(LOG_ROW_PREVIEW_BYTES)));
        let hex = preview_string(&b, true);
        assert_eq!(hex, format!("{}…", to_hex(&b[..LOG_ROW_PREVIEW_BYTES])));
    }

    #[test]
    fn content_uses_the_codec_for_each_mode() {
        let b = [0x68, 0x69, 0x0D, 0x0A];
        assert_eq!(content_lines(&b, ViewMode::Text), ["hi\\r\\n"]);
        assert_eq!(content_lines(&b, ViewMode::Hex), ["68 69 0D 0A"]);
        assert_eq!(
            content_lines(&b, ViewMode::Both),
            ["hi\\r\\n", "68 69 0D 0A"]
        );
        assert_eq!(content_lines(&[], ViewMode::Text), [""]);
        assert_eq!(lines_per_row(ViewMode::Both), 2);
        assert_eq!(lines_per_row(ViewMode::Text), 1);
        assert_eq!(lines_per_row(ViewMode::Hex), 1);
    }

    #[test]
    fn peer_shows_conn_for_tcp_and_address_only_for_udp() {
        assert_eq!(
            peer_string(Some(ConnId(3)), addr(50311)),
            "#3 127.0.0.1:50311"
        );
        assert_eq!(peer_string(None, addr(6001)), "127.0.0.1:6001");
        let v6 = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 5000));
        assert_eq!(peer_string(Some(ConnId(12)), v6), "#12 [::1]:5000");
    }

    #[test]
    fn conn_choices_are_all_then_open_conns() {
        let conns = [conn_model(3, 1), conn_model(4, 2)];
        assert_eq!(
            conn_choices(&conns, ConnFilter::All),
            [
                ConnFilter::All,
                ConnFilter::Conn(ConnId(3)),
                ConnFilter::Conn(ConnId(4))
            ]
        );
        assert_eq!(
            conn_choices(&conns, ConnFilter::Conn(ConnId(4))),
            [
                ConnFilter::All,
                ConnFilter::Conn(ConnId(3)),
                ConnFilter::Conn(ConnId(4))
            ]
        );
    }

    #[test]
    fn conn_choices_keep_a_closed_chosen_conn() {
        let conns = [conn_model(4, 2)];
        assert_eq!(
            conn_choices(&conns, ConnFilter::Conn(ConnId(3))),
            [
                ConnFilter::All,
                ConnFilter::Conn(ConnId(4)),
                ConnFilter::Conn(ConnId(3))
            ]
        );
        assert_eq!(conn_choices(&[], ConnFilter::All), [ConnFilter::All]);
    }

    #[test]
    fn conn_labels() {
        let conns = [conn_model(4, 50312)];
        assert_eq!(
            conn_label(ConnFilter::Conn(ConnId(4)), &conns, &|c| c),
            "#4 127.0.0.1:50312"
        );
        let closed = conn_label(ConnFilter::Conn(ConnId(3)), &conns, &|c| c);
        assert!(closed.starts_with("#3 "), "{closed}");
        assert!(
            both("log.conn_all").contains(&conn_label(ConnFilter::All, &conns, &|c| c).as_str())
        );
    }

    #[test]
    fn dump_lines_match_hex_dump_lines() {
        let bytes: Vec<u8> = (0..=255u8).cycle().take(16 * 40 + 7).collect();
        let all = hex_dump_lines(&bytes);
        assert_eq!(dump_line_count(bytes.len()), all.len());
        assert_eq!(dump_lines(&bytes, 0..all.len()), all);
        assert_eq!(dump_lines(&bytes, 3..9), all[3..9].to_vec());
        assert_eq!(dump_lines(&bytes, 40..41), all[40..41].to_vec());
        assert_eq!(dump_lines(&bytes, 38..100), all[38..].to_vec());
        assert!(dump_lines(&bytes, 41..45).is_empty());
        assert_eq!(dump_line_count(0), 0);
        assert!(dump_lines(&[], 0..1).is_empty());
        assert_eq!(dump_line_count(16), 1);
        assert_eq!(dump_line_count(17), 2);
    }

    #[test]
    fn peer_column_grows_within_bounds() {
        assert_eq!(peer_chars(0), PEER_CHARS_MIN);
        assert_eq!(peer_chars(PEER_CHARS_MIN + 3), PEER_CHARS_MIN + 3);
        assert_eq!(peer_chars(500), PEER_CHARS_MAX);
    }

    #[test]
    fn rx_and_tx_colours_differ_in_both_themes() {
        for dark in [true, false] {
            assert_ne!(
                dir_color(Direction::Rx, dark),
                dir_color(Direction::Tx, dark)
            );
        }
        assert_ne!(
            dir_color(Direction::Rx, true),
            dir_color(Direction::Rx, false)
        );
    }

    // ---- commands (ARCHITECTURE §11.4) ----

    #[test]
    fn commands_follow_the_design() {
        let (mut m, id) = model_with(server_kind(), CAP);
        push(
            &mut m,
            id,
            vec![
                chunk(id, Some(1), Direction::Rx, b"hi\r\n"),
                chunk(id, Some(2), Direction::Tx, b"x"),
            ],
        );
        let s = m.session_mut(id).unwrap();
        let mut a = Vec::new();

        // Pause hides later entries; resume shows them and asks to move to the bottom.
        assert!(!apply([Cmd::Pause].into_iter(), s, &mut a));
        assert_eq!(s.view.paused_at, Some(2));
        assert!(apply([Cmd::Resume].into_iter(), s, &mut a));
        assert_eq!(s.view.paused_at, None);

        // Filter changes refilter the rows.
        apply([Cmd::Dir(DirFilter::Tx)].into_iter(), s, &mut a);
        assert_eq!(s.view.rows(&s.log), &[2]);
        apply(
            [
                Cmd::Dir(DirFilter::All),
                Cmd::Conn(ConnFilter::Conn(ConnId(1))),
            ]
            .into_iter(),
            s,
            &mut a,
        );
        assert_eq!(s.view.rows(&s.log), &[1]);
        apply([Cmd::Conn(ConnFilter::All)].into_iter(), s, &mut a);
        assert_eq!(s.view.rows(&s.log), &[1, 2]);

        apply([Cmd::Mode(ViewMode::Both)].into_iter(), s, &mut a);
        assert_eq!(s.view.mode, ViewMode::Both);
        assert!(apply([Cmd::Autoscroll(true)].into_iter(), s, &mut a));
        assert!(!apply([Cmd::Autoscroll(false)].into_iter(), s, &mut a));
        assert!(!s.view.autoscroll);
        apply([Cmd::Select(2)].into_iter(), s, &mut a);
        assert_eq!(s.view.selected, Some(2));
        assert!(a.is_empty(), "view changes are not actions: {a:?}");

        // Clear, save and copy are actions for the app; the screen does not change the log.
        apply(
            [
                Cmd::Clear,
                Cmd::Save(ExportFormat::Text),
                Cmd::Save(ExportFormat::Hex),
                Cmd::CopyText(1),
                Cmd::CopyHex(1),
                Cmd::CopyText(99), // not in the log: nothing to copy
            ]
            .into_iter(),
            s,
            &mut a,
        );
        assert_eq!(
            a,
            [
                Action::ClearLog(id),
                Action::SaveLog(id, ExportFormat::Text),
                Action::SaveLog(id, ExportFormat::Hex),
                Action::Copy("hi\\r\\n".to_owned()),
                Action::Copy("68 69 0D 0A".to_owned()),
            ]
        );
        assert_eq!(s.log.len(), 2);
    }

    #[test]
    fn copy_takes_the_whole_entry_not_the_preview() {
        let (mut m, id) = model_with(server_kind(), CAP);
        let big = vec![0x41; LOG_ROW_PREVIEW_BYTES * 2];
        push(&mut m, id, vec![chunk(id, Some(1), Direction::Rx, &big)]);
        let s = m.session_mut(id).unwrap();
        let mut a = Vec::new();
        apply([Cmd::CopyText(1), Cmd::CopyHex(1)].into_iter(), s, &mut a);
        assert_eq!(
            a,
            [
                Action::Copy(to_text_escaped(&big)),
                Action::Copy(to_hex(&big))
            ]
        );
    }

    // ---- frames ----

    #[test]
    fn empty_log_draws_a_hint_and_no_actions() {
        let ctx = ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        let s = m.session_mut(id).unwrap();
        let mut a = Vec::new();
        let out = run_frame(&ctx, |ui| {
            show(ui, s, &mut a, false);
        });
        assert!(a.is_empty(), "{a:?}");
        assert!(has_key_text(&out, "log.empty"));
        assert!(has_key_text(&out, "log.dump_none"));
    }

    #[test]
    fn filtered_out_rows_draw_the_filter_hint() {
        let ctx = ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        push(&mut m, id, vec![chunk(id, Some(1), Direction::Rx, b"a")]);
        let s = m.session_mut(id).unwrap();
        s.view.dir = DirFilter::Tx;
        s.view.refilter(&s.log);
        let mut a = Vec::new();
        let out = run_frame(&ctx, |ui| {
            show(ui, s, &mut a, false);
        });
        assert!(a.is_empty());
        assert!(has_key_text(&out, "log.empty_filtered"));
    }

    #[test]
    fn rows_show_columns_of_an_entry() {
        let ctx = ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        push(
            &mut m,
            id,
            vec![chunk(id, Some(3), Direction::Rx, b"hello")],
        );
        let s = m.session_mut(id).unwrap();
        let mut a = Vec::new();
        let out = run_frame(&ctx, |ui| {
            show(ui, s, &mut a, false);
        });
        assert!(a.is_empty());
        let e = s.log.get(1).unwrap();
        assert!(has_text(&out, &format_time(e.at)));
        assert!(has_key_text(&out, "log.rx"));
        assert!(has_text(&out, "#3 127.0.0.1:50311"));
        assert!(has_text(&out, "hello"));
        assert!(
            !has_text(&out, "68 65 6C 6C 6F"),
            "Text view has no hex line"
        );
    }

    #[test]
    fn udp_rows_show_the_address_only_and_no_conn_filter() {
        let ctx = ctx();
        let (mut m, id) = model_with(udp_kind(), CAP);
        push(&mut m, id, vec![chunk(id, None, Direction::Tx, b"dgram")]);
        let s = m.session_mut(id).unwrap();
        let mut a = Vec::new();
        let out = run_frame(&ctx, |ui| {
            show(ui, s, &mut a, false);
        });
        assert!(has_text(&out, "127.0.0.1:50311"));
        assert!(!has_text(&out, "#"), "no connection number for UDP");
        assert!(!has_key_text(&out, "log.conn"));
    }

    #[test]
    fn many_entries_draw_one_frame() {
        let ctx = ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        let n = 100_000;
        let chunks = (0..n)
            .map(|i| {
                let dir = if i % 2 == 0 {
                    Direction::Rx
                } else {
                    Direction::Tx
                };
                chunk(id, Some(1 + i % 3), dir, format!("row {i:06}").as_bytes())
            })
            .collect();
        push(&mut m, id, chunks);
        let s = m.session_mut(id).unwrap();
        assert_eq!(s.log.len(), n as usize);
        let mut a = Vec::new();

        // First frame also builds the font atlas; time the frames after it.
        let _ = run_frame(&ctx, |ui| {
            show(ui, s, &mut a, false);
        });
        let mut times = Vec::new();
        let mut out = None;
        for _ in 0..5 {
            let t0 = Instant::now();
            out = Some(frame_with(&ctx, screen(), s, &mut a));
            times.push(t0.elapsed());
        }
        times.sort();
        eprintln!(
            "log_view: {n} entries, 1100x720, frame times {:?} (median {:?})",
            times,
            times[times.len() / 2]
        );
        assert!(a.is_empty(), "{a:?}");
        // Auto-scroll is on by default (ARCHITECTURE §12.5), so the newest row is on screen.
        let out = out.unwrap();
        assert!(has_text(&out, &format!("row {:06}", n - 1)));
        assert!(!has_text(&out, "row 000000"));
        assert!(s.view.autoscroll);
    }

    #[test]
    fn selection_of_an_evicted_entry_draws_as_no_selection() {
        let ctx = ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        push(
            &mut m,
            id,
            vec![
                chunk(id, Some(1), Direction::Rx, b"first"),
                chunk(id, Some(1), Direction::Rx, b"second"),
            ],
        );
        m.session_mut(id).unwrap().view.selected = Some(1);
        // A cap that keeps only the newest entry evicts seq 1.
        m.set_log_cap(1);
        let s = m.session_mut(id).unwrap();
        assert!(s.log.get(1).is_none());
        assert_eq!(
            s.view.selected,
            Some(1),
            "the model keeps it (ARCHITECTURE §11.2)"
        );
        let mut a = Vec::new();
        let out = run_frame(&ctx, |ui| {
            show(ui, s, &mut a, false);
        });
        assert!(a.is_empty());
        assert!(has_key_text(&out, "log.dump_none"));
        assert!(!has_text(&out, "|first|"));
    }

    #[test]
    fn selected_entry_shows_its_whole_dump() {
        let ctx = ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        let bytes: Vec<u8> = (0..40u8).collect();
        push(&mut m, id, vec![chunk(id, Some(1), Direction::Rx, &bytes)]);
        let s = m.session_mut(id).unwrap();
        s.view.selected = Some(1);
        let mut a = Vec::new();
        let out = run_frame(&ctx, |ui| {
            show(ui, s, &mut a, false);
        });
        for line in hex_dump_lines(&bytes) {
            assert!(has_text(&out, &line), "{line}");
        }
        assert!(!has_key_text(&out, "log.dump_none"));
    }

    #[test]
    fn both_view_draws_text_and_hex_lines() {
        let ctx = ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        push(
            &mut m,
            id,
            vec![chunk(id, Some(1), Direction::Rx, b"hello")],
        );
        let s = m.session_mut(id).unwrap();
        s.view.mode = ViewMode::Both;
        let mut a = Vec::new();
        let out = run_frame(&ctx, |ui| {
            show(ui, s, &mut a, false);
        });
        assert!(a.is_empty());
        let t = texts(&out);
        let text = t
            .iter()
            .find(|(x, _)| x == "hello")
            .map(|(_, r)| *r)
            .unwrap();
        let hex = t
            .iter()
            .find(|(x, _)| x == "68 65 6C 6C 6F")
            .map(|(_, r)| *r)
            .unwrap();
        assert!(hex.top() > text.top(), "hex line below the text line");
    }

    #[test]
    fn paused_view_hides_newer_entries() {
        let ctx = ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        push(
            &mut m,
            id,
            vec![chunk(id, Some(1), Direction::Rx, b"before")],
        );
        let s = m.session_mut(id).unwrap();
        s.view.paused_at = s.log.last_seq();
        push(
            &mut m,
            id,
            vec![chunk(id, Some(1), Direction::Rx, b"after")],
        );
        let s = m.session_mut(id).unwrap();
        let mut a = Vec::new();
        let out = run_frame(&ctx, |ui| {
            show(ui, s, &mut a, false);
        });
        assert!(a.is_empty());
        assert!(has_text(&out, "before"));
        assert!(!has_text(&out, "after"));
        assert!(has_key_text(&out, "log.resume"));
        assert_eq!(s.view.paused_at, Some(1), "drawing does not resume");
    }

    // ---- clicks ----

    #[test]
    fn clicking_pause_then_resume() {
        let _lang = lang_held();
        let ctx = ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        push(&mut m, id, vec![chunk(id, Some(1), Direction::Rx, b"a")]);
        let s = m.session_mut(id).unwrap();
        let mut a = Vec::new();
        let out = frame_with(&ctx, screen(), s, &mut a);
        let r = rect_of_key(&out, "log.pause").unwrap();
        let out = click(&ctx, r.center(), egui::PointerButton::Primary, s, &mut a);
        assert_eq!(s.view.paused_at, s.log.last_seq());
        let r = rect_of_key(&out, "log.resume").unwrap();
        click(&ctx, r.center(), egui::PointerButton::Primary, s, &mut a);
        assert_eq!(s.view.paused_at, None);
        assert!(a.is_empty(), "{a:?}");
    }

    #[test]
    fn pause_is_disabled_while_the_log_is_empty() {
        let _lang = lang_held();
        let ctx = ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        let s = m.session_mut(id).unwrap();
        let mut a = Vec::new();
        let out = frame_with(&ctx, screen(), s, &mut a);
        let r = rect_of_key(&out, "log.pause").unwrap();
        click(&ctx, r.center(), egui::PointerButton::Primary, s, &mut a);
        assert_eq!(s.view.paused_at, None);
    }

    #[test]
    fn clicking_clear_and_save_push_actions() {
        let _lang = lang_held();
        let ctx = ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        push(&mut m, id, vec![chunk(id, Some(1), Direction::Rx, b"a")]);
        let s = m.session_mut(id).unwrap();
        let mut a = Vec::new();
        let out = frame_with(&ctx, screen(), s, &mut a);
        let r = rect_of_key(&out, "log.clear").unwrap();
        click(&ctx, r.center(), egui::PointerButton::Primary, s, &mut a);
        assert_eq!(a, [Action::ClearLog(id)]);
        a.clear();

        let out = frame_with(&ctx, screen(), s, &mut a);
        let r = rect_of_key(&out, "log.save").unwrap();
        let out = click(&ctx, r.center(), egui::PointerButton::Primary, s, &mut a);
        let r = rect_of_key(&out, "log.save_hex").expect("save menu is open");
        click(&ctx, r.center(), egui::PointerButton::Primary, s, &mut a);
        assert_eq!(a, [Action::SaveLog(id, ExportFormat::Hex)]);
    }

    #[test]
    fn clicking_a_row_selects_it_and_the_menu_copies() {
        let _lang = lang_held();
        let ctx = ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        push(
            &mut m,
            id,
            vec![
                chunk(id, Some(1), Direction::Rx, b"one"),
                chunk(id, Some(1), Direction::Tx, b"two"),
            ],
        );
        let s = m.session_mut(id).unwrap();
        let mut a = Vec::new();
        // The first frame lays the bar out twice (the bar groups learn their sizes, `bar_group`),
        // and `read_response` outside a pass then returns the first, discarded pass. Draw once more.
        frame_with(&ctx, screen(), s, &mut a);
        frame_with(&ctx, screen(), s, &mut a);
        let row2 = ctx.read_response(row_id(id, 2)).expect("row 2 drawn").rect;
        click(&ctx, row2.center(), egui::PointerButton::Primary, s, &mut a);
        assert_eq!(s.view.selected, Some(2));

        let row1 = ctx.read_response(row_id(id, 1)).expect("row 1 drawn").rect;
        let out = click(
            &ctx,
            row1.center(),
            egui::PointerButton::Secondary,
            s,
            &mut a,
        );
        assert_eq!(s.view.selected, Some(1));
        let r = rect_of_key(&out, "log.copy_hex").expect("row menu is open");
        click(&ctx, r.center(), egui::PointerButton::Primary, s, &mut a);
        assert_eq!(a, [Action::Copy("6F 6E 65".to_owned())]);
    }

    #[test]
    fn scrolling_up_turns_autoscroll_off() {
        let ctx = ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        let chunks = (0..500)
            .map(|i| chunk(id, Some(1), Direction::Rx, format!("r{i}").as_bytes()))
            .collect();
        push(&mut m, id, chunks);
        let s = m.session_mut(id).unwrap();
        let mut a = Vec::new();
        frame_with(&ctx, screen(), s, &mut a);
        frame_with(&ctx, screen(), s, &mut a);
        assert!(s.view.autoscroll);
        let mut i = screen();
        i.events = vec![
            egui::Event::PointerMoved(pos2(500.0, 300.0)),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: vec2(0.0, 2000.0),
                phase: egui::TouchPhase::Move,
                source: egui::MouseWheelSource::Unknown,
                modifiers: egui::Modifiers::NONE,
            },
        ];
        frame_with(&ctx, i, s, &mut a);
        for _ in 0..3 {
            frame_with(&ctx, screen(), s, &mut a);
        }
        assert!(!s.view.autoscroll);
        assert!(a.is_empty());
    }

    // ---- singular counts, cut text, disabled-button tooltips (ARCHITECTURE §12.5) ----

    #[test]
    fn count_texts_use_the_singular_for_one() {
        assert_eq!(count_key(1, "x", "x_one"), "x_one");
        assert_eq!(count_key(0, "x", "x_one"), "x");
        assert_eq!(count_key(3, "x", "x_one"), "x");
        let en = |key: &str| EN.iter().find(|(k, _)| *k == key).map(|(_, v)| *v).unwrap();
        let sub = |key: &str, name: &str, n: &str| en(key).replace(&format!("{{{name}}}"), n);
        assert_eq!(
            sub("log.paused_new_one", "count", "1"),
            "Paused · 1 new entry"
        );
        assert_eq!(
            sub("log.paused_new", "count", "3"),
            "Paused · 3 new entries"
        );
        assert!(sub("log.dump_entry_one", "len", "1").ends_with(" 1 B"));
        assert!(sub("log.dump_entry", "len", "2").ends_with(" 2 B"));
        // Every count text has its singular in both languages (ARCHITECTURE §13.3).
        for list in [KO, EN] {
            for key in ["log.paused_new", "log.dump_entry"] {
                let one = format!("{key}_one");
                assert!(list.iter().any(|(k, _)| *k == one), "{one}");
            }
        }
    }

    #[test]
    fn paused_bar_and_dump_header_say_one_in_the_singular() {
        let ctx = ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        push(&mut m, id, vec![chunk(id, Some(1), Direction::Rx, b"a")]);
        let s = m.session_mut(id).unwrap();
        s.view.paused_at = s.log.last_seq();
        s.view.selected = s.log.last_seq();
        push(&mut m, id, vec![chunk(id, Some(1), Direction::Rx, b"b")]);
        let s = m.session_mut(id).unwrap();
        let mut a = Vec::new();
        let out = run_frame(&ctx, |ui| {
            show(ui, s, &mut a, false);
        });
        let filled =
            |key: &str, name: &str| both(key).map(|v| v.replace(&format!("{{{name}}}"), "1"));
        let paused = filled("log.paused_new_one", "count");
        // The count is above the log's rows, and in the status line.
        assert!(paused.iter().any(|p| has_text(&out, p)), "{paused:?}");
        let status = crate::features::status::parts(s).join(" · ");
        assert!(
            paused.iter().any(|p| status.contains(p.as_str())),
            "{status}"
        );
        let tail = |v: &str| v.rsplit(" · ").next().unwrap_or_default().to_owned();
        let dump = filled("log.dump_entry_one", "len").map(|v| tail(&v));
        assert!(dump.iter().any(|d| has_text(&out, d)), "{dump:?}");
    }

    #[test]
    fn content_is_cut_to_the_width_with_an_ellipsis() {
        let ctx = ctx();
        let _ = run_frame(&ctx, |_| {});
        let font = FontId::monospace(13.0);
        let layout = |text: &str, w: f32| {
            ctx.fonts_mut(|f| {
                f.layout_job(content_job(
                    text.to_owned(),
                    font.clone(),
                    Color32::WHITE,
                    w,
                ))
            })
        };
        let last_char =
            |g: &egui::Galley| g.rows.last().and_then(|r| r.glyphs.last()).map(|g| g.chr);

        let long = "A".repeat(LOG_ROW_PREVIEW_BYTES);
        let g = layout(&long, 100.0);
        assert!(g.elided, "cut");
        assert!(g.size().x <= 100.0 + 0.5, "{:?}", g.size());
        assert_eq!(g.rows.len(), 1);
        assert_eq!(last_char(&g), Some('…'));

        let g = layout("hello", 100.0);
        assert!(!g.elided);
        assert_eq!(last_char(&g), Some('o'));

        // A preview cut at LOG_ROW_PREVIEW_BYTES that fits keeps its own `…`.
        let cut = preview_string(&vec![0x41; LOG_ROW_PREVIEW_BYTES + 1], false);
        let g = layout(&cut, 10_000.0);
        assert!(!g.elided);
        assert_eq!(last_char(&g), Some('…'));
    }

    #[test]
    fn long_rows_end_in_an_ellipsis_on_screen() {
        let ctx = ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        let line = b"0123456789ABCDEF".repeat(8); // 128 bytes: under the preview cap
        push(&mut m, id, vec![chunk(id, Some(1), Direction::Rx, &line)]);
        let s = m.session_mut(id).unwrap();
        let mut a = Vec::new();
        let input = || egui::RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(720.0, 480.0))),
            ..Default::default()
        };
        frame_with(&ctx, input(), s, &mut a);
        let out = frame_with(&ctx, input(), s, &mut a);
        let mut found = false;
        for c in &out.shapes {
            if let egui::Shape::Text(t) = &c.shape
                && t.galley.text().starts_with("0123456789ABCDEF")
            {
                found = true;
                assert!(t.galley.elided, "cut to the row");
                let last = t
                    .galley
                    .rows
                    .last()
                    .and_then(|r| r.glyphs.last())
                    .map(|g| g.chr);
                assert_eq!(last, Some('…'));
                let right = c.shape.visual_bounding_rect().right();
                assert!(right <= 720.0 - PAD_X, "the ellipsis is visible: {right}");
            }
        }
        assert!(found, "row drawn");
    }

    /// Hovers `pos` until tooltips show (delay set to zero), and returns the last frame.
    fn hover(
        ctx: &egui::Context,
        pos: egui::Pos2,
        s: &mut crate::model::SessionModel,
        actions: &mut Vec<Action>,
    ) -> egui::FullOutput {
        ctx.global_style_mut(|st| st.interaction.tooltip_delay = 0.0);
        let mut out = None;
        for k in 0..6 {
            let mut i = screen();
            i.time = Some(10.0 + f64::from(k) * 0.5);
            if k == 0 {
                i.events = vec![egui::Event::PointerMoved(pos)];
            }
            out = Some(frame_with(ctx, i, s, actions));
        }
        out.unwrap()
    }

    #[test]
    fn disabled_buttons_tell_why_on_hover() {
        use crate::infra::i18n::{Lang, set_lang};

        let _lang = lang_held();
        for lang in [Lang::Ko, Lang::En] {
            set_lang(lang);
            for key in ["log.pause", "log.clear", "log.save"] {
                let ctx = ctx();
                let (mut m, id) = model_with(server_kind(), CAP);
                let s = m.session_mut(id).unwrap();
                let mut a = Vec::new();
                frame_with(&ctx, screen(), s, &mut a);
                let out = frame_with(&ctx, screen(), s, &mut a);
                assert!(
                    !has_key_text(&out, "log.nothing_logged"),
                    "{lang:?} {key}: no tooltip before hover"
                );
                let r = rect_of_key(&out, key).unwrap();
                let out = hover(&ctx, r.center(), s, &mut a);
                assert!(
                    has_key_text(&out, "log.nothing_logged"),
                    "{lang:?} {key}: tooltip"
                );
                assert!(a.is_empty());
            }
        }
    }

    // ---- bar layout over widths, languages, session kinds and log states ----

    #[derive(Clone, Copy, Debug)]
    enum LogState {
        Empty,
        Logged,
        /// Paused with hidden entries and a chosen connection (TCP): the widest bar.
        PausedConn,
    }

    fn client_kind() -> SessionKind {
        SessionKind::TcpClient(sock_core::TcpClientConfig {
            host: "127.0.0.1".into(),
            port: 5000,
            connect_timeout_ms: 5000,
            nodelay: false,
            ttl: None,
            local_ip: None,
            local_port: 0,
        })
    }

    fn session_for(kind: SessionKind, state: LogState) -> (Model, SessionId) {
        let udp = matches!(kind, SessionKind::Udp(_));
        let (mut m, id) = model_with(kind, CAP);
        if !udp {
            let v6 = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 50312));
            for (conn, peer) in [(3, addr(50311)), (12, v6)] {
                m.apply(Event::ConnOpened {
                    session: id,
                    conn: ConnId(conn),
                    peer,
                    local: addr(5000),
                    at: SystemTime::UNIX_EPOCH,
                });
            }
        }
        let conn = (!udp).then_some(3);
        if !matches!(state, LogState::Empty) {
            push(&mut m, id, vec![chunk(id, conn, Direction::Rx, b"hello")]);
        }
        if matches!(state, LogState::PausedConn) {
            let s = m.session_mut(id).unwrap();
            s.view.paused_at = s.log.last_seq();
            if !udp {
                s.view.conn = ConnFilter::Conn(ConnId(12));
                s.view.refilter(&s.log);
            }
            let more = (0..1234)
                .map(|_| chunk(id, conn, Direction::Tx, b"x"))
                .collect();
            push(&mut m, id, more);
        }
        (m, id)
    }

    /// One frame laid out like `App::draw` (app.rs): the session's left panel (`panel::show`:
    /// servers, clients and ping; folded below a 900 window, ARCHITECTURE §12.4) and the log in a
    /// `CentralPanel::default()`. Returns the output and the log's rect.
    fn app_like_frame(
        ctx: &egui::Context,
        window_w: f32,
        s: &mut crate::model::SessionModel,
        actions: &mut Vec<Action>,
    ) -> (egui::FullOutput, Rect) {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(window_w, 720.0))),
            ..Default::default()
        };
        let mut log_rect = Rect::NOTHING;
        let mut out = ctx.run_ui(input, |ui| {
            crate::features::panel::show(ui, s, actions, false);
            CentralPanel::default().show(ui, |ui| {
                log_rect = ui.max_rect();
                show(ui, s, actions, false);
            });
        });
        out.textures_delta.clear();
        (out, log_rect)
    }

    /// Buttons, segment cells, combo boxes and labels above the column headings and in the log
    /// panel (not the left panel): the bar (AccessKit bounds).
    fn bar_widgets(out: &egui::FullOutput, log_rect: Rect) -> Vec<(egui::Role, Rect)> {
        let heading_top = rect_of_key(out, "log.col_time")
            .expect("headings drawn")
            .top();
        let paused_prefixes: Vec<String> = both("log.paused_new")
            .into_iter()
            .chain(both("log.paused_new_one"))
            .map(|v| v.split("{count}").next().unwrap_or_default().to_owned())
            .collect();
        let update = out
            .platform_output
            .accesskit_update
            .as_ref()
            .expect("accesskit on");
        update
            .nodes
            .iter()
            .filter(|(_, n)| {
                matches!(
                    n.role(),
                    egui::Role::Button
                        | egui::Role::RadioButton
                        | egui::Role::ComboBox
                        | egui::Role::Label
                )
            })
            // The paused line above the rows is not part of the bar.
            .filter(|(_, n)| {
                let text = n.value().or_else(|| n.label()).unwrap_or_default();
                !paused_prefixes.iter().any(|p| text.starts_with(p.as_str()))
            })
            .filter_map(|(_, n)| {
                let b = n.bounds()?;
                let r = Rect::from_min_max(
                    pos2(b.x0 as f32, b.y0 as f32),
                    pos2(b.x1 as f32, b.y1 as f32),
                );
                (r.bottom() <= heading_top && r.center().x > log_rect.left())
                    .then_some((n.role(), r))
            })
            .collect()
    }

    /// A context drawn like the app: fonts and the theme (text sizes of ARCHITECTURE §12.12).
    fn themed_ctx() -> egui::Context {
        let ctx = ctx();
        crate::infra::theme::apply(&ctx, crate::infra::settings::ThemeSetting::Light);
        ctx
    }

    /// Vertical bands of the bar's rows, top to bottom.
    fn row_bands(rects: &[Rect]) -> Vec<(f32, f32)> {
        let mut sorted: Vec<Rect> = rects.to_vec();
        sorted.sort_by(|a, b| a.top().total_cmp(&b.top()));
        let mut bands: Vec<(f32, f32)> = Vec::new();
        for r in sorted {
            match bands.last_mut() {
                Some(b) if r.center().y <= b.1 => b.1 = b.1.max(r.bottom()),
                _ => bands.push((r.top(), r.bottom())),
            }
        }
        bands
    }

    #[test]
    fn bar_fits_every_width_language_kind_and_log_state() {
        use crate::consts::WINDOW_MIN_W;
        use crate::infra::i18n::{Lang, set_lang, set_lang_test_lock};

        // No other test switches the language while this one runs: a switch inside a frame drew
        // the bar in one language and the headings (whose ink top differs by 1 point between
        // Korean and Latin glyphs) in the other, which moved `heading_top`.
        let _lang = set_lang_test_lock();
        let kinds = [
            ("server", server_kind()),
            ("client", client_kind()),
            ("udp", udp_kind()),
        ];
        let states = [LogState::Empty, LogState::Logged, LogState::PausedConn];
        let mut widths: Vec<f32> = (0..)
            .map(|k| WINDOW_MIN_W + 10.0 * k as f32)
            .take_while(|w| *w < 1920.0)
            .collect();
        widths.push(1920.0);
        widths.reverse(); // the widest first: it is the one-row reference

        let mut cases = 0;
        let mut narrowest = f32::INFINITY;
        let mut server_rows: std::collections::HashMap<(bool, u32), usize> =
            std::collections::HashMap::new();
        for lang in [Lang::Ko, Lang::En] {
            set_lang(lang);
            let in_lang = |key: &str| both(key)[usize::from(lang == Lang::En)];
            for (kind_name, kind) in &kinds {
                for state in states {
                    // Drawn like the app: with the theme's text sizes (ARCHITECTURE §12.12).
                    let ctx = themed_ctx();
                    ctx.enable_accesskit();
                    let (mut m, id) = session_for(kind.clone(), state);
                    let s = m.session_mut(id).unwrap();
                    let mut a = Vec::new();
                    let mut reference: Option<(usize, f32, f32, f32, f32)> = None;
                    let mut first_two_rows = None;
                    for &w in &widths {
                        app_like_frame(&ctx, w, s, &mut a);
                        let (out, log_rect) = app_like_frame(&ctx, w, s, &mut a);
                        let case = format!("{lang:?} {kind_name} {state:?} window {w}");
                        // The bar (save is its last widget) and the headings, all in `lang`.
                        for key in ["log.save", "log.col_time"] {
                            assert!(
                                has_text(&out, in_lang(key)),
                                "{case}: {key} not in {lang:?}"
                            );
                        }
                        if *kind_name == "server" && w == WINDOW_MIN_W {
                            narrowest = narrowest.min(log_rect.width());
                        }
                        let widgets = bar_widgets(&out, log_rect);
                        let rects: Vec<Rect> = widgets.iter().map(|(_, r)| *r).collect();
                        let heading_top = rect_of_key(&out, "log.col_time").unwrap().top();
                        let bands = row_bands(&rects);
                        let bar_bottom = bands.last().map_or(0.0, |b| b.1);
                        let max_h = rects.iter().map(|r| r.height()).fold(0.0, f32::max);
                        // The right end of the last row: the actions, right-aligned
                        // (ARCHITECTURE §12.5).
                        let last = bands.last().copied().unwrap_or_default();
                        let last_right = rects
                            .iter()
                            .filter(|r| r.center().y >= last.0 && r.center().y <= last.1)
                            .map(|r| r.right())
                            .fold(f32::MIN, f32::max);
                        let (count, ref_h, ref_top, ref_gap, ref_right) =
                            *reference.get_or_insert((
                                widgets.len(),
                                max_h,
                                bands[0].0 - log_rect.top(),
                                heading_top - bar_bottom,
                                log_rect.right() - last_right,
                            ));
                        if w == 1920.0 {
                            assert_eq!(bands.len(), 1, "{case}: one row when wide");
                            assert!(max_h < 2.0 * 16.0, "{case}: one-line height {max_h}");
                        }
                        // A tab without the left panel breaks where a tab with it does (U-30): at the
                        // same window width it has the rows of the server tab (ARCHITECTURE §12.5).
                        // The width itself depends on the fonts, so it is not fixed here.
                        let key = (lang == Lang::En, w.to_bits());
                        if *kind_name == "server" {
                            server_rows.entry(key).or_insert(bands.len());
                        } else if *kind_name == "udp" {
                            assert_eq!(
                                Some(&bands.len()),
                                server_rows.get(&key),
                                "{case}: the rows of the server tab {widgets:?}"
                            );
                        }
                        assert!(bands.len() <= 4, "{case}: {bands:?}");
                        if bands.len() > 1 && first_two_rows.is_none() {
                            first_two_rows = Some(w);
                        }
                        assert!(
                            (log_rect.right() - last_right - ref_right).abs() <= 1.0,
                            "{case}: the actions end at the right {last_right} vs {log_rect:?}"
                        );
                        // No button alone on a row (ARCHITECTURE §12.5).
                        for band in &bands {
                            let on_row: Vec<egui::Role> = widgets
                                .iter()
                                .filter(|(_, r)| r.center().y >= band.0 && r.center().y <= band.1)
                                .filter(|(role, _)| *role != egui::Role::Label)
                                .map(|(role, _)| *role)
                                .collect();
                            assert!(
                                on_row != [egui::Role::Button],
                                "{case}: a button alone on a row {bands:?}: {widgets:?}"
                            );
                        }

                        // Nothing disappears (the view is a segment control, ARCHITECTURE §12.12:
                        // its cells are radio buttons).
                        let buttons = widgets
                            .iter()
                            .filter(|(r, _)| *r != egui::Role::Label)
                            .count();
                        let udp = *kind_name == "udp";
                        assert_eq!(buttons, if udp { 8 } else { 9 }, "{case}: {widgets:?}");
                        assert_eq!(widgets.len(), count, "{case}: {widgets:?}");
                        for (role, r) in &widgets {
                            // Inside the log panel.
                            assert!(
                                r.left() >= log_rect.left() - 0.5
                                    && r.right() <= log_rect.right() + 0.5,
                                "{case}: {role:?} {r:?} outside {log_rect:?}"
                            );
                            // Not folded: no taller than the one-row bar.
                            assert!(r.height() <= ref_h + 0.5, "{case}: {role:?} {r:?} folded");
                        }
                        // No overlaps.
                        for (i, (ra, a_rect)) in widgets.iter().enumerate() {
                            for (rb, b_rect) in &widgets[i + 1..] {
                                let o = a_rect.intersect(*b_rect);
                                assert!(
                                    o.width() <= 0.5 || o.height() <= 0.5,
                                    "{case}: {ra:?} {a_rect:?} overlaps {rb:?} {b_rect:?}"
                                );
                            }
                        }
                        // No empty rows: between rows, above the first and below the last.
                        for pair in bands.windows(2) {
                            let gap = pair[1].0 - pair[0].1;
                            assert!(
                                gap < 0.5 * ref_h,
                                "{case}: gap {gap} between rows {bands:?}"
                            );
                        }
                        assert!(
                            bands[0].0 - log_rect.top() <= ref_top + 0.5,
                            "{case}: space above the bar {bands:?}"
                        );
                        assert!(
                            heading_top - bar_bottom <= ref_gap + 0.5,
                            "{case}: space below the bar {bands:?}, headings at {heading_top}"
                        );
                        cases += 1;
                    }
                    eprintln!(
                        "log bar {lang:?} {kind_name} {state:?}: two rows from window {first_two_rows:?}"
                    );
                }
            }
        }
        eprintln!(
            "log bar: {cases} cases; narrowest log panel {narrowest} (window {WINDOW_MIN_W}, server)"
        );
        assert_eq!(cases, 2 * 3 * 3 * widths.len());
    }

    // ---- selection, headings, peer column (ARCHITECTURE §12.5) ----

    /// The selected row has a faint accent tint and a 2 px accent bar at its left, in both themes;
    /// the bar has 3:1 against the tint (COL-2, decision U-1).
    #[test]
    fn the_selected_row_has_an_accent_bar_in_both_themes() {
        use crate::infra::settings::ThemeSetting;
        for (setting, theme) in [
            (ThemeSetting::Light, egui::Theme::Light),
            (ThemeSetting::Dark, egui::Theme::Dark),
        ] {
            let ctx = ctx();
            crate::infra::theme::apply(&ctx, setting);
            let (mut m, id) = model_with(server_kind(), CAP);
            push(
                &mut m,
                id,
                vec![
                    chunk(id, Some(1), Direction::Rx, b"one"),
                    chunk(id, Some(1), Direction::Tx, b"two"),
                ],
            );
            let s = m.session_mut(id).unwrap();
            s.view.selected = Some(2);
            let mut a = Vec::new();
            frame_with(&ctx, screen(), s, &mut a);
            let out = frame_with(&ctx, screen(), s, &mut a);
            let visuals = ctx.style_of(theme).visuals.clone();
            let pal = palette(&visuals, SOCK_ACCENT);
            let rects: Vec<(Color32, Rect)> = out
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Rect(r) => Some((r.fill, r.rect)),
                    _ => None,
                })
                .collect();
            let row = rects
                .iter()
                .find(|(f, r)| *f == pal.accent_soft && r.width() > 1000.0)
                .unwrap_or_else(|| panic!("{theme:?}: tint {rects:?}"))
                .1;
            let bars: Vec<&Rect> = rects
                .iter()
                .filter(|(f, r)| *f == pal.accent_text && r.width() < 10.0)
                .map(|(_, r)| r)
                .collect();
            assert_eq!(bars.len(), 1, "{theme:?}: one bar {rects:?}");
            assert_eq!(bars[0].width(), 2.0, "{theme:?}");
            assert_eq!(bars[0].left(), row.left(), "{theme:?}: at the row's left");
            assert_eq!(
                bars[0].height(),
                row.height(),
                "{theme:?}: as tall as the row"
            );
            let c = worker_ui::test_support::contrast_ratio(pal.accent_text, pal.accent_soft);
            assert!(c >= 3.0, "{theme:?}: bar contrast {c}");
        }
    }

    /// Auto-scroll and resume are toggle buttons (SEG-5): `toggled` set, unlike the plain buttons.
    #[test]
    fn autoscroll_and_resume_are_toggle_buttons() {
        use crate::infra::i18n::{Lang, set_lang, set_lang_test_lock};
        let _lang = set_lang_test_lock();
        set_lang(Lang::En);
        let toggled = |out: &egui::FullOutput, label: &str| -> Option<Option<bool>> {
            let update = out.platform_output.accesskit_update.as_ref()?;
            update
                .nodes
                .iter()
                .find(|(_, n)| {
                    n.role() == egui::Role::Button && n.label().is_some_and(|l| l.ends_with(label))
                })
                .map(|(_, n)| n.toggled().map(|t| t != egui::accesskit::Toggled::False))
        };
        for (autoscroll, paused) in [(true, false), (false, false), (true, true)] {
            let ctx = themed_ctx();
            ctx.enable_accesskit();
            let (mut m, id) = session_for(server_kind(), LogState::Logged);
            let s = m.session_mut(id).unwrap();
            s.view.autoscroll = autoscroll;
            if paused {
                s.view.paused_at = s.log.last_seq();
            }
            let mut a = Vec::new();
            app_like_frame(&ctx, 1100.0, s, &mut a);
            let (out, _) = app_like_frame(&ctx, 1100.0, s, &mut a);
            let auto = both("log.autoscroll")[1];
            assert_eq!(toggled(&out, auto), Some(Some(autoscroll)), "autoscroll");
            if paused {
                assert_eq!(toggled(&out, both("log.resume")[1]), Some(Some(true)));
            } else {
                assert_eq!(toggled(&out, both("log.pause")[1]), Some(None), "plain");
                assert_eq!(toggled(&out, both("log.clear")[1]), Some(None), "plain");
            }
        }
    }

    /// A peer wider than its column ends with "…" on one line (FRM-7, U-31).
    #[test]
    fn a_peer_wider_than_its_column_is_cut_with_an_ellipsis() {
        let ctx = themed_ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        let mut long = chunk(id, Some(123_456_789), Direction::Rx, b"x");
        long.peer = "[2001:db8:1234:5678:9abc:def0:1234:5678]:65535"
            .parse()
            .unwrap();
        push(
            &mut m,
            id,
            vec![long, chunk(id, Some(1), Direction::Rx, b"y")],
        );
        let s = m.session_mut(id).unwrap();
        let mut a = Vec::new();
        frame_with(&ctx, screen(), s, &mut a);
        let out = frame_with(&ctx, screen(), s, &mut a);
        let galleys: Vec<_> = out
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) if t.galley.text().contains("#123456789") => {
                    Some(t.galley.clone())
                }
                _ => None,
            })
            .collect();
        assert_eq!(galleys.len(), 1);
        assert!(galleys[0].elided, "cut");
        assert_eq!(galleys[0].rows.len(), 1, "one line");
        let short: Vec<_> = out
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) if t.galley.text().starts_with("#1 ") => Some(t.galley.elided),
                _ => None,
            })
            .collect();
        assert_eq!(short, [false], "a peer that fits is whole");
    }

    /// In one window width every kind of session and both pause states have the same number of bar
    /// rows, in both languages (TBR-1, U-30, U-38): UDP, raw IP and capture, which have no left
    /// panel and a wider log, break where the kinds with the panel do.
    #[test]
    fn the_bar_has_the_same_rows_for_every_kind_and_pause_state() {
        use crate::features::sessions::{KIND_ORDER, KindChoice, NewSessionForm};
        use crate::infra::i18n::{Lang, set_lang, set_lang_test_lock};
        use crate::infra::settings::Settings;
        let _lang = set_lang_test_lock();
        for lang in [Lang::Ko, Lang::En] {
            set_lang(lang);
            for w in [720.0, 1100.0, 1600.0] {
                let mut rows_of: Vec<(KindChoice, bool, usize)> = Vec::new();
                for choice in KIND_ORDER {
                    let kind = NewSessionForm::from_settings(&Settings::default(), choice)
                        .build()
                        .unwrap_or_else(|e| panic!("{choice:?}: {e:?}"));
                    for paused in [false, true] {
                        let ctx = themed_ctx();
                        ctx.enable_accesskit();
                        let (mut m, id) = session_for(kind.clone(), LogState::Logged);
                        let s = m.session_mut(id).unwrap();
                        if paused {
                            s.view.paused_at = s.log.last_seq();
                        }
                        let mut a = Vec::new();
                        app_like_frame(&ctx, w, s, &mut a);
                        let (out, log_rect) = app_like_frame(&ctx, w, s, &mut a);
                        let rects: Vec<Rect> = bar_widgets(&out, log_rect)
                            .iter()
                            .map(|(_, r)| *r)
                            .collect();
                        rows_of.push((choice, paused, row_bands(&rects).len()));
                    }
                }
                eprintln!("bar rows {lang:?} {w}: {rows_of:?}");
                let first = rows_of[0].2;
                assert!(
                    rows_of.iter().all(|(.., n)| *n == first),
                    "{lang:?} {w}: {rows_of:?}"
                );
                if w == 1600.0 {
                    assert_eq!(first, 1, "{lang:?}: one row when wide");
                }
                if w == 1100.0 {
                    assert_eq!(first, 2, "{lang:?}: two rows beside the left panel");
                }
            }
        }
    }

    /// The export button has a tooltip like every button of the bar (BTN-5).
    #[test]
    fn the_export_button_has_a_tooltip_key() {
        assert!(KO.iter().any(|(k, _)| *k == "log.save_tip"));
        assert!(EN.iter().any(|(k, _)| *k == "log.save_tip"));
    }

    /// The selected row has the light blue background only; nothing is filled with the strong
    /// accent across the row (ARCHITECTURE §12.12).
    #[test]
    fn the_selected_row_has_a_light_blue_background() {
        let ctx = themed_ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        push(
            &mut m,
            id,
            vec![
                chunk(id, Some(1), Direction::Rx, b"one"),
                chunk(id, Some(1), Direction::Tx, b"two"),
            ],
        );
        let s = m.session_mut(id).unwrap();
        s.view.selected = Some(2);
        let mut a = Vec::new();
        frame_with(&ctx, screen(), s, &mut a);
        let out = frame_with(&ctx, screen(), s, &mut a);
        let visuals = ctx.style_of(egui::Theme::Light).visuals.clone();
        let fills: Vec<(Color32, Rect)> = out
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Rect(r) => Some((r.fill, r.rect)),
                _ => None,
            })
            .collect();
        let rows: Vec<&Rect> = fills
            .iter()
            .filter(|(f, _)| *f == palette(&visuals, SOCK_ACCENT).accent_soft)
            .map(|(_, r)| r)
            .collect();
        assert_eq!(rows.len(), 1, "{fills:?}");
        assert!(rows[0].width() > 1000.0, "the whole row: {:?}", rows[0]);
        assert!(
            !fills
                .iter()
                .any(|(f, r)| *f == visuals.selection.bg_fill && r.width() > 1000.0),
            "no row in the accent fill"
        );
        // Its text keeps its color: the content in the strong (data) color, TX in its blue.
        let colors: Vec<Color32> = out
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) if t.galley.text() == "two" => Some(t.fallback_color),
                _ => None,
            })
            .collect();
        assert_eq!(colors, [visuals.strong_text_color()]);
    }

    /// The headings in the secondary size (11) and the label color; the length heading ends where
    /// the lengths end (ARCHITECTURE §12.5, §12.12).
    #[test]
    fn headings_are_small_and_aligned_like_their_values() {
        let ctx = themed_ctx();
        let (mut m, id) = model_with(udp_kind(), CAP);
        push(
            &mut m,
            id,
            vec![chunk(id, None, Direction::Rx, &[b'x'; 1234])],
        );
        let s = m.session_mut(id).unwrap();
        let mut a = Vec::new();
        frame_with(&ctx, screen(), s, &mut a);
        let out = frame_with(&ctx, screen(), s, &mut a);
        let text_color = ctx.style_of(egui::Theme::Light).visuals.text_color();
        for key in ["log.col_time", "log.col_dir", "log.col_peer", "log.col_len"] {
            let wanted = both(key);
            // The lowest match: in Korean the direction heading (`log.col_dir`) is also a label of
            // the bar above (`log.dir`).
            let shape = out
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Text(t) if wanted.contains(&t.galley.text()) => Some(t.clone()),
                    _ => None,
                })
                .max_by(|a, b| a.pos.y.total_cmp(&b.pos.y))
                .unwrap_or_else(|| panic!("{key}"));
            let size = shape.galley.job.sections[0].format.font_id.size;
            assert_eq!(size, worker_ui::theme::TEXT_SMALL, "{key}");
            assert_eq!(shape.fallback_color, text_color, "{key}: label color");
        }
        let len_head = rect_of_key(&out, "log.col_len").unwrap();
        let len_value = texts(&out)
            .into_iter()
            .find(|(t, _)| t == "1234")
            .map(|(_, r)| r)
            .unwrap();
        assert!(
            (len_head.right() - len_value.right()).abs() < 2.0,
            "{len_head:?} vs {len_value:?}"
        );
    }

    /// Lines only on the edges of areas: none between the column headings and the rows
    /// (one table), none between the dump's header and its body (one panel); the edge between the
    /// rows and the dump stays.
    #[test]
    fn lines_sit_only_on_the_edges_of_areas() {
        let ctx = themed_ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        push(
            &mut m,
            id,
            vec![
                chunk(id, Some(1), Direction::Rx, b"one"),
                chunk(id, Some(1), Direction::Tx, b"two"),
            ],
        );
        let s = m.session_mut(id).unwrap();
        s.view.selected = Some(1);
        let mut a = Vec::new();
        let mut dump = None;
        let mut last = None;
        for _ in 0..3 {
            let mut out = ctx.run_ui(screen(), |ui| dump = Some(show(ui, s, &mut a, false)));
            out.textures_delta.clear();
            last = Some(out);
        }
        let (out, dump) = (last.unwrap(), dump.expect("drawn"));
        assert!(
            dump.height() >= DUMP_MIN_H,
            "the dump is open at first: {dump:?}"
        );
        let head = rect_of_key(&out, "log.col_time").expect("headings");
        fn walk(shape: &egui::Shape, ys: &mut Vec<f32>) {
            match shape {
                egui::Shape::LineSegment { points, .. }
                    if (points[0].y - points[1].y).abs() < 0.5
                        && (points[0].x - points[1].x).abs() > 20.0 =>
                {
                    ys.push(points[0].y)
                }
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, ys)),
                _ => {}
            }
        }
        let mut ys = Vec::new();
        for c in &out.shapes {
            walk(&c.shape, &mut ys);
        }
        for y in &ys {
            assert!(
                !(*y > head.top() && *y < dump.top() - 1.5),
                "a line in the table at {y}: {ys:?}, headings {head:?}, dump {dump:?}"
            );
            assert!(
                !(*y > dump.top() + 1.5 && *y < dump.bottom()),
                "a line in the dump at {y}: {ys:?}, dump {dump:?}"
            );
        }
        assert!(
            ys.iter().any(|y| (y - dump.top()).abs() <= 1.5),
            "the edge above the dump: {ys:?}, dump {dump:?}"
        );
    }

    /// The content of a ping session is in the ping tool's own (English) output format, and its
    /// heading says so; other sessions keep the plain heading (ARCHITECTURE §12.5).
    #[test]
    fn the_ping_content_heading_names_the_tool_output() {
        let ctx = themed_ctx();
        let ping = SessionKind::Ping(sock_core::PingConfig {
            host: "127.0.0.1".into(),
            family: None,
            interval_ms: 1000,
            count: 1,
            timeout_ms: 1000,
            payload_len: 32,
            ttl: None,
            dont_fragment: false,
        });
        for (kind, key, other) in [
            (ping, "log.col_content_ping", "log.col_content"),
            (udp_kind(), "log.col_content", "log.col_content_ping"),
        ] {
            let (mut m, id) = model_with(kind, CAP);
            let s = m.session_mut(id).unwrap();
            let mut a = Vec::new();
            frame_with(&ctx, screen(), s, &mut a);
            let out = frame_with(&ctx, screen(), s, &mut a);
            let drawn = |key: &str| {
                let want = both(key);
                texts(&out).iter().any(|(t, _)| want.contains(&t.as_str()))
            };
            assert!(drawn(key), "{key}");
            assert!(!drawn(other), "{other}");
        }
        for v in both("log.col_content_ping") {
            assert!(v.contains("ping"), "{v}");
        }
    }

    /// The peer column is as wide as its content, with no 22-character floor (ARCHITECTURE §12.5).
    #[test]
    fn the_peer_column_fits_its_content() {
        assert_eq!(peer_chars(9), 9);
        let c = columns(8.0, peer_chars(9), &[0.0, 0.0, 30.0, 0.0, 0.0]);
        assert_eq!(c.width(COL_PEER), 72.0);
        let c = columns(8.0, peer_chars(2), &[0.0, 0.0, 30.0, 0.0, 0.0]);
        assert_eq!(c.width(COL_PEER), 30.0, "never narrower than its heading");
    }

    /// Ping rows show the IP without `:0` and "–" as their length; so do other rows of port 0
    /// (ARCHITECTURE §12.6).
    #[test]
    fn ping_rows_show_the_ip_and_no_length() {
        assert_eq!(peer_string(None, addr(0)), "127.0.0.1");
        let v6 = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 0));
        assert_eq!(peer_string(None, v6), "::1");
        assert_eq!(peer_string(Some(ConnId(3)), addr(0)), "#3 127.0.0.1:0");
        let ctx = themed_ctx();
        let kind = SessionKind::Ping(sock_core::PingConfig {
            host: "127.0.0.1".into(),
            family: None,
            interval_ms: 1000,
            count: 2,
            timeout_ms: 1000,
            payload_len: 32,
            ttl: None,
            dont_fragment: false,
        });
        let (mut m, id) = model_with(kind, CAP);
        m.apply(Event::Ping(
            (1..=2)
                .map(|seq| sock_core::PingResult {
                    session: id,
                    seq,
                    at: SystemTime::UNIX_EPOCH,
                    to: "127.0.0.1".parse().unwrap(),
                    from: Some("127.0.0.1".parse().unwrap()),
                    outcome: sock_core::PingOutcome::Reply,
                    rtt_us: Some(210),
                    ttl: Some(128),
                    bytes: 32,
                })
                .collect(),
        ));
        let s = m.session_mut(id).unwrap();
        assert_eq!(s.log.len(), 3, "two results and the summary row");
        s.view.selected = Some(1);
        let mut a = Vec::new();
        frame_with(&ctx, screen(), s, &mut a);
        let out = frame_with(&ctx, screen(), s, &mut a);
        let t = texts(&out);
        assert!(t.iter().any(|(x, _)| x == "127.0.0.1"));
        assert!(!has_text(&out, "127.0.0.1:0"));
        // Three length cells, and the summary row's direction cell (GM-31); the two result rows
        // keep "RX".
        assert_eq!(t.iter().filter(|(x, _)| x == LEN_NONE).count(), 4);
        assert_eq!(
            t.iter()
                .filter(|(x, _)| x == dir_short(Direction::Rx))
                .count(),
            2
        );
        // The dump header has no length either.
        let time = format_time(SystemTime::UNIX_EPOCH);
        let header = both("log.dump_entry_ping").map(|v| {
            v.replace("{time}", &time)
                .replace("{peer}", "127.0.0.1")
                .replace("{dir}", both("log.rx")[0])
        });
        assert!(header.iter().any(|h| has_text(&out, h)), "{header:?}");
        // The summary row is the last row.
        let summary = s.log.get(3).unwrap().summary.clone().unwrap();
        assert!(has_text(&out, &summary), "{summary}");
        // Selected, the summary row's dump header has no direction either (GM-31).
        s.view.selected = Some(3);
        frame_with(&ctx, screen(), s, &mut a);
        let out = frame_with(&ctx, screen(), s, &mut a);
        let header = both("log.dump_entry_ping").map(|v| {
            v.replace("{time}", &time)
                .replace("{peer}", "127.0.0.1")
                .replace("{dir}", LEN_NONE)
        });
        assert!(header.iter().any(|h| has_text(&out, h)), "{header:?}");
    }

    #[test]
    fn raw_ip_rows_start_in_hex() {
        let ctx = themed_ctx();
        let raw = SessionKind::RawIp(sock_core::RawIpConfig {
            family: sock_core::IpFamily::V4,
            protocol: 1,
            local: None,
            header_included: false,
            allow_foreign_source: false,
        });
        let (mut m, id) = model_with(raw, CAP);
        let mut c = chunk(id, None, Direction::Tx, &[0x45, 0x00, 0x00, 0x14]);
        c.peer = addr(0);
        push(&mut m, id, vec![c]);
        let s = m.session_mut(id).unwrap();
        assert_eq!(s.view.mode, ViewMode::Hex);
        let mut a = Vec::new();
        let out = frame_with(&ctx, screen(), s, &mut a);
        assert!(has_text(&out, "45 00 00 14"));
        assert!(texts(&out).iter().any(|(x, _)| x == "127.0.0.1"));
    }

    // ---- ping and packet rows (ARCHITECTURE §12.6) ----

    fn summary_entry(bytes: &[u8], summary: &str, dir_known: Option<bool>) -> LogEntry {
        LogEntry {
            seq: 1,
            at: SystemTime::UNIX_EPOCH,
            conn: None,
            peer: addr(0),
            dir: Direction::Rx,
            bytes: bytes.to_vec(),
            summary: Some(summary.to_owned()),
            packet: dir_known.map(|k| sock_core::logbuf::PacketMeta {
                link: sock_core::LinkType::Raw,
                orig_len: 100,
                dir_known: k,
                csum_offloaded: false,
            }),
            event: None,
        }
    }

    #[test]
    fn summary_rows_show_the_summary_and_the_hex() {
        let ping = summary_entry(&[], "timeout seq=4", None);
        assert_eq!(entry_lines(&ping, ViewMode::Text), ["timeout seq=4"]);
        assert_eq!(entry_lines(&ping, ViewMode::Hex), ["timeout seq=4"]);
        assert_eq!(entry_lines(&ping, ViewMode::Both), ["timeout seq=4", ""]);
        let pkt = summary_entry(&[0x45, 0x00], "IPv4", Some(true));
        assert_eq!(entry_lines(&pkt, ViewMode::Text), ["IPv4"]);
        assert_eq!(entry_lines(&pkt, ViewMode::Hex), ["45 00"]);
        assert_eq!(entry_lines(&pkt, ViewMode::Both), ["IPv4", "45 00"]);
        // Data chunks are as before.
        let mut data = summary_entry(b"hi", "x", None);
        data.summary = None;
        assert_eq!(entry_lines(&data, ViewMode::Text), ["hi"]);
        // Lines per row stay fixed by the mode.
        for mode in [ViewMode::Text, ViewMode::Hex, ViewMode::Both] {
            assert_eq!(entry_lines(&pkt, mode).len(), lines_per_row(mode));
            assert_eq!(entry_lines(&ping, mode).len(), lines_per_row(mode));
        }
    }

    #[test]
    fn unknown_direction_shows_a_question_mark() {
        assert_eq!(entry_dir(&summary_entry(&[1], "p", Some(false))), "?");
        assert_ne!(entry_dir(&summary_entry(&[1], "p", Some(true))), "?");
        assert_ne!(entry_dir(&summary_entry(&[], "ping", None)), "?");
    }

    #[test]
    fn notes_for_raw_v6_cut_packets_and_unknown_direction() {
        let raw6 = SessionKind::RawIp(sock_core::RawIpConfig {
            family: sock_core::IpFamily::V6,
            protocol: 58,
            local: None,
            header_included: false,
            allow_foreign_source: false,
        });
        let mut data = summary_entry(b"x", "", None);
        data.summary = None;
        assert!(entry_note(&raw6, &data).is_some());
        assert!(entry_note(&server_kind(), &data).is_none());
        data.dir = Direction::Tx;
        assert!(
            entry_note(&raw6, &data).is_none(),
            "only receives lack the header"
        );
        let cut = summary_entry(&[0; 10], "p", Some(false));
        let note = entry_note(&udp_kind(), &cut).unwrap();
        assert!(note.contains("100") && note.contains("10"), "{note}");
    }

    #[test]
    fn copy_text_of_a_summary_row_is_the_summary() {
        let (mut m, id) = model_with(udp_kind(), CAP);
        let s = m.session_mut(id).unwrap();
        s.log.push_entry(
            SystemTime::UNIX_EPOCH,
            None,
            addr(0),
            Direction::Rx,
            Vec::new(),
            Some("timeout seq=1".into()),
            None,
        );
        let mut a = Vec::new();
        apply([Cmd::CopyText(1), Cmd::SavePcap].into_iter(), s, &mut a);
        assert_eq!(
            a,
            vec![Action::Copy("timeout seq=1".into()), Action::SavePcap(id)]
        );
    }

    #[test]
    fn extended_sessions_draw_their_rows() {
        let ctx = ctx();
        let kinds = [
            SessionKind::Capture(sock_core::CaptureConfig {
                source: sock_core::CaptureSource::LoopbackV4,
                filter: Default::default(),
                promiscuous: false,
                snaplen: 1000,
            }),
            SessionKind::Ping(sock_core::PingConfig {
                host: "127.0.0.1".into(),
                family: None,
                interval_ms: 1000,
                count: 1,
                timeout_ms: 1000,
                payload_len: 0,
                ttl: None,
                dont_fragment: false,
            }),
        ];
        for kind in kinds {
            let (mut m, id) = model_with(kind, CAP);
            let s = m.session_mut(id).unwrap();
            for k in [Some(false), Some(true), None] {
                let e = summary_entry(&[0x45; 120], "row", k);
                let seq = s
                    .log
                    .push_entry(e.at, None, e.peer, e.dir, e.bytes, e.summary, e.packet);
                s.view.selected = Some(seq);
            }
            s.view.refilter(&s.log);
            let mut actions = Vec::new();
            for mode in [ViewMode::Text, ViewMode::Hex, ViewMode::Both] {
                s.view.mode = mode;
                let out = frame_with(&ctx, screen(), s, &mut actions);
                assert!(has_text(&out, "row"));
            }
            assert!(actions.is_empty());
        }
    }

    // ---- connection rows (ARCHITECTURE §12.6) ----

    /// Opens connection `conn` from `peer` and closes it for `reason`.
    fn open_and_close(m: &mut Model, id: SessionId, conn: u64, reason: sock_core::CloseReason) {
        m.apply(Event::ConnOpened {
            session: id,
            conn: ConnId(conn),
            peer: addr(50310 + conn as u16),
            local: addr(5000),
            at: SystemTime::UNIX_EPOCH,
        });
        m.apply(Event::ConnClosed {
            session: id,
            conn: ConnId(conn),
            reason,
            at: SystemTime::UNIX_EPOCH,
        });
    }

    fn reset() -> sock_core::CloseReason {
        sock_core::CloseReason::Failed(sock_core::CoreError {
            code: sock_core::ErrorCode::ConnectionReset,
            message: "os error 10054".into(),
        })
    }

    /// The fills of the circles of a connection row's size.
    fn event_dots(out: &egui::FullOutput) -> Vec<Color32> {
        out.shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Circle(circle)
                    if (circle.radius - EVENT_DOT_SIDE * 0.4).abs() < 0.01 =>
                {
                    Some(circle.fill)
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn connection_rows_draw_a_dot_the_peer_no_length_and_the_sentence() {
        use crate::infra::i18n::{Lang, set_lang, set_lang_test_lock};
        let _lang = set_lang_test_lock();
        let ctx = themed_ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        open_and_close(&mut m, id, 1, sock_core::CloseReason::ByPeer);
        open_and_close(&mut m, id, 2, sock_core::CloseReason::ByUser);
        open_and_close(&mut m, id, 3, reset());
        let s = m.session_mut(id).unwrap();
        assert_eq!(s.log.len(), 6);
        let mut a = Vec::new();
        let light = ctx.style_of(egui::Theme::Light).visuals.clone();
        for lang in [Lang::Ko, Lang::En] {
            set_lang(lang);
            let error = t("error.connection_reset").trim_end_matches('.').to_owned();
            let sentences = [
                t("log.event_opened").to_owned(),
                t("log.event_closed_by_peer").to_owned(),
                t("log.event_closed_by_user").to_owned(),
                tf("log.event_closed_failed", &[("error", &error)]),
            ];
            for mode in [ViewMode::Text, ViewMode::Hex, ViewMode::Both] {
                s.view.mode = mode;
                frame_with(&ctx, screen(), s, &mut a);
                let out = frame_with(&ctx, screen(), s, &mut a);
                let shown = texts(&out);
                // The sentence in every view mode, in the label color.
                for sentence in &sentences {
                    let colors: Vec<Color32> = out
                        .shapes
                        .iter()
                        .filter_map(|c| match &c.shape {
                            egui::Shape::Text(x) if x.galley.text() == sentence => {
                                Some(x.fallback_color)
                            }
                            _ => None,
                        })
                        .collect();
                    assert!(!colors.is_empty(), "{mode:?}: {sentence}");
                    assert!(
                        colors.iter().all(|c| *c == light.strong_text_color()),
                        "{sentence}"
                    );
                }
                assert_eq!(
                    shown.iter().filter(|(x, _)| x == &sentences[0]).count(),
                    3,
                    "one 'connected' per connection"
                );
                // A server's row has no local address.
                assert!(!shown.iter().any(|(x, _)| x.contains("127.0.0.1:5000")));
                // The peer like a data row, "–" as the length, no RX.
                assert!(shown.iter().any(|(x, _)| x == "#1 127.0.0.1:50311"));
                assert!(shown.iter().any(|(x, _)| x == "#3 127.0.0.1:50313"));
                assert_eq!(shown.iter().filter(|(x, _)| x == LEN_NONE).count(), 6);
                assert!(!shown.iter().any(|(x, _)| x == t("log.rx")));
                // Three colors of dots: green connected, gray closed, red failed.
                let dots = event_dots(&out);
                let count = |dot: Dot| dots.iter().filter(|c| **c == dot.color()).count();
                assert_eq!(dots.len(), 6, "{dots:?}");
                assert_eq!(count(Dot::Open), 3);
                assert_eq!(count(Dot::Closed), 2);
                assert_eq!(count(Dot::Failed), 1);
            }
        }
        set_lang(Lang::En);
    }

    #[test]
    fn a_client_connection_row_names_the_local_address() {
        use crate::infra::i18n::{Lang, set_lang, set_lang_test_lock};
        let _lang = set_lang_test_lock();
        let ctx = themed_ctx();
        let (mut m, id) = model_with(client_kind(), CAP);
        m.apply(Event::ConnOpened {
            session: id,
            conn: ConnId(1),
            peer: addr(5000),
            local: addr(50311),
            at: SystemTime::UNIX_EPOCH,
        });
        let s = m.session_mut(id).unwrap();
        let mut a = Vec::new();
        for (lang, wanted) in [
            (Lang::Ko, "연결됨 · 로컬 127.0.0.1:50311"),
            (Lang::En, "Connected · local 127.0.0.1:50311"),
        ] {
            set_lang(lang);
            frame_with(&ctx, screen(), s, &mut a);
            let out = frame_with(&ctx, screen(), s, &mut a);
            assert!(texts(&out).iter().any(|(x, _)| x == wanted), "{wanted}");
            assert_eq!(event_dots(&out), [Dot::Open.color()]);
        }
        set_lang(Lang::En);
    }

    /// Selecting, copying and the dump of a connection row go like a ping row's.
    #[test]
    fn connection_row_selection_copy_and_dump() {
        use crate::infra::i18n::{Lang, set_lang, set_lang_test_lock};
        let _lang = set_lang_test_lock();
        set_lang(Lang::Ko);
        let ctx = themed_ctx();
        let (mut m, id) = model_with(server_kind(), CAP);
        open_and_close(&mut m, id, 1, reset());
        let s = m.session_mut(id).unwrap();
        let error = t("error.connection_reset").trim_end_matches('.').to_owned();
        let sentence = tf("log.event_closed_failed", &[("error", &error)]);
        let mut a = Vec::new();
        apply(
            [Cmd::Select(2), Cmd::CopyText(2), Cmd::CopyHex(2)].into_iter(),
            s,
            &mut a,
        );
        assert_eq!(
            a,
            vec![Action::Copy(sentence.clone()), Action::Copy(String::new())]
        );
        frame_with(&ctx, screen(), s, &mut a);
        let out = frame_with(&ctx, screen(), s, &mut a);
        let light = ctx.style_of(egui::Theme::Light).visuals.clone();
        let fills = out
            .shapes
            .iter()
            .filter(
                |c| matches!(&c.shape, egui::Shape::Rect(r) if r.fill == palette(&light, SOCK_ACCENT).accent_soft),
            )
            .count();
        assert_eq!(fills, 1, "the selected row is light blue");
        // The dump: time and peer, the sentence, nothing to dump.
        let header = tf(
            "log.dump_entry_event",
            &[
                ("time", &format_time(SystemTime::UNIX_EPOCH)),
                ("peer", "#1 127.0.0.1:50311"),
            ],
        );
        assert!(has_text(&out, &header), "{header}");
        let shown = texts(&out);
        assert_eq!(shown.iter().filter(|(x, _)| *x == sentence).count(), 2);
        assert!(!has_key_text(&out, "log.dump_zero"));
        set_lang(Lang::En);
    }

    /// A failed connect to a host name has no address: the peer column shows the dash, an IP
    /// target keeps its address, and a ping row (port 0, real address) keeps its IP.
    #[test]
    fn a_row_without_a_peer_shows_a_dash() {
        assert_eq!(peer_string(None, "0.0.0.0:0".parse().unwrap()), LEN_NONE);
        assert_eq!(peer_string(None, "[::]:0".parse().unwrap()), LEN_NONE);
        assert_eq!(
            peer_string(None, "192.0.2.7:443".parse().unwrap()),
            "192.0.2.7:443"
        );
        assert_eq!(
            peer_string(None, "127.0.0.1:0".parse().unwrap()),
            "127.0.0.1"
        );
    }

    /// RULES LOG-5: the sentence of a failed connect attempt, in both languages, and its red dot.
    #[test]
    fn a_connect_failed_row_has_its_sentence_and_a_red_dot() {
        use crate::infra::i18n::{Lang, set_lang, set_lang_test_lock};
        let _lang = set_lang_test_lock();
        let event = LogEvent::ConnectFailed(sock_core::CoreError {
            code: sock_core::ErrorCode::ConnectRefused,
            message: "connect 127.0.0.1:5000".into(),
        });
        let kind = client_kind();
        set_lang(Lang::En);
        assert_eq!(
            event_text(&kind, &event),
            "Connection failed \u{b7} The peer refused the connection"
        );
        set_lang(Lang::Ko);
        assert_eq!(
            event_text(&kind, &event),
            "\u{c5f0}\u{acb0} \u{c2e4}\u{d328} \u{b7} \u{c0c1}\u{b300}\u{ac00} \u{c5f0}\u{acb0}\u{c744} \u{ac70}\u{bd80}\u{d588}\u{c2b5}\u{b2c8}\u{b2e4}"
        );
        assert_eq!(event_dot(&event), Dot::Failed);
        set_lang(Lang::En);
    }
}
