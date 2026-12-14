//! Send bar (ARCHITECTURE §12.7): target, mode, line ending, the input line, send or stop, and
//! repeat.
//!
//! Layout: the target, mode and line-ending controls come first. When the input line and the send
//! button still fit after them with the input at least `SEND_INPUT_MIN_W` wide, they share the row;
//! otherwise the input and the button take the next row. A compose error sits right under the
//! input, above the repeat row.

use eframe::egui::{self, Key, Modifiers, Rect, RichText, TextStyle, TextWrapMode, WidgetText};
use sock_core::addr::AddrError;
use sock_core::codec::{CodecErrorKind, LineEnding};
use sock_core::limits::{REPEAT_COUNT_MAX, REPEAT_INTERVAL_MS_MAX, REPEAT_INTERVAL_MS_MIN};
use sock_core::{SessionKind, SessionState};
use worker_ui::icons::{ICON_SMALL, icon_label};
use worker_ui::widgets::{Choice, checkbox_group, segmented};

use super::Action;
use crate::consts::SEND_INPUT_MIN_W;
use crate::infra::i18n::{t, tf};
use crate::infra::icons::Icon;
use crate::model::{ComposeError, ComposeTarget, SendMode, SessionModel};

/// Narrowest send (stop) button, so the button does not jump between languages and states.
const BUTTON_MIN_W: f32 = 96.0;
/// Width of the UDP remote address field.
const REMOTE_W: f32 = 170.0;
/// Width of the raw IP destination field.
const RAW_REMOTE_W: f32 = 140.0;

/// Whether a session kind has a send bar: ping and capture sessions send nothing
/// (ARCHITECTURE §12.7).
pub fn has_send_bar(kind: &SessionKind) -> bool {
    !matches!(kind, SessionKind::Ping(_) | SessionKind::Capture(_))
}

/// Up and Down in the input line: the app moves through the history (`Model::history_prev/next`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryNav {
    Prev,
    Next,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendOutput {
    pub nav: Option<HistoryNav>,
    /// The input or a send setting was changed (the shown error is stale).
    pub edited: bool,
}

/// Where the parts of the bar ended up, in screen coordinates. Only the tests read the fields (the
/// app draws and moves on), hence the `dead_code` allowances.
#[derive(Clone, Debug)]
pub struct BarLayout {
    /// The input and the button are on their own row under the controls.
    #[cfg_attr(not(test), allow(dead_code))]
    pub two_rows: bool,
    /// Target, mode and line ending.
    #[cfg_attr(not(test), allow(dead_code))]
    pub controls: Rect,
    #[cfg_attr(not(test), allow(dead_code))]
    pub input: Rect,
    /// The send button, or the stop button while repeating.
    #[cfg_attr(not(test), allow(dead_code))]
    pub button: Rect,
    /// Width the button's icon and text need, padding included.
    #[cfg_attr(not(test), allow(dead_code))]
    pub button_needs: f32,
    #[cfg_attr(not(test), allow(dead_code))]
    pub error: Option<Rect>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub repeat: Rect,
    /// The repeat check box with its label.
    #[cfg_attr(not(test), allow(dead_code))]
    pub repeat_check: Option<Rect>,
    /// The interval and count, which depend on the repeat check box.
    #[cfg_attr(not(test), allow(dead_code))]
    pub repeat_dependents: Option<Rect>,
}

/// Where the bar's texts come from: the app's language, or (tests) one fixed dictionary, so a test
/// can draw Korean and English without touching the process-wide language. The new-session window
/// (`sessions.rs`) uses it the same way.
#[derive(Clone, Copy)]
pub(super) enum Texts {
    Current,
    #[cfg(test)]
    Table(&'static [(&'static str, &'static str)]),
}

impl Texts {
    pub(super) fn t(self, key: &str) -> &'static str {
        match self {
            Texts::Current => t(key),
            #[cfg(test)]
            Texts::Table(table) => table
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| *v)
                .unwrap_or_else(|| panic!("no text for {key}")),
        }
    }

    pub(super) fn tf(self, key: &str, args: &[(&str, &str)]) -> String {
        match self {
            Texts::Current => tf(key, args),
            #[cfg(test)]
            Texts::Table(_) => {
                let mut s = self.t(key).to_owned();
                for (name, value) in args {
                    s = s.replace(&format!("{{{name}}}"), value);
                }
                s
            }
        }
    }
}

pub fn line_ending_key(le: LineEnding) -> &'static str {
    match le {
        LineEnding::None => "send.le_none",
        LineEnding::Cr => "send.le_cr",
        LineEnding::Lf => "send.le_lf",
        LineEnding::CrLf => "send.le_crlf",
    }
}

/// Dictionary key and arguments of a compose error. Codec positions are shown counted from 1.
pub fn error_key(e: &ComposeError) -> (&'static str, Vec<(&'static str, String)>) {
    match e {
        ComposeError::NotOpen => ("send.err_not_open", vec![]),
        ComposeError::Empty => ("send.err_empty", vec![]),
        ComposeError::Codec(c) => {
            let key = match c.kind {
                CodecErrorKind::BadEscape => "send.err_bad_escape",
                CodecErrorKind::IncompleteEscape => "send.err_incomplete_escape",
                CodecErrorKind::BadHexDigit => "send.err_bad_hex_digit",
                CodecErrorKind::OddHexDigits => "send.err_odd_hex_digits",
            };
            (key, vec![("pos", (c.pos + 1).to_string())])
        }
        ComposeError::Addr(AddrError::Empty) => ("send.err_remote_empty", vec![]),
        ComposeError::Addr(_) => ("send.err_remote", vec![]),
        ComposeError::Host(AddrError::Empty) => ("send.err_raw_remote_empty", vec![]),
        ComposeError::Host(_) => ("send.err_raw_remote", vec![]),
        ComposeError::NotSendable => ("send.err_not_sendable", vec![]),
        ComposeError::RepeatRange => (
            "send.err_repeat",
            vec![
                ("min", REPEAT_INTERVAL_MS_MIN.to_string()),
                ("max", REPEAT_INTERVAL_MS_MAX.to_string()),
                ("count", REPEAT_COUNT_MAX.to_string()),
            ],
        ),
    }
}

/// The error text in the app's language (the bar itself uses `error_text_in`).
#[cfg(test)]
pub fn error_text(e: &ComposeError) -> String {
    error_text_in(Texts::Current, e)
}

fn error_text_in(tx: Texts, e: &ComposeError) -> String {
    let (key, args) = error_key(e);
    let args: Vec<(&str, &str)> = args.iter().map(|(k, v)| (*k, v.as_str())).collect();
    tx.tf(key, &args)
}

fn target_label(tx: Texts, s: &SessionModel) -> String {
    match s.composer.target {
        ComposeTarget::AllConns => tx.t("send.target_all").to_owned(),
        ComposeTarget::Conn(id) => match s.conns.iter().find(|c| c.id == id) {
            Some(c) => format!("#{} {}", s.conn_no(id).0, c.peer),
            None => format!("#{}", s.conn_no(id).0),
        },
    }
}

pub fn show(
    ui: &mut egui::Ui,
    s: &mut SessionModel,
    error: Option<&ComposeError>,
    actions: &mut Vec<Action>,
) -> SendOutput {
    show_in(ui, Texts::Current, s, error, actions).0
}

/// Width of a button with this icon and text: the laid-out text plus the button padding.
fn button_width(ui: &egui::Ui, icon: Icon, text: &str) -> f32 {
    let job = icon_label(ui, icon, ICON_SMALL, text);
    let galley = WidgetText::from(job).into_galley(
        ui,
        Some(TextWrapMode::Extend),
        f32::INFINITY,
        TextStyle::Button,
    );
    galley.size().x + 2.0 * ui.spacing().button_padding.x
}

fn show_in(
    ui: &mut egui::Ui,
    tx: Texts,
    s: &mut SessionModel,
    error: Option<&ComposeError>,
    actions: &mut Vec<Action>,
) -> (SendOutput, BarLayout) {
    let mut out = SendOutput::default();
    let repeating = s.active_send.is_some();
    // The wider of send and stop, so the layout does not change when a repeat starts or stops.
    let button_needs = button_width(ui, Icon::Send, tx.t("send.send")).max(button_width(
        ui,
        Icon::Square,
        tx.t("send.stop"),
    ));
    let button_w = button_needs.max(BUTTON_MIN_W);
    let gap = ui.spacing().item_spacing.x;

    ui.add_space(2.0);
    let first = ui.horizontal(|ui| {
        let controls = ui
            .horizontal(|ui| controls_ui(ui, tx, s, &mut out))
            .response
            .rect;
        // What is left after the controls (and the gap after them).
        let rest = ui.available_width();
        let one_row = rest >= SEND_INPUT_MIN_W + gap + button_w;
        let parts = one_row.then(|| input_and_button(ui, tx, s, button_w, actions, &mut out));
        (controls, parts)
    });
    let (controls, parts) = first.inner;
    let two_rows = parts.is_none();
    let (input, button) = match parts {
        Some(parts) => parts,
        None => {
            ui.horizontal(|ui| input_and_button(ui, tx, s, button_w, actions, &mut out))
                .inner
        }
    };

    // The error belongs to the input: right under it, above the repeat row.
    let error = error.map(|e| {
        ui.label(RichText::new(error_text_in(tx, e)).color(ui.visuals().error_fg_color))
            .rect
    });

    // Repeat: a check box with its text label only (no icon between them), and the interval and
    // count that depend on it, dimmed but in place while it is off
    // (`worker_ui::widgets::checkbox_group`, ARCHITECTURE §12.7).
    let mut repeat_parts = None;
    let repeat = ui
        .horizontal(|ui| {
            ui.add_enabled_ui(!repeating, |ui| {
                let c = &mut s.composer;
                let before = (c.repeat_on, c.repeat_interval_ms, c.repeat_count);
                let (interval, count) = (&mut c.repeat_interval_ms, &mut c.repeat_count);
                let group = checkbox_group(ui, &mut c.repeat_on, tx.t("send.repeat"), |ui| {
                    ui.label(tx.t("send.interval"));
                    ui.add(
                        egui::DragValue::new(interval)
                            .range(REPEAT_INTERVAL_MS_MIN..=REPEAT_INTERVAL_MS_MAX)
                            .speed(10.0),
                    );
                    ui.label(tx.t("send.ms"));
                    ui.add_space(8.0);
                    ui.label(tx.t("send.count"));
                    ui.add(egui::DragValue::new(count).range(0..=REPEAT_COUNT_MAX))
                        .on_hover_text(tx.t("send.count_tip"));
                });
                let checkbox = group.checkbox.on_hover_text(tx.t("send.repeat_tip"));
                repeat_parts = Some((checkbox.rect, group.dependents));
                if (c.repeat_on, c.repeat_interval_ms, c.repeat_count) != before {
                    out.edited = true;
                }
            });
            if repeating {
                ui.label(RichText::new(tx.t("send.repeating")).weak());
            }
        })
        .response
        .rect;
    if let SessionKind::RawIp(c) = &s.kind {
        // What the engine fills in, and the IPv6 receive format (ARCHITECTURE §9.3).
        let key = match c.family {
            sock_core::IpFamily::V4 => "send.raw_hint_v4",
            sock_core::IpFamily::V6 => "send.raw_hint_v6",
        };
        ui.add(egui::Label::new(RichText::new(tx.t(key)).weak().small()).wrap());
    }
    ui.add_space(2.0);

    let layout = BarLayout {
        two_rows,
        controls,
        input,
        button,
        button_needs,
        error,
        repeat,
        repeat_check: repeat_parts.map(|p| p.0),
        repeat_dependents: repeat_parts.map(|p| p.1),
    };
    (out, layout)
}

/// Target (by kind), mode and line ending.
fn controls_ui(ui: &mut egui::Ui, tx: Texts, s: &mut SessionModel, out: &mut SendOutput) {
    let id = s.id;
    target_ui(ui, tx, s, out);

    // "Pick one" is a segment control (ARCHITECTURE §12.12).
    let mode = s.composer.mode;
    let choices = [
        Choice::new(SendMode::Text, tx.t("send.mode_text")),
        Choice::new(SendMode::Hex, tx.t("send.mode_hex")),
    ];
    segmented(
        ui,
        ("sockworker_send_mode", id.0),
        &mut s.composer.mode,
        &choices,
    );
    if s.composer.mode != mode {
        out.edited = true;
    }

    ui.add_enabled_ui(s.composer.mode == SendMode::Text, |ui| {
        ui.label(tx.t("send.line_ending"));
        let le = s.composer.line_ending;
        egui::ComboBox::from_id_salt(("sockworker_send_le", id.0))
            .selected_text(tx.t(line_ending_key(le)))
            .show_ui(ui, |ui| {
                worker_ui::widgets::menu_items(ui);
                for v in [
                    LineEnding::None,
                    LineEnding::Cr,
                    LineEnding::Lf,
                    LineEnding::CrLf,
                ] {
                    ui.selectable_value(&mut s.composer.line_ending, v, tx.t(line_ending_key(v)));
                }
            })
            .response
            .on_hover_text(tx.t("send.line_ending_tip"))
            .on_disabled_hover_text(tx.t("send.line_ending_hex"));
        if s.composer.line_ending != le {
            out.edited = true;
        }
    });
}

/// The input line (all the width but the button's) and the send or stop button. Returns their
/// rectangles.
fn input_and_button(
    ui: &mut egui::Ui,
    tx: Texts,
    s: &mut SessionModel,
    button_w: f32,
    actions: &mut Vec<Action>,
    out: &mut SendOutput,
) -> (Rect, Rect) {
    let id = s.id;
    let is_open = matches!(s.state, SessionState::Open { .. });
    let repeating = s.active_send.is_some();
    // The field takes the next automatic id (`worker_ui::widgets::text_edit` sets it), nothing
    // is added to the `Ui` before it.
    let input_id = ui.next_auto_id();
    if ui.memory(|m| m.has_focus(input_id)) {
        if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp)) {
            out.nav = Some(HistoryNav::Prev);
        } else if ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown)) {
            out.nav = Some(HistoryNav::Next);
        }
    }
    let hint = match s.composer.mode {
        SendMode::Text => tx.t("send.input_hint_text"),
        SendMode::Hex => tx.t("send.input_hint_hex"),
    };
    let width = (ui.available_width() - button_w - ui.spacing().item_spacing.x).max(0.0);
    let edit = egui::TextEdit::singleline(&mut s.composer.input)
        .hint_text(hint)
        .font(TextStyle::Monospace)
        .desired_width(width);
    let r = ui.add(worker_ui::widgets::text_edit(ui, edit, false));
    // Enter and the history keys are told in the tooltip, so the placeholder fits the input
    // (FRM-4).
    let r = r.on_hover_text(tx.t("send.input_tip"));
    if r.changed() {
        out.edited = true;
    }
    if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
        if is_open && !repeating {
            actions.push(Action::Send(id));
        }
        r.request_focus();
    }

    let size = egui::vec2(button_w, 0.0);
    let button = if repeating {
        let label = icon_label(ui, Icon::Square, ICON_SMALL, tx.t("send.stop"));
        let b = ui
            .add(egui::Button::new(label).min_size(size))
            .on_hover_text(tx.t("send.stop_tip"));
        if b.clicked() {
            actions.push(Action::CancelSend(id));
        }
        b
    } else {
        let label = icon_label(ui, Icon::Send, ICON_SMALL, tx.t("send.send"));
        let b = crate::infra::widgets::add_enabled(
            ui,
            is_open,
            egui::Button::new(label).min_size(size),
        )
        .on_hover_text(tx.t("send.send_tip"))
        .on_disabled_hover_text(tx.t("send.not_open"));
        if b.clicked() {
            actions.push(Action::Send(id));
        }
        b
    };
    (r.rect, button.rect)
}

/// Server: all connections or one. UDP: remote address and "reply to last peer". Client: nothing.
fn target_ui(ui: &mut egui::Ui, tx: Texts, s: &mut SessionModel, out: &mut SendOutput) {
    match &s.kind {
        // Ping and capture have no send bar (the app does not draw it for them).
        SessionKind::TcpClient(_)
        | SessionKind::TlsClient(_)
        | SessionKind::Ping(_)
        | SessionKind::Capture(_) => {}
        SessionKind::RawIp(_) => {
            ui.label(tx.t("send.raw_dest"))
                .on_hover_text(tx.t("send.raw_dest_tip"));
            let edit = egui::TextEdit::singleline(&mut s.composer.raw_remote)
                .font(TextStyle::Monospace)
                .desired_width(RAW_REMOTE_W);
            let r = ui.add(worker_ui::widgets::text_edit(ui, edit, false));
            if r.changed() {
                out.edited = true;
            }
            let last = s.last_rx_peer.map(|p| p.ip());
            let tip = match last {
                Some(ip) => tx.tf("send.reply_tip", &[("peer", &ip.to_string())]),
                None => tx.t("send.reply_none").to_owned(),
            };
            let clicked = crate::infra::widgets::add_enabled(
                ui,
                last.is_some(),
                egui::Button::new(worker_ui::widgets::button_text(ui, tx.t("send.reply"))),
            )
            .on_hover_text(tip.as_str())
            .on_disabled_hover_text(tip.as_str())
            .clicked();
            if clicked && let Some(ip) = last {
                s.composer.raw_remote = ip.to_string();
                out.edited = true;
            }
        }
        SessionKind::TcpServer(_) | SessionKind::TlsServer(_) => {
            ui.label(tx.t("send.target"));
            let before = s.composer.target;
            let nums = s.conn_numbers();
            egui::ComboBox::from_id_salt(("sockworker_send_target", s.id.0))
                .selected_text(target_label(tx, s))
                .show_ui(ui, |ui| {
                    worker_ui::widgets::menu_items(ui);
                    ui.selectable_value(
                        &mut s.composer.target,
                        ComposeTarget::AllConns,
                        tx.t("send.target_all"),
                    );
                    for c in &s.conns {
                        ui.selectable_value(
                            &mut s.composer.target,
                            ComposeTarget::Conn(c.id),
                            format!("#{} {}", nums.no(c.id).0, c.peer),
                        );
                    }
                });
            if s.composer.target != before {
                out.edited = true;
            }
        }
        SessionKind::Udp(_) => {
            ui.label(tx.t("send.remote"));
            let edit = egui::TextEdit::singleline(&mut s.composer.udp_remote)
                .font(TextStyle::Monospace)
                .desired_width(REMOTE_W);
            let r = ui.add(worker_ui::widgets::text_edit(ui, edit, false));
            if r.changed() {
                out.edited = true;
            }
            let last = s.last_rx_peer;
            let tip = match last {
                Some(p) => tx.tf("send.reply_tip", &[("peer", &p.to_string())]),
                None => tx.t("send.reply_none").to_owned(),
            };
            let clicked = crate::infra::widgets::add_enabled(
                ui,
                last.is_some(),
                egui::Button::new(worker_ui::widgets::button_text(ui, tx.t("send.reply"))),
            )
            .on_hover_text(tip.as_str())
            .on_disabled_hover_text(tip.as_str())
            .clicked();
            if clicked && let Some(p) = last {
                s.composer.udp_remote = p.to_string();
                out.edited = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::SystemTime;

    use super::*;
    use crate::model::Model;
    use sock_core::codec::CodecError;
    use sock_core::{
        ConnId, DataChunk, Direction, Event, SendId, SessionId, TcpClientConfig, TcpServerConfig,
        UdpConfig,
    };
    use worker_ui::test_support::run_frame;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    #[test]
    fn error_keys_and_positions() {
        assert_eq!(error_key(&ComposeError::NotOpen).0, "send.err_not_open");
        assert_eq!(error_key(&ComposeError::Empty).0, "send.err_empty");
        let codec = |kind, pos| ComposeError::Codec(CodecError { kind, pos });
        assert_eq!(
            error_key(&codec(CodecErrorKind::BadEscape, 0)),
            ("send.err_bad_escape", vec![("pos", "1".to_owned())])
        );
        assert_eq!(
            error_key(&codec(CodecErrorKind::IncompleteEscape, 2)),
            ("send.err_incomplete_escape", vec![("pos", "3".to_owned())])
        );
        assert_eq!(
            error_key(&codec(CodecErrorKind::BadHexDigit, 4)).0,
            "send.err_bad_hex_digit"
        );
        assert_eq!(
            error_key(&codec(CodecErrorKind::OddHexDigits, 0)).0,
            "send.err_odd_hex_digits"
        );
        assert_eq!(
            error_key(&ComposeError::Addr(AddrError::Empty)).0,
            "send.err_remote_empty"
        );
        assert_eq!(
            error_key(&ComposeError::Addr(AddrError::BadSocketAddr)).0,
            "send.err_remote"
        );
        let (key, args) = error_key(&ComposeError::RepeatRange);
        assert_eq!(key, "send.err_repeat");
        assert_eq!(args.len(), 3);
        // The texts are complete (no placeholder left).
        for e in [
            ComposeError::NotOpen,
            codec(CodecErrorKind::OddHexDigits, 5),
            ComposeError::RepeatRange,
        ] {
            let text = error_text(&e);
            assert!(!text.contains('{'), "{text}");
        }
        assert!(error_text(&codec(CodecErrorKind::BadEscape, 6)).contains('7'));
    }

    #[test]
    fn line_ending_keys_differ() {
        let keys = [
            LineEnding::None,
            LineEnding::Cr,
            LineEnding::Lf,
            LineEnding::CrLf,
        ]
        .map(line_ending_key);
        for (i, a) in keys.iter().enumerate() {
            assert!(!keys[i + 1..].contains(a));
        }
    }

    fn open(m: &mut Model, kind: SessionKind) -> SessionId {
        let id = match m.open_session(kind) {
            sock_core::Command::Open { session, .. } => session,
            other => panic!("{other:?}"),
        };
        m.apply(Event::SessionState {
            session: id,
            state: SessionState::Open { local: addr(5000) },
            at: SystemTime::UNIX_EPOCH,
        });
        id
    }

    #[test]
    fn the_bar_draws_for_every_kind_and_state() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let mut m = Model::new(1 << 20);
        let server = open(
            &mut m,
            SessionKind::TcpServer(TcpServerConfig {
                bind: addr(5000),
                max_clients: 100,
                nodelay: false,
                ttl: None,
            }),
        );
        m.apply(Event::ConnOpened {
            session: server,
            conn: ConnId(4),
            peer: addr(50312),
            local: addr(5000),
            at: SystemTime::UNIX_EPOCH,
        });
        m.session_mut(server).unwrap().composer.target = ComposeTarget::Conn(ConnId(4));
        let client = open(
            &mut m,
            SessionKind::TcpClient(TcpClientConfig {
                host: "127.0.0.1".into(),
                port: 5000,
                connect_timeout_ms: 5000,
                nodelay: false,
                ttl: None,
                local_ip: None,
                local_port: 0,
            }),
        );
        let udp = open(
            &mut m,
            SessionKind::Udp(UdpConfig {
                bind: addr(6000),
                broadcast: false,
                ttl: None,
            }),
        );
        m.apply(Event::Data(vec![DataChunk {
            session: udp,
            conn: None,
            peer: addr(6001),
            dir: Direction::Rx,
            at: SystemTime::UNIX_EPOCH,
            bytes: b"x".to_vec(),
        }]));
        // A running repeat and a mode with the line ending dimmed.
        m.session_mut(client).unwrap().active_send = Some(SendId(9));
        m.session_mut(udp).unwrap().composer.mode = SendMode::Hex;

        let mut actions = Vec::new();
        let err = ComposeError::Codec(CodecError {
            kind: CodecErrorKind::BadEscape,
            pos: 0,
        });
        for id in [server, client, udp] {
            let s = m.session_mut(id).unwrap();
            for e in [None, Some(&err)] {
                let mut out = SendOutput::default();
                run_frame(&ctx, |ui| out = show(ui, s, e, &mut actions));
                assert_eq!(out, SendOutput::default());
            }
        }
        // A closed session.
        m.apply(Event::SessionState {
            session: server,
            state: SessionState::Closed {
                reason: sock_core::CloseReason::ByUser,
            },
            at: SystemTime::UNIX_EPOCH,
        });
        let s = m.session_mut(server).unwrap();
        run_frame(&ctx, |ui| {
            show(ui, s, None, &mut actions);
        });
        assert!(actions.is_empty());
    }

    /// The bar in a bottom panel of a `w` × `WINDOW_MIN_H` window, as the app draws it. Returns the
    /// layout of the last of two frames (the first one lets egui settle the panel).
    fn bar_in_window(
        ctx: &egui::Context,
        w: f32,
        tx: Texts,
        s: &mut SessionModel,
        error: Option<&ComposeError>,
    ) -> BarLayout {
        bar_in_window_out(ctx, w, tx, s, error).0
    }

    /// `bar_in_window`, with what the last frame drew.
    fn bar_in_window_out(
        ctx: &egui::Context,
        w: f32,
        tx: Texts,
        s: &mut SessionModel,
        error: Option<&ComposeError>,
    ) -> (BarLayout, egui::FullOutput) {
        let mut layout = None;
        let mut last = None;
        let mut actions = Vec::new();
        for _ in 0..2 {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(w, crate::consts::WINDOW_MIN_H),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                egui::Panel::bottom("send_bar_test").show(ui, |ui| {
                    layout = Some(show_in(ui, tx, s, error, &mut actions).1);
                });
            });
            out.textures_delta.clear();
            last = Some(out);
        }
        assert!(actions.is_empty());
        (layout.unwrap(), last.unwrap())
    }

    /// The repeat check box has its text label only, no icon between them; the interval and count
    /// stay in place after it while repeat is off, dimmed, in both languages (ARCHITECTURE §12.7).
    #[test]
    fn the_repeat_box_has_only_its_label_and_its_fields_stay() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        crate::infra::theme::apply(&ctx, crate::infra::settings::ThemeSetting::Light);
        let mut m = Model::new(1 << 20);
        let udp = open(
            &mut m,
            SessionKind::Udp(UdpConfig {
                bind: addr(6000),
                broadcast: false,
                ttl: None,
            }),
        );
        let s = m.session_mut(udp).unwrap();
        for table in [crate::i18n::session::KO, crate::i18n::session::EN] {
            for on in [false, true] {
                s.composer.repeat_on = on;
                let mut actions = Vec::new();
                let mut layout = None;
                let mut out = None;
                for _ in 0..2 {
                    let o = run_frame(&ctx, |ui| {
                        layout = Some(show_in(ui, Texts::Table(table), s, None, &mut actions).1);
                    });
                    out = Some(o);
                }
                let (l, out) = (layout.unwrap(), out.unwrap());
                let check = l.repeat_check.expect("the repeat check box");
                let fields = l.repeat_dependents.expect("its fields");
                assert!(fields.left() >= check.right() - 0.5, "{check:?} {fields:?}");
                let repeat_icon = Icon::Repeat.char().to_string();
                for c in &out.shapes {
                    if let egui::Shape::Text(t) = &c.shape {
                        let r = t.galley.rect.translate(t.pos.to_vec2());
                        assert!(
                            !(t.galley.text().contains(&repeat_icon) && r.intersects(check)),
                            "an icon in the check box's label"
                        );
                    }
                }
                let label = Texts::Table(table).t("send.interval");
                let drawn = out
                    .shapes
                    .iter()
                    .any(|c| matches!(&c.shape, egui::Shape::Text(t) if t.galley.text() == label));
                assert!(drawn, "the interval is shown, on or off ({on})");
                assert!(actions.is_empty());
            }
        }
    }

    /// Rectangles that share more than an edge.
    fn overlap(a: Rect, b: Rect) -> bool {
        a.shrink(0.5).intersects(b.shrink(0.5))
    }

    /// At every width from `WINDOW_MIN_W`, in Korean and English, for every kind, sending or
    /// repeating, with or without an error: the button is on screen and wide enough for its text,
    /// the input is at least `SEND_INPUT_MIN_W`, nothing overlaps, and the error sits between the
    /// input and the repeat row.
    #[test]
    fn the_bar_fits_every_width_language_and_kind() {
        use crate::consts::WINDOW_MIN_W;
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let mut m = Model::new(1 << 20);
        let server = open(
            &mut m,
            SessionKind::TcpServer(TcpServerConfig {
                bind: addr(5000),
                max_clients: 100,
                nodelay: false,
                ttl: None,
            }),
        );
        m.apply(Event::ConnOpened {
            session: server,
            conn: ConnId(4),
            peer: addr(50312),
            local: addr(5000),
            at: SystemTime::UNIX_EPOCH,
        });
        let client = open(
            &mut m,
            SessionKind::TcpClient(TcpClientConfig {
                host: "127.0.0.1".into(),
                port: 5000,
                connect_timeout_ms: 5000,
                nodelay: false,
                ttl: None,
                local_ip: None,
                local_port: 0,
            }),
        );
        let udp = open(
            &mut m,
            SessionKind::Udp(UdpConfig {
                bind: addr(6000),
                broadcast: false,
                ttl: None,
            }),
        );
        let err = ComposeError::RepeatRange;
        let mut cases = 0;
        for w in [WINDOW_MIN_W, 1100.0, 1920.0] {
            for (lang, table) in [
                ("ko", crate::i18n::session::KO),
                ("en", crate::i18n::session::EN),
            ] {
                for (kind, id) in [("server", server), ("client", client), ("udp", udp)] {
                    for repeating in [false, true] {
                        for error in [None, Some(&err)] {
                            let s = m.session_mut(id).unwrap();
                            s.active_send = repeating.then_some(SendId(1));
                            let l = bar_in_window(&ctx, w, Texts::Table(table), s, error);
                            let case = format!(
                                "{w} {lang} {kind} repeating={repeating} error={}: {l:?}",
                                error.is_some()
                            );
                            // The button is on screen and as wide as its text needs.
                            assert!(l.button.min.x >= 0.0, "{case}");
                            assert!(l.button.max.x <= w, "{case}");
                            assert!(l.button.width() + 0.5 >= l.button_needs, "{case}");
                            assert!(l.controls.max.x <= w, "{case}");
                            // The input is wide enough.
                            assert!(l.input.width() + 0.5 >= SEND_INPUT_MIN_W, "{case}");
                            // Nothing overlaps.
                            assert!(!overlap(l.input, l.button), "{case}");
                            assert!(!overlap(l.controls, l.input), "{case}");
                            assert!(!overlap(l.controls, l.button), "{case}");
                            assert!(l.input.max.x <= l.button.min.x, "{case}");
                            if l.two_rows {
                                assert!(l.input.min.y + 0.5 >= l.controls.max.y, "{case}");
                            }
                            let row_bottom = l.input.max.y.max(l.button.max.y);
                            // The error is under the input and above the repeat row.
                            match l.error {
                                Some(e) => {
                                    assert!(e.min.y + 0.5 >= row_bottom, "{case}");
                                    assert!(e.max.y <= l.repeat.min.y + 0.5, "{case}");
                                    assert!(e.max.x <= w, "{case}");
                                }
                                None => assert!(error.is_none(), "{case}"),
                            }
                            assert!(l.repeat.min.y + 0.5 >= row_bottom, "{case}");
                            if w >= 1920.0 {
                                assert!(!l.two_rows, "a wide window keeps one row: {case}");
                            }
                            cases += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(cases, 3 * 2 * 3 * 2 * 2);
    }

    /// The extended kinds with a send bar (TLS like TCP, raw IP with its destination field) keep
    /// the same layout rules at the narrowest window, in both languages.
    #[test]
    fn extended_bars_fit_the_narrowest_window() {
        use sock_core::{
            IpFamily, RawIpConfig, TlsClientConfig, TlsServerConfig, TlsServerIdentity, TlsVerify,
            TlsVersions,
        };
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let tcp = TcpClientConfig {
            host: "127.0.0.1".into(),
            port: 8443,
            connect_timeout_ms: 5000,
            nodelay: false,
            ttl: None,
            local_ip: None,
            local_port: 0,
        };
        let kinds = [
            SessionKind::TlsClient(TlsClientConfig {
                tcp,
                server_name: None,
                verify: TlsVerify::Off,
                versions: TlsVersions::Any,
                alpn: Vec::new(),
                identity: None,
            }),
            SessionKind::TlsServer(TlsServerConfig {
                tcp: TcpServerConfig {
                    bind: addr(8443),
                    max_clients: 10,
                    nodelay: false,
                    ttl: None,
                },
                identity: TlsServerIdentity::SelfSigned,
                client_auth: sock_core::TlsClientAuth::None,
                versions: TlsVersions::Any,
                alpn: Vec::new(),
            }),
            SessionKind::RawIp(RawIpConfig {
                family: IpFamily::V6,
                protocol: 58,
                local: None,
                header_included: false,
                allow_foreign_source: false,
            }),
        ];
        let mut m = Model::new(1 << 20);
        let w = crate::consts::WINDOW_MIN_W;
        for kind in kinds {
            assert!(has_send_bar(&kind));
            let sock_core::Command::Open { session, .. } = m.open_session(kind) else {
                panic!()
            };
            let err = ComposeError::Host(AddrError::BadIp);
            for table in [crate::i18n::session::KO, crate::i18n::session::EN] {
                let s = m.session_mut(session).unwrap();
                let l = bar_in_window(&ctx, w, Texts::Table(table), s, Some(&err));
                assert!(l.button.max.x <= w, "{l:?}");
                assert!(l.controls.max.x <= w, "{l:?}");
                assert!(l.input.width() + 0.5 >= SEND_INPUT_MIN_W, "{l:?}");
                assert!(!overlap(l.controls, l.input), "{l:?}");
                assert!(l.error.is_some());
            }
        }
        assert!(!has_send_bar(&SessionKind::Ping(sock_core::PingConfig {
            host: "h".into(),
            family: None,
            interval_ms: 1000,
            count: 1,
            timeout_ms: 1000,
            payload_len: 0,
            ttl: None,
            dont_fragment: false,
        })));
        for e in [
            ComposeError::Host(AddrError::Empty),
            ComposeError::Host(AddrError::BadIp),
            ComposeError::NotSendable,
        ] {
            for table in [crate::i18n::session::KO, crate::i18n::session::EN] {
                assert!(!error_text_in(Texts::Table(table), &e).is_empty());
            }
        }
    }

    /// FRM-4: the input line's placeholder is not cut. For every kind with a send bar, in Korean
    /// and English, in text and hex mode, at the window widths `WINDOW_MIN_W` and 1100, the
    /// placeholder is drawn whole and its width in the font egui draws it with fits inside the
    /// input (the input's width less the frame's margin on both sides).
    #[test]
    fn the_input_placeholder_is_not_cut() {
        use crate::consts::{WINDOW_DEFAULT_W, WINDOW_MIN_W};
        use sock_core::{
            IpFamily, RawIpConfig, TlsClientConfig, TlsServerConfig, TlsServerIdentity, TlsVerify,
            TlsVersions,
        };
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        crate::infra::theme::apply(&ctx, crate::infra::settings::ThemeSetting::Light);
        let tcp_server = TcpServerConfig {
            bind: addr(5000),
            max_clients: 100,
            nodelay: false,
            ttl: None,
        };
        let tcp_client = TcpClientConfig {
            host: "127.0.0.1".into(),
            port: 5000,
            connect_timeout_ms: 5000,
            nodelay: false,
            ttl: None,
            local_ip: None,
            local_port: 0,
        };
        let raw = |family| {
            SessionKind::RawIp(RawIpConfig {
                family,
                protocol: 253,
                local: None,
                header_included: false,
                allow_foreign_source: false,
            })
        };
        let kinds = [
            ("tcp server", SessionKind::TcpServer(tcp_server.clone())),
            ("tcp client", SessionKind::TcpClient(tcp_client.clone())),
            (
                "udp",
                SessionKind::Udp(UdpConfig {
                    bind: addr(6000),
                    broadcast: false,
                    ttl: None,
                }),
            ),
            (
                "tls server",
                SessionKind::TlsServer(TlsServerConfig {
                    tcp: tcp_server,
                    identity: TlsServerIdentity::SelfSigned,
                    client_auth: sock_core::TlsClientAuth::None,
                    versions: TlsVersions::Any,
                    alpn: Vec::new(),
                }),
            ),
            (
                "tls client",
                SessionKind::TlsClient(TlsClientConfig {
                    tcp: tcp_client,
                    server_name: None,
                    verify: TlsVerify::Off,
                    versions: TlsVersions::Any,
                    alpn: Vec::new(),
                    identity: None,
                }),
            ),
            ("raw ipv4", raw(IpFamily::V4)),
            ("raw ipv6", raw(IpFamily::V6)),
        ];
        let mut m = Model::new(1 << 20);
        let mut sessions = Vec::new();
        for (name, kind) in kinds {
            assert!(has_send_bar(&kind), "{name}");
            let id = open(&mut m, kind);
            sessions.push((name, id));
        }
        // A server with one connection picked as the target, so the target box is at its widest.
        let (_, server) = sessions[0];
        m.apply(Event::ConnOpened {
            session: server,
            conn: ConnId(4),
            peer: addr(50312),
            local: addr(5000),
            at: SystemTime::UNIX_EPOCH,
        });
        m.session_mut(server).unwrap().composer.target = ComposeTarget::Conn(ConnId(4));

        let mut cases = 0;
        let mut cut = Vec::new();
        for w in [WINDOW_MIN_W, WINDOW_DEFAULT_W] {
            for (lang, table) in [
                ("ko", crate::i18n::session::KO),
                ("en", crate::i18n::session::EN),
            ] {
                let tx = Texts::Table(table);
                for &(name, id) in &sessions {
                    for (mode, key) in [
                        (SendMode::Text, "send.input_hint_text"),
                        (SendMode::Hex, "send.input_hint_hex"),
                    ] {
                        let hint = tx.t(key);
                        let s = m.session_mut(id).unwrap();
                        s.composer.mode = mode;
                        s.composer.input.clear();
                        let (l, out) = bar_in_window_out(&ctx, w, tx, s, None);
                        let case = format!("{w} {lang} {name} {mode:?}");
                        let drawn: Vec<_> = out
                            .shapes
                            .iter()
                            .filter_map(|c| match &c.shape {
                                egui::Shape::Text(t) if t.galley.text() == hint => Some(t.clone()),
                                _ => None,
                            })
                            .collect();
                        assert_eq!(drawn.len(), 1, "the placeholder is drawn once: {case}");
                        let t = &drawn[0];
                        let font = t.galley.job.sections[0].format.font_id.clone();
                        let text_w = ctx
                            .fonts_mut(|f| {
                                f.layout_no_wrap(hint.to_owned(), font, egui::Color32::WHITE)
                            })
                            .size()
                            .x;
                        // The frame's margin, the same on both sides.
                        let left = t.pos.x + t.galley.rect.left();
                        let margin = left - l.input.min.x;
                        assert!(margin >= 0.0, "{case}: {left} in {:?}", l.input);
                        let inner_w = l.input.width() - 2.0 * margin;
                        if t.galley.elided || text_w > inner_w + 0.5 {
                            cut.push(format!("{case}: text {text_w:.1}, inside {inner_w:.1}"));
                        }
                        cases += 1;
                    }
                }
            }
        }
        assert!(cut.is_empty(), "the placeholder is cut: {cut:#?}");
        assert_eq!(cases, 2 * 2 * 7 * 2);
    }

    /// A fixed dictionary gives its own texts and fills placeholders like `tf`.
    #[test]
    fn table_texts_match_the_dictionary() {
        let tx = Texts::Table(crate::i18n::session::KO);
        assert_eq!(tx.t("send.send"), "보내기");
        assert_eq!(
            Texts::Table(crate::i18n::session::EN).tf("send.reply_tip", &[("peer", "p")]),
            "Use the peer that sent last (p) as the destination address."
        );
        assert!(!error_text_in(tx, &ComposeError::RepeatRange).contains('{'));
    }
}
