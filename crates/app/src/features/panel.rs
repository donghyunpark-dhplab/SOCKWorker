//! The left panel of a session (ARCHITECTURE §12.4): the connections (servers), the one
//! connection (TCP and TLS clients) or the target (ping), with the TLS details under a TLS
//! connection, and the session's statistics right under them.
//!
//! The panel is `worker_ui::panel::SidePanel` with its default widths: it can be dragged from 200
//! to 360 (260 at first), and in an app window narrower than 900 it starts folded to a thin strip
//! with a show button (lucide chevron-right); open, its head has the title and the hide button
//! (chevron-left). What the user picks is kept while the window stays on the same side of 900.
//! SockWorker draws the contents.

use std::time::{Duration, SystemTime};

use eframe::egui::{self, RichText};
use sock_core::SessionKind;
use sock_core::stats::format_bytes;
use worker_ui::icons::ICON_SMALL;
use worker_ui::panel::{PanelTexts, SidePanel};
use worker_ui::widgets::{FactsGrid, icon_only_button};

use super::Action;
use super::new_kinds;
use super::send::Texts;
use super::sessions::{Dot, is_closed, paint_dot};
use super::status::{dot_of, tf_count};
use crate::infra::i18n::{t, tf};
use crate::infra::icons::Icon;
use crate::model::{SessionModel, format_ms};

/// "mm:ss", or "h:mm:ss" from one hour on.
pub fn format_elapsed(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

fn elapsed_secs(since: SystemTime, now: SystemTime) -> u64 {
    now.duration_since(since).map(|d| d.as_secs()).unwrap_or(0)
}

/// Whether the session's panel lists connections: TCP and TLS servers and clients (a client's
/// one connection carries its TLS details, ARCHITECTURE §12.4).
pub fn has_conn_list(kind: &SessionKind) -> bool {
    matches!(
        kind,
        SessionKind::TcpServer(_)
            | SessionKind::TlsServer(_)
            | SessionKind::TcpClient(_)
            | SessionKind::TlsClient(_)
    )
}

/// Whether the session has the left panel (ARCHITECTURE §12.4): the kinds with connections, and
/// ping (its target). UDP, raw IP and capture have none.
pub fn has_left_panel(kind: &SessionKind) -> bool {
    has_conn_list(kind) || matches!(kind, SessionKind::Ping(_))
}

/// The panel's title: the connection count, or "target" for ping.
fn title(s: &SessionModel) -> String {
    match s.kind {
        SessionKind::Ping(_) => t("log.panel_target").to_owned(),
        _ => tf_count("session.conns_title", "count", s.conns.len() as u64, &[]),
    }
}

/// The left panel of a session that has one (app.rs draws it before the log): the panel with its
/// head (title and hide button) and contents when open, otherwise a thin strip with the show
/// button. The width and the fold are kept for every session alike.
pub fn show(ui: &mut egui::Ui, s: &SessionModel, actions: &mut Vec<Action>) {
    if !has_left_panel(&s.kind) {
        return;
    }
    let title = title(s);
    let texts = PanelTexts {
        title: &title,
        hide: t("log.panel_collapse"),
        show: t("log.panel_expand"),
    };
    SidePanel::default().show(ui, "sockworker_conns", &texts, |ui| {
        conn_list(ui, s, actions)
    });
}

// ---------------------------------------------------------------------------------------------
// Contents
// ---------------------------------------------------------------------------------------------

/// The panel's contents under its head: the connections or the ping target, and the statistics
/// right under them (not pushed to the bottom, ARCHITECTURE §12.4). While a connection time is on
/// screen, asks for a repaint after one second.
pub fn conn_list(ui: &mut egui::Ui, s: &SessionModel, actions: &mut Vec<Action>) {
    egui::ScrollArea::vertical()
        .id_salt(("sockworker_conns", s.id.0))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            match &s.kind {
                SessionKind::Ping(c) => {
                    ui.horizontal(|ui| {
                        paint_dot(ui, dot_of(s));
                        ui.add(
                            egui::Label::new(RichText::new(c.host.as_str()).monospace()).truncate(),
                        );
                    });
                }
                _ => conns(ui, s, actions),
            }
            ui.add_space(10.0);
            stats(ui, s);
        });
}

/// The connections: dot, `#id peer`, a disconnect button for a server's connections; the TLS
/// details; time and bytes.
fn conns(ui: &mut egui::Ui, s: &SessionModel, actions: &mut Vec<Action>) {
    if s.conns.is_empty() {
        let text = if is_closed(s) {
            "session.conns_closed"
        } else {
            "session.conns_none"
        };
        ui.label(RichText::new(t(text)).weak());
        return;
    }
    // A client's one connection ends with the session (toolbar "close session").
    let server = matches!(
        s.kind,
        SessionKind::TcpServer(_) | SessionKind::TlsServer(_)
    );
    let now = SystemTime::now();
    for (i, c) in s.conns.iter().enumerate() {
        if i > 0 {
            ui.add_space(6.0);
        }
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if server
                    && icon_only_button(ui, Icon::Unplug, ICON_SMALL, t("session.disconnect"))
                        .clicked()
                {
                    actions.push(Action::Disconnect(s.id, c.id));
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    paint_dot(ui, Dot::Open);
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("#{} {}", c.id.0, c.peer)).monospace(),
                        )
                        .truncate(),
                    )
                    .on_hover_text(tf("session.conn_local", &[("local", &c.local.to_string())]));
                });
            });
        });
        if let Some(info) = &c.tls {
            new_kinds::tls_details(ui, Texts::Current, &s.kind, (s.id, c.id), info, actions);
        }
        let detail = tf(
            "session.conn_detail",
            &[
                ("time", &format_elapsed(elapsed_secs(c.opened_at, now))),
                ("tx", &format_bytes(c.counters.tx_bytes)),
                ("rx", &format_bytes(c.counters.rx_bytes)),
            ],
        );
        ui.label(RichText::new(detail).small().weak());
    }
    ui.ctx().request_repaint_after(Duration::from_secs(1));
}

/// The statistics in a read-only grid (`worker_ui::widgets::FactsGrid`, ARCHITECTURE §12.12):
/// labels in the normal color, values strong, every value on one line. Bytes and times sent and
/// received; for ping the requests, replies, loss and round trips.
fn stats(ui: &mut egui::Ui, s: &SessionModel) {
    let rows = stat_rows(s);
    let names: Vec<&str> = rows.iter().map(|(name, _)| name.as_str()).collect();
    let name_w = FactsGrid::name_width_for(ui, &names);
    let value_w = (ui.available_width() - name_w - ui.spacing().item_spacing.x)
        .max(0.0)
        .floor();
    let grid = FactsGrid::new(name_w, value_w);
    grid.heading(ui, t("session.stats_title"));
    for (name, value) in &rows {
        grid.text_row(ui, name, value);
    }
    ui.add_space(2.0);
}

/// The label and value of each statistics row.
fn stat_rows(s: &SessionModel) -> Vec<(String, String)> {
    if matches!(s.kind, SessionKind::Ping(_)) {
        let p = &s.ping;
        let mut rows = vec![
            (t("session.stats_tx").to_owned(), p.sent.to_string()),
            (
                t("log.panel_ping_replies").to_owned(),
                p.replies.to_string(),
            ),
            (
                t("log.panel_ping_loss").to_owned(),
                format!("{}%", p.loss_percent()),
            ),
        ];
        if let (Some(min), Some(avg), Some(max)) = (p.rtt_min_us, p.rtt_avg_us(), p.rtt_max_us) {
            for (key, us) in [
                ("log.panel_rtt_min", min),
                ("log.panel_rtt_avg", avg),
                ("log.panel_rtt_max", max),
            ] {
                rows.push((t(key).to_owned(), format!("{} ms", format_ms(us))));
            }
        }
        return rows;
    }
    let c = &s.counters;
    [
        ("session.stats_tx", c.tx_bytes, c.tx_chunks),
        ("session.stats_rx", c.rx_bytes, c.rx_chunks),
    ]
    .into_iter()
    .map(|(key, bytes, chunks)| {
        let value = tf_count(
            "session.stats_value",
            "chunks",
            chunks,
            &[("bytes", &format_bytes(bytes))],
        );
        (t(key).to_owned(), value)
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Model;
    use sock_core::{
        CertSummary, ConnId, Event, PingConfig, PingOutcome, PingResult, SessionId, SessionState,
        TcpClientConfig, TcpServerConfig, TlsClientAuth, TlsClientConfig, TlsInfo, TlsServerConfig,
        TlsServerIdentity, TlsVerify, TlsVersions, UdpConfig,
    };
    use std::net::SocketAddr;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn server() -> TcpServerConfig {
        TcpServerConfig {
            bind: addr(5000),
            max_clients: 100,
            nodelay: false,
            ttl: None,
        }
    }

    fn client() -> TcpClientConfig {
        TcpClientConfig {
            host: "127.0.0.1".into(),
            port: 5000,
            connect_timeout_ms: 5000,
            nodelay: false,
            ttl: None,
            local_ip: None,
            local_port: 0,
        }
    }

    fn ping() -> SessionKind {
        SessionKind::Ping(PingConfig {
            host: "127.0.0.1".into(),
            family: None,
            interval_ms: 1000,
            count: 3,
            timeout_ms: 1000,
            payload_len: 32,
            ttl: None,
            dont_fragment: false,
        })
    }

    fn tls_server() -> SessionKind {
        SessionKind::TlsServer(TlsServerConfig {
            tcp: server(),
            identity: TlsServerIdentity::SelfSigned,
            client_auth: TlsClientAuth::None,
            versions: TlsVersions::Any,
            alpn: Vec::new(),
        })
    }

    fn tls_client(verify: TlsVerify) -> SessionKind {
        SessionKind::TlsClient(TlsClientConfig {
            tcp: client(),
            server_name: None,
            verify,
            versions: TlsVersions::Any,
            alpn: Vec::new(),
            identity: None,
        })
    }

    fn cert() -> CertSummary {
        CertSummary {
            subject: "CN=SockWorker".into(),
            issuer: "CN=SockWorker".into(),
            not_before: "2026-12-04T00:00:00Z".into(),
            not_after: "2027-12-04T00:00:00Z".into(),
            sans: vec!["localhost".into()],
            sha256: std::array::from_fn(|i| 0xA0 + i as u8),
        }
    }

    fn tls_info(verified: bool, own: bool) -> Box<TlsInfo> {
        Box::new(TlsInfo {
            version: "TLSv1.3".into(),
            cipher: "TLS13_AES_256_GCM_SHA384".into(),
            kx_group: None,
            alpn: None,
            sni: None,
            peer_chain: Vec::new(),
            verified,
            own_self_signed: own.then(cert),
        })
    }

    /// A model with one open session of `kind` and, when `conn`, one connection.
    fn session(kind: SessionKind, conn: bool) -> (Model, SessionId) {
        let mut m = Model::new(1 << 20);
        let sock_core::Command::Open { session: id, .. } = m.open_session(kind) else {
            panic!("open_session returns Open")
        };
        m.apply(Event::SessionState {
            session: id,
            state: SessionState::Open { local: addr(5000) },
            at: SystemTime::UNIX_EPOCH,
        });
        if conn {
            m.apply(Event::ConnOpened {
                session: id,
                conn: ConnId(3),
                peer: addr(50311),
                local: addr(5000),
                at: SystemTime::now(),
            });
        }
        (m, id)
    }

    fn ctx() -> egui::Context {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        crate::infra::theme::apply(&ctx, crate::infra::settings::ThemeSetting::Light);
        ctx.enable_accesskit();
        ctx
    }

    /// One frame like the app: the panel, then the log's place (its left edge is returned).
    fn frame(
        ctx: &egui::Context,
        w: f32,
        events: Vec<egui::Event>,
        s: &SessionModel,
        actions: &mut Vec<Action>,
    ) -> (egui::FullOutput, f32) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(w, 720.0),
            )),
            events,
            ..Default::default()
        };
        let mut log_left = 0.0;
        let mut out = ctx.run_ui(input, |ui| {
            show(ui, s, actions);
            log_left = egui::CentralPanel::default()
                .show(ui, |_| {})
                .response
                .rect
                .left();
        });
        out.textures_delta.clear();
        (out, log_left)
    }

    fn texts(out: &egui::FullOutput) -> Vec<(String, egui::Rect, f32, bool)> {
        fn walk(shape: &egui::Shape, out: &mut Vec<(String, egui::Rect, f32, bool)>) {
            match shape {
                egui::Shape::Text(t) => {
                    // The smallest size of the text's sections, and whether it is monospace.
                    let sections = &t.galley.job.sections;
                    let size = sections
                        .iter()
                        .map(|s| s.format.font_id.size)
                        .fold(f32::INFINITY, f32::min);
                    let mono = sections
                        .first()
                        .is_some_and(|s| s.format.font_id.family == egui::FontFamily::Monospace);
                    out.push((
                        t.galley.text().to_owned(),
                        shape.visual_bounding_rect(),
                        size,
                        mono,
                    ));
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

    /// Both language texts of a key (another test may switch the language).
    fn both(key: &str) -> [&'static str; 2] {
        let (ko, en) = if key.starts_with("log.") {
            (crate::i18n::log::KO, crate::i18n::log::EN)
        } else {
            (crate::i18n::session::KO, crate::i18n::session::EN)
        };
        let find = |list: &[(&'static str, &'static str)]| {
            list.iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| *v)
                .unwrap()
        };
        [find(ko), find(en)]
    }

    fn has_key(out: &egui::FullOutput, key: &str) -> bool {
        let want = both(key);
        texts(out).iter().any(|(t, ..)| want.contains(&t.as_str()))
    }

    fn click_at(p: egui::Pos2, pressed: bool) -> Vec<egui::Event> {
        vec![
            egui::Event::PointerMoved(p),
            egui::Event::PointerButton {
                pos: p,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            },
        ]
    }

    /// Clicks at `p` (press, release) and draws one more frame.
    fn click(
        ctx: &egui::Context,
        w: f32,
        p: egui::Pos2,
        s: &SessionModel,
        actions: &mut Vec<Action>,
    ) -> (egui::FullOutput, f32) {
        frame(ctx, w, click_at(p, true), s, actions);
        frame(ctx, w, click_at(p, false), s, actions);
        frame(ctx, w, Vec::new(), s, actions)
    }

    #[test]
    fn servers_clients_and_ping_have_the_panel() {
        let udp = SessionKind::Udp(UdpConfig {
            bind: addr(6000),
            broadcast: false,
            ttl: None,
        });
        for kind in [
            SessionKind::TcpServer(server()),
            SessionKind::TcpClient(client()),
            tls_server(),
            tls_client(TlsVerify::System),
        ] {
            assert!(has_left_panel(&kind) && has_conn_list(&kind), "{kind:?}");
        }
        assert!(has_left_panel(&ping()) && !has_conn_list(&ping()));
        assert!(!has_left_panel(&udp));
        let (m, id) = session(udp, false);
        let ctx = ctx();
        let (_, log_left) = frame(
            &ctx,
            1100.0,
            Vec::new(),
            m.session(id).unwrap(),
            &mut Vec::new(),
        );
        assert!(log_left < 1.0, "no panel for UDP: {log_left}");
    }

    /// The statistics right under the connection, not at the bottom (ARCHITECTURE §12.4); no text
    /// under 11 (§12.12).
    #[test]
    fn statistics_sit_under_the_connections() {
        let ctx = ctx();
        for kind in [
            SessionKind::TcpServer(server()),
            SessionKind::TcpClient(client()),
        ] {
            let (m, id) = session(kind, true);
            let s = m.session(id).unwrap();
            let mut a = Vec::new();
            frame(&ctx, 1100.0, Vec::new(), s, &mut a);
            let (out, _) = frame(&ctx, 1100.0, Vec::new(), s, &mut a);
            let t = texts(&out);
            let stats = t
                .iter()
                .find(|(x, ..)| both("session.stats_title").contains(&x.as_str()))
                .map(|(_, r, ..)| *r)
                .expect("statistics title");
            let conn = t
                .iter()
                .find(|(x, ..)| x == "#3 127.0.0.1:50311")
                .map(|(_, r, ..)| *r)
                .expect("the connection");
            assert!(stats.top() > conn.bottom(), "{stats:?} under {conn:?}");
            assert!(stats.top() < conn.bottom() + 60.0, "right under: {stats:?}");
            for (text, _, size, _) in &t {
                assert!(*size >= 11.0, "{text}: {size}");
            }
        }
    }

    /// A TLS server without client authentication shows no orange warning, only a weak note; a
    /// TLS client with the check off keeps the warning (ARCHITECTURE §12.4).
    #[test]
    fn the_unchecked_certificate_warning_is_for_clients_only() {
        let ctx = ctx();
        let cases = [
            (tls_server(), false, false, true),
            (tls_client(TlsVerify::Off), false, true, false),
            (tls_client(TlsVerify::System), true, false, false),
        ];
        for (kind, verified, warn, note) in cases {
            let (mut m, id) = session(kind.clone(), true);
            m.apply(Event::ConnTls {
                session: id,
                conn: ConnId(3),
                info: tls_info(verified, false),
            });
            let s = m.session(id).unwrap();
            let (out, _) = frame(&ctx, 1100.0, Vec::new(), s, &mut Vec::new());
            assert_eq!(has_key(&out, "session.tls_not_verified"), warn, "{kind:?}");
            assert_eq!(has_key(&out, "log.tls_no_client_cert"), note, "{kind:?}");
        }
    }

    /// The SHA-256 in monospace 12.5, wrapped between bytes inside the panel, with the copy button
    /// beside it (ARCHITECTURE §12.4).
    #[test]
    fn the_sha256_wraps_in_monospace_with_a_copy_button() {
        let ctx = ctx();
        let (mut m, id) = session(tls_server(), true);
        m.apply(Event::ConnTls {
            session: id,
            conn: ConnId(3),
            info: tls_info(false, true),
        });
        let s = m.session(id).unwrap();
        let mut a = Vec::new();
        frame(&ctx, 1100.0, Vec::new(), s, &mut a);
        let (out, _) = frame(&ctx, 1100.0, Vec::new(), s, &mut a);
        // Open the details.
        let head = texts(&out)
            .into_iter()
            .find(|(t, ..)| t.starts_with("TLSv1.3"))
            .map(|(_, r, ..)| r.center())
            .expect("TLS headline");
        click(&ctx, 1100.0, head, s, &mut a);
        // Past the opening animation.
        let mut last = None;
        for _ in 0..10 {
            last = Some(frame(&ctx, 1100.0, Vec::new(), s, &mut a));
        }
        let (out, panel_right) = last.unwrap();
        let fp = new_kinds::fingerprint(&cert().sha256);
        let lines: Vec<_> = texts(&out)
            .into_iter()
            .filter(|(t, ..)| t.starts_with("A0:A1"))
            .collect();
        assert_eq!(lines.len(), 1, "one label");
        let (text, rect, size, mono) = &lines[0];
        assert!(*mono && (*size - 12.5).abs() < 0.01, "{size} {mono}");
        assert!(text.lines().count() > 1, "wrapped: {text}");
        assert_eq!(text.replace('\n', ""), fp, "breaks between bytes only");
        assert!(
            rect.right() <= panel_right,
            "{rect:?} inside the panel ({panel_right})"
        );
        // The copy button: its icon (an icon-only button).
        let copy = texts(&out)
            .into_iter()
            .find(|(t, ..)| *t == Icon::Copy.char().to_string())
            .map(|(_, r, ..)| r.center())
            .expect("copy button");
        assert!(
            copy.x > rect.right() && copy.y < rect.bottom(),
            "beside: {copy:?} {rect:?}"
        );
        click(&ctx, 1100.0, copy, s, &mut a);
        assert_eq!(a, [Action::Copy(fp)]);
    }

    #[test]
    fn fingerprint_lines_break_between_bytes() {
        let sha = cert().sha256;
        let all = new_kinds::fingerprint(&sha);
        for per_line in [1, 5, 8, 16, 32, 40] {
            let text = new_kinds::fingerprint_lines(&sha, per_line);
            assert_eq!(text.replace('\n', ""), all, "{per_line}");
            let first = text.lines().next().unwrap();
            assert!(first.len() <= 3 * per_line.min(32), "{first}");
        }
        assert_eq!(new_kinds::fingerprint_lines(&sha, 0).lines().count(), 32);
    }

    /// Ping has the same panel: its target and its numbers (ARCHITECTURE §12.4).
    #[test]
    fn ping_shows_its_target_and_numbers() {
        let ctx = ctx();
        let (mut m, id) = session(ping(), false);
        m.apply(Event::Ping(
            (1..=3)
                .map(|seq| PingResult {
                    session: id,
                    seq,
                    at: SystemTime::UNIX_EPOCH,
                    to: "127.0.0.1".parse().unwrap(),
                    from: Some("127.0.0.1".parse().unwrap()),
                    outcome: if seq == 2 {
                        PingOutcome::Timeout
                    } else {
                        PingOutcome::Reply
                    },
                    rtt_us: (seq != 2).then_some(1000 * u32::from(seq)),
                    ttl: None,
                    bytes: 32,
                })
                .collect(),
        ));
        let s = m.session(id).unwrap();
        assert!(s.ping_finished());
        let rows = stat_rows(s);
        let values: Vec<&str> = rows.iter().map(|(_, v)| v.as_str()).collect();
        assert_eq!(values, ["3", "2", "33%", "1.00 ms", "2.00 ms", "3.00 ms"]);
        let mut a = Vec::new();
        frame(&ctx, 1100.0, Vec::new(), s, &mut a);
        let (out, _) = frame(&ctx, 1100.0, Vec::new(), s, &mut a);
        assert!(has_key(&out, "log.panel_target"));
        assert!(texts(&out).iter().any(|(t, ..)| t == "127.0.0.1"));
        assert!(has_key(&out, "log.panel_ping_replies"));
        // The finished run's dot is gray.
        let gray = worker_ui::widgets::state_color(worker_ui::widgets::StateColor::Gray);
        let dot = out
            .shapes
            .iter()
            .any(|c| matches!(&c.shape, egui::Shape::Circle(circle) if circle.fill == gray));
        assert!(dot, "gray dot");
    }

    #[test]
    fn elapsed_time_format() {
        assert_eq!(format_elapsed(0), "00:00");
        assert_eq!(format_elapsed(83), "01:23");
        assert_eq!(format_elapsed(3599), "59:59");
        assert_eq!(format_elapsed(3600), "1:00:00");
        assert_eq!(format_elapsed(90061), "25:01:01");
        let t0 = SystemTime::UNIX_EPOCH;
        assert_eq!(
            elapsed_secs(t0 + Duration::from_secs(5), t0),
            0,
            "clock went back"
        );
        assert_eq!(elapsed_secs(t0, t0 + Duration::from_millis(2999)), 2);
    }
}
