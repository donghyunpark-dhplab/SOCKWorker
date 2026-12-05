//! Status bar (ARCHITECTURE §12.8): state, address, connections, sent and received bytes, log
//! use. The parts are joined by " · " only (no colons), and the line is cut with "…" where the
//! bar ends (the privilege word on the right keeps its room).

use eframe::egui::{self, RichText};
use sock_core::stats::format_bytes;
use sock_core::{CloseReason, SessionKind, SessionState};

use super::sessions::{Dot, paint_dot};
use crate::infra::i18n::{t, tf};
use crate::model::{SessionModel, format_ms};

const MIB: f64 = 1024.0 * 1024.0;

/// The state dot of a session (status bar and tab): its state, and gray for a ping that has
/// finished its count while the engine session is still open (ARCHITECTURE §12.8).
pub fn dot_of(s: &SessionModel) -> Dot {
    if s.ping_finished() {
        Dot::Closed
    } else {
        Dot::of(&s.state)
    }
}

/// Dictionary key of the state word.
pub fn state_key(s: &SessionModel) -> &'static str {
    if s.ping_finished() {
        return "log.status_ping_done";
    }
    match (&s.state, &s.kind) {
        (SessionState::Opening, SessionKind::TcpClient(_) | SessionKind::TlsClient(_)) => {
            "status.connecting"
        }
        (SessionState::Opening, _) => "status.opening",
        (SessionState::Open { .. }, SessionKind::TcpServer(_) | SessionKind::TlsServer(_)) => {
            "status.listening"
        }
        (SessionState::Open { .. }, SessionKind::TcpClient(_) | SessionKind::TlsClient(_)) => {
            "status.connected"
        }
        (SessionState::Open { .. }, SessionKind::Udp(_) | SessionKind::RawIp(_)) => "status.open",
        (SessionState::Open { .. }, SessionKind::Ping(_)) => "status.pinging",
        (SessionState::Open { .. }, SessionKind::Capture(_)) => "status.capturing",
        (SessionState::Closed { reason }, _) => match reason {
            CloseReason::ByUser => "status.closed",
            CloseReason::ByPeer => "status.closed_by_peer",
            CloseReason::Failed(_) => "status.failed",
        },
    }
}

/// The address after the state word (ARCHITECTURE §12.8): the target of a ping (never its
/// `0.0.0.0:0`); a local address of port 0 (raw IP, capture) as its IP only, and nothing when that
/// IP is unspecified too.
fn state_address(s: &SessionModel) -> Option<String> {
    if let SessionKind::Ping(c) = &s.kind {
        return Some(c.host.clone());
    }
    let local = s.local?;
    match (local.port(), local.ip().is_unspecified()) {
        (0, true) => None,
        (0, false) => Some(local.ip().to_string()),
        _ => Some(local.to_string()),
    }
}

/// The state with its addresses: "Listening 127.0.0.1:5000", "Connected 127.0.0.1:50311 →
/// 127.0.0.1:5000", "Ping finished 127.0.0.1", "Failed · The peer refused the connection" (the
/// error without its final period, as a " · " follows).
pub fn state_text(s: &SessionModel) -> String {
    let mut text = match &s.state {
        SessionState::Closed {
            reason: CloseReason::Failed(e),
        } => tf(
            state_key(s),
            &[("error", t(e.code.key()).trim_end_matches('.'))],
        ),
        _ => t(state_key(s)).to_owned(),
    };
    if let Some(address) = state_address(s) {
        text.push(' ');
        text.push_str(&address);
    }
    if let (SessionKind::TcpClient(_) | SessionKind::TlsClient(_), Some(c)) =
        (&s.kind, s.conns.first())
    {
        text.push_str(" → ");
        text.push_str(&c.peer.to_string());
        if let Some(info) = &c.tls {
            text.push_str(" · ");
            text.push_str(&info.version);
        }
    }
    text
}

/// Whether the kind has connections (the count is shown).
fn has_conns(kind: &SessionKind) -> bool {
    matches!(
        kind,
        SessionKind::TcpClient(_)
            | SessionKind::TcpServer(_)
            | SessionKind::TlsClient(_)
            | SessionKind::TlsServer(_)
    )
}

/// Ping numbers (ARCHITECTURE §12.8): "Replies 5/5 · Loss 0%" and, after a reply, "Round trip
/// min/avg/max ... ms".
fn ping_parts(s: &SessionModel, out: &mut Vec<String>) {
    let p = &s.ping;
    out.push(tf(
        "log.status_ping",
        &[
            ("sent", &p.sent.to_string()),
            ("replies", &p.replies.to_string()),
            ("loss", &p.loss_percent().to_string()),
        ],
    ));
    if let (Some(min), Some(avg), Some(max)) = (p.rtt_min_us, p.rtt_avg_us(), p.rtt_max_us) {
        out.push(tf(
            "status.ping_rtt",
            &[
                ("min", &format_ms(min)),
                ("avg", &format_ms(avg)),
                ("max", &format_ms(max)),
            ],
        ));
    }
}

/// Capture losses (ARCHITECTURE §9.6): the OS's when the backend reports it, and the app queue's.
fn capture_part(s: &SessionModel) -> Option<String> {
    let c = s.capture?;
    Some(match c.kernel_dropped {
        Some(k) => tf(
            "status.capture_drops",
            &[
                ("kernel", &k.to_string()),
                ("app", &c.app_dropped.to_string()),
            ],
        ),
        None => tf(
            "status.capture_drops_app",
            &[("app", &c.app_dropped.to_string())],
        ),
    })
}

/// "0.1/16" style log use in MiB: used with one decimal, cap whole.
pub fn log_use(used_bytes: usize, cap_bytes: usize) -> (String, String) {
    (
        format!("{:.1}", used_bytes as f64 / MIB),
        format!("{}", (cap_bytes as f64 / MIB).round() as u64),
    )
}

/// A text with a count uses the key `X_one` when the count is 1, otherwise `X`
/// (ARCHITECTURE §13.3).
pub fn count_key(key: &str, count: u64) -> String {
    if count == 1 {
        format!("{key}_one")
    } else {
        key.to_owned()
    }
}

/// `tf` of the key chosen by `count_key`, with the count as the placeholder `name`.
pub fn tf_count(key: &str, name: &str, count: u64, more: &[(&str, &str)]) -> String {
    let n = count.to_string();
    let mut args = vec![(name, n.as_str())];
    args.extend_from_slice(more);
    tf(&count_key(key, count), &args)
}

/// Every part of the status line, in order.
pub fn parts(s: &SessionModel) -> Vec<String> {
    let mut out = vec![state_text(s)];
    if has_conns(&s.kind) {
        out.push(tf_count("status.conns", "count", s.conns.len() as u64, &[]));
    }
    if matches!(s.kind, SessionKind::Ping(_)) {
        ping_parts(s, &mut out);
    } else {
        out.push(tf(
            "status.sent",
            &[("bytes", &format_bytes(s.counters.tx_bytes))],
        ));
        out.push(tf(
            "status.received",
            &[("bytes", &format_bytes(s.counters.rx_bytes))],
        ));
    }
    out.extend(capture_part(s));
    let (used, cap) = log_use(s.log.used_bytes(), s.log.cap_bytes());
    out.push(tf("status.log", &[("used", &used), ("cap", &cap)]));
    let evicted = s.log.evicted();
    if evicted > 0 {
        out.push(tf_count("status.evicted", "count", evicted, &[]));
    }
    out
}

/// `privilege`: the privilege word (ARCHITECTURE §12.8, always shown on the right), with its
/// tooltip.
pub fn show(ui: &mut egui::Ui, active: Option<&SessionModel>, privilege: Option<(&str, &str)>) {
    ui.horizontal(|ui| {
        if let Some((word, tip)) = privilege {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(word).weak()).on_hover_text(tip);
                ui.separator();
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    session_part(ui, active);
                });
            });
        } else {
            session_part(ui, active);
        }
    });
}

fn session_part(ui: &mut egui::Ui, active: Option<&SessionModel>) {
    match active {
        Some(s) => {
            paint_dot(ui, dot_of(s));
            // One line cut with "…" to the room left, so even at 720 the text stays clear of the
            // privilege separator (ARCHITECTURE §12.8); the whole line shows on hover.
            ui.add(egui::Label::new(parts(s).join(" · ")).truncate());
        }
        None => {
            ui.label(RichText::new(t("status.no_session")).weak());
        }
    };
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::SystemTime;

    use super::*;
    use crate::infra::run_frame;
    use crate::model::Model;
    use sock_core::{
        ConnId, CoreError, DataChunk, Direction, ErrorCode, Event, SessionId, TcpClientConfig,
        TcpServerConfig, UdpConfig,
    };

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn kinds() -> [SessionKind; 3] {
        [
            SessionKind::TcpServer(TcpServerConfig {
                bind: addr(5000),
                max_clients: 100,
                nodelay: false,
                ttl: None,
            }),
            SessionKind::TcpClient(TcpClientConfig {
                host: "127.0.0.1".into(),
                port: 5000,
                connect_timeout_ms: 5000,
                nodelay: false,
                ttl: None,
                local_ip: None,
                local_port: 0,
            }),
            SessionKind::Udp(UdpConfig {
                bind: addr(6000),
                broadcast: false,
                ttl: None,
            }),
        ]
    }

    fn state(m: &mut Model, id: SessionId, state: SessionState) {
        m.apply(Event::SessionState {
            session: id,
            state,
            at: SystemTime::UNIX_EPOCH,
        });
    }

    fn open(m: &mut Model, kind: SessionKind) -> SessionId {
        match m.open_session(kind) {
            sock_core::Command::Open { session, .. } => session,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn state_keys_follow_state_and_kind() {
        let mut m = Model::new(1 << 20);
        let [server, client, udp] = kinds().map(|k| open(&mut m, k));
        let key = |m: &Model, id| state_key(m.session(id).unwrap());
        assert_eq!(key(&m, server), "status.opening");
        assert_eq!(key(&m, client), "status.connecting");
        assert_eq!(key(&m, udp), "status.opening");
        for id in [server, client, udp] {
            state(&mut m, id, SessionState::Open { local: addr(1) });
        }
        assert_eq!(key(&m, server), "status.listening");
        assert_eq!(key(&m, client), "status.connected");
        assert_eq!(key(&m, udp), "status.open");
        let reasons = [
            (server, CloseReason::ByUser, "status.closed"),
            (client, CloseReason::ByPeer, "status.closed_by_peer"),
            (
                udp,
                CloseReason::Failed(CoreError {
                    code: ErrorCode::AddrInUse,
                    message: "m".into(),
                }),
                "status.failed",
            ),
        ];
        for (id, reason, want) in reasons {
            state(&mut m, id, SessionState::Closed { reason });
            assert_eq!(key(&m, id), want);
        }
    }

    #[test]
    fn parts_carry_addresses_counts_and_log_use() {
        let mut m = Model::new(16 << 20);
        let [server, client, udp] = kinds().map(|k| open(&mut m, k));
        state(&mut m, server, SessionState::Open { local: addr(5000) });
        state(&mut m, client, SessionState::Open { local: addr(50000) });
        m.apply(Event::ConnOpened {
            session: client,
            conn: ConnId(1),
            peer: addr(5000),
            local: addr(50000),
            at: SystemTime::UNIX_EPOCH,
        });
        m.apply(Event::Data(vec![DataChunk {
            session: server,
            conn: None,
            peer: addr(1),
            dir: Direction::Rx,
            at: SystemTime::UNIX_EPOCH,
            bytes: vec![0; 1536],
        }]));

        let p = parts(m.session(server).unwrap());
        assert_eq!(p.len(), 5, "{p:?}");
        assert!(p[0].ends_with(" 127.0.0.1:5000"), "{p:?}");
        assert!(p[1].contains('0'));
        assert!(p[3].contains("1.5 KB"), "{p:?}");
        assert!(p[4].contains("0.0/16"), "{p:?}");

        let p = parts(m.session(client).unwrap());
        assert!(p[0].ends_with(" 127.0.0.1:50000 → 127.0.0.1:5000"), "{p:?}");
        assert!(p[1].contains('1'));

        let p = parts(m.session(udp).unwrap());
        assert_eq!(p.len(), 4, "UDP has no connection count: {p:?}");
    }

    #[test]
    fn evicted_entries_are_counted() {
        let mut m = Model::new(100);
        let id = open(&mut m, kinds()[2].clone());
        for _ in 0..3 {
            m.apply(Event::Data(vec![DataChunk {
                session: id,
                conn: None,
                peer: addr(1),
                dir: Direction::Tx,
                at: SystemTime::UNIX_EPOCH,
                bytes: vec![1; 10],
            }]));
        }
        let p = parts(m.session(id).unwrap());
        assert_eq!(p.len(), 5);
        assert!(p[4].contains('2'), "{p:?}");
    }

    /// Count 1 picks `X_one`, every other count picks `X`; both keys exist in KO and EN
    /// (ARCHITECTURE §13.3).
    #[test]
    fn counts_of_one_pick_the_singular_key() {
        for key in [
            "status.conns",
            "status.evicted",
            "session.conns_title",
            "session.stats_value",
        ] {
            assert_eq!(count_key(key, 1), format!("{key}_one"));
            for n in [0, 2, 3, 11, 21, 101] {
                assert_eq!(count_key(key, n), key);
            }
            for table in [crate::i18n::session::KO, crate::i18n::session::EN] {
                for k in [key.to_owned(), format!("{key}_one")] {
                    assert!(table.iter().any(|(x, _)| *x == k), "{k} is missing");
                }
            }
        }
        let en = |key: &str| {
            crate::i18n::session::EN
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| *v)
                .unwrap()
        };
        // English uses the singular for 1, never "1 chunks".
        assert_eq!(en("session.stats_value_one"), "{bytes} · {chunks} chunk");
        assert_eq!(en("session.stats_value"), "{bytes} · {chunks} chunks");
        assert_eq!(en("status.conns_one"), "{count} connection");
        assert_eq!(en("status.conns"), "{count} connections");
        assert_eq!(en("status.evicted_one"), "{count} entry dropped by the cap");
        assert_eq!(en("session.conns_title_one"), "{count} connection");
    }

    #[test]
    fn log_use_in_mib() {
        assert_eq!(log_use(0, 16 << 20), ("0.0".into(), "16".into()));
        assert_eq!(log_use(104_858, 1024 << 20), ("0.1".into(), "1024".into()));
        assert_eq!(log_use(3 << 20, 1 << 20), ("3.0".into(), "1".into()));
    }

    #[test]
    fn the_bar_draws_with_and_without_a_session() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let mut m = Model::new(1 << 20);
        let id = open(&mut m, kinds()[0].clone());
        run_frame(&ctx, |ui| show(ui, None, None));
        run_frame(&ctx, |ui| show(ui, m.session(id), None));
        run_frame(&ctx, |ui| show(ui, m.session(id), Some(("admin", "tip"))));
    }

    #[test]
    fn extended_kinds_have_their_own_parts() {
        use sock_core::{
            CaptureConfig, CaptureFilter, CaptureSource, PingConfig, PingOutcome, PingResult,
        };
        let mut m = Model::new(16 << 20);
        let ping = open(
            &mut m,
            SessionKind::Ping(PingConfig {
                host: "127.0.0.1".into(),
                family: None,
                interval_ms: 1000,
                count: 0,
                timeout_ms: 1000,
                payload_len: 32,
                ttl: None,
                dont_fragment: false,
            }),
        );
        let cap = open(
            &mut m,
            SessionKind::Capture(CaptureConfig {
                source: CaptureSource::LoopbackV4,
                filter: CaptureFilter::default(),
                promiscuous: false,
                snaplen: 1000,
            }),
        );
        for id in [ping, cap] {
            state(&mut m, id, SessionState::Open { local: addr(0) });
        }
        assert_eq!(state_key(m.session(ping).unwrap()), "status.pinging");
        assert_eq!(state_key(m.session(cap).unwrap()), "status.capturing");
        let result = |seq, outcome, rtt_us| PingResult {
            session: ping,
            seq,
            at: SystemTime::UNIX_EPOCH,
            to: "127.0.0.1".parse().unwrap(),
            from: None,
            outcome,
            rtt_us,
            ttl: None,
            bytes: 32,
        };
        // Before any reply: counts but no round trip.
        m.apply(Event::Ping(vec![result(1, PingOutcome::Timeout, None)]));
        let p = parts(m.session(ping).unwrap());
        assert_eq!(p.len(), 3, "state, ping counts, log: {p:?}");
        m.apply(Event::Ping(vec![result(2, PingOutcome::Reply, Some(250))]));
        let p = parts(m.session(ping).unwrap());
        assert_eq!(p.len(), 4, "{p:?}");
        assert!(p[1].contains("50"), "loss 50%: {p:?}");
        assert!(p[2].contains("0.25"), "{p:?}");

        let p = parts(m.session(cap).unwrap());
        assert_eq!(p.len(), 4, "no connections, no drops yet: {p:?}");
        m.apply(Event::CaptureStats {
            session: cap,
            kernel_dropped: Some(12),
            app_dropped: 34,
        });
        let p = parts(m.session(cap).unwrap());
        assert_eq!(p.len(), 5, "{p:?}");
        assert!(p[3].contains("12") && p[3].contains("34"), "{p:?}");
        m.apply(Event::CaptureStats {
            session: cap,
            kernel_dropped: None,
            app_dropped: 5,
        });
        let p = parts(m.session(cap).unwrap());
        assert!(p[3].contains('5') && !p[3].contains("12"), "{p:?}");
    }

    // ---- ARCHITECTURE §12.8 ----

    fn ping_kind(count: u32) -> SessionKind {
        SessionKind::Ping(sock_core::PingConfig {
            host: "127.0.0.1".into(),
            family: None,
            interval_ms: 1000,
            count,
            timeout_ms: 1000,
            payload_len: 32,
            ttl: None,
            dont_fragment: false,
        })
    }

    /// Fake ping results seq `first..first + n`, all replies of 0.25 ms.
    fn pings(id: SessionId, first: u16, n: u16) -> Event {
        Event::Ping(
            (first..first + n)
                .map(|seq| sock_core::PingResult {
                    session: id,
                    seq,
                    at: SystemTime::UNIX_EPOCH,
                    to: "127.0.0.1".parse().unwrap(),
                    from: Some("127.0.0.1".parse().unwrap()),
                    outcome: sock_core::PingOutcome::Reply,
                    rtt_us: Some(250),
                    ttl: Some(128),
                    bytes: 32,
                })
                .collect(),
        )
    }

    /// Both language texts of a key (another test may switch the language).
    fn both(key: &str) -> [&'static str; 2] {
        let find = |list: &[(&'static str, &'static str)]| {
            list.iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| *v)
                .unwrap_or_else(|| panic!("{key}"))
        };
        let (ko, en) = if key.starts_with("log.") {
            (crate::i18n::log::KO, crate::i18n::log::EN)
        } else {
            (crate::i18n::session::KO, crate::i18n::session::EN)
        };
        [find(ko), find(en)]
    }

    /// A ping that got its count with the engine session still open shows as finished: gray dot,
    /// "Ping finished 127.0.0.1 · Replies 5/5 · Loss 0% · Round trip …", the target and not
    /// `0.0.0.0:0`.
    #[test]
    fn a_finished_ping_is_gray_and_says_so() {
        let mut m = Model::new(16 << 20);
        let id = open(&mut m, ping_kind(5));
        state(
            &mut m,
            id,
            SessionState::Open {
                local: "0.0.0.0:0".parse().unwrap(),
            },
        );
        m.apply(pings(id, 1, 4));
        let s = m.session(id).unwrap();
        assert_eq!(dot_of(s), Dot::Open);
        assert_eq!(state_key(s), "status.pinging");
        assert!(!parts(s).join(" · ").contains("0.0.0.0"), "{:?}", parts(s));

        m.apply(pings(id, 5, 1));
        let s = m.session(id).unwrap();
        assert_eq!(dot_of(s), Dot::Closed, "gray");
        assert_eq!(state_key(s), "log.status_ping_done");
        let p = parts(s);
        let done = both("log.status_ping_done");
        assert!(
            done.iter().any(|d| p[0] == format!("{d} 127.0.0.1")),
            "{p:?}"
        );
        let counts = both("log.status_ping").map(|v| {
            v.replace("{replies}", "5")
                .replace("{sent}", "5")
                .replace("{loss}", "0")
        });
        assert!(counts.contains(&p[1]), "{p:?}");
        assert!(p[2].contains("0.25"), "{p:?}");
        for part in &p {
            assert!(!part.contains(':'), "no colons: {p:?}");
        }

        // Closed by the user: the ordinary closed state, the target kept.
        state(
            &mut m,
            id,
            SessionState::Closed {
                reason: CloseReason::ByUser,
            },
        );
        let s = m.session(id).unwrap();
        assert_eq!(state_key(s), "status.closed");
        assert!(state_text(s).ends_with(" 127.0.0.1"));
    }

    #[test]
    fn addresses_of_port_0_show_the_ip_only() {
        let mut m = Model::new(1 << 20);
        let raw = open(
            &mut m,
            SessionKind::RawIp(sock_core::RawIpConfig {
                family: sock_core::IpFamily::V4,
                protocol: 1,
                local: None,
                header_included: false,
                allow_foreign_source: false,
            }),
        );
        state(&mut m, raw, SessionState::Open { local: addr(0) });
        assert!(state_text(m.session(raw).unwrap()).ends_with(" 127.0.0.1"));
        state(
            &mut m,
            raw,
            SessionState::Open {
                local: "0.0.0.0:0".parse().unwrap(),
            },
        );
        let text = state_text(m.session(raw).unwrap());
        assert!(!text.contains("0.0.0.0"), "{text}");
        assert!(!text.contains(' '), "the state word only: {text}");
    }

    #[test]
    fn a_failure_has_no_period_before_the_next_part() {
        let mut m = Model::new(1 << 20);
        let id = open(&mut m, kinds()[1].clone());
        state(
            &mut m,
            id,
            SessionState::Closed {
                reason: CloseReason::Failed(CoreError {
                    code: ErrorCode::ConnectRefused,
                    message: "m".into(),
                }),
            },
        );
        let p = parts(m.session(id).unwrap());
        assert!(!p[0].ends_with('.'), "{p:?}");
    }

    /// At 720 (and narrower) the line is cut with "…" before the privilege word
    /// (ARCHITECTURE §12.8).
    #[test]
    fn a_long_line_is_cut_before_the_privilege_word() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        crate::infra::theme::apply(&ctx, crate::infra::settings::ThemeSetting::Light);
        let mut m = Model::new(1 << 20);
        let id = open(&mut m, kinds()[1].clone());
        let v6 = |port| SocketAddr::from(([0xfe80, 0, 0, 0, 0x1111, 0x2222, 0x3333, 0x4444], port));
        state(&mut m, id, SessionState::Open { local: v6(50000) });
        m.apply(Event::ConnOpened {
            session: id,
            conn: ConnId(1),
            peer: v6(5000),
            local: v6(50000),
            at: SystemTime::UNIX_EPOCH,
        });
        for w in [720.0, 400.0] {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(w, 40.0),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                show(ui, m.session(id), Some(("Standard user", "tip")))
            });
            out.textures_delta.clear();
            let mut line = None;
            let mut word = None;
            for c in &out.shapes {
                if let egui::Shape::Text(t) = &c.shape {
                    let r = c.shape.visual_bounding_rect();
                    if t.galley.text() == "Standard user" {
                        word = Some(r);
                    } else if t.galley.text().contains("fe80") {
                        line = Some((r, t.galley.elided));
                    }
                }
            }
            let (line, elided) = line.expect("status line drawn");
            let word = word.expect("privilege word drawn");
            assert!(
                line.right() < word.left() - 4.0,
                "{w}: {line:?} vs {word:?}"
            );
            assert!(line.right() <= w, "{w}: {line:?}");
            if w < 500.0 {
                assert!(elided, "{w}: cut with …");
            }
        }
    }
}
