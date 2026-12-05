//! Ping sessions against 127.0.0.1 and ::1 (ARCHITECTURE §15.3). They need no administrator and
//! send nothing beyond loopback. Results and order only; no deadline is asserted.

/// Not the perf suite: see `common::strict`.
const PERF: bool = false;

mod common;

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::thread;
use std::time::{Duration, SystemTime};

use common::*;
use sock_core::limits::{
    PING_INTERVAL_MS_MIN, PING_PAYLOAD_DEFAULT, PING_PAYLOAD_MAX_V4, PING_TIMEOUT_MS_DEFAULT,
};
use sock_core::{
    CloseReason, ConnId, ErrorCode, Event, IpFamily, PingConfig, PingOutcome, PingResult,
    SendOutcome, SendTarget, SessionId, SessionKind, SessionState,
};

fn ping_cfg(host: &str, family: Option<IpFamily>, interval_ms: u32, count: u32) -> PingConfig {
    PingConfig {
        host: host.to_string(),
        family,
        interval_ms,
        count,
        timeout_ms: PING_TIMEOUT_MS_DEFAULT,
        payload_len: PING_PAYLOAD_DEFAULT,
        ttl: None,
        dont_fragment: false,
    }
}

fn ping(host: &str, family: Option<IpFamily>, interval_ms: u32, count: u32) -> SessionKind {
    SessionKind::Ping(ping_cfg(host, family, interval_ms, count))
}

/// The session's ping results so far, in order.
fn results(events: &[Stamped], session: SessionId) -> Vec<PingResult> {
    events
        .iter()
        .flat_map(|s| match &s.event {
            Event::Ping(results) => results.as_slice(),
            _ => &[],
        })
        .filter(|r| r.session == session)
        .cloned()
        .collect()
}

fn wait_results(h: &Harness, session: SessionId, n: usize) -> Vec<PingResult> {
    h.wait("ping results", patience(), |events| {
        let found = results(events, session);
        (found.len() >= n).then_some(found)
    })
}

fn open_local(events: &[Stamped], session: SessionId) -> Option<SocketAddr> {
    events.iter().find_map(|s| match &s.event {
        Event::SessionState {
            session: id,
            state: SessionState::Open { local },
            ..
        } if *id == session => Some(*local),
        _ => None,
    })
}

/// ARCHITECTURE §5.3, item 1, for `Event::Ping`, which the common checker leaves out: a session's
/// results come only between its Open and its Closed.
fn check_ping_order(events: &[Stamped], session: SessionId) {
    // None: not open. Some(false): Opening seen, Open not yet. Some(true): open.
    let mut open: Option<bool> = None;
    for (i, stamped) in events.iter().enumerate() {
        match &stamped.event {
            Event::SessionState {
                session: id, state, ..
            } if *id == session => {
                open = match state {
                    SessionState::Opening => Some(false),
                    SessionState::Open { .. } => Some(true),
                    SessionState::Closed { .. } => None,
                };
            }
            Event::Ping(found) if found.iter().any(|r| r.session == session) => {
                assert_eq!(
                    open,
                    Some(true),
                    "event {i}: a ping result outside Open..Closed\nevents:\n{}",
                    dump(events)
                );
            }
            _ => {}
        }
    }
}

fn assert_replies(found: &[PingResult], to: IpAddr) {
    for (i, r) in found.iter().enumerate() {
        assert_eq!(r.seq, i as u16 + 1, "{r:?}");
        assert_eq!(r.to, to, "{r:?}");
        assert_eq!(r.outcome, PingOutcome::Reply, "{r:?}");
        assert_eq!(r.from, Some(to), "{r:?}");
        assert!(r.rtt_us.is_some(), "{r:?}");
        assert_eq!(r.bytes, PING_PAYLOAD_DEFAULT, "{r:?}");
        if cfg!(windows) && to.is_ipv4() {
            assert!(r.ttl.is_some(), "{r:?}");
        }
    }
}

/// `count` answers, then the session stays Open until it is closed.
fn pings_loopback(host: &str, unspecified: &str) {
    let mut h = Harness::start();
    let threads = h.engine.live_threads();
    let s = h.open(1, ping(host, None, 50, 3));
    h.wait_open(s);
    let found = wait_results(&h, s, 3);
    let to: IpAddr = host.parse().unwrap();
    assert_replies(&found, to);
    // Nothing more comes, and the session is still open.
    thread::sleep(Duration::from_millis(300));
    let events = h.sink.snapshot();
    assert_eq!(results(&events, s).len(), 3);
    assert_eq!(lifecycle(&events, s), ["Opening", "Open"]);
    assert_eq!(open_local(&events, s), Some(addr(unspecified, 0)));
    // The ping thread is not counted (ARCHITECTURE §9.2).
    assert_eq!(h.engine.live_threads(), threads);
    h.close(s);
    assert_eq!(h.wait_closed(s), CloseReason::ByUser);
    let events = h.finish();
    assert_eq!(lifecycle(&events, s), ["Opening", "Open", "Closed(ByUser)"]);
    check_ping_order(&events, s);
}

#[test]
fn pings_ipv4_loopback() {
    pings_loopback("127.0.0.1", "0.0.0.0");
}

#[test]
fn pings_ipv6_loopback() {
    pings_loopback("::1", "::");
}

/// A host name: the first address of the asked family. `localhost` has ::1 only where this
/// computer's hosts file says so (Windows does; Debian and Ubuntu map ::1 to ip6-localhost), so
/// the V6 half follows the resolver: replies from ::1, or Closed(Failed(ResolveFailed)).
#[test]
fn family_picks_the_address_of_localhost() {
    let has_v6 = ("localhost", 0)
        .to_socket_addrs()
        .is_ok_and(|mut a| a.any(|a| a.is_ipv6()));
    let mut h = Harness::start();
    let v4 = h.open(1, ping("localhost", Some(IpFamily::V4), 50, 1));
    let v6 = h.open(2, ping("localhost", Some(IpFamily::V6), 50, 1));
    let found4 = wait_results(&h, v4, 1);
    assert_replies(&found4, "127.0.0.1".parse().unwrap());
    h.close(v4);
    if has_v6 {
        let found6 = wait_results(&h, v6, 1);
        assert_replies(&found6, "::1".parse().unwrap());
        h.close(v6);
    } else {
        match h.wait_closed(v6) {
            CloseReason::Failed(e) => {
                assert_eq!(e.code, ErrorCode::ResolveFailed, "{}", e.message)
            }
            other => panic!("{v6:?}: {other:?}"),
        }
    }
    let events = h.finish();
    check_ping_order(&events, v4);
    if has_v6 {
        check_ping_order(&events, v6);
    } else {
        assert_eq!(
            lifecycle(&events, v6),
            ["Opening", "Closed(Failed(ResolveFailed))"]
        );
        assert!(results(&events, v6).is_empty());
    }
}

/// Count and interval: exactly `count` results, the k-th sent no earlier than k intervals after
/// the first (the repeat schedule of ARCHITECTURE §5.1 never runs ahead).
#[test]
fn count_and_interval() {
    let interval = 100;
    let count = 5;
    let mut h = Harness::start();
    let s = h.open(1, ping("127.0.0.1", None, interval, count));
    let found = wait_results(&h, s, count as usize);
    assert_replies(&found, "127.0.0.1".parse().unwrap());
    let first = found[0].at;
    // SystemTime against the Instant schedule: a little slack.
    let slack = Duration::from_millis(5);
    for (k, r) in found.iter().enumerate() {
        let since = r.at.duration_since(first).unwrap_or_default();
        let at_least = ms(interval) * k as u32;
        assert!(since + slack >= at_least, "result {k} after {since:?}");
    }
    thread::sleep(ms(interval * 3));
    assert_eq!(results(&h.sink.snapshot(), s).len(), count as usize);
    h.close(s);
    let events = h.finish();
    check_ping_order(&events, s);
}

/// Close in the middle of an endless ping: Closed(ByUser) at once and no result after it.
#[test]
fn close_stops_an_endless_ping() {
    for host in HOSTS {
        let mut h = Harness::start();
        let s = h.open(1, ping(host, None, 20, 0));
        wait_results(&h, s, 3);
        h.close(s);
        assert_eq!(h.wait_closed(s), CloseReason::ByUser);
        // The detached thread may still be in its last echo: nothing of it may follow.
        thread::sleep(Duration::from_millis(200));
        let events = h.finish();
        check_ping_order(&events, s);
        assert_eq!(lifecycle(&events, s), ["Opening", "Open", "Closed(ByUser)"]);
    }
}

/// `Engine::shutdown` closes a running ping like Close.
#[test]
fn shutdown_closes_an_endless_ping() {
    let mut h = Harness::start();
    let s = h.open(1, ping("::1", None, 20, 0));
    wait_results(&h, s, 1);
    let events = h.finish();
    check_ping_order(&events, s);
    assert_eq!(lifecycle(&events, s), ["Opening", "Open", "Closed(ByUser)"]);
}

/// A host without an address of the asked family: Opening → Closed(Failed(ResolveFailed)).
/// (Literals only: a host name that does not exist would be looked up in DNS, off this computer.)
#[test]
fn bad_host_fails_to_open() {
    let mut h = Harness::start();
    let v4_as_v6 = h.open(1, ping("127.0.0.1", Some(IpFamily::V6), 50, 1));
    let v6_as_v4 = h.open(2, ping("::1", Some(IpFamily::V4), 50, 1));
    for s in [v4_as_v6, v6_as_v4] {
        match h.wait_closed(s) {
            CloseReason::Failed(e) => {
                assert_eq!(e.code, ErrorCode::ResolveFailed, "{}", e.message)
            }
            other => panic!("{s:?}: {other:?}"),
        }
    }
    let events = h.finish();
    for s in [v4_as_v6, v6_as_v4] {
        assert_eq!(
            lifecycle(&events, s),
            ["Opening", "Closed(Failed(ResolveFailed))"]
        );
        assert!(results(&events, s).is_empty());
    }
}

/// Settings outside ARCHITECTURE §4: Opening → Closed(Failed(Io)).
#[test]
fn out_of_range_settings_fail_to_open() {
    let with = |f: fn(&mut PingConfig)| {
        let mut cfg = ping_cfg("127.0.0.1", None, 50, 1);
        f(&mut cfg);
        SessionKind::Ping(cfg)
    };
    let kinds = [
        with(|c| c.interval_ms = PING_INTERVAL_MS_MIN - 1),
        with(|c| c.timeout_ms = 0),
        with(|c| c.payload_len = PING_PAYLOAD_MAX_V4 + 1),
        with(|c| c.ttl = Some(0)),
    ];
    let mut h = Harness::start();
    let sessions: Vec<SessionId> = (1..).zip(kinds).map(|(id, k)| h.open(id, k)).collect();
    for &s in &sessions {
        match h.wait_closed(s) {
            CloseReason::Failed(e) => assert_eq!(e.code, ErrorCode::Io, "{s:?}: {}", e.message),
            other => panic!("{s:?}: {other:?}"),
        }
    }
    let events = h.finish();
    for s in sessions {
        assert_eq!(lifecycle(&events, s), ["Opening", "Closed(Failed(Io))"]);
    }
}

/// A ping session takes no Send and has no connection (as UDP).
#[test]
fn ping_session_refuses_send_and_disconnect() {
    let mut h = Harness::start();
    let s = h.open(1, ping("127.0.0.1", None, 50, 0));
    h.wait_open(s);
    for target in [
        SendTarget::Host("127.0.0.1".parse().unwrap()),
        SendTarget::Datagram(addr("127.0.0.1", 9)),
        SendTarget::AllConns,
    ] {
        let send = h.send(s, target, b"x", None);
        match h.wait_send_done(s, send) {
            (0, SendOutcome::Failed(e)) => assert_eq!(e.code, ErrorCode::BadTarget, "{target:?}"),
            other => panic!("{target:?}: {other:?}"),
        }
    }
    h.disconnect(s, ConnId(1));
    let notice = h.wait_notice(s, ErrorCode::BadTarget);
    assert!(
        notice.contains("a ping session has no connections"),
        "{notice}"
    );
    h.close(s);
    let events = h.finish();
    check_ping_order(&events, s);
}

/// A reopened session id starts again at seq 1; results of the first life end with its Closed.
#[test]
fn reopen_a_ping_session() {
    let mut h = Harness::start();
    let s = h.open(1, ping("127.0.0.1", None, 20, 0));
    wait_results(&h, s, 2);
    h.close(s);
    h.wait_closed(s);
    let before = results(&h.sink.snapshot(), s).len();
    let s = h.open(1, ping("::1", None, 20, 2));
    let found = h.wait("results of the second life", patience(), |events| {
        let all = results(events, s);
        (all.len() >= before + 2).then(|| all[before..].to_vec())
    });
    assert_replies(&found, "::1".parse().unwrap());
    h.close(s);
    let events = h.finish();
    check_ping_order(&events, s);
    // `at` is a wall-clock time of sending.
    assert!(found[0].at <= SystemTime::now());
}
