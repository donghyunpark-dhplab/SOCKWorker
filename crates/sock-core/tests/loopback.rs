//! Real-socket tests of the engine (ARCHITECTURE §15.2, L1-L21): results and order. They bind only
//! 127.0.0.1 and ::1, port 0. Every scenario ends with `Harness::finish`, which applies the order
//! checker (L9).
//!
//! The scenarios live in `scenarios/` and run again in `perf.rs`, strictly: there the deadlines
//! and "no forced path" are checked, together with L14 and L15 (ARCHITECTURE §15.2). Here
//! every result is waited for up to `patience()` and the forced path is accepted, since heavy load
//! can make it legitimate.

/// The loopback suite: see `common::strict`.
const PERF: bool = false;

mod common;
mod scenarios;

use std::collections::{HashMap, VecDeque};
use std::time::{Instant, SystemTime};

use common::*;
use sock_core::{
    CloseReason, ConnId, CoreError, DataChunk, Direction, ErrorCode, Event, SendId, SendOutcome,
    SendTarget, SessionId, SessionState,
};

#[test]
fn l1_server_receives_and_sends_ipv4() {
    scenarios::l1("127.0.0.1");
}

#[test]
fn l1_server_receives_and_sends_ipv6() {
    scenarios::l1("::1");
}

#[test]
fn l2_client_exchanges_then_peer_closes_ipv4() {
    scenarios::l2("127.0.0.1");
}

#[test]
fn l2_client_exchanges_then_peer_closes_ipv6() {
    scenarios::l2("::1");
}

#[test]
fn l3_connect_refused() {
    scenarios::l3_connect_refused();
}

#[test]
fn l4_close_server_with_three_connections() {
    scenarios::l4_close_server_with_three_connections();
}

#[test]
fn l5_udp_survives_peer_unreachable_ipv4() {
    scenarios::l5("127.0.0.1");
}

#[test]
fn l5_udp_survives_peer_unreachable_ipv6() {
    scenarios::l5("::1");
}

#[test]
fn l6_max_clients_one() {
    scenarios::l6_max_clients_one();
}

#[test]
fn l7_repeat_interval_10_count_5() {
    scenarios::l7_repeat_interval_10_count_5();
}

#[test]
fn l8_cancel_endless_repeat() {
    scenarios::l8_cancel_endless_repeat();
}

#[test]
fn l10_shutdown_with_open_sessions() {
    scenarios::l10_shutdown_with_open_sessions();
}

#[test]
fn drop_engine_with_open_sessions() {
    scenarios::drop_engine_with_open_sessions();
}

#[test]
fn l11_client_sends_32_mib() {
    scenarios::l11_client_sends_32_mib();
}

#[test]
fn l12_queue_full_against_a_peer_that_does_not_read() {
    scenarios::l12_queue_full_against_a_peer_that_does_not_read();
}

#[test]
fn l13_send_rejections_have_their_codes() {
    scenarios::l13_send_rejections_have_their_codes();
}

#[test]
fn notices_for_other_commands() {
    scenarios::notices_for_other_commands();
}

#[test]
fn server_disconnect_and_peer_close() {
    scenarios::server_disconnect_and_peer_close();
}

#[test]
fn client_disconnect_closes_the_session() {
    scenarios::client_disconnect_closes_the_session();
}

#[test]
fn peer_reset_fails_the_connection() {
    scenarios::peer_reset_fails_the_connection();
}

#[test]
fn close_while_connecting_does_not_wait() {
    scenarios::close_while_connecting_does_not_wait();
}

#[test]
fn reopen_same_session_id() {
    scenarios::reopen_same_session_id();
}

#[test]
fn empty_data() {
    scenarios::empty_data();
}

#[test]
fn all_conns_sends_to_each_and_skips_a_full_one() {
    scenarios::all_conns_sends_to_each_and_skips_a_full_one();
}

#[test]
fn ttl_on_ipv6_is_a_notice() {
    scenarios::ttl_on_ipv6_is_a_notice();
}

#[test]
fn engine_is_send() {
    scenarios::engine_is_send();
}

#[test]
fn l16_cancelled_write_close() {
    scenarios::l16(false);
}

#[test]
fn l16_cancelled_write_disconnect() {
    scenarios::l16(true);
}

#[test]
fn l17_slow_sink_stops_tcp_reading() {
    scenarios::l17_slow_sink_stops_tcp_reading();
}

#[test]
fn l18_udp_close_and_tcp_disconnect_deadlines() {
    scenarios::l18_udp_close_and_tcp_disconnect_deadlines();
}

#[test]
fn l19_repeated_notices_are_merged() {
    scenarios::l19_repeated_notices_are_merged();
}

#[test]
fn l21_repeat_ticks_keep_their_spacing() {
    scenarios::l21_repeat_ticks_keep_their_spacing();
}

#[test]
fn shutdown_and_drop_from_the_sink_do_not_wait() {
    scenarios::shutdown_and_drop_from_the_sink_do_not_wait();
}

#[test]
fn l22_fixed_local_port_ipv4() {
    scenarios::l22("127.0.0.1");
}

#[test]
fn l22_fixed_local_port_ipv6() {
    scenarios::l22("::1");
}

#[test]
fn l23_fixed_local_address() {
    scenarios::l23_fixed_local_address();
}

#[test]
fn l24_local_port_in_use() {
    scenarios::l24_local_port_in_use();
}

#[test]
fn l25_local_family_differs() {
    scenarios::l25_local_family_differs();
}

#[test]
fn l26_same_local_port_again_ipv4() {
    scenarios::l26("127.0.0.1");
}

#[test]
fn l26_same_local_port_again_ipv6() {
    scenarios::l26("::1");
}

#[test]
fn l27_refused_from_a_local_port() {
    scenarios::l27_refused_from_a_local_port();
}

#[test]
#[cfg(target_os = "linux")]
fn l28_connect_timeout_from_a_local_port() {
    scenarios::l28_connect_timeout_from_a_local_port();
}

// ----- Extended kinds (ARCHITECTURE §5.4) -----

/// `SendTarget::Host` is for RawIp sessions only: TCP and UDP sessions refuse it (ARCHITECTURE
/// §5.4).
#[test]
fn host_target_is_bad_for_tcp_and_udp() {
    let mut h = Harness::start();
    let host = SendTarget::Host("127.0.0.1".parse().unwrap());
    let srv = h.open(1, server("127.0.0.1"));
    let local = h.wait_open(srv);
    let cli = h.open(2, client("127.0.0.1", local.port()));
    h.wait_open(cli);
    // An open connection on each TCP side, so nothing but the target can be wrong.
    h.wait_conns(srv, 1);
    let u = h.open(3, udp("127.0.0.1"));
    h.wait_open(u);
    for s in [srv, cli, u] {
        let send = h.send(s, host, b"x", None);
        match h.wait_send_done(s, send) {
            (0, SendOutcome::Failed(error)) => {
                assert_eq!(error.code, ErrorCode::BadTarget, "{s:?}: {}", error.message)
            }
            other => panic!("{s:?}: expected SendDone(0, Failed), got {other:?}"),
        }
    }
    h.finish();
}

// ----- L9: the checker itself catches violations -----

fn stamp(events: Vec<Event>) -> Vec<Stamped> {
    let at = Instant::now();
    events
        .into_iter()
        .map(|event| Stamped { at, event })
        .collect()
}

fn state(id: u32, state: SessionState) -> Event {
    Event::SessionState {
        session: SessionId(id),
        state,
        at: SystemTime::now(),
    }
}

fn open_state() -> SessionState {
    SessionState::Open {
        local: addr("127.0.0.1", 5000),
    }
}

fn closed_state(reason: CloseReason) -> SessionState {
    SessionState::Closed { reason }
}

fn conn_opened(id: u32, conn: u64) -> Event {
    Event::ConnOpened {
        session: SessionId(id),
        conn: ConnId(conn),
        peer: addr("127.0.0.1", 6000),
        local: addr("127.0.0.1", 5000),
        at: SystemTime::now(),
    }
}

fn conn_closed(id: u32, conn: u64, reason: CloseReason) -> Event {
    Event::ConnClosed {
        session: SessionId(id),
        conn: ConnId(conn),
        reason,
        at: SystemTime::now(),
    }
}

fn data(id: u32, conn: Option<u64>) -> Event {
    Event::Data(vec![DataChunk {
        session: SessionId(id),
        conn: conn.map(ConnId),
        peer: addr("127.0.0.1", 6000),
        dir: Direction::Rx,
        at: SystemTime::now(),
        bytes: vec![1],
    }])
}

fn send_done(id: u32, send: u64, outcome: SendOutcome) -> Event {
    Event::SendDone {
        session: SessionId(id),
        send: SendId(send),
        times: 0,
        outcome,
    }
}

fn not_found() -> SendOutcome {
    SendOutcome::Failed(CoreError {
        code: ErrorCode::SessionNotFound,
        message: "x".to_string(),
    })
}

fn failed() -> CloseReason {
    CloseReason::Failed(CoreError {
        code: ErrorCode::ConnectRefused,
        message: "x".to_string(),
    })
}

#[test]
fn l9_order_checker_catches_violations() {
    let kinds = |tag: Tag| HashMap::from([(SessionId(1), VecDeque::from([tag, tag]))]);
    let check = |tag: Tag, events: Vec<Event>| check_order(&stamp(events), &kinds(tag), &[], true);
    use SessionState::Opening;
    let server_ok = vec![
        state(1, Opening),
        state(1, open_state()),
        conn_opened(1, 1),
        data(1, Some(1)),
        conn_closed(1, 1, CloseReason::ByUser),
        send_done(1, 1, SendOutcome::Cancelled),
        state(1, closed_state(CloseReason::ByUser)),
        // A reply to a command sent after Closed (rule 1 exception).
        send_done(1, 2, not_found()),
    ];
    assert_eq!(check(Tag::Server, server_ok), Ok(()));
    let client_ok = vec![
        state(1, Opening),
        conn_opened(1, 1),
        state(1, open_state()),
        conn_closed(1, 1, CloseReason::ByPeer),
        state(1, closed_state(CloseReason::ByPeer)),
        state(1, Opening),
        state(1, closed_state(CloseReason::ByUser)),
    ];
    assert_eq!(check(Tag::Client, client_ok), Ok(()));

    let bad: Vec<(&str, Tag, Vec<Event>)> = vec![
        ("rule 1: no Opening", Tag::Udp, vec![state(1, open_state())]),
        (
            "rule 1: not closed",
            Tag::Udp,
            vec![state(1, Opening), state(1, open_state())],
        ),
        (
            "rule 1: event after Closed",
            Tag::Udp,
            vec![
                state(1, Opening),
                state(1, closed_state(failed())),
                data(1, None),
            ],
        ),
        (
            "rule 2: data after ConnClosed",
            Tag::Server,
            vec![
                state(1, Opening),
                state(1, open_state()),
                conn_opened(1, 1),
                conn_closed(1, 1, CloseReason::ByUser),
                data(1, Some(1)),
            ],
        ),
        (
            "rule 3: Closed before ConnClosed",
            Tag::Server,
            vec![
                state(1, Opening),
                state(1, open_state()),
                conn_opened(1, 1),
                state(1, closed_state(CloseReason::ByUser)),
            ],
        ),
        (
            "rule 5: two SendDone",
            Tag::Udp,
            vec![
                state(1, Opening),
                state(1, open_state()),
                send_done(1, 1, SendOutcome::Completed),
                send_done(1, 1, SendOutcome::Completed),
            ],
        ),
        (
            "rule 5: SendDone after Closed",
            Tag::Udp,
            vec![
                state(1, Opening),
                state(1, open_state()),
                state(1, closed_state(CloseReason::ByUser)),
                send_done(1, 1, SendOutcome::Cancelled),
            ],
        ),
        (
            "rule 6: client Open before ConnOpened",
            Tag::Client,
            vec![state(1, Opening), state(1, open_state())],
        ),
        (
            "rule 6: reasons differ",
            Tag::Client,
            vec![
                state(1, Opening),
                conn_opened(1, 1),
                state(1, open_state()),
                conn_closed(1, 1, CloseReason::ByPeer),
                state(1, closed_state(CloseReason::ByUser)),
            ],
        ),
        (
            "rule 7: server ConnOpened before Open",
            Tag::Server,
            vec![state(1, Opening), conn_opened(1, 1)],
        ),
        (
            "rule 8: closed by peer without Open",
            Tag::Server,
            vec![
                state(1, Opening),
                state(1, closed_state(CloseReason::ByPeer)),
            ],
        ),
    ];
    for (name, tag, events) in bad {
        assert!(check(tag, events).is_err(), "not caught: {name}");
    }
}

// ----- L20: the order checker follows Sends across lives -----

fn sent(session: u32, send: u64, life: u32, after_close: bool) -> SentRecord {
    SentRecord {
        session: SessionId(session),
        send: SendId(send),
        life,
        after_close,
    }
}

#[test]
fn l20_order_checker_follows_sends_across_lives() {
    use SessionState::Opening;
    let opens = HashMap::from([(SessionId(1), VecDeque::from([Tag::Udp, Tag::Udp]))]);
    let check =
        |sends: &[SentRecord], events: Vec<Event>| check_order(&stamp(events), &opens, sends, true);
    let two_lives = |middle: Vec<Event>, last: Vec<Event>| {
        let mut events = vec![state(1, Opening), state(1, open_state())];
        events.extend(middle);
        events.push(state(1, closed_state(CloseReason::ByUser)));
        events.extend([state(1, Opening), state(1, open_state())]);
        events.extend(last);
        events.push(state(1, closed_state(CloseReason::ByUser)));
        events
    };
    let ok = two_lives(
        vec![send_done(1, 1, SendOutcome::Cancelled)],
        vec![send_done(1, 2, SendOutcome::Completed)],
    );
    let sends = [sent(1, 1, 1, false), sent(1, 2, 2, false)];
    assert_eq!(check(&sends, ok), Ok(()));
    // A reply to a Send after a Close may follow Closed.
    let after = vec![
        state(1, Opening),
        state(1, open_state()),
        state(1, closed_state(CloseReason::ByUser)),
        send_done(1, 3, not_found()),
        state(1, Opening),
        state(1, closed_state(failed())),
    ];
    assert_eq!(check(&[sent(1, 3, 1, true)], after), Ok(()));

    let late_from_earlier_life = two_lives(vec![], vec![send_done(1, 1, SendOutcome::Cancelled)]);
    assert!(check(&[sent(1, 1, 1, true)], late_from_earlier_life).is_err());
    let not_found_while_open = two_lives(vec![send_done(1, 1, not_found())], vec![]);
    assert!(check(&[sent(1, 1, 1, false)], not_found_while_open).is_err());
    let notice_while_open = two_lives(
        vec![Event::Notice {
            session: Some(SessionId(1)),
            error: CoreError {
                code: ErrorCode::SessionNotFound,
                message: "x".to_string(),
            },
        }],
        vec![],
    );
    assert!(check(&[], notice_while_open).is_err());
    // Close: the running repeat's SendDone(Cancelled) must come before Closed.
    let cancelled_after_closed = two_lives(vec![], vec![send_done(1, 1, SendOutcome::Cancelled)]);
    assert!(check(&[sent(1, 1, 1, false)], cancelled_after_closed).is_err());
}
