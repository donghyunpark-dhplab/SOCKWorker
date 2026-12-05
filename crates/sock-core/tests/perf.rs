//! Performance tests of the engine (ARCHITECTURE §15.2): the deadlines of ARCHITECTURE §4 and
//! "no forced path". They are ignored in a plain `cargo test`. Run them on a PC that is otherwise
//! idle (no other build or test), one at a time:
//!
//! `cargo test -p sock-core --test perf -- --ignored --test-threads=1`
//!
//! Every loopback scenario (`scenarios/`) runs here strictly (`common::strict`): its deadline
//! assertions are on, everything must have ended when `shutdown` returns, and `Harness::finish`
//! requires `forced_closes() == 0`. L14 and L15 run only here.

/// The perf suite: see `common::strict`.
const PERF: bool = true;

mod common;
mod scenarios;

use std::thread;
use std::time::{Duration, Instant};

use common::*;
use sock_core::limits::{
    CLOSE_DEADLINE_MS, CLOSE_PER_CONN_MS, CLOSE_REWAKE_MS, MAX_CLIENTS_MAX, SHUTDOWN_DEADLINE_MS,
};
use sock_core::{CloseReason, Event, SendTarget, SessionKind, TlsServerIdentity};

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l1_server_receives_and_sends_ipv4() {
    scenarios::l1("127.0.0.1");
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l1_server_receives_and_sends_ipv6() {
    scenarios::l1("::1");
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l2_client_exchanges_then_peer_closes_ipv4() {
    scenarios::l2("127.0.0.1");
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l2_client_exchanges_then_peer_closes_ipv6() {
    scenarios::l2("::1");
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l3_connect_refused() {
    scenarios::l3_connect_refused();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l4_close_server_with_three_connections() {
    scenarios::l4_close_server_with_three_connections();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l5_udp_survives_peer_unreachable_ipv4() {
    scenarios::l5("127.0.0.1");
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l5_udp_survives_peer_unreachable_ipv6() {
    scenarios::l5("::1");
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l6_max_clients_one() {
    scenarios::l6_max_clients_one();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l7_repeat_interval_10_count_5() {
    scenarios::l7_repeat_interval_10_count_5();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l8_cancel_endless_repeat() {
    scenarios::l8_cancel_endless_repeat();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l10_shutdown_with_open_sessions() {
    scenarios::l10_shutdown_with_open_sessions();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn drop_engine_with_open_sessions() {
    scenarios::drop_engine_with_open_sessions();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l11_client_sends_32_mib() {
    scenarios::l11_client_sends_32_mib();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l12_queue_full_against_a_peer_that_does_not_read() {
    scenarios::l12_queue_full_against_a_peer_that_does_not_read();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l13_send_rejections_have_their_codes() {
    scenarios::l13_send_rejections_have_their_codes();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn notices_for_other_commands() {
    scenarios::notices_for_other_commands();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn server_disconnect_and_peer_close() {
    scenarios::server_disconnect_and_peer_close();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn client_disconnect_closes_the_session() {
    scenarios::client_disconnect_closes_the_session();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn peer_reset_fails_the_connection() {
    scenarios::peer_reset_fails_the_connection();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn close_while_connecting_does_not_wait() {
    scenarios::close_while_connecting_does_not_wait();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn reopen_same_session_id() {
    scenarios::reopen_same_session_id();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn empty_data() {
    scenarios::empty_data();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn all_conns_sends_to_each_and_skips_a_full_one() {
    scenarios::all_conns_sends_to_each_and_skips_a_full_one();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn ttl_on_ipv6_is_a_notice() {
    scenarios::ttl_on_ipv6_is_a_notice();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn engine_is_send() {
    scenarios::engine_is_send();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l16_cancelled_write_close() {
    scenarios::l16(false);
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l16_cancelled_write_disconnect() {
    scenarios::l16(true);
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l17_slow_sink_stops_tcp_reading() {
    scenarios::l17_slow_sink_stops_tcp_reading();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l18_udp_close_and_tcp_disconnect_deadlines() {
    scenarios::l18_udp_close_and_tcp_disconnect_deadlines();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l19_repeated_notices_are_merged() {
    scenarios::l19_repeated_notices_are_merged();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l21_repeat_ticks_keep_their_spacing() {
    scenarios::l21_repeat_ticks_keep_their_spacing();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn shutdown_and_drop_from_the_sink_do_not_wait() {
    scenarios::shutdown_and_drop_from_the_sink_do_not_wait();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l22_fixed_local_port_ipv4() {
    scenarios::l22("127.0.0.1");
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l22_fixed_local_port_ipv6() {
    scenarios::l22("::1");
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l23_fixed_local_address() {
    scenarios::l23_fixed_local_address();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l24_local_port_in_use() {
    scenarios::l24_local_port_in_use();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l25_local_family_differs() {
    scenarios::l25_local_family_differs();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l26_same_local_port_again_ipv4() {
    scenarios::l26("127.0.0.1");
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l26_same_local_port_again_ipv6() {
    scenarios::l26("::1");
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l27_refused_from_a_local_port() {
    scenarios::l27_refused_from_a_local_port();
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
#[cfg(target_os = "linux")]
fn l28_connect_timeout_from_a_local_port() {
    scenarios::l28_connect_timeout_from_a_local_port();
}

// ----- L14, L15: many connections (ARCHITECTURE §5.6) -----

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l14_close_servers_with_500_and_1000_connections() {
    for n in [500, MAX_CLIENTS_MAX as usize] {
        let mut h = Harness::start_alone();
        let before = h.engine.live_threads();
        let s = h.open(1, server_with("127.0.0.1", MAX_CLIENTS_MAX, false, None));
        let local = h.wait_open(s);
        // Another session, which must stay responsive while the server closes.
        let u = h.open(2, udp("127.0.0.1"));
        let local_u = h.wait_open(u);
        // The peers neither read nor close.
        let peers = connect_many(local, n, patience());
        h.wait_conns(s, n);
        let all_threads = before + 1 + 2 * n + 2;
        wait_until("socket threads", patience(), || {
            h.engine.live_threads() == all_threads
        });

        let asked = Instant::now();
        h.close(s);
        let mut slowest = Duration::ZERO;
        let mut sends = 0;
        loop {
            let sent = Instant::now();
            let send = h.send(u, SendTarget::Datagram(local_u), b"still here", None);
            sends += 1;
            let done_at = h.wait("SendDone during the close", patience(), |events| {
                events.iter().find_map(|e| match &e.event {
                    Event::SendDone { send: id, .. } if *id == send => Some(e.at),
                    _ => None,
                })
            });
            slowest = slowest.max(done_at - sent);
            let closed = lifecycle(&h.sink.snapshot(), s)
                .last()
                .is_some_and(|e| e.starts_with("Closed"));
            if closed {
                break;
            }
            // Another Send about every rewake interval, until the server has closed.
            thread::sleep(ms(CLOSE_REWAKE_MS));
        }
        let (reason, closed_at) = h.wait_closed_nth(s, 1, patience());
        assert_eq!(reason, CloseReason::ByUser);
        let took = closed_at - asked;
        assert!(
            took <= close_deadline(n),
            "{n} connections: Closed after {took:?}"
        );
        assert!(
            slowest <= ms(CLOSE_DEADLINE_MS),
            "{n} connections: a SendDone of another session took {slowest:?}"
        );
        assert_eq!(h.engine.forced_closes(), 0);
        assert_eq!(h.engine.live_threads(), before + 2);
        eprintln!(
            "L14 n={n}: Closed {took:?} after Close (deadline {:?}); {sends} Sends of another session meanwhile, slowest SendDone {slowest:?}",
            close_deadline(n)
        );
        h.finish();
        drop(peers);
    }
}

#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn l15_shutdown_three_servers_of_1000_connections() {
    let mut h = Harness::start_alone();
    let n = MAX_CLIENTS_MAX as usize;
    let mut peers = Vec::new();
    let mut servers = Vec::new();
    for id in 1..=3 {
        let s = h.open(id, server_with("127.0.0.1", MAX_CLIENTS_MAX, false, None));
        let local = h.wait_open(s);
        peers.extend(connect_many(local, n, patience()));
        servers.push(s);
    }
    for s in &servers {
        h.wait_conns(*s, n);
    }
    let all_threads = 3 + 3 * (1 + 2 * n);
    wait_until("socket threads", patience(), || {
        h.engine.live_threads() == all_threads
    });
    let deadline = ms(SHUTDOWN_DEADLINE_MS) + ms(CLOSE_PER_CONN_MS) * u32::try_from(3 * n).unwrap();
    let started = Instant::now();
    h.engine.shutdown();
    let took = started.elapsed();
    // Everything is done when shutdown returns.
    let live = h.engine.live_threads();
    let events = h.sink.snapshot();
    assert!(
        took <= deadline,
        "shutdown took {took:?} (deadline {deadline:?})"
    );
    assert_eq!(live, 0);
    assert_eq!(h.engine.forced_closes(), 0);
    for s in &servers {
        let life = lifecycle(&events, *s);
        assert_eq!(life.last().map(String::as_str), Some("Closed(ByUser)"));
        assert_eq!(
            life.iter().filter(|e| *e == "ConnClosed(ByUser)").count(),
            n
        );
    }
    eprintln!("L15: shutdown of 3 x {n} connections took {took:?} (deadline {deadline:?})");
    h.finish();
    drop(peers);
}

// ----- TLS: many connections (ARCHITECTURE §15.3) -----

/// L14 for TLS: a TLS server with `MAX_CLIENTS_MAX` connections, some of them still in their
/// handshake (peers that never send a ClientHello), closes within the close deadline and without
/// the forced path. Each connection's first wake waits for its writer to send close_notify, at
/// most `TLS_CLOSE_NOTIFY_WAIT_MS` (ARCHITECTURE §8.4).
#[test]
#[ignore = "perf: --ignored --test-threads=1 on an idle PC"]
fn tls_close_server_with_1000_connections() {
    const SILENT: usize = 10;
    const WORKERS: usize = 10;
    let n = MAX_CLIENTS_MAX as usize;
    let pki = Pki::new("perf-1000");
    let mut h = Harness::start_alone();
    let before = h.engine.live_threads();
    let mut cfg = tls_server_cfg("127.0.0.1");
    cfg.identity = TlsServerIdentity::Files(pki.server.clone());
    cfg.tcp.max_clients = MAX_CLIENTS_MAX;
    let s = h.open(1, SessionKind::TlsServer(cfg));
    let local = h.wait_open(s);
    // The TLS peers neither read nor close. Their handshakes run on a few threads at once.
    let per_worker = (n - SILENT) / WORKERS;
    let peers: Vec<PeerClient> = thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|_| {
                scope.spawn(|| {
                    (0..per_worker)
                        .map(|_| peer_client(local, &pki))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect()
    });
    let silent: Vec<std::net::TcpStream> = (0..SILENT)
        .map(|_| std::net::TcpStream::connect(local).unwrap())
        .collect();
    h.wait("ConnTls of every TLS peer", patience(), |events| {
        (conn_tls(events, s).len() == n - SILENT).then_some(())
    });
    // Accept, a reader and a writer per TLS connection, a handshake thread per silent peer.
    let all_threads = before + 1 + 2 * (n - SILENT) + SILENT;
    wait_until("socket threads", patience(), || {
        h.engine.live_threads() == all_threads
    });

    let asked = Instant::now();
    h.close(s);
    let (reason, closed_at) = h.wait_closed_nth(s, 1, patience());
    assert_eq!(reason, CloseReason::ByUser);
    let took = closed_at - asked;
    assert!(
        took <= close_deadline(n),
        "{n} TLS connections ({SILENT} in their handshake): Closed after {took:?}"
    );
    assert_eq!(h.engine.forced_closes(), 0);
    assert_eq!(h.engine.live_threads(), before);
    let life = lifecycle(&h.sink.snapshot(), s);
    assert_eq!(
        life.iter().filter(|e| *e == "ConnClosed(ByUser)").count(),
        n - SILENT
    );
    eprintln!(
        "TLS n={n} ({SILENT} in their handshake): Closed {took:?} after Close (deadline {:?})",
        close_deadline(n)
    );
    h.finish();
    drop(peers);
    drop(silent);
}
