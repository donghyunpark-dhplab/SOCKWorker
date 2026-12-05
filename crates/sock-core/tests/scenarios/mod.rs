//! The real-socket scenarios of the engine (ARCHITECTURE §15.2, L1-L28 except L14 and L15),
//! shared by two test binaries:
//! - `loopback.rs` checks results and order. Every result is waited for up to `patience()`, and
//!   the forced path is accepted: under heavy load it can be taken legitimately.
//! - `perf.rs` (ignored unless asked for) runs the same scenarios strictly (`strict()`): the
//!   deadlines of ARCHITECTURE §4, everything ended when `shutdown` returns, and no forced path.
//!
//! They bind only 127.0.0.1 and ::1, port 0. Every scenario with a `Harness` ends with
//! `Harness::finish`, which applies the order checker (L9).

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::common::*;
use sock_core::limits::{
    BACKLOG_POLL_MS, CLOSE_DEADLINE_MS, CONNECT_TIMEOUT_MS_DEFAULT, CONNECT_TIMEOUT_MS_MIN,
    MAX_CLIENTS_MAX, MAX_SEND_BYTES, NOTICE_REPEAT_MS, READ_BUF_BYTES, REPEAT_COUNT_MAX,
    REPEAT_INTERVAL_MS_MAX, REPEAT_INTERVAL_MS_MIN, SHUTDOWN_DEADLINE_MS, SINK_BACKLOG_MAX_BYTES,
    TTL_MAX, UDP_MAX_PAYLOAD, WRITE_CHUNK_BYTES,
};
use sock_core::{
    CloseReason, Command, ConnId, DataChunk, Direction, Engine, ErrorCode, Event, Repeat, SendId,
    SendOutcome, SendTarget, SessionId, SessionState,
};

const MIB: usize = 1 << 20;

fn connected_client(h: &mut Harness, id: u32, host: &str) -> (SessionId, ConnId, TcpStream) {
    let listener = TcpListener::bind(addr(host, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let session = h.open(id, client(host, port));
    let peer = accept_within(&listener, patience());
    h.wait_open(session);
    let conn = h.wait_conns(session, 1)[0].0;
    (session, conn, peer)
}

fn failed_code(outcome: (u32, SendOutcome)) -> ErrorCode {
    match outcome {
        (0, SendOutcome::Failed(error)) => {
            assert!(!error.message.is_empty());
            error.code
        }
        other => panic!("expected SendDone(0, Failed), got {other:?}"),
    }
}

// ----- L1 -----

pub fn l1(host: &str) {
    let mut h = Harness::start();
    let s = h.open(1, server(host));
    let local = h.wait_open(s);
    assert_ne!(local.port(), 0);
    let mut peer = TcpStream::connect(local).unwrap();
    peer.write_all(b"hello").unwrap();
    let (conn, conn_peer) = h.wait_conns(s, 1)[0];
    assert_eq!(conn_peer, peer.local_addr().unwrap());
    h.wait_bytes(s, Some(conn), Direction::Rx, b"hello");
    let send = h.send(s, SendTarget::AllConns, b"world", None);
    assert_eq!(h.wait_send_done(s, send), (1, SendOutcome::Completed));
    assert_eq!(read_exactly(&mut peer, 5, patience()), b"world");
    h.wait_bytes(s, Some(conn), Direction::Tx, b"world");
    let events = h.finish();
    assert_eq!(
        lifecycle(&events, s)[..3],
        ["Opening", "Open", "ConnOpened"]
    );
}

// ----- L2 -----

pub fn l2(host: &str) {
    let mut h = Harness::start();
    let (s, conn, mut peer) = connected_client(&mut h, 1, host);
    let send = h.send(s, SendTarget::Conn(conn), b"ping", None);
    assert_eq!(h.wait_send_done(s, send), (1, SendOutcome::Completed));
    assert_eq!(read_exactly(&mut peer, 4, patience()), b"ping");
    peer.write_all(b"pong").unwrap();
    h.wait_bytes(s, Some(conn), Direction::Rx, b"pong");
    drop(peer);
    assert_eq!(h.wait_closed(s), CloseReason::ByPeer);
    let events = h.finish();
    assert_eq!(
        lifecycle(&events, s),
        [
            "Opening",
            "ConnOpened",
            "Open",
            "SendDone",
            "ConnClosed(ByPeer)",
            "Closed(ByPeer)"
        ]
    );
}

// ----- L3 -----

pub fn l3_connect_refused() {
    for host in HOSTS {
        let port = closed_tcp_port(host);
        let mut h = Harness::start();
        let started = Instant::now();
        let s = h.open(1, client(host, port));
        let (reason, at) = h.wait_closed_nth(s, 1, ms(CONNECT_TIMEOUT_MS_DEFAULT));
        let CloseReason::Failed(error) = reason else {
            panic!("expected Failed, got {reason:?}");
        };
        assert_eq!(error.code, ErrorCode::ConnectRefused);
        let target = addr(host, port);
        assert!(
            error.message.starts_with(&format!("connect {target}: ")),
            "{}",
            error.message
        );
        assert!(error.message.contains("(os error "), "{}", error.message);
        eprintln!(
            "L3 [{host}] refused after {:?}: {}",
            at - started,
            error.message
        );
        let events = h.finish();
        assert_eq!(
            lifecycle(&events, s),
            ["Opening", "Closed(Failed(ConnectRefused))"]
        );
    }
}

// ----- L4 -----

pub fn l4_close_server_with_three_connections() {
    let mut h = Harness::start();
    let before = h.engine.live_threads();
    let s = h.open(1, server("127.0.0.1"));
    let local = h.wait_open(s);
    // The peers neither read nor close: the engine must wake its own blocked threads.
    let peers: Vec<TcpStream> = (0..3).map(|_| TcpStream::connect(local).unwrap()).collect();
    h.wait_conns(s, 3);
    // The accept thread, and a reader and a writer per connection.
    wait_until("socket threads", patience(), || {
        h.engine.live_threads() == before + 1 + 2 * 3
    });
    let asked = Instant::now();
    h.close(s);
    let (reason, closed_at) = h.wait_closed_nth(s, 1, patience());
    assert_eq!(reason, CloseReason::ByUser);
    let took = closed_at - asked;
    if strict() {
        assert!(took <= ms(CLOSE_DEADLINE_MS), "Closed after {took:?}");
    }
    // Closed comes only after the threads have ended.
    h.threads_back_to(before);
    eprintln!("L4: Closed {took:?} after Close");
    let events = h.finish();
    assert_eq!(
        lifecycle(&events, s),
        [
            "Opening",
            "Open",
            "ConnOpened",
            "ConnOpened",
            "ConnOpened",
            "ConnClosed(ByUser)",
            "ConnClosed(ByUser)",
            "ConnClosed(ByUser)",
            "Closed(ByUser)"
        ]
    );
    drop(peers);
}

// ----- L5 -----

pub fn l5(host: &str) {
    let mut h = Harness::start();
    let a = h.open(1, udp(host));
    let b = h.open(2, udp(host));
    let local_a = h.wait_open(a);
    let local_b = h.wait_open(b);

    let first = h.send(a, SendTarget::Datagram(local_b), b"a to b", None);
    assert_eq!(h.wait_send_done(a, first), (1, SendOutcome::Completed));
    let got: DataChunk = h.wait("B's datagram", patience(), |events| {
        chunks(events)
            .find(|c| c.session == b && c.dir == Direction::Rx)
            .cloned()
    });
    assert_eq!(
        (got.peer, got.conn, got.bytes.as_slice()),
        (local_a, None, &b"a to b"[..])
    );

    let closed = addr(host, closed_udp_port(host));
    let lost = h.send(a, SendTarget::Datagram(closed), b"x", None);
    assert_eq!(h.wait_send_done(a, lost), (1, SendOutcome::Completed));
    h.wait("A's datagram to the closed port", patience(), |events| {
        chunks(events)
            .any(|c| c.session == a && c.dir == Direction::Tx && c.peer == closed)
            .then_some(())
    });

    let back = h.send(b, SendTarget::Datagram(local_a), b"b to a", None);
    assert_eq!(h.wait_send_done(b, back), (1, SendOutcome::Completed));
    let got: DataChunk = h.wait("A's datagram", patience(), |events| {
        chunks(events)
            .find(|c| c.session == a && c.dir == Direction::Rx)
            .cloned()
    });
    assert_eq!((got.peer, got.bytes.as_slice()), (local_b, &b"b to a"[..]));

    let events = h.finish();
    let unreachable = notices(&events, a, ErrorCode::PeerUnreachable);
    eprintln!("L5 [{host}] PeerUnreachable notices: {unreachable:?}");
    // A stayed open until the shutdown.
    assert_eq!(
        lifecycle(&events, a).last().map(String::as_str),
        Some("Closed(ByUser)")
    );
}

// ----- L6 -----

pub fn l6_max_clients_one() {
    let mut h = Harness::start();
    let s = h.open(1, server_with("127.0.0.1", 1, false, None));
    let local = h.wait_open(s);
    let first = TcpStream::connect(local).unwrap();
    h.wait_conns(s, 1);
    let mut second = TcpStream::connect(local).unwrap();
    let message = h.wait_notice(s, ErrorCode::MaxClients);
    assert!(
        message.contains(&second.local_addr().unwrap().to_string()),
        "{message}"
    );
    expect_closed(&mut second, patience());
    let events = h.finish();
    let opened = lifecycle(&events, s)
        .iter()
        .filter(|e| *e == "ConnOpened")
        .count();
    assert_eq!(opened, 1);
    drop(first);
}

// ----- L7 -----

pub fn l7_repeat_interval_10_count_5() {
    let mut h = Harness::start();
    let (s, conn, mut peer) = connected_client(&mut h, 1, "127.0.0.1");
    let started = Instant::now();
    let repeat = Repeat {
        interval_ms: 10,
        count: 5,
    };
    let send = h.send(s, SendTarget::Conn(conn), b"tick", Some(repeat));
    assert_eq!(h.wait_send_done(s, send), (5, SendOutcome::Completed));
    let took = started.elapsed();
    let expected = b"tick".repeat(5);
    assert_eq!(
        read_exactly(&mut peer, expected.len(), patience()),
        expected
    );
    h.wait_bytes(s, Some(conn), Direction::Tx, &expected);
    // Tick k is due k × interval after the first, never earlier.
    assert!(took >= ms(4 * 10), "5 ticks took {took:?}");
    eprintln!("L7: 5 ticks in {took:?}");
    let events = h.finish();
    assert_eq!(bytes_of(&events, s, Some(conn), Direction::Tx), expected);
}

// ----- L8 -----

pub fn l8_cancel_endless_repeat() {
    let mut h = Harness::start();
    let (s, conn, _peer) = connected_client(&mut h, 1, "127.0.0.1");
    let repeat = Repeat {
        interval_ms: 10,
        count: 0,
    };
    let send = h.send(s, SendTarget::Conn(conn), b"r", Some(repeat));
    h.wait("a few ticks", patience(), |events| {
        (count_bytes(events, s, Some(conn), Direction::Tx) >= 3).then_some(())
    });
    h.cancel(s, send);
    let (times, outcome) = h.wait_send_done(s, send);
    assert_eq!(outcome, SendOutcome::Cancelled);
    assert!(times >= 3, "times {times}");
    h.finish();
}

// ----- L10 -----

pub fn l10_shutdown_with_open_sessions() {
    let mut h = Harness::start();
    let srv = h.open(1, server("127.0.0.1"));
    let local = h.wait_open(srv);
    let _server_peer = TcpStream::connect(local).unwrap();
    h.wait_conns(srv, 1);
    let (cli, _, _client_peer) = connected_client(&mut h, 2, "::1");
    let u = h.open(3, udp("127.0.0.1"));
    h.wait_open(u);
    let target = UdpSocket::bind(addr("127.0.0.1", 0)).unwrap();
    let repeat = Repeat {
        interval_ms: 10,
        count: 0,
    };
    let endless = h.send(
        u,
        SendTarget::Datagram(target.local_addr().unwrap()),
        b"r",
        Some(repeat),
    );
    h.wait("a UDP tick", patience(), |events| {
        chunks(events)
            .any(|c| c.session == u && c.dir == Direction::Tx)
            .then_some(())
    });
    // Still connecting when the shutdown comes (Windows takes about 2 s to refuse).
    let connecting = h.open(4, client("127.0.0.1", closed_tcp_port("127.0.0.1")));

    let started = Instant::now();
    h.engine.shutdown();
    let took = started.elapsed();
    if strict() {
        assert!(took <= ms(SHUTDOWN_DEADLINE_MS), "shutdown took {took:?}");
    }
    // Once no thread is left, every event has been delivered.
    threads_after_shutdown(&h.engine);
    eprintln!("L10: shutdown took {took:?}");

    let events = h.sink.snapshot();
    for s in [srv, cli, u] {
        assert_eq!(
            lifecycle(&events, s).last().map(String::as_str),
            Some("Closed(ByUser)"),
            "{s:?}"
        );
    }
    let last = lifecycle(&events, connecting);
    #[cfg(windows)]
    assert_eq!(last, ["Opening", "Closed(ByUser)"]);
    #[cfg(not(windows))]
    assert!(last.last().is_some_and(|e| e.starts_with("Closed(")));
    assert_eq!(h.wait_send_done(u, endless).1, SendOutcome::Cancelled);

    // Commands after shutdown are ignored, and a second shutdown returns at once.
    h.submit(Command::Open {
        session: SessionId(9),
        kind: udp("127.0.0.1"),
    });
    h.engine.shutdown();
    assert_eq!(h.sink.snapshot().len(), events.len());
    h.finish();
}

pub fn drop_engine_with_open_sessions() {
    let h = Harness::start();
    let Harness {
        engine,
        sink,
        mut opens,
        sends,
        ..
    } = h;
    let s = SessionId(1);
    opens.insert(s, VecDeque::from([Tag::Server]));
    engine.submit(Command::Open {
        session: s,
        kind: server("127.0.0.1"),
    });
    let local = sink
        .wait_for(patience(), |events| {
            events.iter().find_map(|e| match &e.event {
                Event::SessionState {
                    state: SessionState::Open { local },
                    ..
                } => Some(*local),
                _ => None,
            })
        })
        .unwrap();
    let _peer = TcpStream::connect(local).unwrap();
    sink.wait_for(patience(), |events| {
        events
            .iter()
            .any(|e| matches!(e.event, Event::ConnOpened { .. }))
            .then_some(())
    })
    .unwrap();
    let started = Instant::now();
    drop(engine);
    let took = started.elapsed();
    if strict() {
        assert!(took <= ms(SHUTDOWN_DEADLINE_MS), "drop took {took:?}");
    } else {
        // Under load the drop may stop waiting at its deadline before the emitter has
        // delivered the last events.
        sink.wait_for(patience(), |events| {
            lifecycle(events, s)
                .last()
                .is_some_and(|e| e.starts_with("Closed"))
                .then_some(())
        })
        .expect("Closed after the drop");
    }
    let events = sink.snapshot();
    verify(&events, &opens, &sends);
    assert_eq!(
        lifecycle(&events, s).last().map(String::as_str),
        Some("Closed(ByUser)")
    );
}

// ----- L11 -----

fn pattern_byte(i: usize) -> u8 {
    // Position dependent, so reordered or repeated blocks show up.
    (i % 251) as u8 ^ (i >> 20) as u8
}

pub fn l11_client_sends_32_mib() {
    const TOTAL: usize = 32 * MIB;
    let pattern: Vec<u8> = (0..TOTAL).map(pattern_byte).collect();
    let mut h = Harness::start();
    let (s, conn, mut peer) = connected_client(&mut h, 1, "127.0.0.1");
    let reader = thread::spawn(move || read_exactly(&mut peer, TOTAL, patience()));
    let started = Instant::now();
    let mut sends = Vec::new();
    for k in 0..32 {
        // Keep at most 3 MiB unwritten so the 4 MiB queue never overflows.
        if k >= 3 {
            let needed = (k - 3) * MIB;
            h.wait("Tx progress", patience(), |events| {
                (count_bytes(events, s, Some(conn), Direction::Tx) >= needed).then_some(())
            });
        }
        sends.push(h.send(
            s,
            SendTarget::Conn(conn),
            &pattern[k * MIB..(k + 1) * MIB],
            None,
        ));
    }
    for send in sends {
        assert_eq!(h.wait_send_done(s, send), (1, SendOutcome::Completed));
    }
    let got = reader.join().unwrap();
    let took = started.elapsed();
    assert!(got == pattern, "the peer received different bytes");
    h.wait("all Tx", patience(), |events| {
        (count_bytes(events, s, Some(conn), Direction::Tx) == TOTAL).then_some(())
    });
    eprintln!("L11: 32 MiB in {took:?}");
    let events = h.finish();
    // Rule 4: the Tx chunks are in byte order.
    assert!(
        bytes_of(&events, s, Some(conn), Direction::Tx) == pattern,
        "Tx chunks differ from the data"
    );
}

// ----- L12 -----

pub fn l12_queue_full_against_a_peer_that_does_not_read() {
    let mut h = Harness::start();
    let before = h.engine.live_threads();
    let (s, conn, peer) = connected_client(&mut h, 1, "127.0.0.1");
    let data = vec![0x5a; MAX_SEND_BYTES];
    let mut full_at = None;
    for i in 1..=64 {
        let send = h.send(s, SendTarget::Conn(conn), &data, None);
        match h.wait_send_done(s, send) {
            (1, SendOutcome::Completed) => {}
            (0, SendOutcome::Failed(error)) if error.code == ErrorCode::QueueFull => {
                full_at = Some(i);
                break;
            }
            other => panic!("send {i}: {other:?}"),
        }
    }
    let full_at = full_at.expect("QueueFull within 64 sends");
    // The writer is now blocked in a write that the peer will never drain. Close must still
    // end every thread in time.
    let asked = Instant::now();
    h.close(s);
    let (reason, closed_at) = h.wait_closed_nth(s, 1, patience());
    assert_eq!(reason, CloseReason::ByUser);
    let took = closed_at - asked;
    if strict() {
        assert!(took <= ms(CLOSE_DEADLINE_MS), "Closed after {took:?}");
    }
    h.threads_back_to(before);
    eprintln!(
        "L12: QueueFull at send {full_at}; Closed {took:?} after Close with a blocked writer"
    );
    h.finish();
    drop(peer);
}

// ----- L13 -----

pub fn l13_send_rejections_have_their_codes() {
    let mut h = Harness::start();
    let all = SendTarget::AllConns;

    let send = h.send(SessionId(99), all, b"x", None);
    assert_eq!(
        failed_code(h.wait_send_done(SessionId(99), send)),
        ErrorCode::SessionNotFound
    );

    // Not open: a client that is still connecting (Windows takes about 2 s to refuse).
    let connecting = h.open(1, client("127.0.0.1", closed_tcp_port("127.0.0.1")));
    let send = h.send(connecting, all, b"x", None);
    let code = failed_code(h.wait_send_done(connecting, send));
    #[cfg(windows)]
    assert_eq!(code, ErrorCode::NotConnected);
    #[cfg(not(windows))]
    assert!(matches!(
        code,
        ErrorCode::NotConnected | ErrorCode::SessionNotFound
    ));

    let srv = h.open(2, server("127.0.0.1"));
    let local = h.wait_open(srv);
    let datagram = SendTarget::Datagram(local);
    let send = h.send(srv, datagram, b"x", None);
    assert_eq!(
        failed_code(h.wait_send_done(srv, send)),
        ErrorCode::BadTarget
    );
    let send = h.send(srv, SendTarget::Conn(ConnId(u64::MAX)), b"x", None);
    assert_eq!(
        failed_code(h.wait_send_done(srv, send)),
        ErrorCode::NoSuchConn
    );
    let send = h.send(srv, all, &vec![0; MAX_SEND_BYTES + 1], None);
    assert_eq!(
        failed_code(h.wait_send_done(srv, send)),
        ErrorCode::DataTooLarge
    );
    let send = h.send(srv, all, b"x", None);
    assert_eq!(
        failed_code(h.wait_send_done(srv, send)),
        ErrorCode::NotConnected
    );

    let mut peer = TcpStream::connect(local).unwrap();
    let conn = h.wait_conns(srv, 1)[0].0;
    let out_of_range = [
        Repeat {
            interval_ms: REPEAT_INTERVAL_MS_MIN - 1,
            count: 2,
        },
        Repeat {
            interval_ms: REPEAT_INTERVAL_MS_MAX + 1,
            count: 2,
        },
        Repeat {
            interval_ms: REPEAT_INTERVAL_MS_MIN,
            count: REPEAT_COUNT_MAX + 1,
        },
    ];
    for repeat in out_of_range {
        let send = h.send(srv, SendTarget::Conn(conn), b"x", Some(repeat));
        assert_eq!(
            failed_code(h.wait_send_done(srv, send)),
            ErrorCode::Io,
            "{repeat:?}"
        );
    }
    // The limits themselves are accepted.
    let send = h.send(srv, SendTarget::Conn(conn), &vec![7; MAX_SEND_BYTES], None);
    assert_eq!(h.wait_send_done(srv, send), (1, SendOutcome::Completed));
    assert_eq!(
        read_exactly(&mut peer, MAX_SEND_BYTES, patience()),
        vec![7; MAX_SEND_BYTES]
    );

    let u = h.open(3, udp("127.0.0.1"));
    let local_u = h.wait_open(u);
    for target in [SendTarget::Conn(conn), all] {
        let send = h.send(u, target, b"x", None);
        assert_eq!(failed_code(h.wait_send_done(u, send)), ErrorCode::BadTarget);
    }
    let send = h.send(
        u,
        SendTarget::Datagram(local_u),
        &vec![0; UDP_MAX_PAYLOAD + 1],
        None,
    );
    assert_eq!(
        failed_code(h.wait_send_done(u, send)),
        ErrorCode::DataTooLarge
    );
    let send = h.send(
        u,
        SendTarget::Datagram(local_u),
        &vec![3; UDP_MAX_PAYLOAD],
        None,
    );
    assert_eq!(h.wait_send_done(u, send), (1, SendOutcome::Completed));
    h.wait_bytes(u, None, Direction::Rx, &vec![3; UDP_MAX_PAYLOAD]);

    h.close(connecting);
    h.wait_closed(connecting);
    // A reply to a command for a closed session (the exception to rule 1).
    let send = h.send(connecting, all, b"x", None);
    assert_eq!(
        failed_code(h.wait_send_done(connecting, send)),
        ErrorCode::SessionNotFound
    );
    h.finish();
}

// ----- other command rules -----

pub fn notices_for_other_commands() {
    let mut h = Harness::start();
    let srv = h.open(1, server("127.0.0.1"));
    h.wait_open(srv);
    let u = h.open(2, udp("127.0.0.1"));
    h.wait_open(u);

    h.submit(Command::Open {
        session: srv,
        kind: udp("127.0.0.1"),
    });
    assert!(
        h.wait_notice(srv, ErrorCode::SessionExists)
            .contains("session 1")
    );
    h.close(SessionId(77));
    h.wait_notice(SessionId(77), ErrorCode::SessionNotFound);
    h.disconnect(u, ConnId(1));
    h.wait_notice(u, ErrorCode::BadTarget);
    h.disconnect(srv, ConnId(u64::MAX));
    h.wait_notice(srv, ErrorCode::NoSuchConn);
    h.disconnect(SessionId(78), ConnId(1));
    h.wait_notice(SessionId(78), ErrorCode::SessionNotFound);
    // Unknown SendId: nothing. The marker after it shows that nothing came before it.
    h.cancel(srv, SendId(12345));
    h.close(SessionId(79));
    h.wait_notice(SessionId(79), ErrorCode::SessionNotFound);

    // Settings out of range: Opening → Closed(Failed(Io)).
    let bad = [
        (
            3,
            client_with("127.0.0.1", 1, CONNECT_TIMEOUT_MS_MIN - 1, false, None),
        ),
        (
            4,
            server_with("127.0.0.1", MAX_CLIENTS_MAX + 1, false, None),
        ),
        (5, server_with("127.0.0.1", 0, false, None)),
        (6, udp_with("127.0.0.1", Some(TTL_MAX + 1))),
        (7, udp_with("127.0.0.1", Some(0))),
    ];
    for (id, kind) in bad {
        let s = h.open(id, kind);
        match h.wait_closed(s) {
            CloseReason::Failed(error) => {
                assert_eq!(error.code, ErrorCode::Io, "{}", error.message)
            }
            other => panic!("session {id}: {other:?}"),
        }
    }
    let events = h.finish();
    assert!(!events.iter().any(|e| matches!(
        e.event,
        Event::SendDone {
            send: SendId(12345),
            ..
        }
    )));
    assert_eq!(
        lifecycle(&events, srv)
            .iter()
            .filter(|e| *e == "Opening")
            .count(),
        1
    );
}

pub fn server_disconnect_and_peer_close() {
    let mut h = Harness::start();
    let s = h.open(1, server("127.0.0.1"));
    let local = h.wait_open(s);
    let mut first = TcpStream::connect(local).unwrap();
    let first_local = first.local_addr().unwrap();
    let mut second = TcpStream::connect(local).unwrap();
    let conns = h.wait_conns(s, 2);
    let find = |peer| conns.iter().find(|c| c.1 == peer).unwrap().0;
    let (k1, k2) = (find(first_local), find(second.local_addr().unwrap()));

    h.disconnect(s, k1);
    assert_eq!(h.wait_conn_closed(s, k1), CloseReason::ByUser);
    expect_closed(&mut first, patience());
    let send = h.send(s, SendTarget::Conn(k2), b"still here", None);
    assert_eq!(h.wait_send_done(s, send), (1, SendOutcome::Completed));
    assert_eq!(read_exactly(&mut second, 10, patience()), b"still here");
    h.disconnect(s, k1);
    h.wait_notice(s, ErrorCode::NoSuchConn);

    drop(second);
    assert_eq!(h.wait_conn_closed(s, k2), CloseReason::ByPeer);
    // The server stays open.
    let again = TcpStream::connect(local).unwrap();
    h.wait_conns(s, 3);
    let events = h.finish();
    assert_eq!(
        lifecycle(&events, s).last().map(String::as_str),
        Some("Closed(ByUser)")
    );
    drop(again);
}

pub fn client_disconnect_closes_the_session() {
    let mut h = Harness::start();
    let (s, conn, mut peer) = connected_client(&mut h, 1, "127.0.0.1");
    h.disconnect(s, conn);
    assert_eq!(h.wait_closed(s), CloseReason::ByUser);
    expect_closed(&mut peer, patience());
    let events = h.finish();
    assert_eq!(
        lifecycle(&events, s),
        [
            "Opening",
            "ConnOpened",
            "Open",
            "ConnClosed(ByUser)",
            "Closed(ByUser)"
        ]
    );
}

pub fn peer_reset_fails_the_connection() {
    let mut h = Harness::start();
    let s = h.open(1, server("127.0.0.1"));
    let local = h.wait_open(s);
    let peer = TcpStream::connect(local).unwrap();
    let conn = h.wait_conns(s, 1)[0].0;
    let send = h.send(s, SendTarget::Conn(conn), b"unread", None);
    assert_eq!(h.wait_send_done(s, send), (1, SendOutcome::Completed));
    // Closing with unread data makes the peer's side send RST.
    let mut buf = [0u8; 6];
    peer.set_read_timeout(Some(patience())).unwrap();
    assert_eq!(peer.peek(&mut buf).unwrap(), 6);
    drop(peer);
    match h.wait_conn_closed(s, conn) {
        CloseReason::Failed(error) => {
            assert_eq!(error.code, ErrorCode::ConnectionReset, "{}", error.message);
            assert!(error.message.starts_with("read from "), "{}", error.message);
        }
        other => panic!("expected Failed, got {other:?}"),
    }
    h.finish();
}

pub fn close_while_connecting_does_not_wait() {
    let mut h = Harness::start();
    let before = h.engine.live_threads();
    let s = h.open(1, client("127.0.0.1", closed_tcp_port("127.0.0.1")));
    let asked = Instant::now();
    h.close(s);
    let (reason, at) = h.wait_closed_nth(s, 1, patience());
    #[cfg(windows)]
    {
        assert_eq!(reason, CloseReason::ByUser);
        if strict() {
            assert!(at - asked <= ms(CLOSE_DEADLINE_MS), "{:?}", at - asked);
        }
    }
    #[cfg(not(windows))]
    let _ = (reason, at, asked);
    // The connect thread is not counted.
    assert_eq!(h.engine.live_threads(), before);
    h.finish();
}

pub fn reopen_same_session_id() {
    let mut h = Harness::start();
    let s = h.open(5, udp("127.0.0.1"));
    h.wait_open(s);
    h.close(s);
    h.wait_closed(s);
    let s = h.open(5, udp("::1"));
    let local = h.wait("second Open", patience(), |events| {
        events
            .iter()
            .filter_map(|e| match &e.event {
                Event::SessionState {
                    state: SessionState::Open { local },
                    ..
                } => Some(*local),
                _ => None,
            })
            .nth(1)
    });
    assert!(local.is_ipv6());
    let send = h.send(s, SendTarget::Datagram(local), b"me", None);
    assert_eq!(h.wait_send_done(s, send), (1, SendOutcome::Completed));
    h.wait_bytes(s, None, Direction::Rx, b"me");
    let events = h.finish();
    assert_eq!(
        lifecycle(&events, s)
            .iter()
            .filter(|e| *e == "Opening")
            .count(),
        2
    );
}

pub fn empty_data() {
    let mut h = Harness::start();
    let (s, conn, mut peer) = connected_client(&mut h, 1, "127.0.0.1");
    let send = h.send(s, SendTarget::Conn(conn), b"", None);
    assert_eq!(h.wait_send_done(s, send), (1, SendOutcome::Completed));
    let send = h.send(s, SendTarget::Conn(conn), b"z", None);
    assert_eq!(h.wait_send_done(s, send), (1, SendOutcome::Completed));
    assert_eq!(read_exactly(&mut peer, 1, patience()), b"z");

    let a = h.open(2, udp("127.0.0.1"));
    let b = h.open(3, udp("127.0.0.1"));
    let local_a = h.wait_open(a);
    let local_b = h.wait_open(b);
    let send = h.send(a, SendTarget::Datagram(local_b), b"", None);
    assert_eq!(h.wait_send_done(a, send), (1, SendOutcome::Completed));
    let got: DataChunk = h.wait("empty datagram", patience(), |events| {
        chunks(events)
            .find(|c| c.session == b && c.dir == Direction::Rx)
            .cloned()
    });
    assert_eq!((got.peer, got.bytes.len()), (local_a, 0));

    let events = h.finish();
    // No Tx chunk for the empty TCP send.
    let tx: Vec<usize> = chunks(&events)
        .filter(|c| c.session == s && c.dir == Direction::Tx)
        .map(|c| c.bytes.len())
        .collect();
    assert_eq!(tx, [1]);
}

pub fn all_conns_sends_to_each_and_skips_a_full_one() {
    let mut h = Harness::start();
    let s = h.open(1, server("127.0.0.1"));
    let local = h.wait_open(s);
    let lazy = TcpStream::connect(local).unwrap();
    let lazy_local = lazy.local_addr().unwrap();
    let mut busy = TcpStream::connect(local).unwrap();
    let conns = h.wait_conns(s, 2);
    let lazy_conn = conns.iter().find(|c| c.1 == lazy_local).unwrap().0;
    let busy_conn = conns.iter().find(|c| c.1 != lazy_local).unwrap().0;

    let send = h.send(s, SendTarget::AllConns, b"hi", None);
    assert_eq!(h.wait_send_done(s, send), (1, SendOutcome::Completed));
    h.wait_bytes(s, Some(lazy_conn), Direction::Tx, b"hi");
    h.wait_bytes(s, Some(busy_conn), Direction::Tx, b"hi");
    assert_eq!(read_exactly(&mut busy, 2, patience()), b"hi");

    // `busy` keeps reading; `lazy` never does, so only its queue fills up.
    let drain = thread::spawn(move || {
        let mut buf = vec![0u8; 1 << 16];
        let mut total = 0usize;
        busy.set_read_timeout(Some(patience())).unwrap();
        while let Ok(n) = std::io::Read::read(&mut busy, &mut buf) {
            if n == 0 {
                break;
            }
            total += n;
        }
        total
    });
    let data = vec![1u8; MAX_SEND_BYTES];
    let mut full = false;
    for _ in 0..64 {
        let send = h.send(s, SendTarget::AllConns, &data, None);
        // A full connection is skipped; the tick still counts.
        assert_eq!(h.wait_send_done(s, send), (1, SendOutcome::Completed));
        if !notices(&h.sink.snapshot(), s, ErrorCode::QueueFull).is_empty() {
            full = true;
            break;
        }
    }
    assert!(full, "no QueueFull notice within 64 sends");
    let message = h.wait_notice(s, ErrorCode::QueueFull);
    assert!(message.contains(&format!("#{}", lazy_conn.0)), "{message}");
    h.finish();
    let drained = drain.join().unwrap();
    assert!(drained > 0);
    drop(lazy);
}

/// TTL applies to IPv4 only, the same on every OS (ARCHITECTURE §5.8): on IPv6 each socket gets a
/// Notice{Io} and the session goes on; on IPv4 the TTL is set without one.
pub fn ttl_on_ipv6_is_a_notice() {
    let mut h = Harness::start();
    let not_applied = |message: String| {
        assert!(
            message.contains("set ttl 64") && message.contains("IPv4 only"),
            "{message}"
        );
    };
    // UDP: the session opens, with a notice.
    let u6 = h.open(1, udp_with("::1", Some(64)));
    h.wait_open(u6);
    not_applied(h.wait_notice(u6, ErrorCode::Io));
    // Server: each connection gets a notice and still works. nodelay applies.
    let srv = h.open(2, server_with("::1", MAX_CLIENTS_MAX, true, Some(64)));
    let local = h.wait_open(srv);
    let mut peer = TcpStream::connect(local).unwrap();
    let conn = h.wait_conns(srv, 1)[0].0;
    not_applied(h.wait_notice(srv, ErrorCode::Io));
    let send = h.send(srv, SendTarget::Conn(conn), b"ok", None);
    assert_eq!(h.wait_send_done(srv, send), (1, SendOutcome::Completed));
    assert_eq!(read_exactly(&mut peer, 2, patience()), b"ok");
    // Client: the same for its connection.
    let listener = TcpListener::bind(addr("::1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let c6 = h.open(
        3,
        client_with("::1", port, CONNECT_TIMEOUT_MS_DEFAULT, false, Some(64)),
    );
    let accepted = accept_within(&listener, patience());
    h.wait_open(c6);
    not_applied(h.wait_notice(c6, ErrorCode::Io));
    // IPv4 takes the TTL without a notice: a UDP socket and a server connection.
    let u4 = h.open(4, udp_with("127.0.0.1", Some(64)));
    h.wait_open(u4);
    let s4 = h.open(
        5,
        server_with("127.0.0.1", MAX_CLIENTS_MAX, false, Some(64)),
    );
    let local4 = h.wait_open(s4);
    let peer4 = TcpStream::connect(local4).unwrap();
    h.wait_conns(s4, 1);
    // `finish` has every event delivered, so a late notice would be seen.
    let events = h.finish();
    assert!(notices(&events, u4, ErrorCode::Io).is_empty());
    assert!(notices(&events, s4, ErrorCode::Io).is_empty());
    assert_eq!(
        lifecycle(&events, u6)[..3],
        ["Opening", "Open", "Notice(Io)"]
    );
    drop((peer, accepted, peer4));
}

pub fn engine_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<Engine>();
    let sink = Arc::new(Collector::default());
    let engine = Engine::new(sink.clone());
    engine.submit(Command::Open {
        session: SessionId(1),
        kind: udp("127.0.0.1"),
    });
    // Moved to another thread, which shuts it down there.
    let live = thread::spawn(move || {
        engine.shutdown();
        threads_after_shutdown(&engine);
        engine.live_threads()
    })
    .join()
    .unwrap();
    assert_eq!(live, 0);
    let opens = HashMap::from([(SessionId(1), VecDeque::from([Tag::Udp]))]);
    verify(&sink.snapshot(), &opens, &[]);
}

// ----- L16: a cancelled write -----

pub fn l16(disconnect: bool) {
    let mut h = Harness::start();
    let s = h.open(1, server("127.0.0.1"));
    let local = h.wait_open(s);
    let mut peer = TcpStream::connect(local).unwrap();
    let conn = h.wait_conns(s, 1)[0].0;
    let data = vec![0x5a; MAX_SEND_BYTES];
    let mut full = false;
    for _ in 0..64 {
        let send = h.send(s, SendTarget::Conn(conn), &data, None);
        match h.wait_send_done(s, send) {
            (1, SendOutcome::Completed) => {}
            (0, SendOutcome::Failed(error)) if error.code == ErrorCode::QueueFull => {
                full = true;
                break;
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(full, "QueueFull within 64 sends");
    // The writer is blocked in a write the peer does not drain.
    if disconnect {
        h.disconnect(s, conn);
    } else {
        h.close(s);
    }
    h.wait_conn_closed(s, conn);
    // Now the peer takes everything that reached it.
    let received = expect_closed(&mut peer, patience());
    // Strictly the forced path fails the scenario anyway (in `finish`).
    let forced = h.engine.forced_closes() > 0;
    let events = h.finish();
    let tx = count_bytes(&events, s, Some(conn), Direction::Tx);
    let extra = received
        .checked_sub(tx)
        .expect("the peer got less than the Tx chunks say");
    let warned = notices(&events, s, ErrorCode::Io)
        .iter()
        .any(|m| m.contains("cancelled while closing"));
    assert!(
        extra <= WRITE_CHUNK_BYTES,
        "{extra} bytes reached the peer without a Tx chunk"
    );
    if extra > 0 {
        // A writer given up on through the forced path loses its late Notice with the rest of
        // its output (nothing may follow ConnClosed); the forced path's own Notice says so.
        assert!(
            warned || forced,
            "{extra} bytes without a Tx chunk and no Notice"
        );
    }
    eprintln!(
        "L16 {}: peer got {received} bytes, Tx chunks {tx}, difference {extra}, Notice {warned}",
        if disconnect { "Disconnect" } else { "Close" }
    );
}

// ----- L17: flow control -----

fn flow_byte(i: usize) -> u8 {
    (i % 253) as u8 ^ (i >> 16) as u8
}

pub fn l17_slow_sink_stops_tcp_reading() {
    const TOTAL: usize = 64 * MIB;
    let mut h = Harness::start();
    // The receiver takes nothing in until told: its backlog grows with every Rx byte.
    h.sink.fall_behind();
    let s = h.open(1, server("127.0.0.1"));
    let local = h.wait_open(s);
    let mut peer = TcpStream::connect(local).unwrap();
    let conn = h.wait_conns(s, 1)[0].0;
    let written = Arc::new(AtomicUsize::new(0));
    let writer = {
        let written = written.clone();
        thread::spawn(move || {
            let mut block = vec![0u8; MIB];
            for k in 0..TOTAL / MIB {
                for (j, b) in block.iter_mut().enumerate() {
                    *b = flow_byte(k * MIB + j);
                }
                peer.write_all(&block).unwrap();
                written.fetch_add(MIB, Ordering::SeqCst);
            }
            peer
        })
    };
    // The engine reads until the receiver is SINK_BACKLOG_MAX_BYTES behind, then stops.
    wait_until("the backlog limit", patience(), || {
        h.sink.rx_seen() >= SINK_BACKLOG_MAX_BYTES
    });
    let poll = ms(BACKLOG_POLL_MS) * 10;
    // Both modes wait, up to `patience()`, until the peer's count holds still for one poll
    // interval. How long the peer goes on filling kernel buffers is a property of the kernel,
    // not an engine deadline: Linux grows them on demand (tcp_rmem/tcp_wmem autotuning), by MiBs
    // under load (ARCHITECTURE §15.2). Strict mode additionally requires the count to hold
    // still for one more poll once it has settled.
    let deadline = Instant::now() + patience();
    let mut last = written.load(Ordering::SeqCst);
    loop {
        thread::sleep(poll);
        let now = written.load(Ordering::SeqCst);
        if now == last {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the peer kept writing for {:?}: {now} of {TOTAL}",
            patience()
        );
        last = now;
    }
    let peer_then = last;
    if strict() {
        thread::sleep(poll);
    }
    let held = h.sink.rx_seen();
    let peer_now = written.load(Ordering::SeqCst);
    assert!(
        held <= SINK_BACKLOG_MAX_BYTES + READ_BUF_BYTES,
        "the engine read {held} bytes while the receiver was behind"
    );
    assert!(peer_now < TOTAL, "the peer was never slowed down");
    if strict() {
        assert_eq!(peer_now, peer_then, "the peer kept writing");
    }
    eprintln!(
        "L17: stopped after {held} bytes (limit {SINK_BACKLOG_MAX_BYTES}); the peer stuck at {peer_now} of {TOTAL}"
    );
    // The receiver catches up: reading goes on and nothing is lost.
    h.sink.catch_up();
    h.wait("all data", patience(), |events| {
        (count_bytes(events, s, Some(conn), Direction::Rx) == TOTAL).then_some(())
    });
    let peer = writer.join().unwrap();
    let events = h.finish();
    let got = bytes_of(&events, s, Some(conn), Direction::Rx);
    assert!(
        got.iter().enumerate().all(|(i, b)| *b == flow_byte(i)),
        "data lost or reordered"
    );
    drop(peer);
}

// ----- L18: UDP Close and TCP Disconnect deadlines -----

pub fn l18_udp_close_and_tcp_disconnect_deadlines() {
    let mut h = Harness::start();
    let before = h.engine.live_threads();
    let u = h.open(1, udp("127.0.0.1"));
    h.wait_open(u);
    wait_until("UDP threads", patience(), || {
        h.engine.live_threads() == before + 2
    });
    let asked = Instant::now();
    h.close(u);
    let (_, closed_at) = h.wait_closed_nth(u, 1, patience());
    let udp_took = closed_at - asked;
    if strict() {
        assert!(udp_took <= close_deadline(0), "UDP Close took {udp_took:?}");
    }
    h.threads_back_to(before);

    let s = h.open(2, server("127.0.0.1"));
    let local = h.wait_open(s);
    let peer = TcpStream::connect(local).unwrap();
    let conn = h.wait_conns(s, 1)[0].0;
    wait_until("connection threads", patience(), || {
        h.engine.live_threads() == before + 3
    });
    let asked = Instant::now();
    h.disconnect(s, conn);
    let closed_at = h.wait("ConnClosed", patience(), |events| {
        events.iter().find_map(|e| match &e.event {
            Event::ConnClosed { conn: c, .. } if *c == conn => Some(e.at),
            _ => None,
        })
    });
    let tcp_took = closed_at - asked;
    if strict() {
        assert!(
            tcp_took <= close_deadline(1),
            "Disconnect took {tcp_took:?}"
        );
    }
    h.threads_back_to(before + 1);
    eprintln!("L18: UDP Close {udp_took:?}, TCP Disconnect {tcp_took:?}");
    h.finish();
    drop(peer);
}

// ----- L19: merged notices -----

pub fn l19_repeated_notices_are_merged() {
    let mut h = Harness::start();
    let a = h.open(1, udp("127.0.0.1"));
    h.wait_open(a);
    // Each send fails at once with PermissionDenied, on Linux and Windows alike: the broadcast
    // address with broadcast off (ARCHITECTURE §3.5). The UDP writer reports it as a notice and the
    // session stays open. A closed port does not do: Linux reports no ICMP port unreachable to
    // an unconnected UDP socket.
    let denied = addr("255.255.255.255", 9);
    let repeat = Repeat {
        interval_ms: REPEAT_INTERVAL_MS_MIN,
        count: 30,
    };
    let asked = Instant::now();
    let send = h.send(a, SendTarget::Datagram(denied), b"x", Some(repeat));
    assert_eq!(h.wait_send_done(a, send), (30, SendOutcome::Completed));
    // How long the 30 sends took to be queued (for the messages below); a failed send has no Tx
    // chunk to time.
    let span = h.wait("SendDone", patience(), |events| {
        events.iter().find_map(|e| match &e.event {
            Event::SendDone { send: sid, .. } if *sid == send => Some(e.at - asked),
            _ => None,
        })
    });
    let merged = if strict() {
        // The first window lets the first notice through. When it runs out, the last one
        // dropped goes out by itself, counting the ones dropped before it; nothing more is sent
        // for it (ARCHITECTURE §5.2).
        let first = h.wait_notice(a, ErrorCode::PermissionDenied);
        assert_eq!(similar_count(&first), None, "{first:?}");
        let second = h.wait(
            "the notice at the end of the first window",
            patience(),
            |events| {
                notices(events, a, ErrorCode::PermissionDenied)
                    .get(1)
                    .cloned()
            },
        );
        let merged: usize = similar_count(&second).unwrap_or_else(|| {
            panic!("no (+N similar) in {second:?}; the 30 sends were queued over {span:?}")
        });
        assert!(merged >= 1);
        // The 30 were sent within the first window, so the second one left nothing behind: the
        // window it began runs out without another.
        thread::sleep(ms(NOTICE_REPEAT_MS));
        let both = notices(&h.sink.snapshot(), a, ErrorCode::PermissionDenied);
        assert_eq!(
            both.len(),
            2,
            "{both:?}; the 30 sends were queued over {span:?}"
        );
        // One more after that window passes at once and counts nothing.
        let more = h.send(a, SendTarget::Datagram(denied), b"y", None);
        assert_eq!(h.wait_send_done(a, more), (1, SendOutcome::Completed));
        let third = h.wait("the next notice", patience(), |events| {
            notices(events, a, ErrorCode::PermissionDenied)
                .get(2)
                .cloned()
        });
        assert_eq!(similar_count(&third), None, "{third:?}");
        merged
    } else {
        // How many notices pass in the first window depends on how fast the 30 were sent, so
        // only the merging is checked: once a window has run out, the last notice dropped in it
        // goes out counting the ones before it, or the next one does if it comes first. Under
        // load the 30 can spread over windows that drop at most one each (no count), so one
        // more is sent a window apart, up to `patience()` (ARCHITECTURE §15.2).
        let deadline = Instant::now() + patience();
        loop {
            let found = notices(&h.sink.snapshot(), a, ErrorCode::PermissionDenied)
                .iter()
                .find_map(|message| similar_count(message));
            if let Some(merged) = found {
                break merged;
            }
            assert!(
                Instant::now() < deadline,
                "no (+N similar) notice within {:?}: {:?}",
                patience(),
                notices(&h.sink.snapshot(), a, ErrorCode::PermissionDenied)
            );
            thread::sleep(ms(NOTICE_REPEAT_MS));
            let more = h.send(a, SendTarget::Datagram(denied), b"y", None);
            assert_eq!(h.wait_send_done(a, more), (1, SendOutcome::Completed));
        }
    };
    assert!(merged >= 1, "(+{merged} similar)");
    let events = h.finish();
    let sent = chunks(&events)
        .filter(|c| c.session == a && c.dir == Direction::Tx)
        .count();
    assert_eq!(sent, 0, "a send to the broadcast address went out");
    // Never two notices of one kind within a window. Measured on the sink's arrival times,
    // which load can shift, so only checked strictly; the rule itself is checked with given
    // times in `net::emitter`'s unit test.
    let times: Vec<Instant> = events
        .iter()
        .filter(|s| {
            matches!(&s.event, Event::Notice { session: Some(id), error }
                if *id == a && error.code == ErrorCode::PermissionDenied)
        })
        .map(|s| s.at)
        .collect();
    let gaps: Vec<Duration> = times.windows(2).map(|w| w[1] - w[0]).collect();
    if strict() {
        for gap in &gaps {
            assert!(*gap >= ms(NOTICE_REPEAT_MS), "notices {gaps:?} apart");
        }
    }
    eprintln!(
        "L19: 30 sends to {denied} (broadcast off) over {span:?}; {} notices {gaps:?} apart, one says (+{merged} similar)",
        times.len()
    );
}

/// N of a notice that ends in "(+N similar)".
fn similar_count(message: &str) -> Option<usize> {
    message
        .rsplit_once("(+")
        .and_then(|(_, rest)| rest.strip_suffix(" similar)"))
        .and_then(|n| n.parse().ok())
}

// ----- L21: repeat spacing -----

pub fn l21_repeat_ticks_keep_their_spacing() {
    // Alone, so the timing is not disturbed by other tests. The stall case (falling more than
    // an interval behind) is checked with made-up times in `net::control`'s unit test, since
    // the control thread cannot be stalled from outside.
    let mut h = Harness::start_alone();
    let u = h.open(1, udp("127.0.0.1"));
    let local = h.wait_open(u);
    let interval = REPEAT_INTERVAL_MS_MIN * 10;
    let count = 6;
    let repeat = Repeat {
        interval_ms: interval,
        count,
    };
    let send = h.send(u, SendTarget::Datagram(local), b"t", Some(repeat));
    assert_eq!(h.wait_send_done(u, send), (count, SendOutcome::Completed));
    h.wait("all ticks", patience(), |events| {
        let n = chunks(events)
            .filter(|c| c.session == u && c.dir == Direction::Tx)
            .count();
        (n == count as usize).then_some(())
    });
    let events = h.finish();
    let times: Vec<SystemTime> = chunks(&events)
        .filter(|c| c.session == u && c.dir == Direction::Tx)
        .map(|c| c.at)
        .collect();
    let gaps: Vec<Duration> = times
        .windows(2)
        .map(|w| w[1].duration_since(w[0]).unwrap_or_default())
        .collect();
    for gap in &gaps {
        // No burst: the lower bound always; the upper bound strictly.
        assert!(
            *gap >= ms(interval / 2),
            "gaps {gaps:?} (interval {interval} ms)"
        );
        if strict() {
            assert!(
                *gap <= ms(interval * 3 / 2),
                "gaps {gaps:?} (interval {interval} ms)"
            );
        }
    }
    eprintln!("L21: gaps {gaps:?} for interval {interval} ms");
}

// ----- L22-L27: the local (source) address and port (ARCHITECTURE §5.7) -----
//
// Whenever a local port is given, the local address is 127.0.0.1 or ::1 as well, so nothing
// binds an unspecified address (ARCHITECTURE §15.5).

/// The `local` of the session's first ConnOpened.
fn conn_local(events: &[Stamped], session: SessionId) -> Option<SocketAddr> {
    events.iter().find_map(|s| match &s.event {
        Event::ConnOpened {
            session: id, local, ..
        } if *id == session => Some(*local),
        _ => None,
    })
}

/// The first Open (None) or Closed (Some) of the session, and when it arrived.
fn open_or_closed(
    h: &Harness,
    session: SessionId,
    limit: Duration,
) -> (Option<CloseReason>, Instant) {
    h.wait("Open or Closed", limit, |events| {
        events.iter().find_map(|s| match &s.event {
            Event::SessionState {
                session: id, state, ..
            } if *id == session => match state {
                SessionState::Opening => None,
                SessionState::Open { .. } => Some((None, s.at)),
                SessionState::Closed { reason } => Some((Some(reason.clone()), s.at)),
            },
            _ => None,
        })
    })
}

/// The error of a session that closed with Failed, checked against the expected code.
fn failed_with(reason: CloseReason, code: ErrorCode) -> String {
    match reason {
        CloseReason::Failed(error) => {
            assert_eq!(error.code, code, "{}", error.message);
            error.message
        }
        other => panic!("expected Failed({code:?}), got {other:?}"),
    }
}

/// A client session connected from `host`:`local_port` to a std listener, with one exchange
/// each way. Returns the connection and the accepted peer.
fn exchange_from_port(
    h: &mut Harness,
    id: u32,
    listener: &TcpListener,
    host: &str,
    local_port: u16,
) -> (SessionId, ConnId, TcpStream) {
    let port = listener.local_addr().unwrap().port();
    let s = h.open(id, client_from(host, port, Some(host), local_port));
    let mut peer = accept_within(listener, patience());
    let local = h.wait_open(s);
    let (conn, conn_peer) = h.wait_conns(s, 1)[0];
    let fixed = addr(host, local_port);
    assert_eq!(peer.peer_addr().unwrap(), fixed);
    assert_eq!(local, fixed);
    assert_eq!(conn_local(&h.sink.snapshot(), s), Some(fixed));
    assert_eq!(conn_peer, listener.local_addr().unwrap());
    let send = h.send(s, SendTarget::Conn(conn), b"from a fixed port", None);
    assert_eq!(h.wait_send_done(s, send), (1, SendOutcome::Completed));
    assert_eq!(
        read_exactly(&mut peer, 17, patience()),
        b"from a fixed port"
    );
    peer.write_all(b"back").unwrap();
    h.wait_bytes(s, Some(conn), Direction::Rx, b"back");
    (s, conn, peer)
}

/// L22: a fixed local port.
pub fn l22(host: &str) {
    let mut h = Harness::start();
    let listener = TcpListener::bind(addr(host, 0)).unwrap();
    let local_port = closed_tcp_port(host);
    let (s, _, peer) = exchange_from_port(&mut h, 1, &listener, host, local_port);
    let events = h.finish();
    assert_eq!(
        lifecycle(&events, s),
        [
            "Opening",
            "ConnOpened",
            "Open",
            "SendDone",
            "ConnClosed(ByUser)",
            "Closed(ByUser)"
        ]
    );
    drop(peer);
}

/// L23: a fixed local address, the port picked by the OS.
pub fn l23_fixed_local_address() {
    let mut h = Harness::start();
    let mut peers = Vec::new();
    for (id, host) in (1..).zip(HOSTS) {
        let listener = TcpListener::bind(addr(host, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let s = h.open(id, client_from(host, port, Some(host), 0));
        let peer = accept_within(&listener, patience());
        let local = h.wait_open(s);
        assert_eq!(local.ip(), addr(host, 0).ip());
        assert_ne!(local.port(), 0);
        assert_eq!(peer.peer_addr().unwrap(), local);
        assert_eq!(conn_local(&h.sink.snapshot(), s), Some(local));
        peers.push(peer);
    }
    h.finish();
    drop(peers);
}

/// L24: the local port is taken by a listener on the same address.
pub fn l24_local_port_in_use() {
    let mut h = Harness::start();
    for (id, host) in (1..).zip(HOSTS) {
        let taken = TcpListener::bind(addr(host, 0)).unwrap();
        let taken_port = taken.local_addr().unwrap().port();
        let target = TcpListener::bind(addr(host, 0)).unwrap();
        let port = target.local_addr().unwrap().port();
        let s = h.open(id, client_from(host, port, Some(host), taken_port));
        let message = failed_with(h.wait_closed(s), ErrorCode::AddrInUse);
        let prefix = format!(
            "connect {} from {}: ",
            addr(host, port),
            addr(host, taken_port)
        );
        assert!(message.starts_with(&prefix), "{message}");
        assert!(message.contains("(os error "), "{message}");
        eprintln!("L24 [{host}]: {message}");
        let events = h.sink.snapshot();
        assert_eq!(
            lifecycle(&events, s),
            ["Opening", "Closed(Failed(AddrInUse))"]
        );
    }
    h.finish();
}

/// L25: the local address is of the other family than every address of the host.
pub fn l25_local_family_differs() {
    let mut h = Harness::start();
    let cases = [("::1", "127.0.0.1", "IPv6"), ("127.0.0.1", "::1", "IPv4")];
    for (id, (local_ip, host, family)) in (1..).zip(cases) {
        // A live listener: connecting to it anyway would show up as Open.
        let listener = TcpListener::bind(addr(host, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let s = h.open(id, client_from(host, port, Some(local_ip), 0));
        let message = failed_with(h.wait_closed(s), ErrorCode::AddrNotAvailable);
        assert!(message.contains(family), "{message}");
        assert!(message.contains(host), "{message}");
        eprintln!("L25: {message}");
        let events = h.sink.snapshot();
        assert_eq!(
            lifecycle(&events, s),
            ["Opening", "Closed(Failed(AddrNotAvailable))"]
        );
    }
    h.finish();
}

/// L26: the same local port to the same listener right after a Disconnect. What the OS does
/// with the connection left in TIME_WAIT differs, so this measures it: Open must work normally,
/// and Failed must be AddrInUse or AddrNotAvailable.
pub fn l26(host: &str) {
    let mut h = Harness::start();
    let listener = TcpListener::bind(addr(host, 0)).unwrap();
    let local_port = closed_tcp_port(host);
    let (s, conn, mut peer) = exchange_from_port(&mut h, 1, &listener, host, local_port);
    // This side closes first, and the peer closes after seeing the end: this side's
    // connection is left in TIME_WAIT.
    h.disconnect(s, conn);
    assert_eq!(h.wait_closed(s), CloseReason::ByUser);
    expect_closed(&mut peer, patience());
    drop(peer);

    let port = listener.local_addr().unwrap().port();
    let asked = Instant::now();
    let again = h.open(2, client_from(host, port, Some(host), local_port));
    // A connect that hangs ends with its own timeout, CONNECT_TIMEOUT_MS_DEFAULT: wait past it,
    // so its result is what fails the test.
    let (reason, at) = open_or_closed(&h, again, patience() + patience());
    let took = at - asked;
    match reason {
        None => {
            let mut peer = accept_within(&listener, patience());
            assert_eq!(peer.peer_addr().unwrap(), addr(host, local_port));
            let conn = h.wait_conns(again, 1)[0].0;
            let send = h.send(again, SendTarget::Conn(conn), b"again", None);
            assert_eq!(h.wait_send_done(again, send), (1, SendOutcome::Completed));
            assert_eq!(read_exactly(&mut peer, 5, patience()), b"again");
            peer.write_all(b"ok").unwrap();
            h.wait_bytes(again, Some(conn), Direction::Rx, b"ok");
            eprintln!("L26 [{host}]: Open {took:?} after the second Open, exchange normal");
            h.finish();
            drop(peer);
        }
        Some(CloseReason::Failed(error)) => {
            assert!(
                matches!(
                    error.code,
                    ErrorCode::AddrInUse | ErrorCode::AddrNotAvailable
                ),
                "{error:?}"
            );
            eprintln!(
                "L26 [{host}]: Failed({:?}) {took:?} after the second Open: {}",
                error.code, error.message
            );
            h.finish();
        }
        Some(other) => panic!("expected Open or Failed, got {other:?}"),
    }
}

/// L27: refused on the path that binds first.
pub fn l27_refused_from_a_local_port() {
    for host in HOSTS {
        let local_port = closed_tcp_port(host);
        let port = closed_tcp_port(host);
        let mut h = Harness::start();
        let started = Instant::now();
        let s = h.open(1, client_from(host, port, Some(host), local_port));
        let (reason, at) = h.wait_closed_nth(s, 1, ms(CONNECT_TIMEOUT_MS_DEFAULT));
        let message = failed_with(reason, ErrorCode::ConnectRefused);
        let prefix = format!(
            "connect {} from {}: ",
            addr(host, port),
            addr(host, local_port)
        );
        assert!(message.starts_with(&prefix), "{message}");
        assert!(message.contains("(os error "), "{message}");
        eprintln!("L27 [{host}] refused after {:?}: {message}", at - started);
        let events = h.finish();
        assert_eq!(
            lifecycle(&events, s),
            ["Opening", "Closed(Failed(ConnectRefused))"]
        );
    }
}

/// The connect timeout of L28: short, so the scene stays quick.
#[cfg(target_os = "linux")]
const L28_TIMEOUT_MS: u32 = 300;

/// The number of open descriptors of this process.
#[cfg(target_os = "linux")]
fn open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count()
}

/// Connects to `listener` without accepting until its accept queue is full. Linux then drops
/// new SYNs, so a connect times out instead of being refused. Full means two connects in a row
/// timed out: one alone could be a slow loopback under load. Returns the connections, which
/// keep the queue full while they are held.
#[cfg(target_os = "linux")]
fn fill_accept_queue(listener: &TcpListener) -> Vec<TcpStream> {
    let target = listener.local_addr().unwrap();
    let mut held = Vec::new();
    let mut timed_out = 0;
    while timed_out < 2 {
        match TcpStream::connect_timeout(&target, Duration::from_millis(250)) {
            Ok(stream) => {
                held.push(stream);
                timed_out = 0;
            }
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => timed_out += 1,
            Err(e) => panic!("filling the accept queue: {e}"),
        }
        // std's backlog is 128 (129 fit); a far larger one would make this scene too slow.
        assert!(held.len() < 10_000, "the accept queue did not fill");
    }
    held
}

/// L28 (Linux): a connect from a local port that runs out of time, against a listener whose
/// accept queue is full: `Closed{Failed(ConnectTimeout)}`. Strictly also the time it took and
/// no descriptor left open. The descriptor count is process-wide, so it is checked only in the
/// perf suite (`--test-threads=1`): in the loopback suite other tests run meanwhile, and they
/// open and close std sockets outside their `Harness` (before `start`, after `finish`), so not
/// even `start_alone` would keep the count still.
#[cfg(target_os = "linux")]
pub fn l28_connect_timeout_from_a_local_port() {
    for host in HOSTS {
        let listener = TcpListener::bind(addr(host, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let fillers = fill_accept_queue(&listener);
        let local_port = closed_tcp_port(host);
        let mut h = Harness::start();
        // With the listener and the fillers held in both counts, the difference is only what
        // the session left open.
        let fds_before = open_fds();
        let kind = sock_core::SessionKind::TcpClient(sock_core::TcpClientConfig {
            host: host.to_string(),
            port,
            connect_timeout_ms: L28_TIMEOUT_MS,
            nodelay: false,
            ttl: None,
            local_ip: Some(host.parse().unwrap()),
            local_port,
        });
        let started = Instant::now();
        let s = h.open(1, kind);
        let (reason, at) = h.wait_closed_nth(s, 1, patience());
        let took = at - started;
        let message = failed_with(reason, ErrorCode::ConnectTimeout);
        let prefix = format!(
            "connect {} from {}: ",
            addr(host, port),
            addr(host, local_port)
        );
        assert!(message.starts_with(&prefix), "{message}");
        if strict() {
            // The connect thread closes the socket before it reports the failure, so the
            // descriptor is gone once Closed has arrived.
            let fds_after = open_fds();
            assert_eq!(
                fds_after, fds_before,
                "descriptors before and after the session"
            );
            let timeout = ms(L28_TIMEOUT_MS);
            assert!(
                took >= timeout && took < timeout + ms(200),
                "{took:?} for a timeout of {timeout:?}"
            );
            eprintln!(
                "L28 [{host}]: {} connections filled the queue; Failed(ConnectTimeout) {took:?} \
                 after Open; descriptors {fds_before} -> {fds_after}: {message}",
                fillers.len()
            );
        } else {
            eprintln!("L28 [{host}]: Failed(ConnectTimeout) {took:?} after Open: {message}");
        }
        let events = h.finish();
        assert_eq!(
            lifecycle(&events, s),
            ["Opening", "Closed(Failed(ConnectTimeout))"]
        );
        drop((fillers, listener));
    }
}

// ----- shutdown from inside the sink -----

/// A sink that shuts the engine down and drops it from inside `emit`, on the first Open.
#[derive(Default)]
struct DropsEngineOnOpen {
    events: Collector,
    engine: std::sync::Mutex<Option<Engine>>,
    took: std::sync::Mutex<Option<Duration>>,
}

impl sock_core::EventSink for DropsEngineOnOpen {
    fn emit(&self, event: Event) {
        let open = matches!(
            event,
            Event::SessionState {
                state: SessionState::Open { .. },
                ..
            }
        );
        self.events.emit(event);
        if open && let Some(engine) = self.engine.lock().unwrap().take() {
            let started = Instant::now();
            engine.shutdown();
            drop(engine);
            *self.took.lock().unwrap() = Some(started.elapsed());
        }
    }
}

pub fn shutdown_and_drop_from_the_sink_do_not_wait() {
    let sink = Arc::new(DropsEngineOnOpen::default());
    let engine = Engine::new(sink.clone());
    engine.submit(Command::Open {
        session: SessionId(1),
        kind: udp("127.0.0.1"),
    });
    *sink.engine.lock().unwrap() = Some(engine);
    // The shutdown started from the sink still closes the session and delivers Closed.
    sink.events
        .wait_for(patience(), |events| {
            lifecycle(events, SessionId(1))
                .last()
                .is_some_and(|e| e == "Closed(ByUser)")
                .then_some(())
        })
        .expect("Closed after a shutdown from the sink");
    let took = sink
        .took
        .lock()
        .unwrap()
        .expect("the sink ran the shutdown");
    // Waiting for itself would have taken the whole shutdown deadline.
    if strict() {
        assert!(
            took < ms(CLOSE_DEADLINE_MS),
            "shutdown in the sink took {took:?}"
        );
    }
    let opens = HashMap::from([(SessionId(1), VecDeque::from([Tag::Udp]))]);
    verify(&sink.events.snapshot(), &opens, &[]);
    eprintln!("shutdown and drop inside emit took {took:?}");
}
