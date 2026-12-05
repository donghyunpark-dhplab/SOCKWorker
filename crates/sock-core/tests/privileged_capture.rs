//! Packet capture on Windows (ARCHITECTURE §15.4).
//!
//! The `#[ignore]` tests need administrator rights. They are run by hand from an elevated prompt,
//! one at a time (two of them use Packet Monitor, whose driver state one of them compares):
//!
//! ```text
//! cargo test -p sock-core --test privileged_capture -- --ignored --test-threads=1 --nocapture
//! ```
//!
//! - 127.0.0.1 (SIO_RCVALL, both modes): marked UDP and TCP traffic and one ping.
//! - A network interface (Packet Monitor): 5 s of passive counting. Only counts are printed, no
//!   address. `SOCKWORKER_TEST_IFACE` picks the interface by name; otherwise the first one that
//!   is up, not loopback and has an IPv4 address.
//! - The PktMon driver is in the same state after a capture as before.
//!
//! The other tests need no rights and run in every `cargo test`; they skip themselves when the
//! process is elevated. These tests check the order of the capture events themselves:
//! `common::check_order` does not look at the extended events yet.
#![cfg(windows)]

/// The loopback suite: see `common::strict`.
const PERF: bool = false;

mod common;

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use common::*;
use sock_core::limits::{CAPTURE_SNAPLEN, CLOSE_DEADLINE_MS};
use sock_core::packet::decode;
use sock_core::{
    Availability, CaptureBackend, CaptureConfig, CaptureFilter, CaptureSource, CapturedPacket,
    CloseReason, Direction, ErrorCode, Event, InterfaceInfo, LinkType, Reason, SendOutcome,
    SendTarget, SessionId, SessionKind, SessionState,
};

const UDP_MARK: &[u8] = b"SOCKWORKER-X4-CAPTURE-UDP";
const TCP_MARK: &[u8] = b"SOCKWORKER-X4-CAPTURE-TCP";
/// Service states of `sc query`.
const SERVICE_RUNNING: u32 = 4;

fn capture(source: CaptureSource, filter: CaptureFilter, promiscuous: bool) -> SessionKind {
    SessionKind::Capture(CaptureConfig {
        source,
        filter,
        promiscuous,
        snaplen: CAPTURE_SNAPLEN,
    })
}

fn elevated() -> bool {
    sock_core::capabilities().elevated
}

fn require_elevation() {
    assert!(
        elevated(),
        "this test needs administrator rights: run it from an elevated prompt"
    );
}

fn system32(program: &str) -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    format!(r"{root}\System32\{program}")
}

/// Every captured packet of `session`, in order.
fn packets_of(events: &[Stamped], session: SessionId) -> Vec<CapturedPacket> {
    events
        .iter()
        .flat_map(|s| match &s.event {
            Event::Packets {
                session: id,
                packets,
            } if *id == session => packets.clone(),
            _ => Vec::new(),
        })
        .collect()
}

/// (kernel_dropped, app_dropped) of every CaptureStats of `session`.
fn stats_of(events: &[Stamped], session: SessionId) -> Vec<(Option<u64>, u64)> {
    events
        .iter()
        .filter_map(|s| match &s.event {
            Event::CaptureStats {
                session: id,
                kernel_dropped,
                app_dropped,
            } if *id == session => Some((*kernel_dropped, *app_dropped)),
            _ => None,
        })
        .collect()
}

/// Packets and CaptureStats come after Open and before Closed (ARCHITECTURE §5.3, item 1),
/// and Open carries the unspecified IPv4 address with port 0.
fn check_capture_order(events: &[Stamped], session: SessionId) {
    let mut open = None;
    let mut closed = None;
    for (i, s) in events.iter().enumerate() {
        match &s.event {
            Event::SessionState {
                session: id, state, ..
            } if *id == session => match state {
                SessionState::Opening => {}
                SessionState::Open { local } => {
                    assert_eq!(*local, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
                    open = Some(i);
                }
                SessionState::Closed { .. } => closed = Some(i),
            },
            Event::Packets { session: id, .. } | Event::CaptureStats { session: id, .. }
                if *id == session =>
            {
                assert!(open.is_some(), "event {i} before Open");
                assert!(closed.is_none(), "event {i} after Closed");
            }
            _ => {}
        }
    }
    assert!(open.is_some() && closed.is_some(), "Open and Closed");
}

/// Sends one marked UDP datagram and one marked TCP round trip over 127.0.0.1. Returns the
/// port that received the datagram.
fn send_marked_traffic() -> u16 {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(patience())).unwrap();
    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = rx.local_addr().unwrap().port();
    tx.send_to(UDP_MARK, rx.local_addr().unwrap()).unwrap();
    let mut buf = [0u8; 64];
    rx.recv_from(&mut buf).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    client.set_read_timeout(Some(patience())).unwrap();
    server.set_read_timeout(Some(patience())).unwrap();
    client.write_all(TCP_MARK).unwrap();
    let mut got = vec![0u8; TCP_MARK.len()];
    server.read_exact(&mut got).unwrap();
    server.write_all(&got).unwrap();
    client.read_exact(&mut got).unwrap();
    port
}

/// One echo request to 127.0.0.1 with the system's ping.
fn ping_loopback() {
    let status = Command::new(system32("PING.EXE"))
        .args(["-n", "1", "-w", "1000", "127.0.0.1"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "ping 127.0.0.1: {status}");
}

/// Packets of `protocol` whose bytes contain `mark`.
fn marked(packets: &[CapturedPacket], protocol: u8, mark: &[u8]) -> usize {
    packets
        .iter()
        .filter(|p| decode(p.link, &p.data).protocol == Some(protocol))
        .filter(|p| p.data.windows(mark.len()).any(|w| w == mark))
        .count()
}

/// ICMP echo messages of `icmp_type` (8 request, 0 reply) between 127.0.0.1 and itself.
fn loopback_echoes(packets: &[CapturedPacket], icmp_type: u8) -> usize {
    let lo = Some(IpAddr::from(Ipv4Addr::LOCALHOST));
    packets
        .iter()
        .filter(|p| {
            let info = decode(p.link, &p.data);
            let header = usize::from(p.data.first().map_or(0, |b| b & 0x0f)) * 4;
            info.protocol == Some(1)
                && info.src == lo
                && info.dst == lo
                && p.data.get(header) == Some(&icmp_type)
        })
        .count()
}

/// The reason of the Closed of `session`, waited for up to patience (without dumping the events,
/// which hold packet bytes).
fn closed_reason(h: &Harness, session: SessionId) -> CloseReason {
    h.sink
        .wait_for(patience(), |events| {
            events.iter().find_map(|s| match &s.event {
                Event::SessionState {
                    session: id,
                    state: SessionState::Closed { reason },
                    ..
                } if *id == session => Some(reason.clone()),
                _ => None,
            })
        })
        .expect("Closed")
}

fn test_interface() -> InterfaceInfo {
    let wanted = std::env::var("SOCKWORKER_TEST_IFACE").ok();
    sock_core::interfaces()
        .into_iter()
        .find(|i| match &wanted {
            Some(name) => i.name == *name,
            None => i.is_up && !i.is_loopback && i.addrs.iter().any(IpAddr::is_ipv4),
        })
        .expect(
            "a network interface that is up, not loopback and has an IPv4 address (or set SOCKWORKER_TEST_IFACE to its name)",
        )
}

/// After Open: waits for the first CaptureStats of `session` (the capture thread emits it right
/// after its fallback notice, if any) and returns the fallback notices. Not empty: SIO_RCVALL
/// captures, Packet Monitor was not used.
fn fallback_notices(h: &Harness, session: SessionId) -> Vec<String> {
    let started = h.sink.wait_for(patience(), |events| {
        events
            .iter()
            .any(|s| matches!(&s.event, Event::CaptureStats { session: id, .. } if *id == session))
            .then_some(())
    });
    assert!(started.is_some(), "no CaptureStats after Open");
    notices(&h.sink.snapshot(), session, ErrorCode::Unsupported)
}

/// The state number of the PktMon driver service (`sc query`, read only): 1 STOPPED, 4 RUNNING.
fn pktmon_state() -> u32 {
    let out = Command::new(system32("sc.exe"))
        .args(["query", "PktMon"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .find(|l| l.trim_start().starts_with("STATE"))
        .and_then(|l| l.split(':').nth(1))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no STATE in `sc query PktMon`:\n{text}"))
}

// ----- without rights -----

#[test]
fn capabilities_without_elevation() {
    let caps = sock_core::capabilities();
    assert_eq!(caps.ping, Availability::Available);
    if caps.elevated {
        return;
    }
    assert_eq!(caps.raw, Availability::Unavailable(Reason::NotElevated));
    assert_eq!(
        caps.nic_capture,
        Availability::Unavailable(Reason::NotElevated)
    );
    assert_eq!(
        caps.loopback_capture,
        Availability::Unavailable(Reason::NotElevated)
    );
    assert_eq!(caps.nic_capture_backend, None);
}

/// Without rights nothing is opened: Opening → Closed(Failed(NeedsElevation)), no Open, and the
/// capture thread has left `live_threads` by then.
#[test]
fn capture_without_elevation_fails_with_needs_elevation() {
    if elevated() {
        return;
    }
    let mut h = Harness::start();
    let before = h.engine.live_threads();
    let sources = [
        CaptureSource::LoopbackV4,
        CaptureSource::Interface {
            id: "{00000000-0000-0000-0000-000000000000}".to_string(),
        },
    ];
    let sessions: Vec<SessionId> = (1..)
        .zip(sources)
        .map(|(id, source)| h.open(id, capture(source, CaptureFilter::default(), false)))
        .collect();
    for &s in &sessions {
        match h.wait_closed(s) {
            CloseReason::Failed(error) => {
                assert_eq!(error.code, ErrorCode::NeedsElevation, "{s:?}");
                assert!(
                    error.message.starts_with("start capture on "),
                    "{}",
                    error.message
                );
                assert!(error.message.contains("administrator"), "{}", error.message);
            }
            other => panic!("{s:?}: {other:?}"),
        }
    }
    h.threads_back_to(before);
    let events = h.finish();
    for s in sessions {
        assert_eq!(
            lifecycle(&events, s),
            ["Opening", "Closed(Failed(NeedsElevation))"],
            "{s:?}"
        );
    }
}

/// The range check comes before any thread: snaplen 0 and above the pcap snaplen fail.
#[test]
fn snaplen_outside_its_range_fails_the_open() {
    let mut h = Harness::start();
    let sessions: Vec<SessionId> = [(1, 0), (2, CAPTURE_SNAPLEN + 1)]
        .into_iter()
        .map(|(id, snaplen)| {
            let kind = SessionKind::Capture(CaptureConfig {
                source: CaptureSource::LoopbackV4,
                filter: CaptureFilter::default(),
                promiscuous: false,
                snaplen,
            });
            h.open(id, kind)
        })
        .collect();
    for &s in &sessions {
        match h.wait_closed(s) {
            CloseReason::Failed(error) => {
                assert_eq!(error.code, ErrorCode::Io);
                assert!(error.message.contains("snaplen"), "{}", error.message);
            }
            other => panic!("{s:?}: {other:?}"),
        }
    }
    let events = h.finish();
    for s in sessions {
        assert_eq!(lifecycle(&events, s), ["Opening", "Closed(Failed(Io))"]);
    }
}

// ----- with administrator rights -----

/// 127.0.0.1: the marked UDP datagram once (no duplicates, as measured), both marked TCP
/// segments, the echo request and reply; Raw, no direction, "loopback". A Send is refused.
fn loopback_capture_sees_marked_traffic(promiscuous: bool) {
    require_elevation();
    let mut h = Harness::start();
    let s = h.open(
        1,
        capture(
            CaptureSource::LoopbackV4,
            CaptureFilter::default(),
            promiscuous,
        ),
    );
    h.wait_open(s);
    send_marked_traffic();
    ping_loopback();
    let seen = h.sink.wait_for(patience(), |events| {
        let packets = packets_of(events, s);
        let done = marked(&packets, 17, UDP_MARK) >= 1
            && marked(&packets, 6, TCP_MARK) >= 2
            && loopback_echoes(&packets, 8) >= 1
            && loopback_echoes(&packets, 0) >= 1;
        done.then_some(())
    });
    let packets = packets_of(&h.sink.snapshot(), s);
    assert!(
        seen.is_some(),
        "not all marked traffic seen: UDP {}, TCP {}, echo request {}, echo reply {} of {} packets",
        marked(&packets, 17, UDP_MARK),
        marked(&packets, 6, TCP_MARK),
        loopback_echoes(&packets, 8),
        loopback_echoes(&packets, 0),
        packets.len()
    );
    assert_eq!(marked(&packets, 17, UDP_MARK), 1, "duplicates");
    for p in &packets {
        assert_eq!(p.link, LinkType::Raw);
        assert_eq!(p.dir, None);
        assert_eq!(p.iface, "loopback");
        assert!(p.data.len() <= CAPTURE_SNAPLEN as usize);
        assert!(p.orig_len as usize >= p.data.len());
        assert!(!p.csum_offloaded);
    }
    let send = h.send(s, SendTarget::Datagram(addr("127.0.0.1", 9)), b"x", None);
    match h.wait_send_done(s, send) {
        (0, SendOutcome::Failed(error)) => assert_eq!(error.code, ErrorCode::BadTarget),
        other => panic!("{other:?}"),
    }
    h.close(s);
    assert_eq!(closed_reason(&h, s), CloseReason::ByUser);
    h.engine.shutdown();
    threads_after_shutdown(&h.engine);
    let events = h.sink.snapshot();
    check_capture_order(&events, s);
    assert_eq!(
        lifecycle(&events, s),
        ["Opening", "Open", "SendDone", "Closed(ByUser)"]
    );
    let stats = stats_of(&events, s);
    assert!(!stats.is_empty());
    assert!(
        stats.iter().all(|(kernel, _)| kernel.is_none()),
        "{stats:?}"
    );
}

#[test]
#[ignore = "needs administrator rights"]
fn loopback_capture_ip_level() {
    loopback_capture_sees_marked_traffic(false);
}

#[test]
#[ignore = "needs administrator rights"]
fn loopback_capture_promiscuous() {
    loopback_capture_sees_marked_traffic(true);
}

/// The engine filter (protocol UDP, the receiving port): only that datagram is kept.
#[test]
#[ignore = "needs administrator rights"]
fn loopback_capture_filter_keeps_one_udp_port() {
    require_elevation();
    // The port is known only after binding: bind first, then filter on it.
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = rx.local_addr().unwrap().port();
    let mut h = Harness::start();
    let filter = CaptureFilter {
        protocol: Some(17),
        host: Some(IpAddr::from(Ipv4Addr::LOCALHOST)),
        port: Some(port),
    };
    let s = h.open(1, capture(CaptureSource::LoopbackV4, filter, false));
    h.wait_open(s);
    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    tx.send_to(UDP_MARK, rx.local_addr().unwrap()).unwrap();
    let mut buf = [0u8; 64];
    rx.set_read_timeout(Some(patience())).unwrap();
    rx.recv_from(&mut buf).unwrap();
    // Traffic the filter drops: marked TCP, a ping, and UDP to another port.
    send_marked_traffic();
    ping_loopback();
    let seen = h.sink.wait_for(patience(), |events| {
        (marked(&packets_of(events, s), 17, UDP_MARK) >= 1).then_some(())
    });
    assert!(seen.is_some(), "the filtered datagram was not seen");
    // Time for anything that should have been dropped to arrive anyway.
    thread::sleep(Duration::from_millis(500));
    h.close(s);
    assert_eq!(closed_reason(&h, s), CloseReason::ByUser);
    let packets = packets_of(&h.sink.snapshot(), s);
    assert_eq!(packets.len(), 1, "only the filtered datagram");
    let info = decode(packets[0].link, &packets[0].data);
    assert_eq!(info.protocol, Some(17));
    assert_eq!(info.dst_port, Some(port));
}

/// A network interface with Packet Monitor: 5 s of passive counting, counts printed only.
#[test]
#[ignore = "needs administrator rights"]
fn nic_capture_counts_for_five_seconds() {
    require_elevation();
    let caps = sock_core::capabilities();
    let iface = test_interface();
    let mut h = Harness::start();
    let s = h.open(
        1,
        capture(
            CaptureSource::Interface {
                id: iface.id.clone(),
            },
            CaptureFilter::default(),
            false,
        ),
    );
    h.wait_open(s);
    let fallback = fallback_notices(&h, s);
    if caps.nic_capture_backend == Some(CaptureBackend::Pktmon) && !fallback.is_empty() {
        panic!("pktmon not used: {}", fallback.join("; "));
    }
    let started = Instant::now();
    thread::sleep(Duration::from_secs(5));
    h.close(s);
    assert_eq!(closed_reason(&h, s), CloseReason::ByUser);
    let closed_after = started.elapsed();
    h.engine.shutdown();
    threads_after_shutdown(&h.engine);
    let events = h.sink.snapshot();
    check_capture_order(&events, s);
    let packets = packets_of(&events, s);
    let count = |f: &dyn Fn(&CapturedPacket) -> bool| packets.iter().filter(|p| f(p)).count();
    let stats = stats_of(&events, s);
    println!(
        "interface {:?}: {} packets in {closed_after:?}: Rx {}, Tx {}, no direction {}; Ethernet {}, Raw {}; offloaded {}; IPv4 {}, IPv6 {}; last stats {:?}; notices {:?}",
        iface.name,
        packets.len(),
        count(&|p| p.dir == Some(Direction::Rx)),
        count(&|p| p.dir == Some(Direction::Tx)),
        count(&|p| p.dir.is_none()),
        count(&|p| p.link == LinkType::Ethernet),
        count(&|p| p.link == LinkType::Raw),
        count(&|p| p.csum_offloaded),
        count(&|p| matches!(decode(p.link, &p.data).src, Some(IpAddr::V4(_)))),
        count(&|p| matches!(decode(p.link, &p.data).src, Some(IpAddr::V6(_)))),
        stats.last(),
        notices(&events, s, ErrorCode::Unsupported),
    );
    assert!(packets.iter().all(|p| p.iface == iface.name));
    if caps.nic_capture_backend == Some(CaptureBackend::Pktmon) {
        // Packet Monitor was used: no fallback notice, and a kernel loss count.
        assert_eq!(lifecycle(&events, s), ["Opening", "Open", "Closed(ByUser)"]);
        assert!(
            stats.iter().all(|(kernel, _)| kernel.is_some()),
            "{stats:?}"
        );
    }
}

/// After a Packet Monitor capture the PktMon driver is in its state from before
/// (ARCHITECTURE §9.4): stopped again if it was stopped, left running if it was running.
/// Fails with "pktmon not used" when the capture did not use Packet Monitor.
#[test]
#[ignore = "needs administrator rights"]
fn pktmon_driver_is_put_back() {
    require_elevation();
    assert_eq!(
        sock_core::capabilities().nic_capture_backend,
        Some(CaptureBackend::Pktmon),
        "pktmon not used: Packet Monitor is not available on this computer"
    );
    let before = pktmon_state();
    let iface = test_interface();
    let mut h = Harness::start();
    let s = h.open(
        1,
        capture(
            CaptureSource::Interface { id: iface.id },
            CaptureFilter::default(),
            false,
        ),
    );
    h.wait_open(s);
    let fallback = fallback_notices(&h, s);
    assert!(
        fallback.is_empty(),
        "pktmon not used: {}",
        fallback.join("; ")
    );
    let during = pktmon_state();
    let closing = Instant::now();
    h.close(s);
    assert_eq!(closed_reason(&h, s), CloseReason::ByUser);
    let closed_in = closing.elapsed();
    let deadline = Instant::now() + patience();
    let mut after = pktmon_state();
    while after != before && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(100));
        after = pktmon_state();
    }
    println!(
        "PktMon driver: before {before}, during {during}, after {after}; Close took {closed_in:?}"
    );
    assert_eq!(during, SERVICE_RUNNING);
    assert_eq!(after, before);
    let events = h.sink.snapshot();
    assert_eq!(lifecycle(&events, s), ["Opening", "Open", "Closed(ByUser)"]);
}

/// Diagnostics through the engine: every interface of `interfaces()` (id and name; IfIndex and
/// LUID are not in `InterfaceInfo`: the lib test `pktmon_diagnostics` prints them), then a
/// 2-second capture on 127.0.0.1 and on each interface that is up: which backend captured (a
/// fallback notice means SIO_RCVALL), or why the Open failed, the packet counts, and the time
/// from Close to Closed against `CLOSE_DEADLINE_MS` with the forced path marked. No address is
/// printed. Asserts nothing about the backends; it only reports.
#[test]
#[ignore = "needs administrator rights"]
fn nic_capture_diagnostics() {
    require_elevation();
    let caps = sock_core::capabilities();
    println!(
        "capabilities: nic_capture {:?}, backend {:?}",
        caps.nic_capture, caps.nic_capture_backend
    );
    let interfaces = sock_core::interfaces();
    println!("interfaces(): {}", interfaces.len());
    for i in &interfaces {
        println!(
            "  id={} name={:?} up={} loopback={} IPv4={} IPv6={}",
            i.id,
            i.name,
            i.is_up,
            i.is_loopback,
            i.addrs.iter().filter(|a| a.is_ipv4()).count(),
            i.addrs.iter().filter(|a| a.is_ipv6()).count()
        );
    }
    // 127.0.0.1 (SIO_RCVALL) first, then every interface that is up.
    let mut sources = vec![(
        "loopback (127.0.0.1)".to_string(),
        CaptureSource::LoopbackV4,
    )];
    sources.extend(
        interfaces
            .iter()
            .filter(|i| i.is_up && !i.is_loopback)
            .map(|i| {
                (
                    i.name.clone(),
                    CaptureSource::Interface { id: i.id.clone() },
                )
            }),
    );
    let mut h = Harness::start();
    for (n, (name, source)) in (1..).zip(sources) {
        let loopback = source == CaptureSource::LoopbackV4;
        let s = h.open(n, capture(source, CaptureFilter::default(), false));
        let opened = h.sink.wait_for(patience(), |events| {
            events.iter().find_map(|e| match &e.event {
                Event::SessionState {
                    session: id, state, ..
                } if *id == s => match state {
                    SessionState::Open { .. } => Some(Ok(())),
                    SessionState::Closed { reason } => Some(Err(reason.clone())),
                    SessionState::Opening => None,
                },
                _ => None,
            })
        });
        match opened {
            Some(Ok(())) => {
                let fallback = fallback_notices(&h, s);
                thread::sleep(Duration::from_secs(2));
                // From the Close command to the Closed event at the sink (the close
                // deadline, ARCHITECTURE §5.6), and whether the forced path was taken.
                let closing = Instant::now();
                h.close(s);
                let closed = closed_reason(&h, s);
                let took = closing.elapsed();
                let events = h.sink.snapshot();
                let forced = notices(&events, s, ErrorCode::Io)
                    .iter()
                    .any(|m| m.contains("did not end in time"));
                let packets = packets_of(&events, s);
                let dir = |d: Option<Direction>| packets.iter().filter(|p| p.dir == d).count();
                let backend = match (loopback, fallback.is_empty()) {
                    (true, _) => "SIO_RCVALL".to_string(),
                    (false, true) => "Packet Monitor".to_string(),
                    (false, false) => format!("SIO_RCVALL ({})", fallback.join("; ")),
                };
                println!(
                    "  {name:?}: {backend}: {} packets in 2 s (Rx {}, Tx {}, no direction {}); Close → Closed {took:?} (deadline {CLOSE_DEADLINE_MS} ms){}; closed {closed:?}",
                    packets.len(),
                    dir(Some(Direction::Rx)),
                    dir(Some(Direction::Tx)),
                    dir(None),
                    if forced { ", FORCED PATH" } else { "" }
                );
            }
            Some(Err(reason)) => println!("  {name:?}: Open failed: {reason:?}"),
            None => println!("  {name:?}: neither Open nor Closed within patience"),
        }
    }
    h.engine.shutdown();
    threads_after_shutdown(&h.engine);
}
