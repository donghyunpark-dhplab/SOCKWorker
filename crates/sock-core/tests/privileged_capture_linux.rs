//! Packet capture on Linux through the engine (ARCHITECTURE §9.5, §15.4): AF_PACKET on lo, on a
//! veth pair and on interfaces that are down or go away.
//!
//! The `#[ignore]` tests need CAP_NET_RAW and CAP_NET_ADMIN over a network namespace of their
//! own. `scripts/test-linux-privileged.sh` runs them inside `unshare -rn` (no sudo), where it
//! brings lo up and creates dummy0 and the veth0/veth1 pair; they skip themselves anywhere else:
//!
//! ```text
//! bash scripts/test-linux-privileged.sh [test-name filter] [--nocapture]
//! ```
//!
//! Everything they send stays in that namespace. Two of them change it further: the loopback
//! test allows ping sockets (`net.ipv4.ping_group_range`), and the down-interface test creates
//! and deletes its own dummy interface `swcap0`.
//!
//! The other tests need no rights and run in every `cargo test`. They send nothing. The two about
//! the missing rights skip themselves when the process can capture (CAP_NET_RAW, root, or the
//! namespace run without `--ignored`). These tests check the order of the capture events
//! themselves: `common::check_order` does not look at the extended events yet.
#![cfg(target_os = "linux")]

/// The loopback suite: see `common::strict`.
const PERF: bool = false;

mod common;

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use common::*;
use sock_core::limits::{
    CAPTURE_SNAPLEN, CAPTURE_SNAPLEN_MIN, CAPTURE_STATS_INTERVAL_MS, CLOSE_DEADLINE_MS,
    PING_PAYLOAD_DEFAULT, PING_TIMEOUT_MS_DEFAULT,
};
use sock_core::packet::decode;
use sock_core::{
    Availability, CaptureBackend, CaptureConfig, CaptureFilter, CaptureSource, CapturedPacket,
    CloseReason, Direction, ErrorCode, Event, LinkType, PingConfig, PingOutcome, Reason,
    SendOutcome, SendTarget, SessionId, SessionKind, SessionState,
};

const UDP_MARK: &[u8] = b"SOCKWORKER-L4-CAPTURE-UDP";
const TCP_MARK: &[u8] = b"SOCKWORKER-L4-CAPTURE-TCP";
const LOSS_MARK: &[u8] = b"SOCKWORKER-L4-CAPTURE-LOSS";
const PING_GROUP_RANGE: &str = "/proc/sys/net/ipv4/ping_group_range";
/// The dummy interface of `capture_of_a_down_or_vanishing_interface` (namespace only).
const TEST_LINK: &str = "swcap0";

fn capture(source: CaptureSource, filter: CaptureFilter, promiscuous: bool) -> SessionKind {
    SessionKind::Capture(CaptureConfig {
        source,
        filter,
        promiscuous,
        snaplen: CAPTURE_SNAPLEN,
    })
}

fn interface(id: &str) -> CaptureSource {
    CaptureSource::Interface { id: id.to_string() }
}

/// The process can open an AF_PACKET socket (`capabilities()` probes it).
fn can_capture() -> bool {
    let caps = sock_core::capabilities();
    caps.nic_capture == Availability::Available || caps.loopback_capture == Availability::Available
}

/// For the tests of the missing rights: false (and why) when this process can capture.
fn without_rights(test: &str) -> bool {
    if can_capture() {
        eprintln!(
            "skipped {test}: this process can capture (CAP_NET_RAW), so the no-rights path cannot be seen"
        );
        return false;
    }
    true
}

/// `/proc/self/uid_map` of the initial user namespace: the single line `0 0 4294967295`.
fn initial_user_namespace() -> bool {
    fs::read_to_string("/proc/self/uid_map").map_or(true, |map| {
        let mut lines = map.lines().filter(|l| !l.trim().is_empty());
        match (lines.next(), lines.next()) {
            (Some(line), None) => line.split_whitespace().eq(["0", "0", "4294967295"]),
            _ => false,
        }
    })
}

/// The script sets SOCKWORKER_NETNS=1 inside `unshare -rn`; both must hold.
fn in_test_namespace(test: &str) -> bool {
    let netns = std::env::var("SOCKWORKER_NETNS").is_ok_and(|v| v == "1");
    if netns && !initial_user_namespace() {
        return true;
    }
    eprintln!("skipped {test}: run scripts/test-linux-privileged.sh (unshare -rn)");
    false
}

/// `ip` with these arguments; it must succeed. Namespace tests only.
fn ip(args: &[&str]) -> String {
    let out = Command::new("ip").args(args).output().expect("run ip");
    assert!(out.status.success(), "ip {args:?}: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Deletes the interface when dropped (also when the test fails).
struct DeleteLink(&'static str);

impl Drop for DeleteLink {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "del", self.0])
            .stderr(Stdio::null())
            .status();
    }
}

/// Lets this process's effective gid open ping sockets, as `PingAllowed` in linux_raw.rs does.
/// Namespace tests only: inside `unshare -rn` only the mapped gid can be written, so the
/// namespace default "1 0" is not put back; the namespace ends with the test run.
fn allow_ping_sockets() {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let egid = status
        .lines()
        .find_map(|l| l.strip_prefix("Gid:"))
        .and_then(|gids| gids.split_whitespace().nth(1))
        .expect("the effective gid in /proc/self/status")
        .to_string();
    fs::write(PING_GROUP_RANGE, format!("{egid} {egid}\n"))
        .expect("write ping_group_range in the test namespace");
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

/// Calls `f` on every captured packet of `session` without copying them.
fn each_packet(events: &[Stamped], session: SessionId, mut f: impl FnMut(&CapturedPacket)) {
    for s in events {
        if let Event::Packets {
            session: id,
            packets,
        } = &s.event
            && *id == session
        {
            packets.iter().for_each(&mut f);
        }
    }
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

/// Packets and CaptureStats come after Open and before Closed (ARCHITECTURE §5.3, item 1), and
/// Open carries the unspecified IPv4 address with port 0 (ARCHITECTURE §9.1).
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

/// Packets of `protocol` whose bytes contain `mark`.
fn marked(packets: &[CapturedPacket], protocol: u8, mark: &[u8]) -> usize {
    packets
        .iter()
        .filter(|p| decode(p.link, &p.data).protocol == Some(protocol))
        .filter(|p| p.data.windows(mark.len()).any(|w| w == mark))
        .count()
}

/// An IPv4 UDP packet whose payload starts with `mark` (cheaper than `marked` for many big
/// packets).
fn udp_payload_starts_with(p: &CapturedPacket, mark: &[u8]) -> bool {
    let data = &p.data;
    if data.len() < 20 || data[0] >> 4 != 4 || data[9] != 17 {
        return false;
    }
    let at = usize::from(data[0] & 0x0f) * 4 + 8;
    data.get(at..at + mark.len()) == Some(mark)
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
    closed_at(h, session).0
}

/// The reason and arrival time of the Closed of `session`, waited for up to patience.
fn closed_at(h: &Harness, session: SessionId) -> (CloseReason, Instant) {
    h.sink
        .wait_for(patience(), |events| {
            events.iter().find_map(|s| match &s.event {
                Event::SessionState {
                    session: id,
                    state: SessionState::Closed { reason },
                    ..
                } if *id == session => Some((reason.clone(), s.at)),
                _ => None,
            })
        })
        .expect("Closed")
}

/// Open (Ok) or the Closed that came instead (Err), waited for up to patience.
fn open_or_closed(h: &Harness, session: SessionId) -> Option<Result<(), CloseReason>> {
    h.sink.wait_for(patience(), |events| {
        events.iter().find_map(|e| match &e.event {
            Event::SessionState {
                session: id, state, ..
            } if *id == session => match state {
                SessionState::Open { .. } => Some(Ok(())),
                SessionState::Closed { reason } => Some(Err(reason.clone())),
                SessionState::Opening => None,
            },
            _ => None,
        })
    })
}

/// Whether the forced path's notice came for `session`.
fn forced(events: &[Stamped], session: SessionId) -> bool {
    notices(events, session, ErrorCode::Io)
        .iter()
        .any(|m| m.contains("did not end in time"))
}

/// The packets the kernel dropped before they reached any socket (the second column of
/// /proc/net/softnet_stat, summed over CPUs: input backlog overflows). Host-wide; diagnostics
/// only.
fn softnet_dropped() -> u64 {
    fs::read_to_string("/proc/net/softnet_stat").map_or(0, |text| {
        text.lines()
            .filter_map(|l| l.split_whitespace().nth(1))
            .filter_map(|hex| u64::from_str_radix(hex, 16).ok())
            .sum()
    })
}

// ----- without rights -----

/// Without CAP_NET_RAW, raw and both captures are Unavailable for the same reason
/// (ARCHITECTURE §10.1) (EPERM: AppImage, then a user namespace other than the initial one, then
/// NoCapNetRaw; EACCES: Sandbox); `elevated` is false on Linux and there is no backend.
#[test]
fn capabilities_without_cap_net_raw() {
    if !without_rights("capabilities_without_cap_net_raw") {
        return;
    }
    let caps = sock_core::capabilities();
    let Availability::Unavailable(reason) = caps.nic_capture.clone() else {
        panic!("nic_capture: {:?}", caps.nic_capture);
    };
    assert!(
        matches!(
            reason,
            Reason::NoCapNetRaw | Reason::AppImage | Reason::Namespace | Reason::Sandbox
        ),
        "{reason:?}"
    );
    // The EPERM reasons follow the environment; Sandbox (EACCES) does not depend on it.
    if reason != Reason::Sandbox {
        let expected = if std::env::var_os("APPIMAGE").is_some() {
            Reason::AppImage
        } else if !initial_user_namespace() {
            Reason::Namespace
        } else {
            Reason::NoCapNetRaw
        };
        assert_eq!(reason, expected);
    }
    let unavailable = Availability::Unavailable(reason);
    assert_eq!(caps.raw, unavailable);
    assert_eq!(caps.loopback_capture, unavailable);
    assert_eq!(caps.nic_capture_backend, None);
    assert!(!caps.elevated);
}

/// Without rights nothing is opened: Opening → Closed(Failed(NeedsElevation)), no Open, and the
/// capture thread has left `live_threads` by then.
#[test]
fn capture_without_cap_net_raw_fails_with_needs_elevation() {
    if !without_rights("capture_without_cap_net_raw_fails_with_needs_elevation") {
        return;
    }
    let mut h = Harness::start();
    let before = h.engine.live_threads();
    let sources = [CaptureSource::LoopbackV4, interface("lo")];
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

/// An unknown interface is BadTarget carrying the OS text (ENODEV; ARCHITECTURE §9.6). The name
/// is looked up before the socket is opened, so this holds with and without rights.
#[test]
fn unknown_interface_is_bad_target() {
    let mut h = Harness::start();
    let before = h.engine.live_threads();
    let s = h.open(
        1,
        capture(interface("swnoif9"), CaptureFilter::default(), false),
    );
    match h.wait_closed(s) {
        CloseReason::Failed(error) => {
            assert_eq!(error.code, ErrorCode::BadTarget);
            assert!(
                error
                    .message
                    .starts_with("start capture on interface swnoif9: "),
                "{}",
                error.message
            );
            assert!(
                error.message.contains("No such device"),
                "{}",
                error.message
            );
        }
        other => panic!("{other:?}"),
    }
    h.threads_back_to(before);
    let events = h.finish();
    assert_eq!(
        lifecycle(&events, s),
        ["Opening", "Closed(Failed(BadTarget))"]
    );
}

/// The range check (ARCHITECTURE §4: `CAPTURE_SNAPLEN_MIN..=CAPTURE_SNAPLEN`) comes before any
/// thread: 0, just below the minimum and above the pcap snaplen fail.
#[test]
fn snaplen_outside_its_range_fails_the_open() {
    let mut h = Harness::start();
    let sessions: Vec<SessionId> = [
        (1, 0),
        (2, CAPTURE_SNAPLEN_MIN - 1),
        (3, CAPTURE_SNAPLEN + 1),
    ]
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

// ----- in the test namespace -----

/// LoopbackV4 (ARCHITECTURE §9.5): lo with IPv4 only; the outgoing copy is dropped, so each packet
/// is seen exactly once: the marked UDP datagram, both marked TCP segments, one echo request
/// and its reply (an engine Ping session). Raw, no direction, "lo". A Send is refused; AF_PACKET
/// reports a kernel loss count from the start.
fn loopback_capture_sees_marked_traffic(test: &str, promiscuous: bool) {
    if !in_test_namespace(test) {
        return;
    }
    allow_ping_sockets();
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
    let pinger = h.open(
        2,
        SessionKind::Ping(PingConfig {
            host: "127.0.0.1".to_string(),
            family: None,
            interval_ms: 1000,
            count: 1,
            timeout_ms: PING_TIMEOUT_MS_DEFAULT,
            payload_len: PING_PAYLOAD_DEFAULT,
            ttl: None,
            dont_fragment: false,
        }),
    );
    h.wait_open(pinger);
    let outcome = h.wait("the ping result", patience(), |events| {
        events.iter().find_map(|e| match &e.event {
            Event::Ping(results) => results
                .iter()
                .find(|r| r.session == pinger)
                .map(|r| r.outcome.clone()),
            _ => None,
        })
    });
    assert_eq!(outcome, PingOutcome::Reply);
    h.close(pinger);
    assert_eq!(closed_reason(&h, pinger), CloseReason::ByUser);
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
    let send = h.send(s, SendTarget::Datagram(addr("127.0.0.1", 9)), b"x", None);
    match h.wait_send_done(s, send) {
        (0, SendOutcome::Failed(error)) => assert_eq!(error.code, ErrorCode::BadTarget),
        other => panic!("{other:?}"),
    }
    // Time for a second copy of any packet to arrive, if the backend let one through.
    thread::sleep(Duration::from_millis(300));
    h.close(s);
    assert_eq!(closed_reason(&h, s), CloseReason::ByUser);
    h.engine.shutdown();
    threads_after_shutdown(&h.engine);
    let events = h.sink.snapshot();
    verify(&events, &h.opens, &h.sends);
    check_capture_order(&events, s);
    let packets = packets_of(&events, s);
    assert_eq!(marked(&packets, 17, UDP_MARK), 1, "the datagram once");
    assert_eq!(marked(&packets, 6, TCP_MARK), 2, "each TCP segment once");
    assert_eq!(loopback_echoes(&packets, 8), 1, "one echo request");
    assert_eq!(loopback_echoes(&packets, 0), 1, "one echo reply");
    for p in &packets {
        assert_eq!(p.link, LinkType::Raw);
        assert_eq!(p.dir, None);
        assert_eq!(p.iface, "lo");
        assert_eq!(p.data.first().map(|b| b >> 4), Some(4), "IPv4 only");
        assert!(p.data.len() <= CAPTURE_SNAPLEN as usize);
        assert!(p.orig_len as usize >= p.data.len());
    }
    // lo can carry CHECKSUM_PARTIAL packets: not asserted, only shown.
    println!(
        "{test}: {} packets on lo, csum_offloaded on {}",
        packets.len(),
        packets.iter().filter(|p| p.csum_offloaded).count()
    );
    assert_eq!(
        lifecycle(&events, s),
        ["Opening", "Open", "SendDone", "Closed(ByUser)"]
    );
    let stats = stats_of(&events, s);
    assert!(!stats.is_empty());
    assert!(
        stats.iter().all(|(kernel, _)| kernel.is_some()),
        "{stats:?}"
    );
}

#[test]
#[ignore = "privileged: scripts/test-linux-privileged.sh"]
fn loopback_capture_sees_marked_traffic_once() {
    loopback_capture_sees_marked_traffic("loopback_capture_sees_marked_traffic_once", false);
}

#[test]
#[ignore = "privileged: scripts/test-linux-privileged.sh"]
fn loopback_capture_promiscuous_sees_marked_traffic_once() {
    loopback_capture_sees_marked_traffic(
        "loopback_capture_promiscuous_sees_marked_traffic_once",
        true,
    );
}

/// The engine filter (protocol UDP, 127.0.0.1, the receiving port): only that datagram is kept.
#[test]
#[ignore = "privileged: scripts/test-linux-privileged.sh"]
fn loopback_capture_filter_keeps_one_udp_port() {
    if !in_test_namespace("loopback_capture_filter_keeps_one_udp_port") {
        return;
    }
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
    // Traffic the filter drops: a marked TCP round trip and a marked datagram to another port.
    let other = send_marked_traffic();
    assert_ne!(other, port);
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
    let events = h.finish();
    check_capture_order(&events, s);
}

/// Directions (ARCHITECTURE §9.5) on a NIC-like link: a datagram to the foreign neighbour
/// 10.99.0.9 leaves veth1 (Tx, with TX checksum offload) and arrives at veth0 as PACKET_OTHERHOST
/// (Rx).
#[test]
#[ignore = "privileged: scripts/test-linux-privileged.sh"]
fn veth_capture_directions_through_the_engine() {
    if !in_test_namespace("veth_capture_directions_through_the_engine") {
        return;
    }
    let all = sock_core::interfaces();
    for name in ["veth0", "veth1"] {
        assert!(
            all.iter()
                .any(|i| i.name == name && i.id == name && i.is_up),
            "the script creates {name}, up, with id == name: {all:?}"
        );
    }
    let mut h = Harness::start();
    let tx_side = h.open(
        1,
        capture(interface("veth1"), CaptureFilter::default(), false),
    );
    let rx_side = h.open(
        2,
        capture(interface("veth0"), CaptureFilter::default(), false),
    );
    h.wait_open(tx_side);
    h.wait_open(rx_side);
    let sender = UdpSocket::bind("10.99.0.1:0").unwrap();
    sender
        .send_to(UDP_MARK, "10.99.0.9:9999".parse::<SocketAddr>().unwrap())
        .unwrap();
    let seen = h.sink.wait_for(patience(), |events| {
        let ok = marked(&packets_of(events, tx_side), 17, UDP_MARK) >= 1
            && marked(&packets_of(events, rx_side), 17, UDP_MARK) >= 1;
        ok.then_some(())
    });
    assert!(seen.is_some(), "the datagram was not seen on both sides");
    // Time for a second copy to arrive, if there were one.
    thread::sleep(Duration::from_millis(300));
    h.close(tx_side);
    h.close(rx_side);
    assert_eq!(closed_reason(&h, tx_side), CloseReason::ByUser);
    assert_eq!(closed_reason(&h, rx_side), CloseReason::ByUser);
    let events = h.finish();
    let check = |session: SessionId, name: &str, dir: Direction| {
        check_capture_order(&events, session);
        let packets = packets_of(&events, session);
        for p in &packets {
            assert!(
                matches!(p.data.first().map(|b| b >> 4), Some(4 | 6)),
                "IPv4 or IPv6 only: {p:?}"
            );
            assert_eq!(p.link, LinkType::Raw);
            assert_eq!(p.iface, name);
        }
        let ours: Vec<&CapturedPacket> = packets
            .iter()
            .filter(|p| decode(p.link, &p.data).protocol == Some(17))
            .filter(|p| p.data.windows(UDP_MARK.len()).any(|w| w == UDP_MARK))
            .collect();
        assert_eq!(ours.len(), 1, "{name}: exactly once");
        assert_eq!(ours[0].dir, Some(dir), "{name}");
        assert_eq!(
            lifecycle(&events, session),
            ["Opening", "Open", "Closed(ByUser)"]
        );
        ours[0].clone()
    };
    let sent = check(tx_side, "veth1", Direction::Tx);
    assert!(
        sent.csum_offloaded,
        "veth sends with TX checksum offload (CHECKSUM_PARTIAL)"
    );
    check(rx_side, "veth0", Direction::Rx);
}

/// Close deadline under load (ARCHITECTURE §5.6): Close while a sender floods 127.0.0.1; Closed
/// within `close_deadline(0)` (a capture has no connections), without the forced path.
#[test]
#[ignore = "privileged: scripts/test-linux-privileged.sh"]
fn capture_closes_within_the_deadline_under_traffic() {
    if !in_test_namespace("capture_closes_within_the_deadline_under_traffic") {
        return;
    }
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let to = rx.local_addr().unwrap();
    let mut h = Harness::start();
    let before = h.engine.live_threads();
    let s = h.open(
        1,
        capture(CaptureSource::LoopbackV4, CaptureFilter::default(), false),
    );
    h.wait_open(s);
    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));
    let flood = {
        let (stop, sent) = (stop.clone(), sent.clone());
        thread::spawn(move || {
            let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
            while !stop.load(Ordering::Relaxed) {
                if tx.send_to(&[0x5a; 64], to).is_ok() {
                    sent.fetch_add(1, Ordering::Relaxed);
                }
            }
        })
    };
    // About a second of traffic before the Close.
    let got_packets = h.sink.wait_for(patience(), |events| {
        events
            .iter()
            .any(|e| matches!(&e.event, Event::Packets { session, .. } if *session == s))
            .then_some(())
    });
    assert!(got_packets.is_some(), "no packets under the flood");
    thread::sleep(Duration::from_secs(1));
    let closing = Instant::now();
    h.close(s);
    let (reason, at) = closed_at(&h, s);
    let took = at.saturating_duration_since(closing);
    stop.store(true, Ordering::Relaxed);
    flood.join().unwrap();
    let mut captured = 0usize;
    h.sink.wait_for(Duration::ZERO, |events| {
        each_packet(events, s, |_| captured += 1);
        Some(())
    });
    println!(
        "capture_closes_within_the_deadline_under_traffic: Close → Closed {took:?} (deadline {:?}, CLOSE_DEADLINE_MS {CLOSE_DEADLINE_MS}); {} datagrams sent, {captured} packets captured; forced closes {}",
        close_deadline(0),
        sent.load(Ordering::Relaxed),
        h.engine.forced_closes()
    );
    assert_eq!(reason, CloseReason::ByUser);
    assert!(took <= close_deadline(0), "Close → Closed took {took:?}");
    assert_eq!(h.engine.forced_closes(), 0, "forced path taken");
    h.threads_back_to(before);
    let events = h.finish();
    check_capture_order(&events, s);
    assert_eq!(lifecycle(&events, s), ["Opening", "Open", "Closed(ByUser)"]);
}

/// Loss accounting (ARCHITECTURE §9.6): N marked datagrams to a bound receiver on 127.0.0.1
/// (no ICMP), as fast as possible; lo carries only this traffic in the namespace. With C the
/// marked datagrams captured, K and A the kernel and app losses of the last CaptureStats:
///
/// - On lo every datagram passes the packet socket twice, but the kernel filter drops the
///   outgoing copy (linux_packet.rs, `filter_program`): it is never queued and never counted in
///   tp_drops. Since the namespace's lo carries only this test's traffic, every packet the
///   kernel or the app queue dropped is the received copy of one of the N datagrams, so
///   C + K + A == N exactly.
/// - The capture thread emits CaptureStats only once a second and only when the counts changed,
///   and none at Close (capture.rs `pump`): the test waits one full stats interval after the
///   traffic has settled so that the last CaptureStats has the final counts.
#[test]
#[ignore = "privileged: scripts/test-linux-privileged.sh"]
fn capture_loss_accounting_on_loopback() {
    if !in_test_namespace("capture_loss_accounting_on_loopback") {
        return;
    }
    const N: u64 = 20_000;
    const SIZE: usize = 1000;
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let to = rx.local_addr().unwrap();
    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut payload = vec![0x5au8; SIZE];
    payload[..LOSS_MARK.len()].copy_from_slice(LOSS_MARK);
    let mut h = Harness::start();
    let s = h.open(
        1,
        capture(CaptureSource::LoopbackV4, CaptureFilter::default(), false),
    );
    h.wait_open(s);
    let softnet_before = softnet_dropped();
    let started = Instant::now();
    for _ in 0..N {
        tx.send_to(&payload, to).unwrap();
    }
    let sending = started.elapsed();
    // The captured count stops growing once the socket is drained: no growth for 300 ms.
    let count = |events: &[Stamped]| {
        let mut n = 0u64;
        each_packet(events, s, |p| {
            if udp_payload_starts_with(p, LOSS_MARK) {
                n += 1;
            }
        });
        n
    };
    let deadline = Instant::now() + patience();
    let mut last = h.sink.wait_for(Duration::ZERO, |e| Some(count(e))).unwrap();
    loop {
        assert!(
            Instant::now() < deadline,
            "the captured count kept growing ({last})"
        );
        match h.sink.wait_for(Duration::from_millis(300), |events| {
            let n = count(events);
            (n != last).then_some(n)
        }) {
            Some(n) => last = n,
            None => break,
        }
    }
    // CaptureStats is emitted once per interval and only on a change, so its absence cannot be
    // waited for: after one full interval (and a margin) the capture thread has had a stats
    // tick after the traffic ended, and the last CaptureStats has the final counts.
    thread::sleep(Duration::from_millis(
        u64::from(CAPTURE_STATS_INTERVAL_MS) + 300,
    ));
    let softnet = softnet_dropped().saturating_sub(softnet_before);
    h.close(s);
    assert_eq!(closed_reason(&h, s), CloseReason::ByUser);
    let events = h.finish();
    check_capture_order(&events, s);
    let c = count(&events);
    let stats = stats_of(&events, s);
    let (k, a) = match stats.last() {
        Some((Some(k), a)) => (*k, *a),
        other => panic!("no AF_PACKET CaptureStats: {other:?}"),
    };
    println!(
        "capture_loss_accounting_on_loopback: N {N} (sent in {sending:?}), C {c}, K {k}, A {a}; C + K + A = {}; {} CaptureStats; softnet backlog drops during the test {softnet}",
        c + k + a,
        stats.len()
    );
    for pair in stats.windows(2) {
        let ((k0, a0), (k1, a1)) = (pair[0], pair[1]);
        assert!(k1 >= k0 && a1 >= a0, "a count went down: {stats:?}");
    }
    assert_eq!(
        c + k + a,
        N,
        "C {c} + K {k} + A {a} != N {N} (softnet backlog drops {softnet})"
    );
}

/// An interface that is down fails at start (ENETDOWN, Io), and one that goes away ends the
/// capture by itself: at the next stats tick the session closes as Failed with the backend's
/// error (ENETDOWN, Io) (ARCHITECTURE §9.5, §9.6).
#[test]
#[ignore = "privileged: scripts/test-linux-privileged.sh"]
fn capture_of_a_down_or_vanishing_interface() {
    if !in_test_namespace("capture_of_a_down_or_vanishing_interface") {
        return;
    }
    let link = DeleteLink(TEST_LINK);
    ip(&["link", "add", TEST_LINK, "type", "dummy"]);
    let mut h = Harness::start();
    let before = h.engine.live_threads();

    // (a) Down: no Open.
    let down = h.open(
        1,
        capture(interface(TEST_LINK), CaptureFilter::default(), false),
    );
    match h.wait_closed(down) {
        CloseReason::Failed(error) => {
            assert_eq!(error.code, ErrorCode::Io);
            assert_eq!(
                error.message,
                format!("start capture on interface {TEST_LINK}: Network is down (os error 100)")
            );
        }
        other => panic!("{other:?}"),
    }
    h.threads_back_to(before);

    // (b) Up, then deleted: the session ends by itself.
    ip(&["link", "set", TEST_LINK, "up"]);
    let gone = h.open(
        2,
        capture(interface(TEST_LINK), CaptureFilter::default(), false),
    );
    h.wait_open(gone);
    let deleted = Instant::now();
    ip(&["link", "del", TEST_LINK]);
    let (reason, at) = closed_at(&h, gone);
    match reason {
        CloseReason::Failed(error) => {
            assert_eq!(error.code, ErrorCode::Io);
            assert_eq!(
                error.message,
                format!("capture on interface {TEST_LINK}: Network is down (os error 100)")
            );
        }
        other => panic!("{other:?}"),
    }
    println!(
        "capture_of_a_down_or_vanishing_interface: deleted → Closed {:?}",
        at.saturating_duration_since(deleted)
    );
    h.threads_back_to(before);
    let events = h.finish();
    assert_eq!(lifecycle(&events, down), ["Opening", "Closed(Failed(Io))"]);
    assert_eq!(
        lifecycle(&events, gone),
        ["Opening", "Open", "Closed(Failed(Io))"]
    );
    check_capture_order(&events, gone);
    drop(link);
}

/// Capabilities in the namespace (ARCHITECTURE §10.1): CAP_NET_RAW over it, so raw and both
/// captures are available with AF_PACKET; `elevated` is false on Linux. `ping` depends on
/// ping_group_range, which another test changes, so it is not asserted.
#[test]
#[ignore = "privileged: scripts/test-linux-privileged.sh"]
fn capabilities_in_the_namespace() {
    if !in_test_namespace("capabilities_in_the_namespace") {
        return;
    }
    let caps = sock_core::capabilities();
    assert_eq!(caps.raw, Availability::Available);
    assert_eq!(caps.nic_capture, Availability::Available);
    assert_eq!(caps.loopback_capture, Availability::Available);
    assert_eq!(caps.nic_capture_backend, Some(CaptureBackend::AfPacket));
    assert!(!caps.elevated);
}

/// Diagnostics through the engine: every interface of `interfaces()` (id, name, up, loopback,
/// address counts; no address is printed), then a 1-second capture on LoopbackV4 and on each
/// interface that is up: packet counts by direction and the time from Close to Closed against
/// `CLOSE_DEADLINE_MS`, with the forced path marked. Asserts only Open, Closed(ByUser) and that
/// the forced path was not taken.
#[test]
#[ignore = "privileged: scripts/test-linux-privileged.sh"]
fn capture_diagnostics() {
    if !in_test_namespace("capture_diagnostics") {
        return;
    }
    let caps = sock_core::capabilities();
    println!(
        "capabilities: nic_capture {:?}, loopback_capture {:?}, backend {:?}",
        caps.nic_capture, caps.loopback_capture, caps.nic_capture_backend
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
    let mut sources = vec![("LoopbackV4".to_string(), CaptureSource::LoopbackV4)];
    sources.extend(
        interfaces
            .iter()
            .filter(|i| i.is_up)
            .map(|i| (i.name.clone(), interface(&i.id))),
    );
    let mut h = Harness::start();
    for (n, (name, source)) in (1..).zip(sources) {
        let s = h.open(n, capture(source, CaptureFilter::default(), false));
        match open_or_closed(&h, s) {
            Some(Ok(())) => {}
            Some(Err(reason)) => panic!("{name:?}: Open failed: {reason:?}"),
            None => panic!("{name:?}: neither Open nor Closed within patience"),
        }
        thread::sleep(Duration::from_secs(1));
        // From the Close command to the Closed event at the sink (ARCHITECTURE §5.6, the close
        // deadline).
        let closing = Instant::now();
        h.close(s);
        let (closed, at) = closed_at(&h, s);
        let took = at.saturating_duration_since(closing);
        let events = h.sink.snapshot();
        let was_forced = forced(&events, s);
        let packets = packets_of(&events, s);
        let dir = |d: Option<Direction>| packets.iter().filter(|p| p.dir == d).count();
        println!(
            "  {name:?}: {} packets in 1 s (Rx {}, Tx {}, no direction {}; offloaded {}); last stats {:?}; Close → Closed {took:?} (deadline {CLOSE_DEADLINE_MS} ms){}; closed {closed:?}",
            packets.len(),
            dir(Some(Direction::Rx)),
            dir(Some(Direction::Tx)),
            dir(None),
            packets.iter().filter(|p| p.csum_offloaded).count(),
            stats_of(&events, s).last(),
            if was_forced { ", FORCED PATH" } else { "" }
        );
        assert_eq!(closed, CloseReason::ByUser, "{name:?}");
        assert!(!was_forced, "{name:?}: forced path");
    }
    assert_eq!(h.engine.forced_closes(), 0);
    h.engine.shutdown();
    threads_after_shutdown(&h.engine);
}
