//! Raw IP sessions on 127.0.0.1 and ::1 (ARCHITECTURE §15.4). They need an administrator
//! (Windows) or CAP_NET_RAW (Linux), so they are ignored unless asked for:
//! `cargo test -p sock-core --test privileged_raw -- --ignored --test-threads=1`
//! Nothing is sent beyond loopback.

/// Not the perf suite: see `common::strict`.
const PERF: bool = false;

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use common::*;
use sock_core::checksum::{internet_checksum, l4_checksum_v4, l4_checksum_v6};
use sock_core::{
    CloseReason, DataChunk, Direction, ErrorCode, IpFamily, RawIpConfig, SendOutcome, SendTarget,
    SessionId, SessionKind,
};

const ICMP: u8 = 1;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;
const ECHO_ID: u16 = 0x5357;

fn lo(family: IpFamily) -> IpAddr {
    match family {
        IpFamily::V4 => Ipv4Addr::LOCALHOST.into(),
        IpFamily::V6 => Ipv6Addr::LOCALHOST.into(),
    }
}

fn raw(family: IpFamily, protocol: u8, header_included: bool) -> SessionKind {
    SessionKind::RawIp(RawIpConfig {
        family,
        protocol,
        local: Some(lo(family)),
        header_included,
        allow_foreign_source: false,
    })
}

/// An ICMP echo request, or an ICMPv6 one (its checksum over ::1 → ::1). The checksum is left 0
/// unless `fill`.
fn echo_request(family: IpFamily, seq: u16, fill: bool) -> Vec<u8> {
    let kind = match family {
        IpFamily::V4 => 8,
        IpFamily::V6 => 128,
    };
    let mut packet = vec![kind, 0, 0, 0];
    packet.extend_from_slice(&ECHO_ID.to_be_bytes());
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(b"sockworker raw ip");
    if fill {
        let sum = match family {
            IpFamily::V4 => internet_checksum(&packet),
            IpFamily::V6 => {
                let lo = Ipv6Addr::LOCALHOST;
                l4_checksum_v6(lo, lo, ICMPV6, &packet)
            }
        };
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    packet
}

fn chunks_of(events: &[Stamped], session: SessionId, dir: Direction) -> Vec<DataChunk> {
    chunks(events)
        .filter(|c| c.session == session && c.dir == dir)
        .cloned()
        .collect()
}

/// The upper layer of a received packet: IPv4 data starts with the IP header, IPv6 data does
/// not (ARCHITECTURE §9.3).
fn upper_layer(family: IpFamily, bytes: &[u8]) -> &[u8] {
    match family {
        IpFamily::V4 => &bytes[usize::from(bytes[0] & 0x0f) * 4..],
        IpFamily::V6 => bytes,
    }
}

/// Waits for the echo reply to `seq` among the received chunks.
fn wait_echo_reply(h: &Harness, s: SessionId, family: IpFamily, seq: u16) -> DataChunk {
    let reply_type = match family {
        IpFamily::V4 => 0,
        IpFamily::V6 => 129,
    };
    h.wait("echo reply", patience(), |events| {
        chunks_of(events, s, Direction::Rx).into_iter().find(|c| {
            let icmp = upper_layer(family, &c.bytes);
            icmp.len() >= 8
                && icmp[0] == reply_type
                && icmp[4..6] == ECHO_ID.to_be_bytes()
                && icmp[6..8] == seq.to_be_bytes()
        })
    })
}

fn completed(h: &Harness, s: SessionId, send: sock_core::SendId) {
    assert_eq!(h.wait_send_done(s, send), (1, SendOutcome::Completed));
}

/// Needs no rights, so it is not ignored. Without them Open fails with NeedsElevation (with
/// them it opens; ARCHITECTURE §9.3). IPv6 with an own header is Unsupported on Windows, rights or
/// not.
#[test]
fn open_without_rights_needs_elevation() {
    let mut h = Harness::start();
    let s = h.open(1, raw(IpFamily::V4, 253, false));
    let opened = h.wait("Open or Closed", patience(), |events| {
        let names = lifecycle(events, s);
        names.get(1).cloned()
    });
    if opened == "Open" {
        h.close(s);
    } else {
        assert_eq!(opened, "Closed(Failed(NeedsElevation))");
    }
    if cfg!(windows) {
        let v6 = h.open(2, raw(IpFamily::V6, ICMPV6, true));
        match h.wait_closed(v6) {
            CloseReason::Failed(e) => assert_eq!(e.code, ErrorCode::Unsupported, "{}", e.message),
            other => panic!("{other:?}"),
        }
    }
    let events = h.finish();
    assert!(lifecycle(&events, s).len() >= 2);
}

/// ICMP and ICMPv6 echo through raw sockets: the Tx chunk is the request, the reply comes back as
/// an Rx chunk without a connection whose peer has port 0.
#[test]
#[ignore = "needs administrator"]
fn echo_over_raw_ip() {
    for (family, protocol) in [(IpFamily::V4, ICMP), (IpFamily::V6, ICMPV6)] {
        let mut h = Harness::start();
        let threads = h.engine.live_threads();
        let s = h.open(1, raw(family, protocol, false));
        assert_eq!(h.wait_open(s), SocketAddr::new(lo(family), 0));
        let request = echo_request(family, 1, true);
        let send = h.send(s, SendTarget::Host(lo(family)), &request, None);
        completed(&h, s, send);
        let reply = wait_echo_reply(&h, s, family, 1);
        assert_eq!(reply.conn, None);
        assert_eq!(reply.peer, SocketAddr::new(lo(family), 0));
        if family == IpFamily::V4 {
            assert_eq!(reply.bytes[0] >> 4, 4, "IPv4 data starts with the header");
        }
        let sent = chunks_of(&h.sink.snapshot(), s, Direction::Tx);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].bytes, request);
        assert_eq!(sent[0].peer, SocketAddr::new(lo(family), 0));
        h.close(s);
        assert_eq!(h.wait_closed(s), CloseReason::ByUser);
        h.threads_back_to(threads);
        let events = h.finish();
        assert_eq!(
            lifecycle(&events, s),
            ["Opening", "Open", "SendDone", "Closed(ByUser)"],
            "{family:?}"
        );
    }
}

/// ARCHITECTURE §9.3: a checksum field of 0 is filled in (the reply proves it right); one that is
/// not 0 is sent as is.
#[test]
#[ignore = "needs administrator"]
fn zero_checksum_is_filled_in() {
    for (family, protocol) in [(IpFamily::V4, ICMP), (IpFamily::V6, ICMPV6)] {
        let mut h = Harness::start();
        let s = h.open(1, raw(family, protocol, false));
        h.wait_open(s);
        let unfilled = echo_request(family, 2, false);
        let send = h.send(s, SendTarget::Host(lo(family)), &unfilled, None);
        completed(&h, s, send);
        wait_echo_reply(&h, s, family, 2);
        let sent = h.wait("Tx", patience(), |events| {
            chunks_of(events, s, Direction::Tx).into_iter().next()
        });
        assert_eq!(sent.bytes, echo_request(family, 2, true), "{family:?}");
        // A deliberately wrong checksum goes out unchanged.
        let mut wrong = echo_request(family, 3, false);
        wrong[2..4].copy_from_slice(&[0xde, 0xad]);
        let send = h.send(s, SendTarget::Host(lo(family)), &wrong, None);
        completed(&h, s, send);
        let sent = h.wait("second Tx", patience(), |events| {
            chunks_of(events, s, Direction::Tx).into_iter().nth(1)
        });
        assert_eq!(sent.bytes, wrong, "{family:?}");
        h.close(s);
        h.finish();
    }
}

/// UDP inside an own IPv4 header (IP_HDRINCL) to a std socket: the engine fills the UDP checksum
/// over the header's addresses, and the receiving stack accepts the datagram.
#[test]
#[ignore = "needs administrator"]
fn udp_checksum_in_an_own_ipv4_header() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(patience())).unwrap();
    let port = peer.local_addr().unwrap().port();
    let mut h = Harness::start();
    let s = h.open(1, raw(IpFamily::V4, UDP, true));
    h.wait_open(s);
    let payload = b"hello raw";
    let udp_len = 8 + payload.len();
    let mut packet = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, UDP, 0, 0];
    packet[2..4].copy_from_slice(&((20 + udp_len) as u16).to_be_bytes());
    packet.extend_from_slice(&[127, 0, 0, 1, 127, 0, 0, 1]);
    packet.extend_from_slice(&40000u16.to_be_bytes());
    packet.extend_from_slice(&port.to_be_bytes());
    packet.extend_from_slice(&(udp_len as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(payload);
    let send = h.send(s, SendTarget::Host(lo(IpFamily::V4)), &packet, None);
    completed(&h, s, send);
    let mut buf = [0u8; 64];
    let (n, from) = peer.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], payload);
    assert_eq!(from, "127.0.0.1:40000".parse().unwrap());
    let sent = h.wait("Tx", patience(), |events| {
        chunks_of(events, s, Direction::Tx).into_iter().next()
    });
    let lo4 = Ipv4Addr::LOCALHOST;
    assert_eq!(l4_checksum_v4(lo4, lo4, UDP, &sent.bytes[20..]), 0);
    h.close(s);
    h.finish();
}

/// ARCHITECTURE §9.3: a source address that is not this computer's is refused (BadTarget, nothing
/// sent); this computer's own, and 0 (the OS fills it in), go out. Targets of the other family or
/// kind are BadTarget too.
#[test]
#[ignore = "needs administrator"]
fn foreign_source_is_refused() {
    let mut h = Harness::start();
    let s = h.open(1, raw(IpFamily::V4, 253, true));
    h.wait_open(s);
    let packet = |src: [u8; 4]| {
        let mut p = vec![0x45, 0, 0, 24, 0, 0, 0, 0, 64, 253, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&[127, 0, 0, 1]);
        p.extend_from_slice(b"mark");
        p
    };
    let to = SendTarget::Host(lo(IpFamily::V4));
    let refused = h.send(s, to, &packet([192, 0, 2, 1]), None);
    match h.wait_send_done(s, refused) {
        (0, SendOutcome::Failed(e)) => {
            assert_eq!(e.code, ErrorCode::BadTarget);
            assert!(e.message.contains("192.0.2.1"), "{}", e.message);
        }
        other => panic!("{other:?}"),
    }
    for bad in [
        SendTarget::Host(lo(IpFamily::V6)),
        SendTarget::Datagram(addr("127.0.0.1", 9)),
    ] {
        let send = h.send(s, bad, &packet([127, 0, 0, 1]), None);
        match h.wait_send_done(s, send) {
            (0, SendOutcome::Failed(e)) => assert_eq!(e.code, ErrorCode::BadTarget, "{bad:?}"),
            other => panic!("{bad:?}: {other:?}"),
        }
    }
    for src in [[127, 0, 0, 1], [0, 0, 0, 0]] {
        let send = h.send(s, to, &packet(src), None);
        completed(&h, s, send);
    }
    let sent = h.wait("two Tx chunks", patience(), |events| {
        let tx = chunks_of(events, s, Direction::Tx);
        (tx.len() >= 2).then_some(tx)
    });
    assert!(sent.iter().all(|c| c.bytes[12..16] != [192, 0, 2, 1]));
    h.close(s);
    h.finish();
}

/// Close and repeat: a repeating Send is cancelled by Close; the threads end (CancelIoEx wakes the
/// receive) within the close deadline, which the order check and `threads_back_to` see.
#[test]
#[ignore = "needs administrator"]
fn close_ends_a_repeating_session() {
    for (family, protocol) in [(IpFamily::V4, ICMP), (IpFamily::V6, ICMPV6)] {
        let mut h = Harness::start();
        let threads = h.engine.live_threads();
        let s = h.open(1, raw(family, protocol, false));
        h.wait_open(s);
        let repeat = sock_core::Repeat {
            interval_ms: 20,
            count: 0,
        };
        let send = h.send(
            s,
            SendTarget::Host(lo(family)),
            &echo_request(family, 7, true),
            Some(repeat),
        );
        h.wait("a few Tx chunks", patience(), |events| {
            (chunks_of(events, s, Direction::Tx).len() >= 3).then_some(())
        });
        h.close(s);
        assert_eq!(h.wait_closed(s), CloseReason::ByUser);
        match h.wait_send_done(s, send) {
            (times, SendOutcome::Cancelled) => assert!(times >= 3),
            other => panic!("{other:?}"),
        }
        h.threads_back_to(threads);
        std::thread::sleep(Duration::from_millis(50));
        h.finish();
    }
}
