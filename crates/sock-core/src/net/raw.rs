//! Raw IP sessions (ARCHITECTURE §9.3).
//!
//! Like UDP: a receive thread and a writer thread share one raw socket (`Arc`, ARCHITECTURE §9.7),
//! which closes when both threads and the control thread have let go of it. They report as
//! `Unit::UdpRecv` and `Unit::UdpWriter`. Every packet is a `Data` chunk without a connection
//! whose peer has port 0. Received IPv4 data starts with the IP header; IPv6 data does not
//! (ARCHITECTURE §9.3).
//!
//! Before a Send is queued, `prepare` refuses a source address that is not this computer's
//! (unless `allow_foreign_source`) and fills an upper-layer checksum field that is 0.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::SystemTime;

use crate::checksum::{internet_checksum, l4_checksum_v4, l4_checksum_v6};
use crate::limits::{RAW_MAX_PACKET_BYTES, READ_BUF_BYTES, RECV_RETRY_MS};
use crate::types::{
    CloseReason, CoreError, DataChunk, Direction, ErrorCode, Event, IpFamily, RawIpConfig,
    SessionId,
};

use super::error_map::{core_error, io_error, io_error_as, is_interrupted};
use super::ffi::{RawRecv, RawSocket};
use super::shared::{CountToken, IoShared, Owner, Unit, millis};

// ARCHITECTURE §9.3: the receive buffer holds any IP packet (`RAW_MAX_PACKET_BYTES`, which is also
// the upper bound of one Send's data on a raw IP session; the OS refuses what does not fit its
// header).
const _: () = assert!(READ_BUF_BYTES >= RAW_MAX_PACKET_BYTES);

const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMPV6: u8 = 58;

/// Items are (destination, packet).
pub(crate) type RawShared = IoShared<(IpAddr, Arc<[u8]>)>;

pub(crate) struct RawIo {
    pub owner: Owner,
    pub local: SocketAddr,
    pub shared: Arc<RawShared>,
}

impl RawIo {
    fn chunk(&self, dir: Direction, peer: IpAddr, bytes: &[u8]) -> DataChunk {
        DataChunk {
            session: self.owner.session,
            conn: None,
            peer: SocketAddr::new(peer, 0),
            dir,
            at: SystemTime::now(),
            bytes: bytes.to_vec(),
        }
    }

    fn notice(&self, error: CoreError) -> Event {
        Event::Notice {
            session: Some(self.owner.session),
            error,
        }
    }
}

fn family_name(family: IpFamily) -> &'static str {
    match family {
        IpFamily::V4 => "IPv4",
        IpFamily::V6 => "IPv6",
    }
}

fn is_family(ip: IpAddr, family: IpFamily) -> bool {
    ip.is_ipv6() == (family == IpFamily::V6)
}

/// The address the session binds and reports in Open: `local`, or the unspecified address of
/// the family; port 0.
pub(crate) fn local_addr(cfg: &RawIpConfig) -> SocketAddr {
    let ip = cfg.local.unwrap_or(match cfg.family {
        IpFamily::V4 => Ipv4Addr::UNSPECIFIED.into(),
        IpFamily::V6 => Ipv6Addr::UNSPECIFIED.into(),
    });
    SocketAddr::new(ip, 0)
}

/// Range checks of Open (ARCHITECTURE §4).
pub(crate) fn check_config(cfg: &RawIpConfig) -> Result<(), String> {
    match cfg.local {
        Some(ip) if !is_family(ip, cfg.family) => Err(format!(
            "local address {ip} is not {}",
            family_name(cfg.family)
        )),
        _ => Ok(()),
    }
}

/// An Open failure: without an administrator (Windows) or CAP_NET_RAW (Linux) the OS refuses
/// the socket, which is NeedsElevation (ARCHITECTURE §9.3).
pub(crate) fn open_error(cfg: &RawIpConfig, local: SocketAddr, error: &io::Error) -> CoreError {
    let context = format!(
        "open a raw socket for IP protocol {} on {}",
        cfg.protocol,
        local.ip()
    );
    match error.kind() {
        io::ErrorKind::PermissionDenied => io_error_as(ErrorCode::NeedsElevation, &context, error),
        io::ErrorKind::Unsupported => io_error_as(ErrorCode::Unsupported, &context, error),
        _ => io_error(&context, error),
    }
}

/// One received packet is one Rx chunk. Errors never end the session.
pub(crate) fn run_recv(socket: Arc<RawSocket>, io: RawIo, token: CountToken) {
    let mut done = io.owner.done_guard(Unit::UdpRecv, token);
    let mut buf = vec![0u8; READ_BUF_BYTES];
    while !io.shared.stop.is_set() {
        let received: io::Result<Option<RawRecv>> = socket.recv(&mut buf);
        // The stop flag first: `wake` comes only after it is set.
        if io.shared.stop.is_set() {
            break;
        }
        match received {
            Ok(Some(packet)) => {
                let bytes = &buf[..packet.len];
                io.shared
                    .gate
                    .chunk(io.chunk(Direction::Rx, packet.from, bytes));
            }
            Ok(None) => {
                // Only a wake ends a receive this way, and it follows the stop flag.
                let error = core_error(
                    ErrorCode::Io,
                    format!(
                        "receive on {}: the socket was woken without a close",
                        io.local
                    ),
                );
                done.set_cause(CloseReason::Failed(error));
                break;
            }
            Err(e) if is_interrupted(&e) => {}
            Err(e) => {
                let error = io_error(&format!("receive on {}", io.local), &e);
                io.shared.gate.event(io.notice(error));
                if io.shared.stop.sleep(millis(RECV_RETRY_MS)) {
                    break;
                }
            }
        }
    }
    drop(socket);
    drop(done);
}

/// One queued item is one packet and one Tx chunk. A send error is a notice, as for UDP.
pub(crate) fn run_writer(socket: Arc<RawSocket>, io: RawIo, token: CountToken) {
    let done = io.owner.done_guard(Unit::UdpWriter, token);
    while let Some((to, data)) = io.shared.queue.pop(&io.shared.stop) {
        let sent = loop {
            match socket.send_to(&data, to) {
                Ok(n) => break Some(n),
                // The stop flag first.
                Err(_) if io.shared.stop.is_set() => break None,
                Err(e) if is_interrupted(&e) => {}
                Err(e) => {
                    let error = io_error(&format!("send to {to}"), &e);
                    io.shared.gate.event(io.notice(error));
                    break None;
                }
            }
        };
        // Off the queue before the Tx chunk goes out (as UDP).
        io.shared.queue.written(data.len());
        if let Some(n) = sent {
            io.shared
                .gate
                .chunk(io.chunk(Direction::Tx, to, &data[..n.min(data.len())]));
        }
    }
    drop(socket);
    drop(done);
}

/// The data of a Send to `to`, as it will be sent (ARCHITECTURE §9.3): BadTarget when `to` is
/// of the other family, or when the packet's own source address (`header_included`) is not one
/// of this computer's and `allow_foreign_source` is off. A TCP, UDP, ICMP or ICMPv6 checksum
/// field that is 0 is filled in; one that is not 0 is sent as is. An IPv4 fragment
/// (`header_included`, MF or an offset) is sent as is.
pub(crate) fn prepare(
    cfg: &RawIpConfig,
    session: SessionId,
    to: IpAddr,
    data: Arc<[u8]>,
) -> Result<Arc<[u8]>, CoreError> {
    let sid = session.0;
    if !is_family(to, cfg.family) {
        let message = format!(
            "send to {to} on session {sid}: the session is {}",
            family_name(cfg.family)
        );
        return Err(core_error(ErrorCode::BadTarget, message));
    }
    let layout = if cfg.header_included {
        match Header::parse(cfg.family, &data) {
            Some(header) => header,
            None => {
                let message = format!(
                    "send to {to} on session {sid}: the data does not start with an {} header",
                    family_name(cfg.family)
                );
                return Err(core_error(ErrorCode::BadTarget, message));
            }
        }
    } else {
        Header {
            src: None,
            dst: to,
            protocol: cfg.protocol,
            payload: Some(0),
        }
    };
    if let Some(src) = layout.src
        && !src.is_unspecified()
        && !cfg.allow_foreign_source
        && !is_own_address(src)
    {
        let message = format!(
            "send to {to} on session {sid}: source address {src} is not an address of this computer"
        );
        return Err(core_error(ErrorCode::BadTarget, message));
    }
    let Some(start) = layout.payload else {
        return Ok(data);
    };
    let Some(field) = checksum_field(layout.protocol, cfg.family) else {
        return Ok(data);
    };
    let at = start + field;
    if data.get(at..at + 2) != Some(&[0, 0][..]) {
        return Ok(data);
    }
    let mut packet = data.to_vec();
    let segment = &packet[start..];
    let sum = match (layout.protocol, layout.dst) {
        (PROTO_ICMP, _) => internet_checksum(segment),
        (protocol, IpAddr::V4(dst)) => {
            let IpAddr::V4(src) = pseudo_source(&layout, cfg.local, to)? else {
                return Ok(data);
            };
            l4_checksum_v4(src, dst, protocol, segment)
        }
        (protocol, IpAddr::V6(dst)) => {
            let IpAddr::V6(src) = pseudo_source(&layout, cfg.local, to)? else {
                return Ok(data);
            };
            l4_checksum_v6(src, dst, protocol, segment)
        }
    };
    // RFC 768 (and RFC 8200 8.1): a computed UDP checksum of 0 is sent as 0xFFFF, since 0 means
    // "no checksum".
    let sum = if layout.protocol == PROTO_UDP && sum == 0 {
        0xffff
    } else {
        sum
    };
    packet[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    Ok(Arc::from(packet))
}

/// Where things are in a packet about to be sent.
#[derive(Debug, PartialEq, Eq)]
struct Header {
    /// The source address in the packet's own header; None without one (the OS chooses it).
    src: Option<IpAddr>,
    dst: IpAddr,
    protocol: u8,
    /// Where the upper layer starts; None when the header's length does not fit the data, and
    /// for an IPv4 fragment (no checksum is filled then).
    payload: Option<usize>,
}

impl Header {
    /// The IP header at the start of `data`; None when there is none of the family.
    fn parse(family: IpFamily, data: &[u8]) -> Option<Header> {
        match family {
            IpFamily::V4 => {
                let header = data.get(..20)?;
                if header[0] >> 4 != 4 {
                    return None;
                }
                let len = usize::from(header[0] & 0x0f) * 4;
                let src = Ipv4Addr::new(header[12], header[13], header[14], header[15]);
                let dst = Ipv4Addr::new(header[16], header[17], header[18], header[19]);
                // A fragment (MF set or an offset) holds no whole upper layer to sum, and a later
                // one no upper-layer header at all: it is sent as it is (an exception to the
                // checksum rule of ARCHITECTURE §9.3).
                let fragment = u16::from_be_bytes([header[6], header[7]]) & 0x3fff != 0;
                Some(Header {
                    src: Some(src.into()),
                    dst: dst.into(),
                    protocol: header[9],
                    payload: ((20..=data.len()).contains(&len) && !fragment).then_some(len),
                })
            }
            IpFamily::V6 => {
                let header = data.get(..40)?;
                if header[0] >> 4 != 6 {
                    return None;
                }
                let src: [u8; 16] = header[8..24].try_into().ok()?;
                let dst: [u8; 16] = header[24..40].try_into().ok()?;
                // Extension headers are not followed: their checksum is the sender's own.
                Some(Header {
                    src: Some(Ipv6Addr::from(src).into()),
                    dst: Ipv6Addr::from(dst).into(),
                    protocol: header[6],
                    payload: Some(40),
                })
            }
        }
    }
}

/// The offset of the checksum field in the upper-layer header, for the protocols whose checksum
/// the engine fills (ARCHITECTURE §9.3).
fn checksum_field(protocol: u8, family: IpFamily) -> Option<usize> {
    match (protocol, family) {
        (PROTO_TCP, _) => Some(16),
        (PROTO_UDP, _) => Some(6),
        (PROTO_ICMP, IpFamily::V4) | (PROTO_ICMPV6, IpFamily::V6) => Some(2),
        _ => None,
    }
}

/// The source address of the pseudo header (ARCHITECTURE §9.3): the packet's own when it has one,
/// else `local`, else the address the OS routes `to` from (a UDP socket bound to the unspecified
/// address and connected to `to`; nothing is sent).
fn pseudo_source(header: &Header, local: Option<IpAddr>, to: IpAddr) -> Result<IpAddr, CoreError> {
    if let Some(src) = header.src.filter(|ip| !ip.is_unspecified()) {
        return Ok(src);
    }
    if let Some(local) = local.filter(|ip| !ip.is_unspecified()) {
        return Ok(local);
    }
    let context = format!("find the source address for {to}");
    let any: IpAddr = match to {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind(SocketAddr::new(any, 0)).map_err(|e| io_error(&context, &e))?;
    // Any port: a UDP connect only picks the route.
    socket
        .connect(SocketAddr::new(to, 9))
        .map_err(|e| io_error(&context, &e))?;
    socket
        .local_addr()
        .map(|a| a.ip())
        .map_err(|e| io_error(&context, &e))
}

/// One of this computer's addresses: a loopback address or an address of an interface.
fn is_own_address(ip: IpAddr) -> bool {
    ip.is_loopback() || crate::interfaces().iter().any(|i| i.addrs.contains(&ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(family: IpFamily, protocol: u8, header_included: bool) -> RawIpConfig {
        let local = match family {
            IpFamily::V4 => "127.0.0.1",
            IpFamily::V6 => "::1",
        };
        RawIpConfig {
            family,
            protocol,
            local: Some(local.parse().unwrap()),
            header_included,
            allow_foreign_source: false,
        }
    }

    fn ipv4_header(src: [u8; 4], dst: [u8; 4], protocol: u8, total: usize) -> Vec<u8> {
        let mut h = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, protocol, 0, 0];
        h[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        h.extend_from_slice(&src);
        h.extend_from_slice(&dst);
        h
    }

    fn bad_target(result: Result<Arc<[u8]>, CoreError>) -> String {
        match result {
            Err(e) if e.code == ErrorCode::BadTarget => e.message,
            other => panic!("expected BadTarget, got {other:?}"),
        }
    }

    #[test]
    fn open_errors_have_their_codes() {
        let c = cfg(IpFamily::V4, 253, false);
        let local = local_addr(&c);
        assert_eq!(local, "127.0.0.1:0".parse().unwrap());
        let denied = open_error(&c, local, &io::Error::from_raw_os_error(10013));
        if cfg!(windows) {
            assert_eq!(denied.code, ErrorCode::NeedsElevation);
        }
        let eperm = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(
            open_error(&c, local, &eperm).code,
            ErrorCode::NeedsElevation
        );
        let unsupported = io::Error::from(io::ErrorKind::Unsupported);
        assert_eq!(
            open_error(&c, local, &unsupported).code,
            ErrorCode::Unsupported
        );
        let other = io::Error::from(io::ErrorKind::AddrNotAvailable);
        assert_eq!(
            open_error(&c, local, &other).code,
            ErrorCode::AddrNotAvailable
        );
        assert!(
            open_error(&c, local, &other)
                .message
                .starts_with("open a raw socket for IP protocol 253 on 127.0.0.1: ")
        );
        let mut any = cfg(IpFamily::V6, 58, false);
        any.local = None;
        assert_eq!(local_addr(&any), "[::]:0".parse().unwrap());
    }

    #[test]
    fn config_family_must_match() {
        assert_eq!(check_config(&cfg(IpFamily::V4, 1, false)), Ok(()));
        let mut c = cfg(IpFamily::V4, 1, false);
        c.local = Some("::1".parse().unwrap());
        assert!(check_config(&c).is_err());
        c.local = None;
        assert_eq!(check_config(&c), Ok(()));
    }

    #[test]
    fn target_of_the_other_family_is_bad() {
        let c = cfg(IpFamily::V4, 253, false);
        let message = bad_target(prepare(
            &c,
            SessionId(3),
            "::1".parse().unwrap(),
            Arc::from(&b"x"[..]),
        ));
        assert_eq!(message, "send to ::1 on session 3: the session is IPv4");
    }

    #[test]
    fn foreign_source_is_refused_unless_allowed() {
        let mut c = cfg(IpFamily::V4, 253, true);
        let to: IpAddr = "127.0.0.1".parse().unwrap();
        let foreign = ipv4_header([192, 0, 2, 1], [127, 0, 0, 1], 253, 24);
        let mut packet = foreign.clone();
        packet.extend_from_slice(b"data");
        let message = bad_target(prepare(&c, SessionId(1), to, Arc::from(packet.clone())));
        assert!(
            message.contains("source address 192.0.2.1 is not an address of this computer"),
            "{message}"
        );
        // An own address, a loopback address and 0 (the OS fills it in) are fine.
        for src in [[127, 0, 0, 1], [127, 0, 0, 2], [0, 0, 0, 0]] {
            let mut own = ipv4_header(src, [127, 0, 0, 1], 253, 24);
            own.extend_from_slice(b"data");
            let sent = prepare(&c, SessionId(1), to, Arc::from(own.clone())).unwrap();
            assert_eq!(&sent[..], &own[..]);
        }
        c.allow_foreign_source = true;
        let sent = prepare(&c, SessionId(1), to, Arc::from(packet.clone())).unwrap();
        assert_eq!(&sent[..], &packet[..]);
        // Data that is not an IPv4 header at all.
        c.allow_foreign_source = false;
        let message = bad_target(prepare(&c, SessionId(1), to, Arc::from(&[0x45u8; 10][..])));
        assert!(
            message.ends_with("does not start with an IPv4 header"),
            "{message}"
        );
    }

    #[test]
    fn headers_are_parsed() {
        let mut v4 = ipv4_header([10, 0, 0, 1], [10, 0, 0, 2], 17, 28);
        v4.extend_from_slice(&[0; 8]);
        assert_eq!(
            Header::parse(IpFamily::V4, &v4),
            Some(Header {
                src: Some("10.0.0.1".parse().unwrap()),
                dst: "10.0.0.2".parse().unwrap(),
                protocol: 17,
                payload: Some(20),
            })
        );
        // IHL past the data: the upper layer cannot be found.
        v4[0] = 0x4f;
        assert_eq!(Header::parse(IpFamily::V4, &v4).unwrap().payload, None);
        assert_eq!(Header::parse(IpFamily::V6, &v4), None);
        let mut v6 = vec![0x60, 0, 0, 0, 0, 8, 58, 64];
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        let parsed = Header::parse(IpFamily::V6, &v6).unwrap();
        assert_eq!((parsed.protocol, parsed.payload), (58, Some(40)));
    }

    #[test]
    fn checksum_fields_by_protocol() {
        assert_eq!(checksum_field(PROTO_TCP, IpFamily::V4), Some(16));
        assert_eq!(checksum_field(PROTO_UDP, IpFamily::V6), Some(6));
        assert_eq!(checksum_field(PROTO_ICMP, IpFamily::V4), Some(2));
        assert_eq!(checksum_field(PROTO_ICMPV6, IpFamily::V6), Some(2));
        assert_eq!(checksum_field(PROTO_ICMP, IpFamily::V6), None);
        assert_eq!(checksum_field(253, IpFamily::V4), None);
    }

    /// ICMP echo request without its own header: the 0 field is filled, a set one is kept.
    #[test]
    fn icmp_checksum_zero_is_filled() {
        let c = cfg(IpFamily::V4, PROTO_ICMP, false);
        let to: IpAddr = "127.0.0.1".parse().unwrap();
        let echo = [8u8, 0, 0, 0, 0x12, 0x34, 0, 1, b'h', b'i'];
        let sent = prepare(&c, SessionId(1), to, Arc::from(&echo[..])).unwrap();
        assert_ne!(&sent[2..4], &[0, 0]);
        assert_eq!(internet_checksum(&sent), 0, "the filled packet checks out");
        let mut wrong = echo;
        wrong[2..4].copy_from_slice(&[0xde, 0xad]);
        let kept = prepare(&c, SessionId(1), to, Arc::from(&wrong[..])).unwrap();
        assert_eq!(&kept[..], &wrong[..]);
    }

    /// UDP inside an own IPv4 header: the pseudo header uses the header's addresses.
    #[test]
    fn udp_checksum_uses_the_headers_addresses() {
        let c = cfg(IpFamily::V4, 253, true);
        let mut packet = ipv4_header([127, 0, 0, 1], [127, 0, 0, 1], PROTO_UDP, 33);
        // 50000 → 9000, length 13, checksum 0, "hello".
        packet.extend_from_slice(&[0xc3, 0x50, 0x23, 0x28, 0, 13, 0, 0]);
        packet.extend_from_slice(b"hello");
        let sent = prepare(
            &c,
            SessionId(1),
            "127.0.0.1".parse().unwrap(),
            Arc::from(packet),
        )
        .unwrap();
        let lo = Ipv4Addr::LOCALHOST;
        assert_ne!(&sent[26..28], &[0, 0]);
        assert_eq!(l4_checksum_v4(lo, lo, PROTO_UDP, &sent[20..]), 0);
    }

    /// TCP without an own header: the session's local address is the pseudo source.
    #[test]
    fn tcp_checksum_uses_the_local_address() {
        let c = cfg(IpFamily::V6, PROTO_TCP, false);
        let mut segment = vec![0u8; 20];
        segment[12] = 5 << 4;
        segment[..2].copy_from_slice(&5000u16.to_be_bytes());
        let to: IpAddr = "::1".parse().unwrap();
        let sent = prepare(&c, SessionId(1), to, Arc::from(segment)).unwrap();
        let lo = Ipv6Addr::LOCALHOST;
        assert_eq!(l4_checksum_v6(lo, lo, PROTO_TCP, &sent), 0);
    }

    /// RFC 768: a UDP checksum that comes out 0 is sent as 0xFFFF.
    #[test]
    fn udp_checksum_of_zero_is_sent_as_ffff() {
        let c = cfg(IpFamily::V4, PROTO_UDP, false);
        let lo = Ipv4Addr::LOCALHOST;
        // Find two data bytes that make the checksum 0: with the field 0, the sum of the rest
        // must be 0xFFFF in one's complement, which the last word can always arrange.
        let mut segment = vec![0x12, 0x34, 0x56, 0x78, 0, 10, 0, 0, 0, 0];
        let partial = l4_checksum_v4(lo, lo, PROTO_UDP, &segment);
        // Adding !partial as the last word turns the complement of the sum into 0.
        segment[8..10].copy_from_slice(&partial.to_be_bytes());
        assert_eq!(l4_checksum_v4(lo, lo, PROTO_UDP, &segment), 0);
        let sent = prepare(&c, SessionId(1), lo.into(), Arc::from(segment)).unwrap();
        assert_eq!(&sent[6..8], &[0xff, 0xff]);
    }

    /// An IPv4 fragment has no whole upper layer to sum, and a later one has no upper-layer
    /// header at all, so it is sent as it is: two zero bytes where a UDP checksum would be are
    /// data. Both a non-first fragment (offset, no MF) and a first one (MF, offset 0).
    #[test]
    fn ipv4_fragments_are_sent_as_they_are() {
        let payload = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x00, 0x00, 0x99, 0xAA];
        let c = cfg(IpFamily::V4, PROTO_UDP, true);
        let to: IpAddr = "127.0.0.1".parse().unwrap();
        // Flags and fragment offset: offset 185 (1480 bytes) without MF, the last fragment; MF
        // with offset 0, the first; MF with DF and an offset, a middle one.
        for flags_offset in [185u16, 0x2000, 0x6000 | 185] {
            let mut p = ipv4_header(
                [127, 0, 0, 1],
                [127, 0, 0, 1],
                PROTO_UDP,
                20 + payload.len(),
            );
            p[6..8].copy_from_slice(&flags_offset.to_be_bytes());
            p.extend_from_slice(&payload);
            let sent = prepare(&c, SessionId(1), to, Arc::from(p.clone())).unwrap();
            assert_eq!(&sent[..], &p[..], "flags/offset {flags_offset:#06x}");
        }
        // DF alone is not a fragment: the checksum is filled.
        let mut p = ipv4_header(
            [127, 0, 0, 1],
            [127, 0, 0, 1],
            PROTO_UDP,
            20 + payload.len(),
        );
        p[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        p.extend_from_slice(&payload);
        let sent = prepare(&c, SessionId(1), to, Arc::from(p)).unwrap();
        assert_ne!(&sent[26..28], &[0, 0]);
        let lo = Ipv4Addr::LOCALHOST;
        assert_eq!(l4_checksum_v4(lo, lo, PROTO_UDP, &sent[20..]), 0);
    }

    /// The source address check applies to fragments as to any packet.
    #[test]
    fn a_fragment_with_a_foreign_source_is_refused() {
        let c = cfg(IpFamily::V4, PROTO_UDP, true);
        let mut p = ipv4_header([192, 0, 2, 1], [127, 0, 0, 1], PROTO_UDP, 28);
        p[6..8].copy_from_slice(&185u16.to_be_bytes());
        p.extend_from_slice(&[0; 8]);
        let message = bad_target(prepare(
            &c,
            SessionId(1),
            "127.0.0.1".parse().unwrap(),
            Arc::from(p),
        ));
        assert!(message.contains("source address 192.0.2.1"), "{message}");
    }

    /// The packet's own source first, then `local`. (The route fallback binds the unspecified
    /// address, which the tests never do, ARCHITECTURE §15.5.)
    #[test]
    fn pseudo_source_prefers_the_header_then_local() {
        let header = Header {
            src: Some(Ipv4Addr::UNSPECIFIED.into()),
            dst: "127.0.0.1".parse().unwrap(),
            protocol: PROTO_UDP,
            payload: Some(20),
        };
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            pseudo_source(&header, Some(local), header.dst).unwrap(),
            local
        );
        let own = Header {
            src: Some("10.9.8.7".parse().unwrap()),
            ..header
        };
        assert_eq!(
            pseudo_source(&own, Some(local), own.dst).unwrap(),
            "10.9.8.7".parse::<IpAddr>().unwrap()
        );
    }
}
