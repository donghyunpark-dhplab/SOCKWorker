//! Decoders for the one-line summary and the engine filter (ARCHITECTURE §9.6).
//!
//! Every read is bounds-checked: truncated or broken packets give a summary that says so and
//! never panic. A checksum that does not match sets `checksum_mismatch` only; it is checked only
//! when the whole datagram is present and not fragmented.
//!
//! Summary formats (English, one line; "A → B" uses U+2192):
//! - `TCP 127.0.0.1:5000 → 127.0.0.1:50000 [SYN,ACK] len=0` (len: TCP payload bytes; flags in
//!   bit order FIN,SYN,RST,PSH,ACK,URG,ECE,CWR,AE; `[]` when none)
//! - `UDP [::1]:53 → [::1]:40000 len=32` (len: UDP payload bytes)
//! - `ICMP 10.0.0.1 → 10.0.0.2 echo request id=1 seq=3`, `ICMPv6 ::1 → ::1 echo reply id=1 seq=3`
//! - `ARP who-has 10.0.0.2 tell 10.0.0.1`, `ARP 10.0.0.2 is-at 02:00:00:00:00:01`
//! - `IPv4 proto=47 10.0.0.1 → 10.0.0.2 len=24` (other protocols; len: IP payload bytes)
//! - `IPv4 proto=17 10.0.0.1 → 10.0.0.2 fragment offset=1480 len=100` (non-first fragment)
//! - `IPv6 proto=17 fe80::1 → fe80::2 fragment offset=1448 len=100` (non-first fragment)
//! - first IPv4 or IPv6 fragment: the TCP/UDP/ICMP line with ` (more fragments)` added
//! - broken or cut: `... truncated` or `... malformed <field>=<value>`
//! - Ethernet that is not IP or ARP: `Ethernet <src mac> → <dst mac> type=0x88cc len=46`
//! - 802.1Q/QinQ tags: ` vlan=100` or ` vlan=100,200` (outer first) added at the end

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::checksum::{internet_checksum, l4_checksum_v4, l4_checksum_v6};
use crate::types::{CaptureFilter, LinkType};

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_IPV6: u16 = 0x86dd;
/// 802.1Q customer tag.
const ETHERTYPE_VLAN: u16 = 0x8100;
/// 802.1ad service tag (QinQ outer tag).
const ETHERTYPE_QINQ: u16 = 0x88a8;
/// Pre-standard QinQ outer tag still sent by some switches.
const ETHERTYPE_QINQ_OLD: u16 = 0x9100;
/// Values below this are an 802.3 length, not an Ethernet II type.
const ETHERTYPE_MIN: u16 = 0x0600;
/// Destination MAC, source MAC, type.
const ETH_HEADER_LEN: usize = 14;
const VLAN_TAG_LEN: usize = 4;

const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_IPV6_ROUTING: u8 = 43;
const PROTO_IPV6_FRAGMENT: u8 = 44;
const PROTO_IPV6_AH: u8 = 51;
const PROTO_ICMPV6: u8 = 58;

const IPV4_HEADER_MIN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const TCP_HEADER_MIN: usize = 20;
const UDP_HEADER_LEN: usize = 8;
const IPV6_FRAGMENT_LEN: usize = 8;

const TCP_FLAG_NAMES: [&str; 9] = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "AE"];

pub struct PacketInfo {
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    pub protocol: Option<u8>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    /// English, one line, e.g. "TCP 127.0.0.1:5000 → 127.0.0.1:50000 [SYN] len=0".
    pub summary: String,
    /// Shown as "possibly offloaded", never as an error.
    pub checksum_mismatch: bool,
}

impl PacketInfo {
    fn empty() -> PacketInfo {
        PacketInfo {
            src: None,
            dst: None,
            protocol: None,
            src_port: None,
            dst_port: None,
            summary: String::new(),
            checksum_mismatch: false,
        }
    }
}

// ---- bounds-checked readers ----

fn bytes_at<const N: usize>(d: &[u8], at: usize) -> Option<[u8; N]> {
    d.get(at..)?.first_chunk::<N>().copied()
}

fn u8_at(d: &[u8], at: usize) -> Option<u8> {
    d.get(at).copied()
}

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    bytes_at::<2>(d, at).map(u16::from_be_bytes)
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    bytes_at::<4>(d, at).map(u32::from_be_bytes)
}

fn ipv4_at(d: &[u8], at: usize) -> Option<Ipv4Addr> {
    bytes_at::<4>(d, at).map(Ipv4Addr::from)
}

fn ipv6_at(d: &[u8], at: usize) -> Option<Ipv6Addr> {
    bytes_at::<16>(d, at).map(Ipv6Addr::from)
}

fn mac_text(m: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

// ---- Ethernet ----

/// The type after the 802.1Q/QinQ tags and the offset of the payload. None when the frame is
/// cut inside the header or a tag.
fn skip_tags(frame: &[u8]) -> Option<(u16, usize)> {
    let mut type_at = ETH_HEADER_LEN - 2;
    loop {
        let ethertype = u16_at(frame, type_at)?;
        match ethertype {
            ETHERTYPE_VLAN | ETHERTYPE_QINQ | ETHERTYPE_QINQ_OLD => type_at += VLAN_TAG_LEN,
            _ => return Some((ethertype, type_at + 2)),
        }
    }
}

/// The IP packet inside an Ethernet frame (skips 802.1Q/QinQ tags). None when it is not IPv4/IPv6.
///
/// Also None when the frame ends right after the header (no IP byte at all).
pub fn ip_of_ethernet(frame: &[u8]) -> Option<&[u8]> {
    let (ethertype, at) = skip_tags(frame)?;
    match ethertype {
        ETHERTYPE_IPV4 | ETHERTYPE_IPV6 => frame.get(at..).filter(|ip| !ip.is_empty()),
        _ => None,
    }
}

fn decode_ethernet(data: &[u8], info: &mut PacketInfo) -> String {
    let Some((ethertype, at)) = skip_tags(data) else {
        return format!("Ethernet truncated len={}", data.len());
    };
    let payload = data.get(at..).unwrap_or_default();
    let mut s = match ethertype {
        ETHERTYPE_IPV4 => decode_ipv4(payload, info),
        ETHERTYPE_IPV6 => decode_ipv6(payload, info),
        ETHERTYPE_ARP => decode_arp(payload),
        _ => {
            let (dst, src) = match (bytes_at::<6>(data, 0), bytes_at::<6>(data, 6)) {
                (Some(d), Some(s)) => (mac_text(d), mac_text(s)),
                // skip_tags read byte 12, so both MACs are present.
                _ => (String::new(), String::new()),
            };
            if ethertype < ETHERTYPE_MIN {
                format!("Ethernet 802.3 {src} → {dst} len={}", payload.len())
            } else {
                format!(
                    "Ethernet {src} → {dst} type=0x{ethertype:04x} len={}",
                    payload.len()
                )
            }
        }
    };
    // Tag control info of each tag: bytes 14, 18, ... up to the payload.
    let mut tag_at = ETH_HEADER_LEN;
    let mut first = true;
    while tag_at + 2 <= at {
        if let Some(tci) = u16_at(data, tag_at) {
            s.push_str(if first { " vlan=" } else { "," });
            // Writing to a String cannot fail.
            let _ = write!(s, "{}", tci & 0x0fff);
            first = false;
        }
        tag_at += VLAN_TAG_LEN;
    }
    s
}

fn decode_arp(d: &[u8]) -> String {
    let (Some(htype), Some(ptype), Some(hlen), Some(plen), Some(op)) = (
        u16_at(d, 0),
        u16_at(d, 2),
        u8_at(d, 4),
        u8_at(d, 5),
        u16_at(d, 6),
    ) else {
        return format!("ARP truncated len={}", d.len());
    };
    if htype != 1 || ptype != ETHERTYPE_IPV4 || hlen != 6 || plen != 4 {
        return format!("ARP op={op} htype={htype} ptype=0x{ptype:04x}");
    }
    let (Some(sha), Some(spa), Some(tpa)) = (bytes_at::<6>(d, 8), ipv4_at(d, 14), ipv4_at(d, 24))
    else {
        return format!("ARP op={op} truncated");
    };
    match op {
        1 => format!("ARP who-has {tpa} tell {spa}"),
        2 => format!("ARP {spa} is-at {}", mac_text(sha)),
        _ => format!("ARP op={op} {spa} → {tpa}"),
    }
}

// ---- IP ----

/// The upper-layer part of an IP packet.
struct Segment<'a> {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    /// The captured bytes of the segment (may be cut).
    data: &'a [u8],
    /// Its length according to the IP header (or the received length when that field is 0).
    wire_len: usize,
    /// The whole segment is here and not fragmented, so the checksum can be checked.
    checkable: bool,
}

impl Segment<'_> {
    /// One's-complement sum over the pseudo header (TCP, UDP, ICMPv6) and `seg`; true when it is
    /// right. ICMP over IPv4 has no pseudo header.
    fn checksum_ok(&self, seg: &[u8]) -> bool {
        match (self.src, self.dst) {
            (IpAddr::V4(_), IpAddr::V4(_)) if self.proto == PROTO_ICMP => {
                internet_checksum(seg) == 0
            }
            (IpAddr::V4(s), IpAddr::V4(d)) => l4_checksum_v4(s, d, self.proto, seg) == 0,
            (IpAddr::V6(s), IpAddr::V6(d)) => l4_checksum_v6(s, d, self.proto, seg) == 0,
            // Never built: both addresses come from the same header.
            _ => true,
        }
    }
}

fn decode_raw(data: &[u8], info: &mut PacketInfo) -> String {
    match data.first().map(|b| b >> 4) {
        None => "Empty packet".to_string(),
        Some(4) => decode_ipv4(data, info),
        Some(6) => decode_ipv6(data, info),
        Some(v) => format!("Unknown packet (IP version {v}) len={}", data.len()),
    }
}

fn decode_ipv4(d: &[u8], info: &mut PacketInfo) -> String {
    let n = d.len();
    let (Some(vihl), Some(src), Some(dst)) = (u8_at(d, 0), ipv4_at(d, 12), ipv4_at(d, 16)) else {
        return format!("IPv4 truncated len={n}");
    };
    if vihl >> 4 != 4 {
        return format!("IPv4 malformed version={} len={n}", vihl >> 4);
    }
    info.src = Some(IpAddr::V4(src));
    info.dst = Some(IpAddr::V4(dst));
    // 20 bytes are present, so these reads succeed.
    let total_field = u16_at(d, 2).unwrap_or(0);
    let frag = u16_at(d, 6).unwrap_or(0);
    let proto = u8_at(d, 9).unwrap_or(0);
    info.protocol = Some(proto);

    let ihl = usize::from(vihl & 0x0f) * 4;
    if ihl < IPV4_HEADER_MIN {
        return format!("IPv4 {src} → {dst} malformed header length={ihl}");
    }
    // Field 0: LSO; the received length is used.
    let total = if total_field == 0 {
        n
    } else {
        usize::from(total_field)
    };
    if total < ihl {
        return format!("IPv4 {src} → {dst} malformed total length={total}");
    }
    let Some(header) = d.get(..ihl) else {
        return format!("IPv4 {src} → {dst} truncated");
    };
    if internet_checksum(header) != 0 {
        info.checksum_mismatch = true;
    }
    let offset = usize::from(frag & 0x1fff) * 8;
    let more_fragments = frag & 0x2000 != 0;
    let wire_len = total - ihl;
    if offset != 0 {
        return format!("IPv4 proto={proto} {src} → {dst} fragment offset={offset} len={wire_len}");
    }
    let seg = Segment {
        src: IpAddr::V4(src),
        dst: IpAddr::V4(dst),
        proto,
        data: d.get(ihl..n.min(total)).unwrap_or_default(),
        wire_len,
        checkable: n >= total && !more_fragments,
    };
    let mut s = match proto {
        PROTO_TCP | PROTO_UDP | PROTO_ICMP => decode_l4(&seg, info),
        _ => format!("IPv4 proto={proto} {src} → {dst} len={wire_len}"),
    };
    if more_fragments {
        s.push_str(" (more fragments)");
    }
    s
}

/// Extension headers with the common "next header, length in 8-byte units after the first 8"
/// layout that are skipped: Hop-by-Hop, Routing, Destination Options, Mobility, HIP, Shim6.
fn is_skipped_extension(nh: u8) -> bool {
    matches!(nh, 0 | 43 | 60 | 135 | 139 | 140)
}

fn decode_ipv6(d: &[u8], info: &mut PacketInfo) -> String {
    let n = d.len();
    let (Some(vtc), Some(payload_field), Some(first_nh), Some(src), Some(dst)) = (
        u8_at(d, 0),
        u16_at(d, 4),
        u8_at(d, 6),
        ipv6_at(d, 8),
        ipv6_at(d, 24),
    ) else {
        return format!("IPv6 truncated len={n}");
    };
    if vtc >> 4 != 6 {
        return format!("IPv6 malformed version={} len={n}", vtc >> 4);
    }
    info.src = Some(IpAddr::V6(src));
    info.dst = Some(IpAddr::V6(dst));
    // Field 0: jumbogram or BIG TCP; the received length is used.
    let total = if payload_field == 0 {
        n
    } else {
        IPV6_HEADER_LEN + usize::from(payload_field)
    };
    let end = n.min(total);

    let mut nh = first_nh;
    let mut at = IPV6_HEADER_LEN;
    // With segments left, the pseudo header uses the final destination, which is not checked.
    let mut routed = false;
    let mut more_fragments = false;
    loop {
        let header_len = match nh {
            x if is_skipped_extension(x) => u8_at(d, at + 1).map(|u| (usize::from(u) + 1) * 8),
            // AH: length in 4-byte units, minus 2 (RFC 4302 2.2).
            PROTO_IPV6_AH => u8_at(d, at + 1).map(|u| (usize::from(u) + 2) * 4),
            PROTO_IPV6_FRAGMENT => Some(IPV6_FRAGMENT_LEN),
            // ESP (50), No Next Header (59) and the upper layers stop here.
            _ => break,
        };
        info.protocol = Some(nh);
        let (Some(next), Some(header_len)) = (u8_at(d, at), header_len) else {
            return format!("IPv6 {src} → {dst} truncated extension header {nh}");
        };
        if nh == PROTO_IPV6_ROUTING && u8_at(d, at + 3) != Some(0) {
            routed = true;
        }
        if nh == PROTO_IPV6_FRAGMENT {
            let Some(off_field) = u16_at(d, at + 2) else {
                return format!("IPv6 {src} → {dst} truncated extension header {nh}");
            };
            let offset = usize::from(off_field >> 3) * 8;
            if offset != 0 {
                // Not the first fragment: no upper-layer header here.
                info.protocol = Some(next);
                let len = total.saturating_sub(at + IPV6_FRAGMENT_LEN);
                return format!(
                    "IPv6 proto={next} {src} → {dst} fragment offset={offset} len={len}"
                );
            }
            // First fragment (or an atomic one): go on to the upper layer like IPv4.
            if off_field & 1 != 0 {
                more_fragments = true;
            }
        }
        at += header_len;
        if at > total {
            return format!("IPv6 {src} → {dst} malformed extension header {nh}");
        }
        if at > n {
            return format!("IPv6 {src} → {dst} truncated extension header {nh}");
        }
        nh = next;
    }
    info.protocol = Some(nh);
    if at > total {
        // Guard for the subtraction below; the loop has already returned for this case.
        return format!("IPv6 {src} → {dst} malformed payload length={payload_field}");
    }
    let wire_len = total - at;
    let seg = Segment {
        src: IpAddr::V6(src),
        dst: IpAddr::V6(dst),
        proto: nh,
        data: d.get(at..end).unwrap_or_default(),
        wire_len,
        checkable: n >= total && !routed && !more_fragments,
    };
    let mut s = match nh {
        PROTO_TCP | PROTO_UDP | PROTO_ICMPV6 => decode_l4(&seg, info),
        _ => format!("IPv6 proto={nh} {src} → {dst} len={wire_len}"),
    };
    if more_fragments {
        s.push_str(" (more fragments)");
    }
    s
}

// ---- upper layers ----

fn decode_l4(seg: &Segment<'_>, info: &mut PacketInfo) -> String {
    match seg.proto {
        PROTO_TCP => decode_tcp(seg, info),
        PROTO_UDP => decode_udp(seg, info),
        PROTO_ICMP => decode_icmp(seg, info),
        _ => decode_icmpv6(seg, info),
    }
}

/// "TCP 192.0.2.1:5 → 198.51.100.2:10" with the ports, or "TCP 192.0.2.1 → 198.51.100.2" without.
fn endpoints(name: &str, seg: &Segment<'_>, ports: Option<(u16, u16)>) -> String {
    match ports {
        Some((sp, dp)) => format!(
            "{name} {} → {}",
            SocketAddr::new(seg.src, sp),
            SocketAddr::new(seg.dst, dp)
        ),
        None => format!("{name} {} → {}", seg.src, seg.dst),
    }
}

fn ports(seg: &Segment<'_>, info: &mut PacketInfo) -> Option<(u16, u16)> {
    let (sp, dp) = (u16_at(seg.data, 0)?, u16_at(seg.data, 2)?);
    info.src_port = Some(sp);
    info.dst_port = Some(dp);
    Some((sp, dp))
}

fn decode_tcp(seg: &Segment<'_>, info: &mut PacketInfo) -> String {
    let ports = ports(seg, info);
    let head = endpoints("TCP", seg, ports);
    let (Some(_), Some(off_flags)) = (ports, u16_at(seg.data, 12)) else {
        return format!("{head} truncated");
    };
    let header_len = usize::from(off_flags >> 12) * 4;
    if header_len < TCP_HEADER_MIN || header_len > seg.wire_len {
        return format!("{head} malformed header length={header_len}");
    }
    if seg.checkable && !seg.checksum_ok(seg.data) {
        info.checksum_mismatch = true;
    }
    let flags: Vec<&str> = TCP_FLAG_NAMES
        .iter()
        .enumerate()
        .filter(|(bit, _)| off_flags & (1 << bit) != 0)
        .map(|(_, name)| *name)
        .collect();
    format!(
        "{head} [{}] len={}",
        flags.join(","),
        seg.wire_len - header_len
    )
}

fn decode_udp(seg: &Segment<'_>, info: &mut PacketInfo) -> String {
    let ports = ports(seg, info);
    let head = endpoints("UDP", seg, ports);
    let (Some(_), Some(len_field), Some(csum)) = (ports, u16_at(seg.data, 4), u16_at(seg.data, 6))
    else {
        return format!("{head} truncated");
    };
    // Field 0: jumbogram or LSO; the length from the IP layer is used.
    let udp_len = if len_field == 0 {
        seg.wire_len
    } else {
        usize::from(len_field)
    };
    if udp_len < UDP_HEADER_LEN || udp_len > seg.wire_len {
        return format!("{head} malformed length={len_field}");
    }
    // IPv4 checksum 0: sent without a checksum (RFC 768).
    let no_checksum = csum == 0 && seg.src.is_ipv4();
    if seg.checkable
        && !no_checksum
        && let Some(datagram) = seg.data.get(..udp_len)
        && !seg.checksum_ok(datagram)
    {
        info.checksum_mismatch = true;
    }
    format!("{head} len={}", udp_len - UDP_HEADER_LEN)
}

fn echo_text(kind: &str, d: &[u8]) -> String {
    match (u16_at(d, 4), u16_at(d, 6)) {
        (Some(id), Some(seq)) => format!("{kind} id={id} seq={seq}"),
        _ => format!("{kind} truncated"),
    }
}

fn decode_icmp(seg: &Segment<'_>, info: &mut PacketInfo) -> String {
    let head = endpoints("ICMP", seg, None);
    let d = seg.data;
    let (Some(t), Some(code)) = (u8_at(d, 0), u8_at(d, 1)) else {
        return format!("{head} truncated");
    };
    if seg.checkable && !seg.checksum_ok(d) {
        info.checksum_mismatch = true;
    }
    let text = match (t, code) {
        (0, _) => echo_text("echo reply", d),
        (8, _) => echo_text("echo request", d),
        (3, 0) => "network unreachable".to_string(),
        (3, 1) => "host unreachable".to_string(),
        (3, 2) => "protocol unreachable".to_string(),
        (3, 3) => "port unreachable".to_string(),
        (3, 4) => match u16_at(d, 6) {
            Some(mtu) => format!("fragmentation needed mtu={mtu}"),
            None => "fragmentation needed".to_string(),
        },
        (3, 5) => "source route failed".to_string(),
        (3, 13) => "communication administratively prohibited".to_string(),
        (3, _) => format!("destination unreachable code={code}"),
        (5, _) => format!("redirect code={code}"),
        (11, 0) => "TTL exceeded in transit".to_string(),
        (11, 1) => "fragment reassembly time exceeded".to_string(),
        (11, _) => format!("time exceeded code={code}"),
        (12, _) => format!("parameter problem code={code}"),
        (13, _) => "timestamp request".to_string(),
        (14, _) => "timestamp reply".to_string(),
        _ => format!("type={t} code={code}"),
    };
    format!("{head} {text}")
}

fn decode_icmpv6(seg: &Segment<'_>, info: &mut PacketInfo) -> String {
    let head = endpoints("ICMPv6", seg, None);
    let d = seg.data;
    let (Some(t), Some(code)) = (u8_at(d, 0), u8_at(d, 1)) else {
        return format!("{head} truncated");
    };
    if seg.checkable && !seg.checksum_ok(d) {
        info.checksum_mismatch = true;
    }
    let target = |kind: &str| match ipv6_at(d, 8) {
        Some(a) => format!("{kind} target={a}"),
        None => format!("{kind} truncated"),
    };
    let text = match (t, code) {
        (1, 0) => "no route to destination".to_string(),
        (1, 1) => "administratively prohibited".to_string(),
        (1, 3) => "address unreachable".to_string(),
        (1, 4) => "port unreachable".to_string(),
        (1, _) => format!("destination unreachable code={code}"),
        (2, _) => match u32_at(d, 4) {
            Some(mtu) => format!("packet too big mtu={mtu}"),
            None => "packet too big".to_string(),
        },
        (3, 0) => "hop limit exceeded in transit".to_string(),
        (3, 1) => "fragment reassembly time exceeded".to_string(),
        (3, _) => format!("time exceeded code={code}"),
        (4, _) => format!("parameter problem code={code}"),
        (128, _) => echo_text("echo request", d),
        (129, _) => echo_text("echo reply", d),
        (130, _) => "multicast listener query".to_string(),
        (131, _) => "multicast listener report".to_string(),
        (132, _) => "multicast listener done".to_string(),
        (133, _) => "router solicitation".to_string(),
        (134, _) => "router advertisement".to_string(),
        (135, _) => target("neighbor solicitation"),
        (136, _) => target("neighbor advertisement"),
        (137, _) => "redirect".to_string(),
        (143, _) => "multicast listener report v2".to_string(),
        _ => format!("type={t} code={code}"),
    };
    format!("{head} {text}")
}

// ---- public ----

/// Decodes one captured packet for the summary and the filter.
///
/// `src`/`dst` are the IP addresses (None for ARP and other non-IP frames); `protocol` is the
/// IPv4 protocol or the IPv6 upper-layer next header after the skipped extension headers (the
/// Fragment header's next header for non-first IPv6 fragments); ports are set for TCP and UDP
/// only.
pub fn decode(link: LinkType, data: &[u8]) -> PacketInfo {
    let mut info = PacketInfo::empty();
    info.summary = match link {
        LinkType::Raw => decode_raw(data, &mut info),
        LinkType::Ethernet => decode_ethernet(data, &mut info),
    };
    info
}

/// The engine filter (ARCHITECTURE §9.6): every condition that is set must hold. `host` matches the
/// source or destination address, `port` the source or destination port. An empty filter
/// passes every packet.
pub fn matches(filter: &CaptureFilter, info: &PacketInfo) -> bool {
    let protocol_ok = filter.protocol.is_none_or(|p| info.protocol == Some(p));
    let host_ok = filter
        .host
        .is_none_or(|h| info.src == Some(h) || info.dst == Some(h));
    let port_ok = filter
        .port
        .is_none_or(|p| info.src_port == Some(p) || info.dst_port == Some(p));
    protocol_ok && host_ok && port_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    const LO4: Ipv4Addr = Ipv4Addr::LOCALHOST;
    const LO6: Ipv6Addr = Ipv6Addr::LOCALHOST;

    // ---- builders (checksums filled in with crate::checksum) ----

    fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
        let total = u16::try_from(20 + payload.len()).unwrap();
        let mut p = vec![0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0x00, 64, proto, 0, 0];
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&dst.octets());
        let c = crate::checksum::ipv4_header_checksum(&p);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    fn ipv6_with(src: Ipv6Addr, dst: Ipv6Addr, first_nh: u8, rest: &[u8]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0];
        // 0 (jumbogram) when the rest does not fit the 16-bit field.
        p.extend_from_slice(&u16::try_from(rest.len()).unwrap_or(0).to_be_bytes());
        p.extend_from_slice(&[first_nh, 64]);
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&dst.octets());
        p.extend_from_slice(rest);
        p
    }

    /// TCP segment with its checksum for the given pseudo header.
    fn tcp(src: IpAddr, dst: IpAddr, sp: u16, dp: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut s = Vec::new();
        s.extend_from_slice(&sp.to_be_bytes());
        s.extend_from_slice(&dp.to_be_bytes());
        s.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        s.extend_from_slice(payload);
        let c = l4(src, dst, PROTO_TCP, &s);
        s[16..18].copy_from_slice(&c.to_be_bytes());
        s
    }

    fn udp(src: IpAddr, dst: IpAddr, sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
        let mut s = Vec::new();
        s.extend_from_slice(&sp.to_be_bytes());
        s.extend_from_slice(&dp.to_be_bytes());
        // 0 (jumbogram) when the datagram does not fit the 16-bit field.
        s.extend_from_slice(&u16::try_from(8 + payload.len()).unwrap_or(0).to_be_bytes());
        s.extend_from_slice(&[0, 0]);
        s.extend_from_slice(payload);
        let c = l4(src, dst, PROTO_UDP, &s);
        s[6..8].copy_from_slice(&(if c == 0 { 0xffff } else { c }).to_be_bytes());
        s
    }

    fn l4(src: IpAddr, dst: IpAddr, proto: u8, seg: &[u8]) -> u16 {
        match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => l4_checksum_v4(s, d, proto, seg),
            (IpAddr::V6(s), IpAddr::V6(d)) => l4_checksum_v6(s, d, proto, seg),
            _ => unreachable!(),
        }
    }

    fn icmp_echo(t: u8, id: u16, seq: u16) -> Vec<u8> {
        let mut m = vec![t, 0, 0, 0];
        m.extend_from_slice(&id.to_be_bytes());
        m.extend_from_slice(&seq.to_be_bytes());
        m.extend_from_slice(b"ping");
        let c = internet_checksum(&m);
        m[2..4].copy_from_slice(&c.to_be_bytes());
        m
    }

    fn icmpv6(src: Ipv6Addr, dst: Ipv6Addr, mut m: Vec<u8>) -> Vec<u8> {
        m[2] = 0;
        m[3] = 0;
        let c = l4_checksum_v6(src, dst, PROTO_ICMPV6, &m);
        m[2..4].copy_from_slice(&c.to_be_bytes());
        m
    }

    fn ethernet(tags: &[(u16, u16)], ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01];
        for (tpid, tci) in tags {
            f.extend_from_slice(&tpid.to_be_bytes());
            f.extend_from_slice(&tci.to_be_bytes());
        }
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn tcp_v4_synack() -> Vec<u8> {
        let (s, d) = (IpAddr::V4(LO4), IpAddr::V4(LO4));
        ipv4(LO4, LO4, PROTO_TCP, &tcp(s, d, 5000, 50000, 0x12, b""))
    }

    /// Test packet (bytes as in the reference capture file `lo_eth_nsec.pcap`).
    const RCAP_UDP: [u8; 33] = [
        0x45, 0x00, 0x00, 0x21, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0x2a, 0x96, 0x7f, 0x00, 0x00,
        0x01, 0x7f, 0x00, 0x00, 0x01, 0xc3, 0x50, 0x23, 0x28, 0x00, 0x0d, 0xd7, 0x86, b'h', b'e',
        b'l', b'l', b'o',
    ];

    /// Every test packet, for the truncation and corruption sweeps.
    fn samples() -> Vec<(LinkType, Vec<u8>)> {
        let six = |s: &str| -> Ipv6Addr { s.parse().unwrap() };
        let (a6, b6) = (six("fe80::1"), six("fe80::2"));
        let udp6 = udp(IpAddr::V6(a6), IpAddr::V6(b6), 1000, 2000, b"abc");
        // Hop-by-Hop (8 bytes) → Destination Options (16 bytes) → UDP.
        let mut hbh_dest = vec![60, 0, 0, 0, 0, 0, 0, 0];
        hbh_dest.extend_from_slice(&[PROTO_UDP, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        hbh_dest.extend_from_slice(&udp6);
        vec![
            (LinkType::Raw, tcp_v4_synack()),
            (LinkType::Raw, RCAP_UDP.to_vec()),
            (LinkType::Ethernet, ethernet(&[], ETHERTYPE_IPV4, &RCAP_UDP)),
            (
                LinkType::Ethernet,
                ethernet(&[(0x88a8, 100), (0x8100, 200)], ETHERTYPE_IPV4, &RCAP_UDP),
            ),
            (
                LinkType::Raw,
                ipv4(LO4, LO4, PROTO_ICMP, &icmp_echo(8, 1, 3)),
            ),
            (
                LinkType::Raw,
                ipv6_with(
                    LO6,
                    LO6,
                    PROTO_ICMPV6,
                    &icmpv6(LO6, LO6, icmp_echo(128, 7, 9)),
                ),
            ),
            (LinkType::Raw, ipv6_with(a6, b6, 0, &hbh_dest)),
            (
                LinkType::Ethernet,
                ethernet(&[], ETHERTYPE_ARP, &arp_request()),
            ),
        ]
    }

    fn arp_request() -> Vec<u8> {
        let mut a = vec![0, 1, 0x08, 0x00, 6, 4, 0, 1];
        a.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x01, 10, 0, 0, 1]);
        a.extend_from_slice(&[0, 0, 0, 0, 0, 0, 10, 0, 0, 2]);
        a
    }

    // ---- checksum helpers agree with the reference capture bytes ----

    #[test]
    fn builders_match_rcap_bytes() {
        let mut p = ipv4(
            LO4,
            LO4,
            PROTO_UDP,
            &udp(IpAddr::V4(LO4), IpAddr::V4(LO4), 50000, 9000, b"hello"),
        );
        assert_eq!(p, RCAP_UDP);
        p[10] ^= 1;
        assert!(decode(LinkType::Raw, &p).checksum_mismatch);
    }

    // ---- per protocol ----

    #[test]
    fn tcp_v4() {
        let info = decode(LinkType::Raw, &tcp_v4_synack());
        assert_eq!(
            info.summary,
            "TCP 127.0.0.1:5000 → 127.0.0.1:50000 [SYN,ACK] len=0"
        );
        assert_eq!(info.src, Some(IpAddr::V4(LO4)));
        assert_eq!(info.dst, Some(IpAddr::V4(LO4)));
        assert_eq!(info.protocol, Some(PROTO_TCP));
        assert_eq!(info.src_port, Some(5000));
        assert_eq!(info.dst_port, Some(50000));
        assert!(!info.checksum_mismatch);
    }

    #[test]
    fn tcp_flags_and_payload_length() {
        let (s, d) = (v4(10, 0, 0, 1), v4(10, 0, 0, 2));
        let seg = tcp(s, d, 1, 2, 0x19, b"hello world");
        let p = ipv4(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            6,
            &seg,
        );
        assert_eq!(
            decode(LinkType::Raw, &p).summary,
            "TCP 10.0.0.1:1 → 10.0.0.2:2 [FIN,PSH,ACK] len=11"
        );
        let seg = tcp(s, d, 1, 2, 0, b"");
        let p = ipv4(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            6,
            &seg,
        );
        assert_eq!(
            decode(LinkType::Raw, &p).summary,
            "TCP 10.0.0.1:1 → 10.0.0.2:2 [] len=0"
        );
    }

    #[test]
    fn tcp_bad_checksum_is_flagged_not_an_error() {
        let mut p = tcp_v4_synack();
        p[20 + 16] ^= 0xff;
        let info = decode(LinkType::Raw, &p);
        assert!(info.checksum_mismatch);
        assert_eq!(
            info.summary,
            "TCP 127.0.0.1:5000 → 127.0.0.1:50000 [SYN,ACK] len=0"
        );
        assert_eq!(info.src_port, Some(5000));
    }

    #[test]
    fn tcp_v6() {
        let (s, d) = (IpAddr::V6(LO6), IpAddr::V6(LO6));
        let p = ipv6_with(LO6, LO6, PROTO_TCP, &tcp(s, d, 443, 50001, 0x18, b"xy"));
        let info = decode(LinkType::Raw, &p);
        assert_eq!(info.summary, "TCP [::1]:443 → [::1]:50001 [PSH,ACK] len=2");
        assert!(!info.checksum_mismatch);
    }

    #[test]
    fn udp_v4_rcap() {
        let info = decode(LinkType::Raw, &RCAP_UDP);
        assert_eq!(info.summary, "UDP 127.0.0.1:50000 → 127.0.0.1:9000 len=5");
        assert_eq!(info.protocol, Some(PROTO_UDP));
        assert_eq!((info.src_port, info.dst_port), (Some(50000), Some(9000)));
        assert!(!info.checksum_mismatch);
    }

    #[test]
    fn udp_v4_zero_checksum_is_not_a_mismatch() {
        let mut p = RCAP_UDP.to_vec();
        p[26] = 0;
        p[27] = 0;
        assert!(!decode(LinkType::Raw, &p).checksum_mismatch);
        p[27] = 1;
        assert!(decode(LinkType::Raw, &p).checksum_mismatch);
    }

    #[test]
    fn udp_v6() {
        let (s, d) = (IpAddr::V6(LO6), IpAddr::V6(LO6));
        let p = ipv6_with(LO6, LO6, PROTO_UDP, &udp(s, d, 53, 40000, &[0x5a; 32]));
        let info = decode(LinkType::Raw, &p);
        assert_eq!(info.summary, "UDP [::1]:53 → [::1]:40000 len=32");
        assert_eq!(info.protocol, Some(PROTO_UDP));
        assert!(!info.checksum_mismatch);
        let mut bad = p.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(decode(LinkType::Raw, &bad).checksum_mismatch);
    }

    #[test]
    fn icmp_echo_request() {
        let p = ipv4(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            PROTO_ICMP,
            &icmp_echo(8, 1, 3),
        );
        let info = decode(LinkType::Raw, &p);
        assert_eq!(
            info.summary,
            "ICMP 10.0.0.1 → 10.0.0.2 echo request id=1 seq=3"
        );
        assert_eq!(info.protocol, Some(PROTO_ICMP));
        assert_eq!((info.src_port, info.dst_port), (None, None));
        assert!(!info.checksum_mismatch);
        let mut bad = p.clone();
        bad[20 + 2] ^= 1;
        assert!(decode(LinkType::Raw, &bad).checksum_mismatch);
    }

    #[test]
    fn icmp_other_types() {
        let mut m = vec![3, 3, 0, 0, 0, 0, 0, 0];
        m.extend_from_slice(&RCAP_UDP[..28]);
        let c = internet_checksum(&m);
        m[2..4].copy_from_slice(&c.to_be_bytes());
        let p = ipv4(LO4, LO4, PROTO_ICMP, &m);
        assert_eq!(
            decode(LinkType::Raw, &p).summary,
            "ICMP 127.0.0.1 → 127.0.0.1 port unreachable"
        );
        let p = ipv4(LO4, LO4, PROTO_ICMP, &icmp_echo(0, 9, 65535));
        assert_eq!(
            decode(LinkType::Raw, &p).summary,
            "ICMP 127.0.0.1 → 127.0.0.1 echo reply id=9 seq=65535"
        );
        let p = ipv4(LO4, LO4, PROTO_ICMP, &[11, 0, 0xf4, 0xff, 0, 0, 0, 0]);
        let info = decode(LinkType::Raw, &p);
        assert_eq!(
            info.summary,
            "ICMP 127.0.0.1 → 127.0.0.1 TTL exceeded in transit"
        );
        assert!(!info.checksum_mismatch);
    }

    #[test]
    fn icmpv6_echo_and_neighbor_solicitation() {
        let p = ipv6_with(
            LO6,
            LO6,
            PROTO_ICMPV6,
            &icmpv6(LO6, LO6, icmp_echo(128, 7, 9)),
        );
        let info = decode(LinkType::Raw, &p);
        assert_eq!(info.summary, "ICMPv6 ::1 → ::1 echo request id=7 seq=9");
        assert_eq!(info.protocol, Some(PROTO_ICMPV6));
        assert!(!info.checksum_mismatch);

        let src: Ipv6Addr = "fe80::1".parse().unwrap();
        let dst: Ipv6Addr = "ff02::1:ff00:2".parse().unwrap();
        let mut ns = vec![135, 0, 0, 0, 0, 0, 0, 0];
        ns.extend_from_slice(&"fe80::2".parse::<Ipv6Addr>().unwrap().octets());
        let p = ipv6_with(src, dst, PROTO_ICMPV6, &icmpv6(src, dst, ns));
        let info = decode(LinkType::Raw, &p);
        assert_eq!(
            info.summary,
            "ICMPv6 fe80::1 → ff02::1:ff00:2 neighbor solicitation target=fe80::2"
        );
        assert!(!info.checksum_mismatch);

        let mut bad = p.clone();
        bad[40 + 2] ^= 1;
        assert!(decode(LinkType::Raw, &bad).checksum_mismatch);
    }

    #[test]
    fn arp() {
        let f = ethernet(&[], ETHERTYPE_ARP, &arp_request());
        let info = decode(LinkType::Ethernet, &f);
        assert_eq!(info.summary, "ARP who-has 10.0.0.2 tell 10.0.0.1");
        assert_eq!((info.src, info.dst, info.protocol), (None, None, None));

        let mut reply = arp_request();
        reply[7] = 2;
        let f = ethernet(&[], ETHERTYPE_ARP, &reply);
        assert_eq!(
            decode(LinkType::Ethernet, &f).summary,
            "ARP 10.0.0.1 is-at 02:00:00:00:00:01"
        );
        let f = ethernet(&[], ETHERTYPE_ARP, &arp_request()[..20]);
        assert_eq!(decode(LinkType::Ethernet, &f).summary, "ARP op=1 truncated");
    }

    #[test]
    fn other_ip_protocol() {
        let p = ipv4(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            47,
            &[0, 0, 0x08, 0x00],
        );
        let info = decode(LinkType::Raw, &p);
        assert_eq!(info.summary, "IPv4 proto=47 10.0.0.1 → 10.0.0.2 len=4");
        assert_eq!(info.protocol, Some(47));
        assert_eq!(info.src, Some(v4(10, 0, 0, 1)));
        assert!(!info.checksum_mismatch);
    }

    #[test]
    fn other_ethertype_and_802_3() {
        let f = ethernet(&[], 0x88cc, &[0; 46]);
        assert_eq!(
            decode(LinkType::Ethernet, &f).summary,
            "Ethernet 02:00:00:00:00:01 → 02:00:00:00:00:02 type=0x88cc len=46"
        );
        let f = ethernet(&[], 46, &[0; 46]);
        assert_eq!(
            decode(LinkType::Ethernet, &f).summary,
            "Ethernet 802.3 02:00:00:00:00:01 → 02:00:00:00:00:02 len=46"
        );
    }

    // ---- Ethernet and VLAN ----

    #[test]
    fn ethernet_ipv4() {
        let f = ethernet(&[], ETHERTYPE_IPV4, &RCAP_UDP);
        let info = decode(LinkType::Ethernet, &f);
        assert_eq!(info.summary, "UDP 127.0.0.1:50000 → 127.0.0.1:9000 len=5");
        assert!(!info.checksum_mismatch);
        assert_eq!(ip_of_ethernet(&f), Some(&RCAP_UDP[..]));
    }

    #[test]
    fn vlan_and_qinq() {
        let f = ethernet(&[(0x8100, 0x2064)], ETHERTYPE_IPV4, &RCAP_UDP);
        let info = decode(LinkType::Ethernet, &f);
        // PCP 1 is not part of the id: 0x2064 & 0x0fff = 100.
        assert_eq!(
            info.summary,
            "UDP 127.0.0.1:50000 → 127.0.0.1:9000 len=5 vlan=100"
        );
        assert_eq!(info.dst_port, Some(9000));
        assert_eq!(ip_of_ethernet(&f), Some(&RCAP_UDP[..]));

        let f = ethernet(&[(0x88a8, 100), (0x8100, 200)], ETHERTYPE_IPV4, &RCAP_UDP);
        let info = decode(LinkType::Ethernet, &f);
        assert_eq!(
            info.summary,
            "UDP 127.0.0.1:50000 → 127.0.0.1:9000 len=5 vlan=100,200"
        );
        assert_eq!(ip_of_ethernet(&f), Some(&RCAP_UDP[..]));

        let f = ethernet(&[(0x9100, 5), (0x8100, 6)], ETHERTYPE_ARP, &arp_request());
        assert_eq!(
            decode(LinkType::Ethernet, &f).summary,
            "ARP who-has 10.0.0.2 tell 10.0.0.1 vlan=5,6"
        );
    }

    #[test]
    fn ip_of_ethernet_cases() {
        let six = ipv6_with(LO6, LO6, 59, &[]);
        let f = ethernet(&[(0x8100, 1)], ETHERTYPE_IPV6, &six);
        assert_eq!(ip_of_ethernet(&f), Some(&six[..]));
        // Not IP.
        assert_eq!(
            ip_of_ethernet(&ethernet(&[], ETHERTYPE_ARP, &arp_request())),
            None
        );
        assert_eq!(
            ip_of_ethernet(&ethernet(&[(0x8100, 1)], 0x88cc, &[1, 2])),
            None
        );
        // Cut in the header or in a tag, or nothing after the type.
        assert_eq!(ip_of_ethernet(&[]), None);
        assert_eq!(ip_of_ethernet(&f[..13]), None);
        assert_eq!(ip_of_ethernet(&f[..17]), None);
        assert_eq!(ip_of_ethernet(&f[..18]), None);
        assert_eq!(ip_of_ethernet(&f[..19]), Some(&six[..1]));
    }

    // ---- IPv6 extension headers ----

    #[test]
    fn ipv6_skips_extension_headers() {
        let (a, b): (Ipv6Addr, Ipv6Addr) = ("fe80::1".parse().unwrap(), "fe80::2".parse().unwrap());
        let seg = udp(IpAddr::V6(a), IpAddr::V6(b), 1000, 2000, b"abc");
        // Hop-by-Hop (8 bytes) → Destination Options (16 bytes) → UDP.
        let mut rest = vec![60, 0, 1, 4, 0, 0, 0, 0];
        rest.extend_from_slice(&[PROTO_UDP, 1, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        rest.extend_from_slice(&seg);
        let p = ipv6_with(a, b, 0, &rest);
        let info = decode(LinkType::Raw, &p);
        assert_eq!(info.summary, "UDP [fe80::1]:1000 → [fe80::2]:2000 len=3");
        assert_eq!(info.protocol, Some(PROTO_UDP));
        assert_eq!(info.src_port, Some(1000));
        assert!(!info.checksum_mismatch);
    }

    #[test]
    fn ipv6_routing_header_with_segments_left_skips_the_checksum() {
        let (a, b): (Ipv6Addr, Ipv6Addr) = ("fe80::1".parse().unwrap(), "fe80::2".parse().unwrap());
        // Checksum made for another final destination; Routing type 0 header, segments left 1.
        let seg = udp(IpAddr::V6(a), IpAddr::V6(LO6), 7, 8, b"z");
        let mut rest = vec![PROTO_UDP, 2, 0, 1, 0, 0, 0, 0];
        rest.extend_from_slice(&LO6.octets());
        rest.extend_from_slice(&seg);
        let info = decode(LinkType::Raw, &ipv6_with(a, b, PROTO_IPV6_ROUTING, &rest));
        assert_eq!(info.summary, "UDP [fe80::1]:7 → [fe80::2]:8 len=1");
        assert!(!info.checksum_mismatch);
    }

    #[test]
    fn ipv6_non_first_fragment_esp_and_no_next_stop() {
        let (a, b): (Ipv6Addr, Ipv6Addr) = ("fe80::1".parse().unwrap(), "fe80::2".parse().unwrap());
        // Fragment: next UDP, offset 1448 (181 × 8), M set.
        let mut frag = vec![PROTO_UDP, 0, 0x05, 0xa9, 0, 0, 0, 1];
        frag.extend_from_slice(&[0xee; 100]);
        let info = decode(LinkType::Raw, &ipv6_with(a, b, PROTO_IPV6_FRAGMENT, &frag));
        assert_eq!(
            info.summary,
            "IPv6 proto=17 fe80::1 → fe80::2 fragment offset=1448 len=100"
        );
        assert_eq!(info.protocol, Some(PROTO_UDP));
        assert_eq!((info.src_port, info.dst_port), (None, None));
        assert!(!info.checksum_mismatch);

        // Last fragment (M clear, offset 2 × 8) after Hop-by-Hop.
        let mut rest = vec![PROTO_IPV6_FRAGMENT, 0, 0, 0, 0, 0, 0, 0];
        rest.extend_from_slice(&[PROTO_TCP, 0, 0x00, 0x10, 0, 0, 0, 9]);
        rest.extend_from_slice(&[0; 5]);
        let info = decode(LinkType::Raw, &ipv6_with(a, b, 0, &rest));
        assert_eq!(
            info.summary,
            "IPv6 proto=6 fe80::1 → fe80::2 fragment offset=16 len=5"
        );
        assert_eq!(info.protocol, Some(PROTO_TCP));
        assert_eq!(info.src_port, None);

        for nh in [50u8, 59] {
            let info = decode(LinkType::Raw, &ipv6_with(a, b, nh, &[0; 24]));
            assert_eq!(
                info.summary,
                format!("IPv6 proto={nh} fe80::1 → fe80::2 len=24")
            );
            assert_eq!(info.protocol, Some(nh));
        }
        // ESP after AH: AH (12 bytes) is skipped, ESP stops.
        let info = decode(
            LinkType::Raw,
            &ipv6_with(
                a,
                b,
                PROTO_IPV6_AH,
                &[50, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 9, 9],
            ),
        );
        assert_eq!(info.protocol, Some(50));
        assert_eq!(info.summary, "IPv6 proto=50 fe80::1 → fe80::2 len=2");
    }

    #[test]
    fn ipv6_first_fragment_decodes_the_upper_layer() {
        let (a, b): (Ipv6Addr, Ipv6Addr) = ("fe80::1".parse().unwrap(), "fe80::2".parse().unwrap());
        let mut udp6 = udp(IpAddr::V6(a), IpAddr::V6(b), 1000, 2000, b"abc");
        // First fragment (offset 0, M set): ports read, checksum not checked even when wrong.
        udp6[6] ^= 0xff;
        let mut frag = vec![PROTO_UDP, 0, 0x00, 0x01, 0, 0, 0, 7];
        frag.extend_from_slice(&udp6);
        let info = decode(LinkType::Raw, &ipv6_with(a, b, PROTO_IPV6_FRAGMENT, &frag));
        assert_eq!(
            info.summary,
            "UDP [fe80::1]:1000 → [fe80::2]:2000 len=3 (more fragments)"
        );
        assert_eq!(info.protocol, Some(PROTO_UDP));
        assert_eq!((info.src_port, info.dst_port), (Some(1000), Some(2000)));
        assert!(!info.checksum_mismatch);

        // Atomic fragment (offset 0, M clear): a whole datagram, so the checksum is checked.
        frag[3] = 0;
        let info = decode(LinkType::Raw, &ipv6_with(a, b, PROTO_IPV6_FRAGMENT, &frag));
        assert_eq!(info.summary, "UDP [fe80::1]:1000 → [fe80::2]:2000 len=3");
        assert!(info.checksum_mismatch);
        frag[8 + 6] ^= 0xff;
        let info = decode(LinkType::Raw, &ipv6_with(a, b, PROTO_IPV6_FRAGMENT, &frag));
        assert!(!info.checksum_mismatch);

        // Fragment header cut after two bytes.
        let info = decode(
            LinkType::Raw,
            &ipv6_with(a, b, PROTO_IPV6_FRAGMENT, &[17, 0]),
        );
        assert_eq!(
            info.summary,
            "IPv6 fe80::1 → fe80::2 truncated extension header 44"
        );
    }

    #[test]
    fn ipv6_skips_ah() {
        let (a, b): (Ipv6Addr, Ipv6Addr) = ("fe80::1".parse().unwrap(), "fe80::2".parse().unwrap());
        let udp6 = udp(IpAddr::V6(a), IpAddr::V6(b), 500, 4500, b"ike!");
        // AH with payload len 1: (1 + 2) × 4 = 12 bytes (next, len, reserved, SPI, seq).
        let ah = [PROTO_UDP, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 5];
        let p = ipv6_with(a, b, PROTO_IPV6_AH, &[&ah[..], &udp6].concat());
        let info = decode(LinkType::Raw, &p);
        assert_eq!(info.summary, "UDP [fe80::1]:500 → [fe80::2]:4500 len=4");
        assert_eq!(info.protocol, Some(PROTO_UDP));
        assert!(!info.checksum_mismatch);

        // Hop-by-Hop → AH (payload len 4: 24 bytes) → UDP.
        let mut rest = vec![PROTO_IPV6_AH, 0, 0, 0, 0, 0, 0, 0];
        rest.extend_from_slice(&[PROTO_UDP, 4]);
        rest.extend_from_slice(&[0; 22]);
        rest.extend_from_slice(&udp6);
        let info = decode(LinkType::Raw, &ipv6_with(a, b, 0, &rest));
        assert_eq!(info.summary, "UDP [fe80::1]:500 → [fe80::2]:4500 len=4");
        assert!(!info.checksum_mismatch);

        // AH longer than the payload, and AH cut by the capture.
        let p = ipv6_with(a, b, PROTO_IPV6_AH, &[PROTO_UDP, 9, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            decode(LinkType::Raw, &p).summary,
            "IPv6 fe80::1 → fe80::2 malformed extension header 51"
        );
        let p = ipv6_with(a, b, PROTO_IPV6_AH, &[&ah[..], &udp6].concat());
        assert_eq!(
            decode(LinkType::Raw, &p[..40 + 10]).summary,
            "IPv6 fe80::1 → fe80::2 truncated extension header 51"
        );
    }

    // ---- fragments and length fields ----

    #[test]
    fn ipv4_fragments() {
        let mut p = RCAP_UDP.to_vec();
        // Offset 185 × 8 = 1480, DF cleared.
        p[6] = 0x00;
        p[7] = 0xb9;
        p[10..12].copy_from_slice(&[0, 0]);
        let c = crate::checksum::ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        let info = decode(LinkType::Raw, &p);
        assert_eq!(
            info.summary,
            "IPv4 proto=17 127.0.0.1 → 127.0.0.1 fragment offset=1480 len=13"
        );
        assert_eq!(info.protocol, Some(PROTO_UDP));
        assert_eq!(info.src_port, None);
        assert!(!info.checksum_mismatch);

        // First fragment (MF, offset 0): ports are read, the checksum is not checked.
        p[6] = 0x20;
        p[7] = 0x00;
        p[27] ^= 0xff;
        p[10..12].copy_from_slice(&[0, 0]);
        let c = crate::checksum::ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        let info = decode(LinkType::Raw, &p);
        assert_eq!(
            info.summary,
            "UDP 127.0.0.1:50000 → 127.0.0.1:9000 len=5 (more fragments)"
        );
        assert_eq!(info.src_port, Some(50000));
        assert!(!info.checksum_mismatch);
    }

    #[test]
    fn zero_length_fields_use_the_received_length() {
        // IPv4 LSO: total length 0. The header checksum is made for the field as sent.
        let (s, d) = (IpAddr::V4(LO4), IpAddr::V4(LO4));
        let mut p = ipv4(LO4, LO4, PROTO_TCP, &tcp(s, d, 1, 2, 0x10, &[7; 3000]));
        p[2] = 0;
        p[3] = 0;
        p[10..12].copy_from_slice(&[0, 0]);
        let c = crate::checksum::ipv4_header_checksum(&p[..20]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        let info = decode(LinkType::Raw, &p);
        assert_eq!(info.summary, "TCP 127.0.0.1:1 → 127.0.0.1:2 [ACK] len=3000");
        assert!(!info.checksum_mismatch);

        // IPv6 BIG TCP: payload length 0.
        let (s, d) = (IpAddr::V6(LO6), IpAddr::V6(LO6));
        let mut p = ipv6_with(LO6, LO6, PROTO_TCP, &tcp(s, d, 1, 2, 0x10, &[7; 70_000]));
        p[4] = 0;
        p[5] = 0;
        let info = decode(LinkType::Raw, &p);
        assert_eq!(info.summary, "TCP [::1]:1 → [::1]:2 [ACK] len=70000");
        assert!(!info.checksum_mismatch);

        // UDP length 0 (UDP over IPv6 jumbogram, RFC 2675).
        let mut seg = udp(s, d, 5, 6, &[1; 70_000]);
        seg[4] = 0;
        seg[5] = 0;
        seg[6] = 0;
        seg[7] = 0;
        let c = l4_checksum_v6(LO6, LO6, PROTO_UDP, &seg);
        seg[6..8].copy_from_slice(&c.to_be_bytes());
        let mut p = ipv6_with(LO6, LO6, PROTO_UDP, &seg);
        p[4] = 0;
        p[5] = 0;
        let info = decode(LinkType::Raw, &p);
        assert_eq!(info.summary, "UDP [::1]:5 → [::1]:6 len=70000");
        assert!(!info.checksum_mismatch);
    }

    #[test]
    fn broken_lengths() {
        // IHL 4 (16 bytes).
        let mut p = RCAP_UDP.to_vec();
        p[0] = 0x44;
        let info = decode(LinkType::Raw, &p);
        assert_eq!(
            info.summary,
            "IPv4 127.0.0.1 → 127.0.0.1 malformed header length=16"
        );
        assert_eq!(info.src_port, None);

        // Total length smaller than the header.
        let mut p = RCAP_UDP.to_vec();
        p[3] = 10;
        assert_eq!(
            decode(LinkType::Raw, &p).summary,
            "IPv4 127.0.0.1 → 127.0.0.1 malformed total length=10"
        );

        // IHL 15 (60 bytes), total length 80, but only 33 bytes captured.
        let mut p = RCAP_UDP.to_vec();
        p[0] = 0x4f;
        p[3] = 80;
        assert_eq!(
            decode(LinkType::Raw, &p).summary,
            "IPv4 127.0.0.1 → 127.0.0.1 truncated"
        );

        // UDP length below 8 and beyond the IP payload.
        let mut p = RCAP_UDP.to_vec();
        p[25] = 4;
        assert_eq!(
            decode(LinkType::Raw, &p).summary,
            "UDP 127.0.0.1:50000 → 127.0.0.1:9000 malformed length=4"
        );
        p[25] = 200;
        assert_eq!(
            decode(LinkType::Raw, &p).summary,
            "UDP 127.0.0.1:50000 → 127.0.0.1:9000 malformed length=200"
        );

        // TCP data offset 4 and beyond the segment.
        let mut p = tcp_v4_synack();
        p[32] = 0x40;
        assert_eq!(
            decode(LinkType::Raw, &p).summary,
            "TCP 127.0.0.1:5000 → 127.0.0.1:50000 malformed header length=16"
        );
        p[32] = 0xf0;
        assert_eq!(
            decode(LinkType::Raw, &p).summary,
            "TCP 127.0.0.1:5000 → 127.0.0.1:50000 malformed header length=60"
        );

        // IPv6 extension header longer than the payload.
        let p = ipv6_with(LO6, LO6, 0, &[PROTO_UDP, 5, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            decode(LinkType::Raw, &p).summary,
            "IPv6 ::1 → ::1 malformed extension header 0"
        );

        // Wrong version for the Ethernet type.
        let f = ethernet(&[], ETHERTYPE_IPV4, &ipv6_with(LO6, LO6, 59, &[]));
        assert_eq!(
            decode(LinkType::Ethernet, &f).summary,
            "IPv4 malformed version=6 len=40"
        );
    }

    #[test]
    fn truncated_inputs() {
        assert_eq!(decode(LinkType::Raw, &[]).summary, "Empty packet");
        assert_eq!(
            decode(LinkType::Ethernet, &[]).summary,
            "Ethernet truncated len=0"
        );
        assert_eq!(
            decode(LinkType::Raw, &[0x50, 1, 2]).summary,
            "Unknown packet (IP version 5) len=3"
        );
        assert_eq!(
            decode(LinkType::Raw, &RCAP_UDP[..19]).summary,
            "IPv4 truncated len=19"
        );
        // Cut after the ports: the ports are known.
        let info = decode(LinkType::Raw, &RCAP_UDP[..24]);
        assert_eq!(
            info.summary,
            "UDP 127.0.0.1:50000 → 127.0.0.1:9000 truncated"
        );
        assert_eq!(info.dst_port, Some(9000));
        // Cut by the snaplen inside the payload: summary from the headers, no checksum check.
        let info = decode(LinkType::Raw, &RCAP_UDP[..30]);
        assert_eq!(info.summary, "UDP 127.0.0.1:50000 → 127.0.0.1:9000 len=5");
        assert!(!info.checksum_mismatch);
        let info = decode(LinkType::Raw, &tcp_v4_synack()[..34]);
        assert_eq!(
            info.summary,
            "TCP 127.0.0.1:5000 → 127.0.0.1:50000 [SYN,ACK] len=0"
        );
    }

    #[test]
    fn every_prefix_decodes_without_panic_or_false_mismatch() {
        for (link, p) in samples() {
            let full = decode(link, &p);
            assert!(!full.checksum_mismatch, "{}", full.summary);
            for cut in 0..p.len() {
                let info = decode(link, &p[..cut]);
                assert!(!info.checksum_mismatch, "cut {cut}: {}", info.summary);
                assert!(!info.summary.is_empty());
                assert!(!info.summary.contains('\n'));
                let _ = ip_of_ethernet(&p[..cut]);
            }
        }
    }

    #[test]
    fn corrupted_and_random_inputs_never_panic() {
        // Every single-byte change of every sample to a few values.
        for (link, p) in samples() {
            for i in 0..p.len() {
                for v in [0x00, 0x01, 0x0f, 0x45, 0x60, 0x7f, 0x80, 0xff] {
                    let mut q = p.clone();
                    q[i] = v;
                    let _ = decode(link, &q);
                    let _ = decode(LinkType::Raw, &q);
                    let _ = ip_of_ethernet(&q);
                }
            }
        }
        // Random buffers (fixed-seed LCG), biased towards IP and VLAN starts.
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = || {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (x >> 33) as u8
        };
        for round in 0..20_000 {
            let len = usize::from(next()) % 120;
            let mut b: Vec<u8> = (0..len).map(|_| next()).collect();
            match (round % 4, b.len()) {
                (0, 1..) => b[0] = 0x45,
                (1, 1..) => b[0] = 0x60,
                (2, 14..) => b[12..14].copy_from_slice(&[0x81, 0x00]),
                _ => {}
            }
            let _ = decode(LinkType::Raw, &b);
            let _ = decode(LinkType::Ethernet, &b);
            let _ = ip_of_ethernet(&b);
        }
    }

    // ---- filter ----

    #[test]
    fn filter_cases() {
        let tcp = decode(LinkType::Raw, &tcp_v4_synack());
        let icmp = decode(
            LinkType::Raw,
            &ipv4(
                Ipv4Addr::new(10, 0, 0, 1),
                Ipv4Addr::new(10, 0, 0, 2),
                PROTO_ICMP,
                &icmp_echo(8, 1, 3),
            ),
        );
        let arp = decode(
            LinkType::Ethernet,
            &ethernet(&[], ETHERTYPE_ARP, &arp_request()),
        );
        let f = |protocol: Option<u8>, host: Option<IpAddr>, port: Option<u16>| CaptureFilter {
            protocol,
            host,
            port,
        };

        // Empty filter passes everything.
        for info in [&tcp, &icmp, &arp] {
            assert!(matches(&CaptureFilter::default(), info));
        }
        // Protocol must be equal.
        assert!(matches(&f(Some(6), None, None), &tcp));
        assert!(!matches(&f(Some(17), None, None), &tcp));
        assert!(matches(&f(Some(1), None, None), &icmp));
        assert!(!matches(&f(Some(1), None, None), &arp));
        // Host: source or destination.
        assert!(matches(&f(None, Some(v4(10, 0, 0, 1)), None), &icmp));
        assert!(matches(&f(None, Some(v4(10, 0, 0, 2)), None), &icmp));
        assert!(!matches(&f(None, Some(v4(10, 0, 0, 3)), None), &icmp));
        assert!(!matches(&f(None, Some(IpAddr::V6(LO6)), None), &tcp));
        assert!(!matches(&f(None, Some(v4(10, 0, 0, 1)), None), &arp));
        // Port: source or destination; packets without ports do not match.
        assert!(matches(&f(None, None, Some(5000)), &tcp));
        assert!(matches(&f(None, None, Some(50000)), &tcp));
        assert!(!matches(&f(None, None, Some(80)), &tcp));
        assert!(!matches(&f(None, None, Some(1)), &icmp));
        // All set conditions must hold.
        assert!(matches(
            &f(Some(6), Some(IpAddr::V4(LO4)), Some(5000)),
            &tcp
        ));
        assert!(!matches(&f(Some(6), Some(IpAddr::V4(LO4)), Some(80)), &tcp));
        assert!(!matches(
            &f(Some(17), Some(IpAddr::V4(LO4)), Some(5000)),
            &tcp
        ));
        assert!(!matches(
            &f(Some(6), Some(v4(10, 0, 0, 1)), Some(5000)),
            &tcp
        ));
    }
}
