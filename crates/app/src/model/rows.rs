//! Log rows the app builds itself (ARCHITECTURE §12.6): ping results and captured packets, the
//! summary row at the end of a ping run and the summary of a raw IP receive, and the running
//! numbers of ping and capture sessions.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use sock_core::logbuf::PacketMeta;
use sock_core::{CapturedPacket, IpFamily, LinkType, PingOutcome, PingResult};

use crate::infra::i18n::tf;

/// One-line text of a ping result (English, like the packet summaries): "reply from 127.0.0.1
/// seq=3 time=0.21 ms ttl=128", "timeout seq=4".
pub fn ping_summary(r: &PingResult) -> String {
    let from = r.from.unwrap_or(r.to);
    match &r.outcome {
        PingOutcome::Reply => {
            let mut s = format!("reply from {from} seq={}", r.seq);
            if let Some(us) = r.rtt_us {
                s.push_str(&format!(" time={} ms", format_ms(us)));
            }
            if let Some(ttl) = r.ttl {
                s.push_str(&format!(" ttl={ttl}"));
            }
            s
        }
        PingOutcome::Timeout => format!("timeout seq={}", r.seq),
        PingOutcome::Unreachable(text) => match r.from {
            Some(from) => format!("unreachable from {from} seq={}: {text}", r.seq),
            None => format!("unreachable seq={}: {text}", r.seq),
        },
        PingOutcome::TtlExpired => format!("ttl expired from {from} seq={}", r.seq),
        PingOutcome::Error(e) => format!("error seq={}: {}", r.seq, e.message),
    }
}

/// Microseconds as milliseconds with two decimals ("0.21").
pub fn format_ms(us: u32) -> String {
    format!("{:.2}", f64::from(us) / 1000.0)
}

/// The peer of a ping row: the address that answered, else the target; port 0 (ARCHITECTURE §12.6).
pub fn ping_peer(r: &PingResult) -> SocketAddr {
    SocketAddr::new(r.from.unwrap_or(r.to), 0)
}

/// Replies and round trips of a ping session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PingStats {
    /// Results of any outcome (each is one request sent).
    pub sent: u64,
    pub replies: u64,
    pub rtt_min_us: Option<u32>,
    pub rtt_max_us: Option<u32>,
    rtt_sum_us: u64,
    rtt_count: u64,
}

impl PingStats {
    pub fn add(&mut self, r: &PingResult) {
        self.sent += 1;
        if r.outcome == PingOutcome::Reply {
            self.replies += 1;
            if let Some(us) = r.rtt_us {
                self.rtt_min_us = Some(self.rtt_min_us.map_or(us, |m| m.min(us)));
                self.rtt_max_us = Some(self.rtt_max_us.map_or(us, |m| m.max(us)));
                self.rtt_sum_us += u64::from(us);
                self.rtt_count += 1;
            }
        }
    }

    /// Lost requests in percent (0 when nothing was sent).
    pub fn loss_percent(&self) -> u64 {
        ((self.sent - self.replies) * 100)
            .checked_div(self.sent)
            .unwrap_or(0)
    }

    pub fn rtt_avg_us(&self) -> Option<u32> {
        (self.rtt_count > 0)
            .then(|| u32::try_from(self.rtt_sum_us / self.rtt_count).unwrap_or(u32::MAX))
    }
}

/// The row after a TLS connection's handshake (`log.tls_handshake`): version, cipher suite and the
/// ALPN protocol when there is one, "TLSv1.3 · TLS13_AES_256_GCM_SHA384 · h2".
pub fn tls_handshake_summary(info: &sock_core::TlsInfo) -> String {
    let mut parts = vec![info.version.as_str(), info.cipher.as_str()];
    if let Some(alpn) = &info.alpn {
        parts.push(alpn);
    }
    tf("log.tls_handshake", &[("info", &parts.join(" · "))])
}

/// The row at the end of a ping run (ARCHITECTURE §12.6), in the app's language
/// (`log.ping_stats_rtt`): "ping statistics: sent 5, replies 5, loss 0%, round trip
/// min/avg/max 0.10/0.20/0.30 ms" (`log.ping_stats`, without the round trip, when nothing
/// answered).
pub fn ping_stats_summary(p: &PingStats) -> String {
    let (sent, received, loss) = (
        p.sent.to_string(),
        p.replies.to_string(),
        p.loss_percent().to_string(),
    );
    let counts = [
        ("sent", sent.as_str()),
        ("received", received.as_str()),
        ("loss", loss.as_str()),
    ];
    match (p.rtt_min_us, p.rtt_avg_us(), p.rtt_max_us) {
        (Some(min), Some(avg), Some(max)) => {
            let (min, avg, max) = (format_ms(min), format_ms(avg), format_ms(max));
            let mut args = counts.to_vec();
            args.extend([
                ("min", min.as_str()),
                ("avg", avg.as_str()),
                ("max", max.as_str()),
            ]);
            tf("log.ping_stats_rtt", &args)
        }
        _ => tf("log.ping_stats", &counts),
    }
}

/// The summary of a received raw IP packet (ARCHITECTURE §12.6, §9.3). IPv4 data starts with the
/// IP header and is decoded as it is. IPv6 data is the payload only: it is decoded as `protocol`
/// from `peer` to `local` (the session's own address, `::` when it has none) through an IPv6
/// header made for the decoder. The IPv6 checksum is not judged: its pseudo header needs the real
/// destination, which the receive does not give.
pub fn raw_rx_summary(
    family: IpFamily,
    protocol: u8,
    peer: IpAddr,
    local: Option<IpAddr>,
    data: &[u8],
) -> String {
    match family {
        IpFamily::V4 => {
            let info = sock_core::packet::decode(LinkType::Raw, data);
            let mut summary = info.summary;
            if info.checksum_mismatch {
                summary.push_str(" (checksum mismatch, possibly offloaded)");
            }
            summary
        }
        IpFamily::V6 => {
            let v6 = |ip: IpAddr| match ip {
                IpAddr::V6(a) => a,
                IpAddr::V4(a) => a.to_ipv6_mapped(),
            };
            let dst = local.map_or(Ipv6Addr::UNSPECIFIED, v6);
            // A payload longer than the field: 0, and the decoder takes the received length.
            let len = u16::try_from(data.len()).unwrap_or(0);
            let mut packet = Vec::with_capacity(40 + data.len());
            packet.extend_from_slice(&[0x60, 0, 0, 0]);
            packet.extend_from_slice(&len.to_be_bytes());
            packet.extend_from_slice(&[protocol, 0]);
            packet.extend_from_slice(&v6(peer).octets());
            packet.extend_from_slice(&dst.octets());
            packet.extend_from_slice(data);
            sock_core::packet::decode(LinkType::Raw, &packet).summary
        }
    }
}

/// The last `CaptureStats` of a capture session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CaptureCounts {
    pub kernel_dropped: Option<u64>,
    pub app_dropped: u64,
}

/// What the model keeps of a captured packet besides its bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketRow {
    pub summary: String,
    /// Source address and L4 source port; `0.0.0.0:0` when unknown (ARCHITECTURE §12.6).
    pub peer: SocketAddr,
}

/// Builds the summary and peer of a packet row. The model calls this through a function pointer
/// so its own tests can use a summarizer of their own.
pub type PacketSummarizer = fn(&CapturedPacket) -> PacketRow;

/// The real summarizer: `sock_core::packet::decode`, plus the checksum notes (ARCHITECTURE §12.6).
pub fn packet_row(p: &CapturedPacket) -> PacketRow {
    let info = sock_core::packet::decode(p.link, &p.data);
    let mut summary = info.summary;
    if p.csum_offloaded {
        summary.push_str(" (checksum offloaded)");
    } else if info.checksum_mismatch {
        summary.push_str(" (checksum mismatch, possibly offloaded)");
    }
    let ip = info.src.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    PacketRow {
        summary,
        peer: SocketAddr::new(ip, info.src_port.unwrap_or(0)),
    }
}

pub fn packet_meta(p: &CapturedPacket) -> PacketMeta {
    PacketMeta {
        link: p.link,
        orig_len: p.orig_len,
        dir_known: p.dir.is_some(),
        csum_offloaded: p.csum_offloaded,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sock_core::{CoreError, Direction, ErrorCode, LinkType, SessionId};
    use std::time::SystemTime;

    fn result(seq: u16, outcome: PingOutcome) -> PingResult {
        PingResult {
            session: SessionId(1),
            seq,
            at: SystemTime::UNIX_EPOCH,
            to: "127.0.0.1".parse().unwrap(),
            from: None,
            outcome,
            rtt_us: None,
            ttl: None,
            bytes: 32,
        }
    }

    #[test]
    fn ping_summaries_follow_the_examples() {
        let mut r = result(3, PingOutcome::Reply);
        r.from = Some("127.0.0.1".parse().unwrap());
        r.rtt_us = Some(210);
        r.ttl = Some(128);
        assert_eq!(
            ping_summary(&r),
            "reply from 127.0.0.1 seq=3 time=0.21 ms ttl=128"
        );
        assert_eq!(
            ping_summary(&result(4, PingOutcome::Timeout)),
            "timeout seq=4"
        );
        r.ttl = None;
        r.rtt_us = Some(12_345);
        assert_eq!(ping_summary(&r), "reply from 127.0.0.1 seq=3 time=12.35 ms");

        let mut u = result(
            5,
            PingOutcome::Unreachable("Destination host unreachable".into()),
        );
        assert_eq!(
            ping_summary(&u),
            "unreachable seq=5: Destination host unreachable"
        );
        u.from = Some("10.0.0.1".parse().unwrap());
        assert_eq!(
            ping_summary(&u),
            "unreachable from 10.0.0.1 seq=5: Destination host unreachable"
        );
        let mut t = result(6, PingOutcome::TtlExpired);
        t.from = Some("10.0.0.254".parse().unwrap());
        assert_eq!(ping_summary(&t), "ttl expired from 10.0.0.254 seq=6");
        let e = result(
            7,
            PingOutcome::Error(CoreError {
                code: ErrorCode::Io,
                message: "sendto failed".into(),
            }),
        );
        assert_eq!(ping_summary(&e), "error seq=7: sendto failed");
    }

    #[test]
    fn ping_peer_is_the_answer_or_the_target_with_port_0() {
        let mut r = result(1, PingOutcome::Timeout);
        assert_eq!(ping_peer(&r), "127.0.0.1:0".parse().unwrap());
        r.from = Some("::1".parse().unwrap());
        assert_eq!(ping_peer(&r), "[::1]:0".parse().unwrap());
    }

    #[test]
    fn ping_stats_count_replies_loss_and_times() {
        let mut st = PingStats::default();
        assert_eq!(st.loss_percent(), 0);
        assert_eq!(st.rtt_avg_us(), None);
        for us in [100, 300] {
            let mut r = result(1, PingOutcome::Reply);
            r.rtt_us = Some(us);
            st.add(&r);
        }
        st.add(&result(3, PingOutcome::Timeout));
        st.add(&result(4, PingOutcome::TtlExpired));
        assert_eq!((st.sent, st.replies), (4, 2));
        assert_eq!(st.loss_percent(), 50);
        assert_eq!((st.rtt_min_us, st.rtt_max_us), (Some(100), Some(300)));
        assert_eq!(st.rtt_avg_us(), Some(200));
    }

    #[test]
    fn packet_meta_keeps_link_length_direction_and_offload() {
        let mut p = CapturedPacket {
            at: SystemTime::UNIX_EPOCH,
            dir: None,
            iface: "loopback".into(),
            link: LinkType::Raw,
            data: vec![0x45; 20],
            orig_len: 1500,
            csum_offloaded: true,
        };
        assert_eq!(
            packet_meta(&p),
            PacketMeta {
                link: LinkType::Raw,
                orig_len: 1500,
                dir_known: false,
                csum_offloaded: true,
            }
        );
        p.dir = Some(Direction::Tx);
        p.link = LinkType::Ethernet;
        p.csum_offloaded = false;
        let m = packet_meta(&p);
        assert!(m.dir_known && !m.csum_offloaded);
        assert_eq!(m.link, LinkType::Ethernet);
    }

    /// A UDP packet 127.0.0.1:5000 → 127.0.0.1:6000 with the payload "hi".
    fn udp_packet() -> Vec<u8> {
        let mut ip = vec![
            0x45, 0x00, 0x00, 0x1e, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 127, 0, 0, 1,
            127, 0, 0, 1,
        ];
        let csum = sock_core::checksum::ipv4_header_checksum(&ip);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());
        ip.extend_from_slice(&[0x13, 0x88, 0x17, 0x70, 0x00, 0x0a, 0x00, 0x00, b'h', b'i']);
        ip
    }

    #[test]
    fn packet_row_uses_decode_and_marks_offload() {
        let mut p = CapturedPacket {
            at: SystemTime::UNIX_EPOCH,
            dir: Some(Direction::Rx),
            iface: "loopback".into(),
            link: LinkType::Raw,
            data: udp_packet(),
            orig_len: 30,
            csum_offloaded: false,
        };
        let row = packet_row(&p);
        assert_eq!(row.peer, "127.0.0.1:5000".parse().unwrap());
        assert!(
            row.summary.starts_with("UDP 127.0.0.1:5000"),
            "{}",
            row.summary
        );
        assert!(!row.summary.ends_with("(checksum offloaded)"));
        p.csum_offloaded = true;
        assert!(packet_row(&p).summary.ends_with(" (checksum offloaded)"));
        // Not an IP packet: the peer is unknown.
        p.data = vec![0; 4];
        assert_eq!(packet_row(&p).peer, "0.0.0.0:0".parse().unwrap());
    }

    /// Fills the placeholders of `template` (one dictionary value).
    fn fill(template: &str, args: &[(&str, &str)]) -> String {
        args.iter().fold(template.to_owned(), |s, (k, v)| {
            s.replace(&format!("{{{k}}}"), v)
        })
    }

    /// Both language texts of a `log.*` key, filled (another test may switch the language).
    fn both_filled(key: &str, args: &[(&str, &str)]) -> [String; 2] {
        use crate::i18n::log::{EN, KO};
        let find = |list: &[(&str, &'static str)]| {
            let v = list.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
            fill(v.unwrap(), args)
        };
        [find(KO), find(EN)]
    }

    /// The ping run summary (`log.ping_stats_rtt`, ARCHITECTURE §12.6): "ping statistics: sent 5,
    /// replies 5, loss 0%, round trip min/avg/max …".
    #[test]
    fn the_ping_run_summary_has_counts_loss_and_round_trips() {
        let mut st = PingStats::default();
        for us in [100, 200, 300] {
            let mut r = result(1, PingOutcome::Reply);
            r.rtt_us = Some(us);
            st.add(&r);
        }
        st.add(&result(4, PingOutcome::Timeout));
        let text = ping_stats_summary(&st);
        let want = both_filled(
            "log.ping_stats_rtt",
            &[
                ("sent", "4"),
                ("received", "3"),
                ("loss", "25"),
                ("min", "0.10"),
                ("avg", "0.20"),
                ("max", "0.30"),
            ],
        );
        assert!(want.contains(&text), "{text} not in {want:?}");
        assert_eq!(
            want[0],
            "ping 통계: 보냄 4, 응답 3, 손실 25%, 왕복 최소/평균/최대 0.10/0.20/0.30 ms"
        );

        // Nothing answered: no round trip.
        let mut none = PingStats::default();
        none.add(&result(1, PingOutcome::Timeout));
        let text = ping_stats_summary(&none);
        let want = both_filled(
            "log.ping_stats",
            &[("sent", "1"), ("received", "0"), ("loss", "100")],
        );
        assert!(want.contains(&text), "{text} not in {want:?}");
    }

    /// An ICMP echo reply 127.0.0.1 → 127.0.0.1 with its IPv4 header.
    fn icmp_v4_reply() -> Vec<u8> {
        let mut icmp = vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x03, b'h', b'i'];
        let c = sock_core::checksum::internet_checksum(&icmp);
        icmp[2..4].copy_from_slice(&c.to_be_bytes());
        let mut ip = vec![
            0x45, 0x00, 0x00, 0x1e, 0x00, 0x01, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 127, 0, 0, 1,
            127, 0, 0, 1,
        ];
        let csum = sock_core::checksum::ipv4_header_checksum(&ip);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());
        ip.extend_from_slice(&icmp);
        ip
    }

    /// Raw IP receives (ARCHITECTURE §12.6, §9.3): IPv4 from the header, IPv6 by the protocol
    /// number.
    #[test]
    fn raw_receives_are_summarized_like_packets() {
        let lo4: IpAddr = "127.0.0.1".parse().unwrap();
        let s = raw_rx_summary(IpFamily::V4, 1, lo4, None, &icmp_v4_reply());
        assert_eq!(s, "ICMP 127.0.0.1 → 127.0.0.1 echo reply id=1 seq=3");

        // ICMPv6 echo reply payload only (no IPv6 header).
        let echo = [129, 0, 0, 0, 0x00, 0x07, 0x00, 0x09, 1, 2, 3];
        let lo6: IpAddr = "::1".parse().unwrap();
        let s = raw_rx_summary(IpFamily::V6, 58, lo6, Some(lo6), &echo);
        assert_eq!(s, "ICMPv6 ::1 → ::1 echo reply id=7 seq=9");
        let s = raw_rx_summary(IpFamily::V6, 58, lo6, None, &echo);
        assert!(s.starts_with("ICMPv6 ::1 → :: echo reply id=7"), "{s}");
        // Another protocol: named by its number.
        let s = raw_rx_summary(IpFamily::V6, 47, lo6, Some(lo6), &[0; 12]);
        assert_eq!(s, "IPv6 proto=47 ::1 → ::1 len=12");
        // Broken data never panics.
        assert!(!raw_rx_summary(IpFamily::V4, 1, lo4, None, &[]).is_empty());
        assert!(!raw_rx_summary(IpFamily::V6, 6, lo6, None, &[1]).is_empty());
        let big = vec![0u8; 70_000];
        assert!(!raw_rx_summary(IpFamily::V6, 17, lo6, None, &big).is_empty());
    }
}
