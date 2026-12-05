//! Classic pcap writer: nanosecond magic 0xa1b23c4d, little endian (ARCHITECTURE §7.2).
//!
//! File header (24 bytes): magic, version 2.4, thiszone 0, sigfigs 0, snaplen, link type.
//! Record header (16 bytes): ts_sec, ts_nsec, caplen, orig_len. All fields little endian.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::types::LinkType;

/// Nanosecond-resolution pcap magic, written little endian (bytes 4d 3c b2 a1).
const MAGIC_NSEC: u32 = 0xa1b2_3c4d;
const VERSION_MAJOR: u16 = 2;
const VERSION_MINOR: u16 = 4;
/// pcap LINKTYPE_ETHERNET.
const LINKTYPE_ETHERNET: u32 = 1;
/// pcap LINKTYPE_RAW (starts with the IPv4 or IPv6 header).
const LINKTYPE_RAW: u32 = 101;
/// Last nanosecond value of a second.
const NSEC_MAX: u32 = 999_999_999;

fn link_type_number(link: LinkType) -> u32 {
    match link {
        LinkType::Raw => LINKTYPE_RAW,
        LinkType::Ethernet => LINKTYPE_ETHERNET,
    }
}

/// `at` as (ts_sec, ts_nsec). The 32-bit seconds field holds 1970-01-01 to 2106-02-07:
/// times before it are written as (0, 0), times after it as (u32::MAX, 999999999).
fn timestamp(at: SystemTime) -> (u32, u32) {
    match at.duration_since(UNIX_EPOCH) {
        Err(_) => (0, 0),
        Ok(d) => match u32::try_from(d.as_secs()) {
            Ok(sec) => (sec, d.subsec_nanos()),
            Err(_) => (u32::MAX, NSEC_MAX),
        },
    }
}

pub struct PcapWriter<W: std::io::Write> {
    inner: W,
    snaplen: u32,
}

impl<W: std::io::Write> PcapWriter<W> {
    /// Writes the 24-byte header.
    pub fn new(mut w: W, link: LinkType, snaplen: u32) -> std::io::Result<Self> {
        let mut h = [0u8; 24];
        h[0..4].copy_from_slice(&MAGIC_NSEC.to_le_bytes());
        h[4..6].copy_from_slice(&VERSION_MAJOR.to_le_bytes());
        h[6..8].copy_from_slice(&VERSION_MINOR.to_le_bytes());
        // 8..16: thiszone and sigfigs, both 0.
        h[16..20].copy_from_slice(&snaplen.to_le_bytes());
        h[20..24].copy_from_slice(&link_type_number(link).to_le_bytes());
        w.write_all(&h)?;
        Ok(PcapWriter { inner: w, snaplen })
    }

    /// Cuts `data` to the snaplen.
    ///
    /// The record's orig_len is `orig_len`, raised to the cut length when it is smaller (a
    /// reader rejects caplen > orig_len).
    pub fn write_packet(
        &mut self,
        at: SystemTime,
        data: &[u8],
        orig_len: u32,
    ) -> std::io::Result<()> {
        let snaplen = usize::try_from(self.snaplen).unwrap_or(usize::MAX);
        let kept = &data[..data.len().min(snaplen)];
        // `kept.len()` is at most the u32 snaplen, so the conversion cannot fail.
        let caplen = u32::try_from(kept.len()).unwrap_or(self.snaplen);
        let (sec, nsec) = timestamp(at);
        let mut r = [0u8; 16];
        r[0..4].copy_from_slice(&sec.to_le_bytes());
        r[4..8].copy_from_slice(&nsec.to_le_bytes());
        r[8..12].copy_from_slice(&caplen.to_le_bytes());
        r[12..16].copy_from_slice(&orig_len.max(caplen).to_le_bytes());
        self.inner.write_all(&r)?;
        self.inner.write_all(kept)
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::Duration;

    fn u32le(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
    }

    #[test]
    fn header_bytes_raw() {
        let w = PcapWriter::new(Vec::new(), LinkType::Raw, 262_144).unwrap();
        let b = w.into_inner();
        assert_eq!(
            b,
            [
                0x4d, 0x3c, 0xb2, 0xa1, // magic
                0x02, 0x00, 0x04, 0x00, // 2.4
                0, 0, 0, 0, // thiszone
                0, 0, 0, 0, // sigfigs
                0x00, 0x00, 0x04, 0x00, // snaplen 262144
                101, 0, 0, 0, // LINKTYPE_RAW
            ]
        );
    }

    #[test]
    fn header_bytes_ethernet() {
        let b = PcapWriter::new(Vec::new(), LinkType::Ethernet, 65_535)
            .unwrap()
            .into_inner();
        assert_eq!(b.len(), 24);
        assert_eq!(&b[16..24], &[0xff, 0xff, 0, 0, 1, 0, 0, 0]);
    }

    /// Same file as the reference capture `lo_eth_nsec.pcap`: one Ethernet frame with zero MACs
    /// around the 127.0.0.1:50000 → 127.0.0.1:9000 UDP "hello" packet, ts 0x6b120afe s +
    /// 0x28f62ee4 ns.
    #[test]
    fn rcap_file_bytes() {
        let frame: Vec<u8> = [
            &[0u8; 12][..],
            &[0x08, 0x00],
            &[
                0x45, 0x00, 0x00, 0x21, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0x2a, 0x96, 0x7f, 0x00,
                0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, 0xc3, 0x50, 0x23, 0x28, 0x00, 0x0d, 0xd7, 0x86,
            ],
            b"hello",
        ]
        .concat();
        let at = UNIX_EPOCH + Duration::new(0x6b12_0afe, 0x28f6_2ee4);
        let mut w = PcapWriter::new(Vec::new(), LinkType::Ethernet, 262_144).unwrap();
        w.write_packet(at, &frame, 47).unwrap();
        let b = w.into_inner();
        let want: Vec<u8> = [
            &[0x4d, 0x3c, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00][..],
            &[0; 8],
            &[0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00],
            &[0xfe, 0x0a, 0x12, 0x6b, 0xe4, 0x2e, 0xf6, 0x28],
            &[0x2f, 0, 0, 0, 0x2f, 0, 0, 0],
            &frame,
        ]
        .concat();
        assert_eq!(b, want);
    }

    #[test]
    fn record_is_cut_to_snaplen() {
        let mut w = PcapWriter::new(Vec::new(), LinkType::Raw, 4).unwrap();
        let at = UNIX_EPOCH + Duration::new(1, 500);
        w.write_packet(at, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 1500)
            .unwrap();
        w.write_packet(at, &[0xaa, 0xbb], 2).unwrap();
        let b = w.into_inner();
        assert_eq!(u32le(&b, 16), 4, "header snaplen");
        let r1 = &b[24..];
        assert_eq!(u32le(r1, 0), 1);
        assert_eq!(u32le(r1, 4), 500, "Windows SystemTime has 100 ns steps");
        assert_eq!(u32le(r1, 8), 4, "caplen = snaplen");
        assert_eq!(u32le(r1, 12), 1500, "orig_len kept");
        assert_eq!(&r1[16..20], &[1, 2, 3, 4]);
        let r2 = &r1[20..];
        assert_eq!(u32le(r2, 8), 2, "short packet not cut");
        assert_eq!(u32le(r2, 12), 2);
        assert_eq!(&r2[16..], &[0xaa, 0xbb]);
        assert_eq!(b.len(), 24 + 16 + 4 + 16 + 2);
    }

    #[test]
    fn orig_len_never_below_caplen() {
        let mut w = PcapWriter::new(Vec::new(), LinkType::Raw, 100).unwrap();
        w.write_packet(UNIX_EPOCH, &[0; 10], 3).unwrap();
        let b = w.into_inner();
        assert_eq!(u32le(&b, 24 + 8), 10);
        assert_eq!(u32le(&b, 24 + 12), 10);
    }

    #[test]
    fn timestamps_out_of_range_are_clamped() {
        assert_eq!(timestamp(UNIX_EPOCH), (0, 0));
        assert_eq!(timestamp(UNIX_EPOCH - Duration::from_secs(1)), (0, 0));
        assert_eq!(
            timestamp(UNIX_EPOCH + Duration::new(u64::from(u32::MAX), 700)),
            (u32::MAX, 700)
        );
        assert_eq!(
            timestamp(UNIX_EPOCH + Duration::from_secs(u64::from(u32::MAX) + 1)),
            (u32::MAX, 999_999_999)
        );
        let mut w = PcapWriter::new(Vec::new(), LinkType::Raw, 10).unwrap();
        w.write_packet(UNIX_EPOCH - Duration::from_secs(10), &[], 0)
            .unwrap();
        let b = w.into_inner();
        assert_eq!(&b[24..40], &[0; 16]);
    }

    #[test]
    fn write_errors_are_returned() {
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("disk full"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let err = PcapWriter::new(Full, LinkType::Raw, 10).err().unwrap();
        assert_eq!(err.to_string(), "disk full");
    }
}
