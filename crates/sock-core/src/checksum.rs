//! RFC 1071 one's-complement checksums (ARCHITECTURE §9.3).
//!
//! Every function returns the value to put in the checksum field (big endian on the wire).
//! Run over data whose checksum field is already filled in, `internet_checksum` and the
//! `l4_checksum_*` functions return 0 when the field is right.
//!
//! UDP: a computed 0 is sent as 0xFFFF (RFC 768, RFC 8200 8.1). That mapping is the caller's.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Byte offset of the checksum field in the IPv4 header.
const IPV4_CHECKSUM_AT: usize = 10;

/// Adds `data` to a running one's-complement sum as 16-bit big-endian words.
/// An odd last byte is padded with a zero byte (RFC 1071 4.1).
fn add_words(mut sum: u64, data: &[u8]) -> u64 {
    let (words, rest) = data.as_chunks::<2>();
    for w in words {
        sum += u64::from(u16::from_be_bytes(*w));
    }
    if let [last] = rest {
        sum += u64::from(u16::from_be_bytes([*last, 0]));
    }
    sum
}

/// Folds the carries back in and complements.
fn finish(mut sum: u64) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    // The loop leaves at most 16 bits.
    !(sum as u16)
}

/// Adds a 32-bit length as two 16-bit words (the IPv6 pseudo-header field; for IPv4 the
/// high word is 0 whenever the length fits the 16-bit field).
fn add_len(sum: u64, len: usize) -> u64 {
    let len = len as u64;
    sum + (len >> 16) + (len & 0xffff)
}

/// RFC 1071 checksum of `data`. Odd lengths are padded with a zero byte.
pub fn internet_checksum(data: &[u8]) -> u16 {
    finish(add_words(0, data))
}

/// Header with its checksum field zeroed or not; the field is ignored.
///
/// `header` is the whole header (IHL × 4 bytes, options included); every byte given is summed
/// except bytes 10 and 11.
pub fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let field_end = IPV4_CHECKSUM_AT + 2;
    if header.len() < field_end {
        // Too short to be a header: sums the bytes before the field position, never panics.
        return internet_checksum(&header[..header.len().min(IPV4_CHECKSUM_AT)]);
    }
    let sum = add_words(0, &header[..IPV4_CHECKSUM_AT]);
    finish(add_words(sum, &header[field_end..]))
}

/// TCP, UDP (and other upper layers over IPv4) with the RFC 793/768 pseudo header:
/// source, destination, zero, protocol, segment length.
pub fn l4_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, segment: &[u8]) -> u16 {
    let mut sum = add_words(0, &src.octets());
    sum = add_words(sum, &dst.octets());
    sum += u64::from(proto);
    sum = add_len(sum, segment.len());
    finish(add_words(sum, segment))
}

/// TCP, UDP and ICMPv6 over IPv6 with the RFC 8200 8.1 pseudo header: source (16),
/// destination (16), upper-layer length (4), zero (3), next header (1).
pub fn l4_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, segment: &[u8]) -> u16 {
    let mut sum = add_words(0, &src.octets());
    sum = add_words(sum, &dst.octets());
    sum = add_len(sum, segment.len());
    sum += u64::from(next_header);
    finish(add_words(sum, segment))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test packet: 127.0.0.1:50000 → 127.0.0.1:9000 UDP "hello", id 0x1234, DF, TTL 64.
    /// Bytes as in the reference capture file `lo_eth_nsec.pcap`.
    const RCAP_UDP: [u8; 33] = [
        0x45, 0x00, 0x00, 0x21, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0x2a, 0x96, // IPv4
        0x7f, 0x00, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01, //
        0xc3, 0x50, 0x23, 0x28, 0x00, 0x0d, 0xd7, 0x86, // UDP
        b'h', b'e', b'l', b'l', b'o',
    ];

    #[test]
    fn rfc1071_example() {
        // RFC 1071 3: the words 0001 f203 f4f5 f6f7 sum to ddf2; the checksum is its complement.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(internet_checksum(&data), !0xddf2);
        assert_eq!(internet_checksum(&data), 0x220d);
    }

    #[test]
    fn odd_length_pads_with_zero() {
        // 0001 f203 f4f5 f6f7 + f8 00
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8];
        let even = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0x00];
        assert_eq!(internet_checksum(&data), internet_checksum(&even));
        // ddf2 + f800 = 1d5f2 → d5f3 → !d5f3 = 2a0c
        assert_eq!(internet_checksum(&data), 0x2a0c);
        assert_eq!(internet_checksum(&[0xab]), !0xab00);
    }

    #[test]
    fn empty_and_all_ones() {
        assert_eq!(internet_checksum(&[]), 0xffff);
        assert_eq!(internet_checksum(&[0xff, 0xff]), 0x0000);
        // Many carries: 1000 words of ffff.
        assert_eq!(internet_checksum(&[0xff; 2000]), 0x0000);
    }

    #[test]
    fn rcap_ipv4_header() {
        let header = &RCAP_UDP[..20];
        assert_eq!(ipv4_header_checksum(header), 0x2a96);
        // The field is ignored whatever it holds.
        let mut zeroed = header.to_vec();
        zeroed[10] = 0;
        zeroed[11] = 0;
        assert_eq!(ipv4_header_checksum(&zeroed), 0x2a96);
        zeroed[10] = 0x55;
        zeroed[11] = 0xaa;
        assert_eq!(ipv4_header_checksum(&zeroed), 0x2a96);
        // A right header sums to 0 including the field.
        assert_eq!(internet_checksum(header), 0);
    }

    #[test]
    fn ipv4_header_with_options() {
        // IHL 6: one 4-byte option (NOP NOP NOP EOL).
        let mut h = vec![
            0x46, 0x00, 0x00, 0x18, 0x00, 0x01, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, //
            10, 0, 0, 1, 10, 0, 0, 2, 0x01, 0x01, 0x01, 0x00,
        ];
        let c = ipv4_header_checksum(&h);
        h[10..12].copy_from_slice(&c.to_be_bytes());
        assert_eq!(internet_checksum(&h), 0);
    }

    #[test]
    fn ipv4_header_too_short_does_not_panic() {
        assert_eq!(ipv4_header_checksum(&[]), 0xffff);
        assert_eq!(ipv4_header_checksum(&[0x45]), !0x4500);
        let _ = ipv4_header_checksum(&RCAP_UDP[..11]);
    }

    #[test]
    fn rcap_udp_checksum() {
        let lo = Ipv4Addr::LOCALHOST;
        let mut udp = RCAP_UDP[20..].to_vec();
        // Right field: sums to 0.
        assert_eq!(l4_checksum_v4(lo, lo, 17, &udp), 0);
        udp[6] = 0;
        udp[7] = 0;
        assert_eq!(l4_checksum_v4(lo, lo, 17, &udp), 0xd786);
    }

    #[test]
    fn tcp_v4_syn() {
        // 10.0.0.1:1234 → 10.0.0.2:80 SYN seq 1, window 65535, no options.
        let src = Ipv4Addr::new(10, 0, 0, 1);
        let dst = Ipv4Addr::new(10, 0, 0, 2);
        let mut tcp = vec![
            0x04, 0xd2, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
        ];
        // Pseudo 0a00 0001 0a00 0002 0006 0014 = 141d; segment
        // 04d2 0050 0000 0001 0000 0000 5002 ffff 0000 0000 = 15524; total 16941 → 6942.
        assert_eq!(l4_checksum_v4(src, dst, 6, &tcp), 0x96bd);
        let c = l4_checksum_v4(src, dst, 6, &tcp);
        tcp[16..18].copy_from_slice(&c.to_be_bytes());
        assert_eq!(l4_checksum_v4(src, dst, 6, &tcp), 0);
    }

    #[test]
    fn icmpv6_echo_request() {
        // ::1 → ::1 ICMPv6 echo request id 0x1234 seq 1, payload "abcd".
        let lo = Ipv6Addr::LOCALHOST;
        let mut icmp = vec![
            0x80, 0x00, 0x00, 0x00, 0x12, 0x34, 0x00, 0x01, b'a', b'b', b'c', b'd',
        ];
        // Pseudo: src 0001, dst 0001, len 000c, next 003a → 0x0048.
        // Message: 8000 1234 0001 6162 6364 → 0x156fb. Total 0x15743 → 5744 → a8bb.
        assert_eq!(l4_checksum_v6(lo, lo, 58, &icmp), 0xa8bb);
        icmp[2..4].copy_from_slice(&0xa8bbu16.to_be_bytes());
        assert_eq!(l4_checksum_v6(lo, lo, 58, &icmp), 0);
    }

    #[test]
    fn v6_pseudo_header_order_and_odd_segment() {
        // Different addresses so a swapped pseudo header would still sum the same (addition
        // commutes); this checks the length and next header land in the sum and odd padding.
        let src: Ipv6Addr = "fe80::1".parse().unwrap();
        let dst: Ipv6Addr = "ff02::2".parse().unwrap();
        let seg = [0x85, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
        // fe80+0001+ff02+0002 = 1fd85; len 0009; nh 003a; seg 8500+0100 = 8600
        // total 1fd85+9+3a+8600 = 283c8 → 83ca → 7c35
        assert_eq!(l4_checksum_v6(src, dst, 58, &seg), 0x7c35);
    }

    #[test]
    fn v6_length_over_16_bits() {
        // Jumbo-sized segment: the 32-bit length adds its high word too.
        let seg = vec![0u8; 0x1_0002];
        let lo = Ipv6Addr::LOCALHOST;
        // 0001 + 0001 + (0001 + 0002) + 0011 = 0x0016 → !0x0016
        assert_eq!(l4_checksum_v6(lo, lo, 17, &seg), !0x0016);
    }
}
