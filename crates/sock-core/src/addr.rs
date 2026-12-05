//! Address and port validation without DNS (ARCHITECTURE §6.2).

use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrError {
    Empty,
    BadPort,
    BadIp,
    BadHost,
    BadSocketAddr,
}

/// Longest host name, in bytes.
const HOST_MAX_LEN: usize = 253;

fn trimmed(s: &str) -> Result<&str, AddrError> {
    let t = s.trim();
    if t.is_empty() {
        Err(AddrError::Empty)
    } else {
        Ok(t)
    }
}

pub fn parse_port(s: &str) -> Result<u16, AddrError> {
    let t = trimmed(s)?;
    // `u16::from_str` would also take a leading `+`.
    if !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AddrError::BadPort);
    }
    t.parse::<u16>().map_err(|_| AddrError::BadPort)
}

/// Accepts IPv4, IPv6 and IPv6 wrapped in brackets such as `[::1]`.
pub fn parse_ip(s: &str) -> Result<IpAddr, AddrError> {
    let t = trimmed(s)?;
    if let Some(inner) = t.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        return match inner.parse::<IpAddr>() {
            Ok(ip @ IpAddr::V6(_)) => Ok(ip),
            _ => Err(AddrError::BadIp),
        };
    }
    t.parse::<IpAddr>().map_err(|_| AddrError::BadIp)
}

pub fn parse_socket_addr(s: &str) -> Result<SocketAddr, AddrError> {
    let t = trimmed(s)?;
    t.parse::<SocketAddr>()
        .map_err(|_| AddrError::BadSocketAddr)
}

/// Passes an IP literal or a plausible host name. Never resolves anything.
pub fn validate_host(s: &str) -> Result<(), AddrError> {
    let t = trimmed(s)?;
    if parse_ip(t).is_ok() {
        return Ok(());
    }
    let name_ok = t.len() <= HOST_MAX_LEN
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if name_ok {
        Ok(())
    } else {
        Err(AddrError::BadHost)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parse_port_max() {
        assert_eq!(parse_port("65535"), Ok(65535));
    }

    #[test]
    fn parse_port_trims() {
        assert_eq!(parse_port(" 80 "), Ok(80));
    }

    #[test]
    fn parse_port_zero() {
        assert_eq!(parse_port("0"), Ok(0));
    }

    #[test]
    fn parse_port_bad() {
        assert_eq!(parse_port("65536"), Err(AddrError::BadPort));
        assert_eq!(parse_port("-1"), Err(AddrError::BadPort));
        assert_eq!(parse_port("8a"), Err(AddrError::BadPort));
        assert_eq!(parse_port("+80"), Err(AddrError::BadPort));
        assert_eq!(parse_port("8 0"), Err(AddrError::BadPort));
    }

    #[test]
    fn parse_port_empty() {
        assert_eq!(parse_port(""), Err(AddrError::Empty));
        assert_eq!(parse_port("  "), Err(AddrError::Empty));
    }

    #[test]
    fn parse_ip_v4() {
        assert_eq!(
            parse_ip("127.0.0.1"),
            Ok(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
    }

    #[test]
    fn parse_ip_v6_and_bracketed() {
        assert_eq!(parse_ip("::1"), Ok(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert_eq!(parse_ip("[::1]"), Ok(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert_eq!(parse_ip(" [::1] "), Ok(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn parse_ip_bad() {
        assert_eq!(parse_ip("1.2.3"), Err(AddrError::BadIp));
        assert_eq!(parse_ip("localhost"), Err(AddrError::BadIp));
        assert_eq!(parse_ip("[127.0.0.1]"), Err(AddrError::BadIp));
        assert_eq!(parse_ip("[::1"), Err(AddrError::BadIp));
        assert_eq!(parse_ip(""), Err(AddrError::Empty));
    }

    #[test]
    fn parse_socket_addr_v4() {
        assert_eq!(
            parse_socket_addr("127.0.0.1:5000"),
            Ok("127.0.0.1:5000".parse().unwrap())
        );
    }

    #[test]
    fn parse_socket_addr_v6() {
        assert_eq!(
            parse_socket_addr("[::1]:5000"),
            Ok("[::1]:5000".parse().unwrap())
        );
    }

    #[test]
    fn parse_socket_addr_bad() {
        assert_eq!(
            parse_socket_addr("127.0.0.1"),
            Err(AddrError::BadSocketAddr)
        );
        assert_eq!(parse_socket_addr("::1:5000"), Err(AddrError::BadSocketAddr));
        assert_eq!(parse_socket_addr(" "), Err(AddrError::Empty));
    }

    #[test]
    fn validate_host_ok() {
        for h in [
            "localhost",
            "example.com",
            "192.0.2.1",
            "::1",
            " my-host.lan ",
        ] {
            assert_eq!(validate_host(h), Ok(()), "{h}");
        }
    }

    #[test]
    fn validate_host_bad() {
        assert_eq!(validate_host("my host"), Err(AddrError::BadHost));
        assert_eq!(validate_host("a_b"), Err(AddrError::BadHost));
        assert_eq!(validate_host("호스트"), Err(AddrError::BadHost));
        assert_eq!(validate_host(&"a".repeat(254)), Err(AddrError::BadHost));
        assert_eq!(validate_host(&"a".repeat(253)), Ok(()));
    }

    #[test]
    fn validate_host_empty() {
        assert_eq!(validate_host(""), Err(AddrError::Empty));
    }
}
