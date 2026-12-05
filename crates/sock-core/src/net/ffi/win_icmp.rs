//! Windows ICMP echo through iphlpapi (ARCHITECTURE §2.3, §9.1). Needs no
//! administrator.
//!
//! `IcmpSendEcho2Ex` and `Icmp6SendEcho2` are called synchronously (no event, no APC) on the
//! session's own thread. The API numbers its requests and matches each reply to its request, so
//! the engine's `seq` is only its own count here. A blocked call cannot be cut short: `wake` only
//! marks the socket, and the call ends by its timeout (ARCHITECTURE §9.7).

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::types::IpFamily;

use super::bound::SockAddr;

/// `HANDLE`
type Handle = *mut c_void;

/// `IP_FLAG_DF` in `IP_OPTION_INFORMATION.Flags`.
const IP_FLAG_DF: u8 = 0x02;
/// Windows' default TTL (DefaultTTL), used when only "don't fragment" is asked for and the
/// options therefore have to carry a TTL.
const DEFAULT_TTL: u8 = 128;
/// The reply buffer holds the reply struct, the echoed data, 8 bytes for an ICMP error message,
/// and an `IO_STATUS_BLOCK` (16 bytes on 64-bit Windows, as measured).
const REPLY_SLACK: usize = 8;
const IO_STATUS_BLOCK_BYTES: usize = 16;

// IP status codes (ipexport.h).
const IP_STATUS_BASE: u32 = 11000;
const IP_SUCCESS: u32 = 0;
const IP_REQ_TIMED_OUT: u32 = 11010;
const IP_TTL_EXPIRED_TRANSIT: u32 = 11013;
/// The last IP status code (`IP_PENDING`).
const IP_STATUS_LAST: u32 = 11255;
/// ERROR_NETWORK_UNREACHABLE, ERROR_HOST_UNREACHABLE, ERROR_PROTOCOL_UNREACHABLE,
/// ERROR_PORT_UNREACHABLE: Windows errors that may come instead of an IP status.
const ERROR_NETWORK_UNREACHABLE: u32 = 1231;
const ERROR_PORT_UNREACHABLE: u32 = 1234;

/// `IP_OPTION_INFORMATION` (x64: 16 bytes).
#[repr(C)]
struct IpOptionInformation {
    ttl: u8,
    tos: u8,
    flags: u8,
    options_size: u8,
    options_data: *mut u8,
}

/// `ICMP_ECHO_REPLY` (x64: 40 bytes). `data` points into the reply buffer.
#[repr(C)]
struct IcmpEchoReply {
    /// Network byte order.
    address: u32,
    status: u32,
    round_trip_time: u32,
    data_size: u16,
    reserved: u16,
    data: *mut c_void,
    options: IpOptionInformation,
}

/// `IPV6_ADDRESS_EX`: packed, 26 bytes. `addr` is eight 16-bit words in network byte order,
/// so its bytes in memory are the address's octets.
#[repr(C, packed)]
struct Ipv6AddressEx {
    port: u16,
    flowinfo: u32,
    addr: [u8; 16],
    scope_id: u32,
}

/// `ICMPV6_ECHO_REPLY` (36 bytes). The echoed data follows it in the buffer.
#[repr(C)]
struct Icmpv6EchoReply {
    address: Ipv6AddressEx,
    status: u32,
    round_trip_time: u32,
}

// Sizes measured with cl.exe against the SDK headers on x64 (ARCHITECTURE §2.3).
#[cfg(target_pointer_width = "64")]
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<IpOptionInformation>() == 16);
    assert!(size_of::<IcmpEchoReply>() == 40);
    assert!(offset_of!(IcmpEchoReply, data) == 16);
    assert!(offset_of!(IcmpEchoReply, options) == 24);
    assert!(size_of::<Ipv6AddressEx>() == 26);
    assert!(size_of::<Icmpv6EchoReply>() == 36);
    assert!(offset_of!(Icmpv6EchoReply, status) == 28);
};

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn IcmpCreateFile() -> Handle;
    fn Icmp6CreateFile() -> Handle;
    fn IcmpCloseHandle(handle: Handle) -> i32;
    fn IcmpSendEcho2Ex(
        handle: Handle,
        event: Handle,
        apc_routine: *const c_void,
        apc_context: *mut c_void,
        source: u32,
        destination: u32,
        request_data: *const c_void,
        request_size: u16,
        request_options: *const IpOptionInformation,
        reply_buffer: *mut c_void,
        reply_size: u32,
        timeout: u32,
    ) -> u32;
    fn Icmp6SendEcho2(
        handle: Handle,
        event: Handle,
        apc_routine: *const c_void,
        apc_context: *mut c_void,
        source: *const c_void,
        destination: *const c_void,
        request_data: *const c_void,
        request_size: u16,
        request_options: *const IpOptionInformation,
        reply_buffer: *mut c_void,
        reply_size: u32,
        timeout: u32,
    ) -> u32;
    fn GetIpErrorString(error_code: u32, buffer: *mut u16, size: *mut u32) -> u32;
}

/// What the network answered to one echo request (ARCHITECTURE §9.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EchoOutcome {
    Reply { from: IpAddr, ttl: Option<u8> },
    Timeout,
    Unreachable { from: Option<IpAddr>, text: String },
    TtlExpired { from: IpAddr },
}

/// An ICMP handle of one family (`IcmpCreateFile` or `Icmp6CreateFile`), closed on drop.
pub(crate) struct PingSocket {
    /// The handle's address, kept as an integer so that the socket is `Send` and `Sync`.
    handle: usize,
    family: IpFamily,
    /// Set by `wake`. Every `echo` after it is `Interrupted` (ARCHITECTURE §9.7).
    woken: AtomicBool,
}

impl PingSocket {
    pub(crate) fn open(family: IpFamily) -> io::Result<PingSocket> {
        // SAFETY: neither function takes arguments or touches memory of ours; each returns a new
        // handle or INVALID_HANDLE_VALUE.
        let handle = unsafe {
            match family {
                IpFamily::V4 => IcmpCreateFile(),
                IpFamily::V6 => Icmp6CreateFile(),
            }
        };
        let handle = handle.addr();
        // INVALID_HANDLE_VALUE is -1.
        if handle == usize::MAX || handle == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(PingSocket {
            handle,
            family,
            woken: AtomicBool::new(false),
        })
    }

    fn handle(&self) -> Handle {
        ptr::without_provenance_mut(self.handle)
    }

    /// Sends one echo request and blocks until its reply or `timeout`. Replies to other
    /// requests are matched away by the API. ttl and dont_fragment follow PingConfig
    /// (dont_fragment applies to IPv4 only). Err: a failure on this computer, or
    /// `Interrupted` once `wake` was called.
    pub(crate) fn echo(
        &self,
        to: IpAddr,
        seq: u16,
        payload: &[u8],
        ttl: Option<u8>,
        dont_fragment: bool,
        timeout: Duration,
    ) -> io::Result<EchoOutcome> {
        // The API numbers its requests itself; the engine's count is not sent.
        let _ = seq;
        if self.woken.load(Ordering::SeqCst) {
            return Err(stopped());
        }
        let size = u16::try_from(payload.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} bytes of echo data is over 65535", payload.len()),
            )
        })?;
        let v4 = self.family == IpFamily::V4;
        let options = (ttl.is_some() || (v4 && dont_fragment)).then(|| IpOptionInformation {
            ttl: ttl.unwrap_or(DEFAULT_TTL),
            tos: 0,
            flags: if v4 && dont_fragment { IP_FLAG_DF } else { 0 },
            options_size: 0,
            options_data: ptr::null_mut(),
        });
        let options_ptr = options
            .as_ref()
            .map_or(ptr::null(), |o| o as *const IpOptionInformation);
        let header = if v4 {
            size_of::<IcmpEchoReply>()
        } else {
            size_of::<Icmpv6EchoReply>()
        };
        // u64 words: the reply structs need 8-byte alignment.
        let mut reply =
            vec![0u64; (header + payload.len() + REPLY_SLACK + IO_STATUS_BLOCK_BYTES).div_ceil(8)];
        let reply_size = u32::try_from(reply.len() * 8).unwrap_or(u32::MAX);
        let timeout_ms = timeout_ms(timeout);
        let replies = match (self.family, to) {
            (IpFamily::V4, IpAddr::V4(dst)) => {
                // SAFETY: the handle is open (closed only on drop, and `self` is borrowed). The
                // request is `payload` with its length `size`; `options_ptr` is null or points to
                // `options`, alive for the call; `reply` is a live, writable, 8-byte aligned
                // buffer of `reply_size` bytes. The call is synchronous (no event, no APC), so
                // nothing is kept after it returns. Addresses are passed by value.
                unsafe {
                    IcmpSendEcho2Ex(
                        self.handle(),
                        ptr::null_mut(),
                        ptr::null(),
                        ptr::null_mut(),
                        0,
                        u32::from_ne_bytes(dst.octets()),
                        payload.as_ptr().cast(),
                        size,
                        options_ptr,
                        reply.as_mut_ptr().cast(),
                        reply_size,
                        timeout_ms,
                    )
                }
            }
            (IpFamily::V6, IpAddr::V6(dst)) => {
                let source = SockAddr::new(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0));
                let destination = SockAddr::new(SocketAddr::new(dst.into(), 0));
                // SAFETY: as above; `source` and `destination` are live sockaddr_in6 structs
                // that the call only reads.
                unsafe {
                    Icmp6SendEcho2(
                        self.handle(),
                        ptr::null_mut(),
                        ptr::null(),
                        ptr::null_mut(),
                        source.as_ptr(),
                        destination.as_ptr(),
                        payload.as_ptr().cast(),
                        size,
                        options_ptr,
                        reply.as_mut_ptr().cast(),
                        reply_size,
                        timeout_ms,
                    )
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("ping {to} on an {} ICMP handle", family_name(self.family)),
                ));
            }
        };
        // Read at once: meaningful only when no reply was returned.
        let error = io::Error::last_os_error();
        if self.woken.load(Ordering::SeqCst) {
            return Err(stopped());
        }
        if replies == 0 {
            let code = error.raw_os_error().map_or(0, |c| c as u32);
            return outcome(code, None, None);
        }
        let (status, from, reply_ttl) = if v4 {
            // SAFETY: the call returned at least one reply, which it wrote at the start of
            // `reply`; the buffer is 8-byte aligned and larger than the struct, and every bit
            // pattern is a valid IcmpEchoReply (integers and a raw pointer that is not used).
            let r = unsafe { ptr::read(reply.as_ptr().cast::<IcmpEchoReply>()) };
            let from = IpAddr::V4(Ipv4Addr::from(r.address.to_ne_bytes()));
            (r.status, from, Some(r.options.ttl))
        } else {
            // SAFETY: as above, for an Icmpv6EchoReply (integers only, 4-byte aligned).
            let r = unsafe { ptr::read(reply.as_ptr().cast::<Icmpv6EchoReply>()) };
            let addr = r.address.addr;
            (r.status, IpAddr::V6(Ipv6Addr::from(addr)), None)
        };
        outcome(status, Some(from), reply_ttl)
    }

    /// Makes `echo` return `Interrupted` from now on. A call that is already blocked ends by its
    /// timeout (ARCHITECTURE §9.1).
    pub(crate) fn wake(&self) {
        self.woken.store(true, Ordering::SeqCst);
    }
}

impl Drop for PingSocket {
    fn drop(&mut self) {
        // SAFETY: the handle came from IcmpCreateFile or Icmp6CreateFile and is closed exactly
        // once, here; no call can be using it, since that would borrow `self`. A failure leaves
        // nothing to do.
        unsafe {
            IcmpCloseHandle(self.handle());
        }
    }
}

fn stopped() -> io::Error {
    io::Error::new(
        io::ErrorKind::Interrupted,
        "the ping socket was woken to stop",
    )
}

fn family_name(family: IpFamily) -> &'static str {
    match family {
        IpFamily::V4 => "IPv4",
        IpFamily::V6 => "IPv6",
    }
}

/// The timeout in milliseconds, rounded up so that it is never shorter than asked.
fn timeout_ms(timeout: Duration) -> u32 {
    let ms = timeout.as_millis() + u128::from(!timeout.subsec_nanos().is_multiple_of(1_000_000));
    u32::try_from(ms).unwrap_or(u32::MAX)
}

/// How a status code (of a reply, or of the call when it returned no reply) is reported.
#[derive(Debug, PartialEq, Eq)]
enum Class {
    Reply,
    Timeout,
    TtlExpired,
    /// An answer of the network: a router or the host said it cannot be reached (ARCHITECTURE
    /// §9.2).
    Unreachable,
    /// A failure on this computer: `Err` (ARCHITECTURE §9.2).
    Local,
}

fn classify(code: u32) -> Class {
    match code {
        IP_SUCCESS => Class::Reply,
        IP_REQ_TIMED_OUT => Class::Timeout,
        IP_TTL_EXPIRED_TRANSIT => Class::TtlExpired,
        // Destination net, host, protocol, port unreachable; packet too big; bad route;
        // reassembly time exceeded; parameter problem; source quench; the IPv6-only answers.
        11002..=11005 | 11009 | 11012 | 11014..=11016 | 11040..=11045 => Class::Unreachable,
        ERROR_NETWORK_UNREACHABLE..=ERROR_PORT_UNREACHABLE => Class::Unreachable,
        _ => Class::Local,
    }
}

fn outcome(code: u32, from: Option<IpAddr>, ttl: Option<u8>) -> io::Result<EchoOutcome> {
    match (classify(code), from) {
        (Class::Reply, Some(from)) => Ok(EchoOutcome::Reply { from, ttl }),
        (Class::Timeout, _) => Ok(EchoOutcome::Timeout),
        (Class::TtlExpired, Some(from)) => Ok(EchoOutcome::TtlExpired { from }),
        (Class::TtlExpired | Class::Unreachable, from) => Ok(EchoOutcome::Unreachable {
            from,
            text: status_text(code),
        }),
        (Class::Reply, None) => Err(io::Error::other(
            "the echo call reported success but returned no reply",
        )),
        (Class::Local, _) => Err(local_error(code)),
    }
}

fn is_ip_status(code: u32) -> bool {
    (IP_STATUS_BASE..=IP_STATUS_LAST).contains(&code)
}

/// The OS text of an IP status code or a Windows error code.
fn status_text(code: u32) -> String {
    if is_ip_status(code) {
        ip_error_text(code)
    } else {
        io::Error::from_raw_os_error(code as i32).to_string()
    }
}

fn local_error(code: u32) -> io::Error {
    if is_ip_status(code) {
        io::Error::other(format!("{} (IP status {code})", ip_error_text(code)))
    } else {
        io::Error::from_raw_os_error(code as i32)
    }
}

/// `GetIpErrorString`. When it fails, the text names the code instead.
fn ip_error_text(code: u32) -> String {
    let mut buf = [0u16; 256];
    // In characters, without the terminating null.
    let mut size = (buf.len() - 1) as u32;
    // SAFETY: `buf` is live and writable for `size` + 1 characters and `size` is a live u32;
    // the function writes the text and its null into `buf` and keeps neither pointer.
    let rc = unsafe { GetIpErrorString(code, buf.as_mut_ptr(), &mut size) };
    if rc != 0 {
        return format!("IP status {code}");
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len]).trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_secs(2);

    #[test]
    fn status_codes_follow_the_table() {
        assert_eq!(classify(0), Class::Reply);
        assert_eq!(classify(11010), Class::Timeout);
        assert_eq!(classify(11013), Class::TtlExpired);
        for code in [
            11002, 11003, 11004, 11005, 11009, 11012, 11014, 11040, 11045, 1231, 1234,
        ] {
            assert_eq!(classify(code), Class::Unreachable, "{code}");
        }
        for code in [11001, 11006, 11011, 11018, 11050, 87] {
            assert_eq!(classify(code), Class::Local, "{code}");
        }
    }

    #[test]
    fn outcomes_carry_the_answering_address_and_text() {
        let router: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(
            outcome(11013, Some(router), None).unwrap(),
            EchoOutcome::TtlExpired { from: router }
        );
        match outcome(11003, Some(router), None).unwrap() {
            EchoOutcome::Unreachable { from, text } => {
                assert_eq!(from, Some(router));
                assert!(!text.is_empty());
            }
            other => panic!("{other:?}"),
        }
        // No reply came back: no address.
        assert!(matches!(
            outcome(1231, None, None).unwrap(),
            EchoOutcome::Unreachable { from: None, .. }
        ));
        assert_eq!(outcome(11010, None, None).unwrap(), EchoOutcome::Timeout);
        let local = outcome(11050, None, None).unwrap_err();
        assert!(local.to_string().contains("(IP status 11050)"), "{local}");
        assert_eq!(
            outcome(87, None, None).unwrap_err().raw_os_error(),
            Some(87)
        );
    }

    #[test]
    fn timeout_rounds_up() {
        assert_eq!(timeout_ms(Duration::from_millis(2000)), 2000);
        assert_eq!(timeout_ms(Duration::from_micros(1500)), 2);
        assert_eq!(timeout_ms(Duration::from_secs(u64::MAX)), u32::MAX);
    }

    #[test]
    fn pings_ipv4_loopback() {
        let socket = PingSocket::open(IpFamily::V4).unwrap();
        let to: IpAddr = "127.0.0.1".parse().unwrap();
        let payload = [0x61u8; 32];
        for seq in 1..=2 {
            match socket.echo(to, seq, &payload, None, false, LIMIT).unwrap() {
                EchoOutcome::Reply { from, ttl } => {
                    assert_eq!(from, to);
                    assert!(ttl.is_some());
                }
                other => panic!("{other:?}"),
            }
        }
        // TTL and DF are taken (loopback does not check them, as measured), and so is a large
        // payload.
        let big = vec![7u8; 65500];
        let reply = socket.echo(to, 3, &big, Some(1), true, LIMIT).unwrap();
        assert!(matches!(reply, EchoOutcome::Reply { .. }), "{reply:?}");
    }

    #[test]
    fn pings_ipv6_loopback() {
        let socket = PingSocket::open(IpFamily::V6).unwrap();
        let to: IpAddr = "::1".parse().unwrap();
        match socket
            .echo(to, 1, &[1, 2, 3], Some(64), false, LIMIT)
            .unwrap()
        {
            EchoOutcome::Reply { from, ttl } => {
                assert_eq!(from, to);
                assert_eq!(ttl, None);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_family_must_match() {
        let socket = PingSocket::open(IpFamily::V4).unwrap();
        let error = socket
            .echo("::1".parse().unwrap(), 1, &[], None, false, LIMIT)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_woken_socket_is_interrupted() {
        let socket = PingSocket::open(IpFamily::V4).unwrap();
        socket.wake();
        let error = socket
            .echo("127.0.0.1".parse().unwrap(), 1, &[0; 8], None, false, LIMIT)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    }
}
