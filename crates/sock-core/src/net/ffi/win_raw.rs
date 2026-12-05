//! Windows WinSock raw sockets and the interface list (ARCHITECTURE §2.3, §9.1).
//!
//! Raw sockets need an administrator: otherwise `WSASocketW` fails with 10013 (WSAEACCES),
//! which the engine reports as NeedsElevation. (Without one Windows does create ICMP and ICMPv6
//! raw sockets, as measured; that is not documented and nothing relies on it.) The interface list
//! comes from `GetAdaptersAddresses` and needs no rights.

use std::ffi::{CStr, c_char, c_void};
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::io::{AsRawSocket, FromRawSocket, OwnedSocket, RawSocket as OsRawSocket};
use std::ptr;
use std::slice;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::limits::RAW_RCVBUF_BYTES;
use crate::types::{InterfaceInfo, IpFamily};

use super::bound::SockAddr;

/// `SOCKET` (`UINT_PTR`).
type Socket = usize;

const AF_UNSPEC: u32 = 0;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
const SOCK_RAW: i32 = 3;
const IPPROTO_IP: i32 = 0;
const IP_HDRINCL: i32 = 2;
const SOL_SOCKET: i32 = 0xffff;
const SO_RCVBUF: i32 = 0x1002;
/// As std creates its sockets, so that `CancelIoEx` can cancel a blocked call (ARCHITECTURE §5.6).
const WSA_FLAG_OVERLAPPED: u32 = 0x01;
const WSA_FLAG_NO_HANDLE_INHERIT: u32 = 0x80;
const INVALID_SOCKET: Socket = !0;
/// MAKEWORD(2, 2)
const WINSOCK_2_2: u16 = 0x0202;
/// `SOCKADDR_STORAGE`: 128 bytes, 8-byte aligned.
const SOCKADDR_STORAGE_BYTES: usize = 128;

/// GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER
const GAA_FLAGS: u32 = 0x0002 | 0x0004 | 0x0008;
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const ERROR_NO_DATA: u32 = 232;
/// First buffer size Microsoft recommends for GetAdaptersAddresses.
const ADAPTERS_FIRST_BYTES: u32 = 15 * 1024;
/// The list can grow between the size query and the call: try a few times.
const ADAPTERS_ATTEMPTS: usize = 3;
/// IF_TYPE_SOFTWARE_LOOPBACK
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
/// IfOperStatusUp
const IF_OPER_STATUS_UP: i32 = 1;

/// `SOCKET_ADDRESS` (x64: 16 bytes).
#[repr(C)]
struct SocketAddress {
    sockaddr: *const u8,
    length: i32,
}

/// `IP_ADAPTER_UNICAST_ADDRESS_LH` (x64: 64 bytes).
#[repr(C)]
struct IpAdapterUnicastAddress {
    length: u32,
    flags: u32,
    next: *const IpAdapterUnicastAddress,
    address: SocketAddress,
    prefix_origin: i32,
    suffix_origin: i32,
    dad_state: i32,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    lease_lifetime: u32,
    on_link_prefix_length: u8,
}

/// `IP_ADAPTER_ADDRESSES_LH` (x64: 448 bytes; the offsets were measured with cl.exe).
#[repr(C)]
struct IpAdapterAddresses {
    length: u32,
    if_index: u32,
    next: *const IpAdapterAddresses,
    /// The adapter's GUID string, e.g. "{4D36E972-...}".
    adapter_name: *const c_char,
    first_unicast_address: *const IpAdapterUnicastAddress,
    first_anycast_address: *const c_void,
    first_multicast_address: *const c_void,
    first_dns_server_address: *const c_void,
    dns_suffix: *const u16,
    description: *const u16,
    friendly_name: *const u16,
    physical_address: [u8; 8],
    physical_address_length: u32,
    flags: u32,
    mtu: u32,
    if_type: u32,
    oper_status: i32,
    ipv6_if_index: u32,
    zone_indices: [u32; 16],
    first_prefix: *const c_void,
    transmit_link_speed: u64,
    receive_link_speed: u64,
    first_wins_server_address: *const c_void,
    first_gateway_address: *const c_void,
    ipv4_metric: u32,
    ipv6_metric: u32,
    luid: u64,
    dhcpv4_server: SocketAddress,
    compartment_id: u32,
    network_guid: [u8; 16],
    connection_type: i32,
    tunnel_type: i32,
    dhcpv6_server: SocketAddress,
    dhcpv6_client_duid: [u8; 130],
    dhcpv6_client_duid_length: u32,
    dhcpv6_iaid: u32,
    first_dns_suffix: *const c_void,
}

// x64 sizes (ARCHITECTURE §2.3). IP_ADAPTER_ADDRESSES_LH and its offsets were measured with
// cl.exe; the unicast struct follows the same SDK header (offsets 8, 16 and 56 as that
// measurement read them).
#[cfg(target_pointer_width = "64")]
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<SocketAddress>() == 16);
    assert!(size_of::<IpAdapterUnicastAddress>() == 64);
    assert!(offset_of!(IpAdapterUnicastAddress, next) == 8);
    assert!(offset_of!(IpAdapterUnicastAddress, address) == 16);
    assert!(offset_of!(IpAdapterUnicastAddress, on_link_prefix_length) == 56);
    assert!(size_of::<IpAdapterAddresses>() == 448);
    assert!(offset_of!(IpAdapterAddresses, if_index) == 4);
    assert!(offset_of!(IpAdapterAddresses, next) == 8);
    assert!(offset_of!(IpAdapterAddresses, adapter_name) == 16);
    assert!(offset_of!(IpAdapterAddresses, first_unicast_address) == 24);
    assert!(offset_of!(IpAdapterAddresses, friendly_name) == 72);
    assert!(offset_of!(IpAdapterAddresses, if_type) == 100);
    assert!(offset_of!(IpAdapterAddresses, oper_status) == 104);
    assert!(offset_of!(IpAdapterAddresses, first_gateway_address) == 208);
    assert!(offset_of!(IpAdapterAddresses, first_dns_suffix) == 440);
};

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAStartup(version: u16, data: *mut c_void) -> i32;
    fn WSAGetLastError() -> i32;
    fn WSASocketW(
        af: i32,
        kind: i32,
        protocol: i32,
        info: *mut c_void,
        group: u32,
        flags: u32,
    ) -> Socket;
    fn setsockopt(socket: Socket, level: i32, name: i32, value: *const c_void, len: i32) -> i32;
    fn bind(socket: Socket, name: *const c_void, len: i32) -> i32;
    fn sendto(
        socket: Socket,
        buf: *const c_void,
        len: i32,
        flags: i32,
        to: *const c_void,
        to_len: i32,
    ) -> i32;
    fn recvfrom(
        socket: Socket,
        buf: *mut c_void,
        len: i32,
        flags: i32,
        from: *mut c_void,
        from_len: *mut i32,
    ) -> i32;
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: *mut c_void,
        addresses: *mut c_void,
        size: *mut u32,
    ) -> u32;
}

fn last_error() -> io::Error {
    // SAFETY: no arguments and no memory of ours; it reads the calling thread's last WinSock
    // error.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

/// Keeps the kind (the engine maps on it) and adds what was being done.
fn context(what: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{what}: {error}"))
}

/// WSAStartup, once per process; WSACleanup is never called. The same as `connect_from`'s, whose
/// copy is private to its module (ARCHITECTURE §5.6).
fn start_winsock() -> io::Result<()> {
    static STARTED: OnceLock<i32> = OnceLock::new();
    let code = *STARTED.get_or_init(|| {
        // Room for a WSADATA (408 bytes on 64-bit Windows), 8-byte aligned. Nothing is read.
        let mut data = [0u64; 64];
        // SAFETY: `data` is live and writable for the whole call and larger than the WSADATA
        // that WSAStartup writes into it; WSAStartup keeps no pointer to it.
        unsafe { WSAStartup(WINSOCK_2_2, data.as_mut_ptr().cast()) }
    });
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code))
    }
}

fn family_name(family: IpFamily) -> &'static str {
    match family {
        IpFamily::V4 => "IPv4",
        IpFamily::V6 => "IPv6",
    }
}

/// What one `recv` got (ARCHITECTURE §9.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RawRecv {
    pub len: usize,
    pub from: IpAddr,
    /// IPv4: the TTL in the received header. IPv6 on Windows: None. Not used by the engine:
    /// `DataChunk` has no place for it (the app reads the IPv4 header itself).
    #[allow(dead_code)]
    pub hop_limit: Option<u8>,
    /// IPv4: the destination in the received header. IPv6 on Windows: None. Not used by the
    /// engine, as `hop_limit`.
    #[allow(dead_code)]
    pub to: Option<IpAddr>,
}

/// A raw socket of one family and IP protocol, bound to its local address. Closed on drop, which
/// the engine lets happen only after the threads using it have ended (ARCHITECTURE §9.7).
pub(crate) struct RawSocket {
    socket: OwnedSocket,
    family: IpFamily,
    /// Set by `wake`: `recv` returns Ok(None) from then on.
    woken: AtomicBool,
}

impl RawSocket {
    /// `local` None: the unspecified address of the family. `header_included` is IPv4 only on
    /// Windows (IPv6: Unsupported, ARCHITECTURE §9.3).
    pub(crate) fn open(
        family: IpFamily,
        protocol: u8,
        local: Option<IpAddr>,
        header_included: bool,
    ) -> io::Result<RawSocket> {
        let v6 = family == IpFamily::V6;
        if let Some(ip) = local
            && ip.is_ipv6() != v6
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("local address {ip} is not {}", family_name(family)),
            ));
        }
        if v6 && header_included {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "sending IPv6 packets with their own header is not supported on Windows",
            ));
        }
        start_winsock()?;
        let af = i32::from(if v6 { AF_INET6 } else { AF_INET });
        let flags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT;
        // SAFETY: plain values and a null WSAPROTOCOL_INFOW pointer, which WSASocketW accepts.
        // No memory of ours is used.
        let socket =
            unsafe { WSASocketW(af, SOCK_RAW, i32::from(protocol), ptr::null_mut(), 0, flags) };
        if socket == INVALID_SOCKET {
            // 10013 (WSAEACCES) without an administrator: kept as is for the engine.
            return Err(last_error());
        }
        // SAFETY: `socket` was just returned by WSASocketW, so it is an open socket that nothing
        // else owns. The OwnedSocket closes it exactly once.
        let socket = unsafe { OwnedSocket::from_raw_socket(socket as OsRawSocket) };
        if header_included {
            set_int(&socket, IPPROTO_IP, IP_HDRINCL, 1)
                .map_err(|e| context("set IP_HDRINCL", e))?;
        }
        let rcvbuf = i32::try_from(RAW_RCVBUF_BYTES).unwrap_or(i32::MAX);
        set_int(&socket, SOL_SOCKET, SO_RCVBUF, rcvbuf)
            .map_err(|e| context(&format!("set SO_RCVBUF to {rcvbuf}"), e))?;
        let ip = local.unwrap_or(if v6 {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        });
        let addr = SockAddr::new(SocketAddr::new(ip, 0));
        // SAFETY: the socket is owned by `socket`, alive for the call. `addr.as_ptr()` points to
        // a live sockaddr_in or sockaddr_in6 of `addr.size()` bytes (16 or 28); bind only reads
        // it during the call.
        let bound = unsafe { bind(raw(&socket), addr.as_ptr(), addr.size() as i32) };
        if bound != 0 {
            return Err(context(&format!("bind {ip}"), last_error()));
        }
        Ok(RawSocket {
            socket,
            family,
            woken: AtomicBool::new(false),
        })
    }

    fn check_family(&self, to: IpAddr) -> io::Result<()> {
        if to.is_ipv6() == (self.family == IpFamily::V6) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{to} is not {}", family_name(self.family)),
            ))
        }
    }

    pub(crate) fn send_to(&self, data: &[u8], to: IpAddr) -> io::Result<usize> {
        self.check_family(to)?;
        let len = i32::try_from(data.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} bytes is too large for one packet", data.len()),
            )
        })?;
        let addr = SockAddr::new(SocketAddr::new(to, 0));
        // SAFETY: an open socket borrowed through `self`; `data` is readable for `len` bytes and
        // `addr` is a live socket address of the given size. sendto only reads both during the
        // call (a blocking call on this thread).
        let sent = unsafe {
            sendto(
                raw(&self.socket),
                data.as_ptr().cast(),
                len,
                0,
                addr.as_ptr(),
                addr.size() as i32,
            )
        };
        usize::try_from(sent).map_err(|_| last_error())
    }

    /// Blocks until a packet comes. Ok(None) once woken by `wake`. IPv4 data starts with the IP
    /// header; IPv6 data does not (ARCHITECTURE §9.3).
    pub(crate) fn recv(&self, buf: &mut [u8]) -> io::Result<Option<RawRecv>> {
        if self.woken.load(Ordering::SeqCst) {
            return Ok(None);
        }
        let len = i32::try_from(buf.len()).unwrap_or(i32::MAX);
        let mut from = SockaddrStorage([0; SOCKADDR_STORAGE_BYTES]);
        let mut from_len = SOCKADDR_STORAGE_BYTES as i32;
        // SAFETY: an open socket borrowed through `self`; `buf` is writable for `len` bytes and
        // `from` for `from_len` bytes, both live for the call, which does not keep them.
        let got = unsafe {
            recvfrom(
                raw(&self.socket),
                buf.as_mut_ptr().cast(),
                len,
                0,
                from.0.as_mut_ptr().cast(),
                &mut from_len,
            )
        };
        let Ok(n) = usize::try_from(got) else {
            let error = last_error();
            // A wake cancels the call (10004 WSAEINTR, as measured); whatever the error, a woken
            // socket is done.
            return if self.woken.load(Ordering::SeqCst) {
                Ok(None)
            } else {
                Err(error)
            };
        };
        let from_len = usize::try_from(from_len)
            .unwrap_or(0)
            .min(SOCKADDR_STORAGE_BYTES);
        let from = parse_sockaddr(&from.0[..from_len]).ok_or_else(|| {
            io::Error::other("a packet came from an address that is neither IPv4 nor IPv6")
        })?;
        let n = n.min(buf.len());
        let (hop_limit, to) = match self.family {
            IpFamily::V4 => ipv4_header_fields(&buf[..n]),
            IpFamily::V6 => (None, None),
        };
        Ok(Some(RawRecv {
            len: n,
            from,
            hop_limit,
            to,
        }))
    }

    /// Ends a blocked `recv` (and `send_to`) with `CancelIoEx` (ARCHITECTURE §9.7); `recv` returns
    /// Ok(None) from then on.
    pub(crate) fn wake(&self) {
        self.woken.store(true, Ordering::SeqCst);
        super::cancel_io(&self.socket);
    }
}

#[repr(C, align(8))]
struct SockaddrStorage([u8; SOCKADDR_STORAGE_BYTES]);

fn raw(socket: &OwnedSocket) -> Socket {
    // A SOCKET value: RawSocket is u64 on every Windows target, SOCKET pointer-sized.
    socket.as_raw_socket() as Socket
}

fn set_int(socket: &OwnedSocket, level: i32, name: i32, value: i32) -> io::Result<()> {
    // SAFETY: an open socket borrowed for the call; the value points to the live i32 `value`
    // (a DWORD or int option) and the length is its size; setsockopt only reads it.
    let result = unsafe {
        setsockopt(
            raw(socket),
            level,
            name,
            (&raw const value).cast(),
            size_of::<i32>() as i32,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(last_error())
    }
}

/// The address in a sockaddr_in or sockaddr_in6 given as bytes.
fn parse_sockaddr(bytes: &[u8]) -> Option<IpAddr> {
    let family = u16::from_ne_bytes(bytes.get(..2)?.try_into().ok()?);
    match family {
        AF_INET => {
            let octets: [u8; 4] = bytes.get(4..8)?.try_into().ok()?;
            Some(Ipv4Addr::from(octets).into())
        }
        AF_INET6 => {
            let octets: [u8; 16] = bytes.get(8..24)?.try_into().ok()?;
            Some(Ipv6Addr::from(octets).into())
        }
        _ => None,
    }
}

/// TTL and destination of a received IPv4 packet (ARCHITECTURE §9.3), when it has a full header.
fn ipv4_header_fields(packet: &[u8]) -> (Option<u8>, Option<IpAddr>) {
    match packet.get(..20) {
        Some(header) if header[0] >> 4 == 4 => {
            let to = Ipv4Addr::new(header[16], header[17], header[18], header[19]);
            (Some(header[8]), Some(to.into()))
        }
        _ => (None, None),
    }
}

/// The network interfaces (ARCHITECTURE §3.7): `id` is the adapter's GUID string
/// (AdapterName), `name` its FriendlyName, `addrs` its unicast addresses. When
/// `GetAdaptersAddresses` fails the list is empty (the contract has no error).
pub(crate) fn interfaces() -> Vec<InterfaceInfo> {
    adapters().unwrap_or_default()
}

fn adapters() -> io::Result<Vec<InterfaceInfo>> {
    let mut size = ADAPTERS_FIRST_BYTES;
    for _ in 0..ADAPTERS_ATTEMPTS {
        // u64 words: the structs need 8-byte alignment.
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: `buf` is live and writable for at least `size` bytes and `size` is a live u32;
        // the function fills `buf` with a list whose pointers point into `buf`, writes the size
        // it needs into `size` when `buf` is too small, and keeps neither pointer.
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                GAA_FLAGS,
                ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        match rc {
            0 => return Ok(read_adapters(&buf)),
            ERROR_NO_DATA => return Ok(Vec::new()),
            ERROR_BUFFER_OVERFLOW => continue,
            _ => return Err(io::Error::from_raw_os_error(rc as i32)),
        }
    }
    Err(io::Error::from_raw_os_error(ERROR_BUFFER_OVERFLOW as i32))
}

/// Reads the list that a successful `GetAdaptersAddresses` wrote into `buf`.
fn read_adapters(buf: &[u64]) -> Vec<InterfaceInfo> {
    let mut list = Vec::new();
    let mut next = buf.as_ptr().cast::<IpAdapterAddresses>();
    while !next.is_null() {
        // SAFETY: `next` is the start of `buf` or a `Next` pointer of the list, which
        // GetAdaptersAddresses made point to an aligned IP_ADAPTER_ADDRESSES_LH inside `buf`
        // (or null, which ended the loop); `buf` is borrowed for this whole function.
        let adapter = unsafe { &*next };
        list.push(InterfaceInfo {
            id: c_string(adapter.adapter_name),
            name: wide_string(adapter.friendly_name),
            addrs: unicast_addresses(adapter.first_unicast_address),
            is_loopback: adapter.if_type == IF_TYPE_SOFTWARE_LOOPBACK,
            is_up: adapter.oper_status == IF_OPER_STATUS_UP,
        });
        next = adapter.next;
    }
    list
}

/// The addresses of a unicast address list of the buffer `read_adapters` reads.
fn unicast_addresses(first: *const IpAdapterUnicastAddress) -> Vec<IpAddr> {
    let mut addrs = Vec::new();
    let mut next = first;
    while !next.is_null() {
        // SAFETY: a list pointer of the adapter list (see `read_adapters`): null or an aligned
        // IP_ADAPTER_UNICAST_ADDRESS_LH inside the buffer, which outlives this call.
        let entry = unsafe { &*next };
        let sockaddr = entry.address.sockaddr;
        if let Ok(len) = usize::try_from(entry.address.length)
            && !sockaddr.is_null()
        {
            // SAFETY: the SOCKET_ADDRESS gives a sockaddr of `len` bytes inside the buffer.
            let bytes = unsafe { slice::from_raw_parts(sockaddr, len) };
            addrs.extend(parse_sockaddr(bytes));
        }
        next = entry.next;
    }
    addrs
}

/// A null-terminated ANSI string of the buffer `read_adapters` reads; empty when null.
fn c_string(text: *const c_char) -> String {
    if text.is_null() {
        return String::new();
    }
    // SAFETY: a non-null, null-terminated string that GetAdaptersAddresses wrote into the
    // buffer, which outlives this call.
    unsafe { CStr::from_ptr(text) }
        .to_string_lossy()
        .into_owned()
}

/// A null-terminated UTF-16 string of the buffer `read_adapters` reads; empty when null.
fn wide_string(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: a non-null, null-terminated UTF-16 string inside the buffer, which outlives this
    // call: every character up to and including the null may be read.
    unsafe {
        while *text.add(len) != 0 {
            len += 1;
        }
    }
    // SAFETY: the `len` characters before the null, read above.
    String::from_utf16_lossy(unsafe { slice::from_raw_parts(text, len) })
}

#[cfg(test)]
mod tests {
    use std::thread;
    use std::time::{Duration, Instant};

    use super::*;

    fn lo(family: IpFamily) -> IpAddr {
        match family {
            IpFamily::V4 => Ipv4Addr::LOCALHOST.into(),
            IpFamily::V6 => Ipv6Addr::LOCALHOST.into(),
        }
    }

    #[test]
    fn socket_addresses_are_parsed() {
        let mut v4 = [0u8; 16];
        v4[..2].copy_from_slice(&AF_INET.to_ne_bytes());
        v4[4..8].copy_from_slice(&[127, 0, 0, 1]);
        assert_eq!(parse_sockaddr(&v4), Some(lo(IpFamily::V4)));
        let mut v6 = [0u8; 28];
        v6[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
        v6[23] = 1;
        assert_eq!(parse_sockaddr(&v6), Some(lo(IpFamily::V6)));
        assert_eq!(parse_sockaddr(&v6[..20]), None);
        assert_eq!(parse_sockaddr(&[0; 16]), None);
    }

    #[test]
    fn ipv4_header_gives_ttl_and_destination() {
        let mut header = [0u8; 20];
        header[0] = 0x45;
        header[8] = 128;
        header[16..20].copy_from_slice(&[10, 1, 2, 3]);
        assert_eq!(
            ipv4_header_fields(&header),
            (Some(128), Some("10.1.2.3".parse().unwrap()))
        );
        assert_eq!(ipv4_header_fields(&header[..19]), (None, None));
        header[0] = 0x60;
        assert_eq!(ipv4_header_fields(&header), (None, None));
    }

    #[test]
    fn interfaces_include_loopback() {
        let list = interfaces();
        let loopback = list
            .iter()
            .find(|i| i.is_loopback)
            .unwrap_or_else(|| panic!("no loopback interface in {list:?}"));
        assert!(loopback.addrs.contains(&lo(IpFamily::V4)), "{loopback:?}");
        assert!(loopback.is_up, "{loopback:?}");
        for interface in &list {
            assert!(interface.id.starts_with('{'), "{interface:?}");
            assert!(!interface.name.is_empty(), "{interface:?}");
        }
        let mut ids: Vec<&str> = list.iter().map(|i| i.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), list.len(), "ids are unique");
    }

    #[test]
    fn checks_before_the_socket() {
        let v6_header = RawSocket::open(IpFamily::V6, 58, Some(lo(IpFamily::V6)), true);
        assert_eq!(
            v6_header.err().map(|e| e.kind()),
            Some(io::ErrorKind::Unsupported)
        );
        let mixed = RawSocket::open(IpFamily::V4, 1, Some(lo(IpFamily::V6)), false);
        assert_eq!(
            mixed.err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }

    /// Without an administrator a raw socket of an ordinary protocol is refused with 10013
    /// (an administrator gets one, bound to 127.0.0.1).
    #[test]
    fn without_an_administrator_the_socket_is_refused() {
        match RawSocket::open(IpFamily::V4, 253, Some(lo(IpFamily::V4)), false) {
            Ok(_) => {}
            Err(e) => {
                assert_eq!(e.raw_os_error(), Some(10013), "{e}");
                assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
            }
        }
    }

    /// RFC 1071, for the test packets only (the engine uses `crate::checksum`).
    fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = data
            .chunks(2)
            .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn echo_request(id: u16, seq: u16) -> Vec<u8> {
        let mut packet = vec![8, 0, 0, 0];
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&seq.to_be_bytes());
        packet.extend_from_slice(b"sockworker raw");
        let sum = checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    /// Needs an administrator: an ICMP echo request to 127.0.0.1 through a raw socket, and the
    /// echo reply with its IPv4 header (ARCHITECTURE §9.3: TTL and destination from the header).
    #[test]
    #[ignore = "needs administrator"]
    fn privileged_icmp_echo_over_raw_ipv4() {
        let socket = RawSocket::open(IpFamily::V4, 1, Some(lo(IpFamily::V4)), false).unwrap();
        let request = echo_request(0x5357, 1);
        assert_eq!(
            socket.send_to(&request, lo(IpFamily::V4)).unwrap(),
            request.len()
        );
        let mut buf = vec![0u8; 65536];
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(Instant::now() < deadline, "no echo reply");
            let got = socket.recv(&mut buf).unwrap().unwrap();
            let packet = &buf[..got.len];
            assert_eq!(got.from, lo(IpFamily::V4));
            assert_eq!(got.to, Some(lo(IpFamily::V4)));
            assert!(got.hop_limit.is_some());
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            let icmp = &packet[ihl..];
            if icmp[0] == 0 && icmp[4..8] == request[4..8] {
                assert_eq!(&icmp[8..], &request[8..]);
                break;
            }
        }
    }

    /// Needs an administrator: `wake` ends a blocked `recv` with Ok(None) (CancelIoEx).
    #[test]
    #[ignore = "needs administrator"]
    fn privileged_wake_ends_a_blocked_recv() {
        for family in [IpFamily::V4, IpFamily::V6] {
            let socket =
                std::sync::Arc::new(RawSocket::open(family, 253, Some(lo(family)), false).unwrap());
            let receiver = {
                let socket = socket.clone();
                thread::spawn(move || {
                    let mut buf = vec![0u8; 65536];
                    socket.recv(&mut buf).map(|r| r.is_none())
                })
            };
            thread::sleep(Duration::from_millis(50));
            let woken_at = Instant::now();
            socket.wake();
            assert!(receiver.join().unwrap().unwrap(), "{family:?}");
            assert!(woken_at.elapsed() < Duration::from_secs(1), "{family:?}");
            // Once woken it stays woken.
            assert!(socket.recv(&mut [0u8; 16]).unwrap().is_none());
        }
    }
}
