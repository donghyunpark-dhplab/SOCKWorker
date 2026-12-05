//! OS calls that std does not offer (ARCHITECTURE §2.3, §5.6). All `unsafe` code in sock-core
//! lives in this folder (`net/ffi/`, ARCHITECTURE §2.3).
//!
//! Windows: wakes threads blocked in socket I/O. Nothing in std wakes a `recv` or `send` that is
//! already blocked: `shutdown`, `set_read_timeout` and `set_nonblocking` affect only later calls.
//! `CancelIoEx` does, also when it is given a duplicate handle (`try_clone`) of the socket.
//!
//! Windows and Linux (x86_64, aarch64): `connect_from`, a TCP connect from a chosen local
//! address and port. std cannot bind a socket before connecting it.
//!
//! Linux (x86_64, aarch64): raises the open-file limit. A desktop launch gets the systemd soft
//! limit of 1024, and each accepted connection takes 3 descriptors, so about 330 connections
//! would fit, fewer than `MAX_CLIENTS_MAX`.

// Per-OS files of the extended kinds (ARCHITECTURE §2.3).
#[cfg(target_os = "linux")]
mod linux_packet;
#[cfg(target_os = "linux")]
mod linux_raw;
#[cfg(windows)]
mod win_icmp;
#[cfg(windows)]
mod win_pktmon;
#[cfg(windows)]
mod win_raw;
#[cfg(windows)]
mod win_rcvall;

// The OS layer of ARCHITECTURE §9.1, as the engine calls it (Windows, Linux).
#[cfg(target_os = "linux")]
pub(crate) use linux_packet::CaptureHandle;
#[cfg(target_os = "linux")]
pub(crate) use linux_raw::{EchoOutcome, PingSocket, RawRecv, RawSocket, capabilities, interfaces};
#[cfg(windows)]
pub(crate) use win_icmp::{EchoOutcome, PingSocket};
#[cfg(windows)]
pub(crate) use win_pktmon::{CaptureHandle, capabilities};
#[cfg(windows)]
pub(crate) use win_raw::{RawRecv, RawSocket, interfaces};

#[cfg(windows)]
use std::ffi::c_void;
use std::io;
use std::net::{SocketAddr, TcpStream};
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
#[cfg(windows)]
use std::ptr;
use std::time::Duration;

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    /// BOOL CancelIoEx(HANDLE hFile, LPOVERLAPPED lpOverlapped)
    fn CancelIoEx(file: *mut c_void, overlapped: *mut c_void) -> i32;
}

/// Cancels every pending I/O on the socket behind `socket`. A thread blocked in `recv` or `send`
/// on that socket, through any of its handles, returns `ErrorKind::Interrupted` (WSAEINTR).
/// Returns false when nothing was pending.
#[cfg(windows)]
pub(crate) fn cancel_io(socket: &impl AsRawSocket) -> bool {
    let handle = ptr::without_provenance_mut::<c_void>(socket.as_raw_socket() as usize);
    // SAFETY: `handle` is the socket handle owned by `socket`, which is borrowed for the whole
    // call, so the handle stays open and cannot be closed or reused meanwhile. CancelIoEx only
    // reads the handle value; with a null OVERLAPPED pointer it cancels all I/O on the handle's
    // object and touches no memory of ours.
    unsafe { CancelIoEx(handle, ptr::null_mut()) != 0 }
}

/// Connects to `remote` from `local` (ARCHITECTURE §5.7): a TCP socket that child
/// processes do not inherit is bound to `local`, connected without blocking, and waited on for
/// up to `timeout`. The stream it returns is blocking, like one from `TcpStream::connect_timeout`.
///
/// OS errors keep their OS error number, so `error_map` gives them their codes; running out of
/// time is `ErrorKind::TimedOut`. On every failure the socket is closed. `local` and `remote`
/// must be of one family (else `InvalidInput`). On other targets than Windows and 64-bit Linux:
/// `ErrorKind::Unsupported`.
pub(crate) fn connect_from(
    local: SocketAddr,
    remote: SocketAddr,
    timeout: Duration,
) -> io::Result<TcpStream> {
    #[cfg(any(
        windows,
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    {
        bound::connect(local, remote, timeout)
    }
    #[cfg(not(any(
        windows,
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )))]
    {
        let _ = (local, remote, timeout);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "connecting from a chosen local address or port is not supported on this OS",
        ))
    }
}

/// The steps of `connect_from` that are the same on Windows and Linux (ARCHITECTURE §5.7): socket →
/// bind → non-blocking connect → poll → SO_ERROR → blocking again. The OS calls are in `sys`.
#[cfg(any(
    windows,
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
mod bound {
    use std::ffi::c_void;
    use std::io;
    use std::mem::size_of;
    use std::net::{SocketAddr, TcpStream};
    use std::time::{Duration, Instant};

    use super::sys;

    pub(super) fn connect(
        local: SocketAddr,
        remote: SocketAddr,
        timeout: Duration,
    ) -> io::Result<TcpStream> {
        if local.is_ipv4() != remote.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("local address {local} and remote address {remote} differ in family"),
            ));
        }
        // From here on the socket is owned by `stream`: every early return closes it.
        let stream = sys::open(remote.is_ipv6())?;
        // Linux only: lets the port be bound again while an earlier connection from it to
        // another peer is in TIME_WAIT. Not on Windows, where it would let a socket take over a
        // port in use (ARCHITECTURE §5.7).
        #[cfg(target_os = "linux")]
        sys::reuse_address(&stream)?;
        sys::bind_to(&stream, &SockAddr::new(local))?;
        sys::set_nonblocking(&stream, true)?;
        if !sys::start_connect(&stream, &SockAddr::new(remote))? {
            wait_connected(&stream, timeout)?;
        }
        sys::set_nonblocking(&stream, false)?;
        Ok(stream)
    }

    /// Waits until the connect started on the non-blocking `stream` has ended, for up to
    /// `timeout`, and returns its result (SO_ERROR).
    fn wait_connected(stream: &TcpStream, timeout: Duration) -> io::Result<()> {
        let deadline = Instant::now().checked_add(timeout);
        let revents = loop {
            let left = deadline.map_or(timeout, |d| d.saturating_duration_since(Instant::now()));
            match sys::poll_writable(stream, poll_timeout_ms(left)) {
                Ok(Some(revents)) => break revents,
                Ok(None) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "connection timed out",
                    ));
                }
                // A signal (Linux EINTR): wait again for the time that is left.
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        };
        // SO_ERROR (getsockopt): the connect's own error, e.g. connection refused.
        if let Some(error) = stream.take_error()? {
            return Err(error);
        }
        if revents & sys::POLL_FAILED != 0 {
            return Err(io::Error::other(
                "connect failed and the socket reported no error",
            ));
        }
        Ok(())
    }

    /// One poll's timeout in milliseconds: `left` rounded up, so the wait never ends before the
    /// deadline, and at most `i32::MAX`.
    pub(super) fn poll_timeout_ms(left: Duration) -> i32 {
        let ms = left.as_millis() + u128::from(!left.subsec_nanos().is_multiple_of(1_000_000));
        i32::try_from(ms).unwrap_or(i32::MAX)
    }

    /// `struct sockaddr_in`, laid out the same on Windows and Linux. `port` and `addr` are in
    /// network byte order.
    #[repr(C)]
    pub(super) struct SockaddrIn {
        family: u16,
        port: u16,
        addr: u32,
        zero: [u8; 8],
    }

    /// `struct sockaddr_in6`, laid out the same on Windows and Linux. `port` is in network byte
    /// order.
    #[repr(C)]
    pub(super) struct SockaddrIn6 {
        family: u16,
        port: u16,
        flowinfo: u32,
        addr: [u8; 16],
        scope_id: u32,
    }

    const _: () = assert!(size_of::<SockaddrIn>() == 16 && size_of::<SockaddrIn6>() == 28);

    /// A socket address in the OS's form, to pass by pointer and size.
    pub(super) enum SockAddr {
        V4(SockaddrIn),
        V6(SockaddrIn6),
    }

    impl SockAddr {
        pub(super) fn new(addr: SocketAddr) -> SockAddr {
            match addr {
                SocketAddr::V4(a) => SockAddr::V4(SockaddrIn {
                    family: sys::AF_INET,
                    port: a.port().to_be(),
                    // The octets in memory order, which is network byte order.
                    addr: u32::from_ne_bytes(a.ip().octets()),
                    zero: [0; 8],
                }),
                SocketAddr::V6(a) => SockAddr::V6(SockaddrIn6 {
                    family: sys::AF_INET6,
                    port: a.port().to_be(),
                    // As std passes them.
                    flowinfo: a.flowinfo(),
                    addr: a.ip().octets(),
                    scope_id: a.scope_id(),
                }),
            }
        }

        /// Points into `self`: valid while `self` is alive and not moved.
        pub(super) fn as_ptr(&self) -> *const c_void {
            match self {
                SockAddr::V4(a) => (a as *const SockaddrIn).cast(),
                SockAddr::V6(a) => (a as *const SockaddrIn6).cast(),
            }
        }

        /// The size in bytes of the struct `as_ptr` points to (16 or 28).
        pub(super) fn size(&self) -> usize {
            match self {
                SockAddr::V4(_) => size_of::<SockaddrIn>(),
                SockAddr::V6(_) => size_of::<SockaddrIn6>(),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn poll_timeout_rounds_up_and_saturates() {
            assert_eq!(poll_timeout_ms(Duration::ZERO), 0);
            assert_eq!(poll_timeout_ms(Duration::from_nanos(1)), 1);
            assert_eq!(poll_timeout_ms(Duration::from_millis(1)), 1);
            assert_eq!(poll_timeout_ms(Duration::from_micros(1500)), 2);
            assert_eq!(poll_timeout_ms(Duration::from_secs(5)), 5000);
            assert_eq!(poll_timeout_ms(Duration::from_secs(u64::MAX)), i32::MAX);
        }

        #[test]
        fn socket_addresses_are_in_network_order() {
            let v4 = SockAddr::new("192.168.1.2:5000".parse().unwrap());
            let SockAddr::V4(a) = &v4 else {
                panic!("not IPv4");
            };
            assert_eq!(a.family, sys::AF_INET);
            assert_eq!(a.port.to_ne_bytes(), [0x13, 0x88]);
            assert_eq!(a.addr.to_ne_bytes(), [192, 168, 1, 2]);
            assert_eq!(v4.size(), 16);
            let v6 = SockAddr::new("[::1]:258".parse().unwrap());
            let SockAddr::V6(a) = &v6 else {
                panic!("not IPv6");
            };
            assert_eq!(a.family, sys::AF_INET6);
            assert_eq!(a.port.to_ne_bytes(), [1, 2]);
            assert_eq!(a.addr[15], 1);
            assert_eq!((a.flowinfo, a.scope_id), (0, 0));
            assert_eq!(v6.size(), 28);
        }
    }
}

/// WinSock calls of `connect_from`.
#[cfg(windows)]
mod sys {
    use std::ffi::c_void;
    use std::io;
    use std::net::TcpStream;
    use std::os::windows::io::{AsRawSocket, FromRawSocket, OwnedSocket, RawSocket};
    use std::ptr;
    use std::sync::OnceLock;

    use super::bound::SockAddr;

    /// `SOCKET` (`UINT_PTR`).
    type Socket = usize;

    pub(super) const AF_INET: u16 = 2;
    pub(super) const AF_INET6: u16 = 23;
    const SOCK_STREAM: i32 = 1;
    const IPPROTO_TCP: i32 = 6;
    /// As std creates its sockets: a blocking call on such a socket can be cancelled with
    /// `CancelIoEx`, which the engine relies on to close (ARCHITECTURE §5.6).
    const WSA_FLAG_OVERLAPPED: u32 = 0x01;
    const WSA_FLAG_NO_HANDLE_INHERIT: u32 = 0x80;
    const INVALID_SOCKET: Socket = !0;
    const WSAEWOULDBLOCK: i32 = 10035;
    const POLLERR: i16 = 0x0001;
    const POLLHUP: i16 = 0x0002;
    const POLLWRNORM: i16 = 0x0010;
    /// `revents` bits that mean the connect failed.
    pub(super) const POLL_FAILED: i16 = POLLERR | POLLHUP;
    /// MAKEWORD(2, 2)
    const WINSOCK_2_2: u16 = 0x0202;

    /// `WSAPOLLFD`
    #[repr(C)]
    struct WsaPollFd {
        fd: Socket,
        events: i16,
        revents: i16,
    }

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
        fn bind(socket: Socket, name: *const c_void, len: i32) -> i32;
        fn connect(socket: Socket, name: *const c_void, len: i32) -> i32;
        fn WSAPoll(fds: *mut WsaPollFd, count: u32, timeout: i32) -> i32;
    }

    fn last_error() -> io::Error {
        // SAFETY: no arguments and no memory of ours; it reads the calling thread's last
        // WinSock error.
        io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
    }

    /// WSAStartup, once per process. WSACleanup is never called (ARCHITECTURE §5.6).
    fn start_winsock() -> io::Result<()> {
        static STARTED: OnceLock<i32> = OnceLock::new();
        let code = *STARTED.get_or_init(|| {
            // Room for a WSADATA (408 bytes on 64-bit Windows, 400 on 32-bit), 8-byte aligned.
            // Nothing in it is read.
            let mut data = [0u64; 64];
            // SAFETY: `data` is live and writable for the whole call and larger than the
            // WSADATA that WSAStartup writes into it; WSAStartup keeps no pointer to it.
            unsafe { WSAStartup(WINSOCK_2_2, data.as_mut_ptr().cast()) }
        });
        if code == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(code))
        }
    }

    fn raw(stream: &TcpStream) -> Socket {
        // A SOCKET value: RawSocket is u64 on every Windows target, SOCKET pointer-sized.
        stream.as_raw_socket() as Socket
    }

    /// A TCP socket of the family that child processes do not inherit, owned (and closed) by
    /// the returned stream.
    pub(super) fn open(ipv6: bool) -> io::Result<TcpStream> {
        start_winsock()?;
        let af = i32::from(if ipv6 { AF_INET6 } else { AF_INET });
        let flags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT;
        // SAFETY: plain values and a null WSAPROTOCOL_INFOW pointer, which WSASocketW accepts
        // (the provider is then chosen by af, type and protocol). No memory of ours is used.
        let socket = unsafe { WSASocketW(af, SOCK_STREAM, IPPROTO_TCP, ptr::null_mut(), 0, flags) };
        if socket == INVALID_SOCKET {
            return Err(last_error());
        }
        // SAFETY: `socket` was just returned by WSASocketW, so it is an open socket, and
        // nothing else owns it. The OwnedSocket (then the TcpStream) closes it exactly once.
        let owned = unsafe { OwnedSocket::from_raw_socket(socket as RawSocket) };
        Ok(TcpStream::from(owned))
    }

    pub(super) fn bind_to(stream: &TcpStream, addr: &SockAddr) -> io::Result<()> {
        // SAFETY: the socket is owned by `stream`, which is borrowed for the call, so it stays
        // open. `addr.as_ptr()` points to a live sockaddr_in or sockaddr_in6 of `addr.size()`
        // bytes (16 or 28, so the cast cannot truncate); bind only reads it during the call.
        let result = unsafe { bind(raw(stream), addr.as_ptr(), addr.size() as i32) };
        if result == 0 {
            Ok(())
        } else {
            Err(last_error())
        }
    }

    /// ioctlsocket(FIONBIO): std's `set_nonblocking` is exactly that call on Windows.
    pub(super) fn set_nonblocking(stream: &TcpStream, on: bool) -> io::Result<()> {
        stream.set_nonblocking(on)
    }

    /// Starts connecting the non-blocking socket. True: connected at once; false: in progress.
    pub(super) fn start_connect(stream: &TcpStream, addr: &SockAddr) -> io::Result<bool> {
        // SAFETY: as in `bind_to`: an open socket borrowed through `stream`, and a live socket
        // address of the given size that connect only reads during the call.
        let result = unsafe { connect(raw(stream), addr.as_ptr(), addr.size() as i32) };
        if result == 0 {
            return Ok(true);
        }
        let error = last_error();
        if error.raw_os_error() == Some(WSAEWOULDBLOCK) {
            Ok(false)
        } else {
            Err(error)
        }
    }

    /// Waits up to `timeout_ms` for the socket to become writable or fail. None: timed out;
    /// otherwise the `revents`.
    pub(super) fn poll_writable(stream: &TcpStream, timeout_ms: i32) -> io::Result<Option<i16>> {
        let mut fd = WsaPollFd {
            fd: raw(stream),
            events: POLLWRNORM,
            revents: 0,
        };
        // SAFETY: `fd` is one live, writable WSAPOLLFD for the whole call (count 1), which
        // WSAPoll writes `revents` into and does not keep. The socket in it is owned by
        // `stream`, borrowed for the call, so it stays open.
        match unsafe { WSAPoll(&mut fd, 1, timeout_ms) } {
            0 => Ok(None),
            n if n > 0 => Ok(Some(fd.revents)),
            _ => Err(last_error()),
        }
    }
}

/// Linux calls of `connect_from` (x86_64 and aarch64, whose constants and layouts these are).
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod sys {
    use std::ffi::{c_int, c_void};
    use std::io;
    use std::mem::size_of;
    use std::net::TcpStream;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::bound::SockAddr;

    pub(super) const AF_INET: u16 = 2;
    pub(super) const AF_INET6: u16 = 10;
    const SOCK_STREAM: c_int = 1;
    const SOCK_CLOEXEC: c_int = 0x80000;
    const SOL_SOCKET: c_int = 1;
    const SO_REUSEADDR: c_int = 2;
    const F_GETFL: c_int = 3;
    const F_SETFL: c_int = 4;
    const O_NONBLOCK: c_int = 0x800;
    const POLLOUT: i16 = 0x4;
    const POLLERR: i16 = 0x8;
    const POLLHUP: i16 = 0x10;
    /// `revents` bits that mean the connect failed.
    pub(super) const POLL_FAILED: i16 = POLLERR | POLLHUP;
    const EINPROGRESS: i32 = 115;

    /// `struct pollfd`
    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: i16,
        revents: i16,
    }

    const _: () = assert!(size_of::<PollFd>() == 8);

    unsafe extern "C" {
        fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
        fn setsockopt(
            fd: c_int,
            level: c_int,
            name: c_int,
            value: *const c_void,
            len: u32,
        ) -> c_int;
        fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
        fn connect(fd: c_int, addr: *const c_void, len: u32) -> c_int;
        fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
        fn poll(fds: *mut PollFd, count: u64, timeout: c_int) -> c_int;
    }

    fn check(result: c_int) -> io::Result<()> {
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// A TCP socket of the family, closed on exec, owned (and closed) by the returned stream.
    pub(super) fn open(ipv6: bool) -> io::Result<TcpStream> {
        let family = c_int::from(if ipv6 { AF_INET6 } else { AF_INET });
        // SAFETY: plain values, no memory of ours; socket returns a new descriptor or -1.
        let fd = unsafe { socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0) };
        check(fd)?;
        // SAFETY: `fd` was just returned by socket, so it is open, and nothing else owns it.
        // The OwnedFd (then the TcpStream) closes it exactly once.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(TcpStream::from(owned))
    }

    /// SO_REUSEADDR, before bind.
    pub(super) fn reuse_address(stream: &TcpStream) -> io::Result<()> {
        let on: c_int = 1;
        // SAFETY: the descriptor is owned by `stream`, borrowed for the call, so it stays open.
        // The value points to the live c_int `on` and the length is its size; setsockopt only
        // reads it during the call.
        let result = unsafe {
            setsockopt(
                stream.as_raw_fd(),
                SOL_SOCKET,
                SO_REUSEADDR,
                (&raw const on).cast(),
                size_of::<c_int>() as u32,
            )
        };
        check(result)
    }

    pub(super) fn bind_to(stream: &TcpStream, addr: &SockAddr) -> io::Result<()> {
        // SAFETY: the descriptor is owned by `stream`, borrowed for the call. `addr.as_ptr()`
        // points to a live sockaddr_in or sockaddr_in6 of `addr.size()` bytes (16 or 28, so the
        // cast cannot truncate); bind only reads it during the call.
        let result = unsafe { bind(stream.as_raw_fd(), addr.as_ptr(), addr.size() as u32) };
        check(result)
    }

    /// fcntl(O_NONBLOCK) on or off, keeping the other status flags.
    pub(super) fn set_nonblocking(stream: &TcpStream, on: bool) -> io::Result<()> {
        let fd = stream.as_raw_fd();
        // SAFETY: an open descriptor borrowed through `stream`; F_GETFL takes no third
        // argument and touches no memory of ours.
        let flags = unsafe { fcntl(fd, F_GETFL) };
        check(flags)?;
        let wanted = if on {
            flags | O_NONBLOCK
        } else {
            flags & !O_NONBLOCK
        };
        if wanted == flags {
            return Ok(());
        }
        // SAFETY: as above; F_SETFL takes one int argument, which `wanted` is.
        check(unsafe { fcntl(fd, F_SETFL, wanted) })
    }

    /// Starts connecting the non-blocking socket. True: connected at once; false: in progress.
    pub(super) fn start_connect(stream: &TcpStream, addr: &SockAddr) -> io::Result<bool> {
        // SAFETY: as in `bind_to`: an open descriptor borrowed through `stream`, and a live
        // socket address of the given size that connect only reads during the call.
        let result = unsafe { connect(stream.as_raw_fd(), addr.as_ptr(), addr.size() as u32) };
        if result == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(EINPROGRESS) {
            Ok(false)
        } else {
            Err(error)
        }
    }

    /// Waits up to `timeout_ms` for the socket to become writable or fail. None: timed out;
    /// otherwise the `revents`. A signal ends the wait early with `ErrorKind::Interrupted`.
    pub(super) fn poll_writable(stream: &TcpStream, timeout_ms: c_int) -> io::Result<Option<i16>> {
        let mut fd = PollFd {
            fd: stream.as_raw_fd(),
            events: POLLOUT,
            revents: 0,
        };
        // SAFETY: `fd` is one live, writable struct pollfd for the whole call (count 1), which
        // poll writes `revents` into and does not keep. The descriptor in it is owned by
        // `stream`, borrowed for the call, so it stays open.
        match unsafe { poll(&mut fd, 1, timeout_ms) } {
            0 => Ok(None),
            n if n > 0 => Ok(Some(fd.revents)),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// Raises the soft open-file limit (RLIMIT_NOFILE) to the hard limit, so a server can hold
/// `MAX_CLIENTS_MAX` connections when the process was started with a low soft limit (a Linux
/// desktop launch gets 1024). Returns the new `(soft, hard)` only when it raised the limit;
/// `Ok(None)` when the soft limit is already there, and always on Windows and other targets.
pub fn raise_open_file_limit() -> io::Result<Option<(u64, u64)>> {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        nofile::raise()
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        Ok(None)
    }
}

/// RLIM_INFINITY.
const RLIM_INFINITY: u64 = u64::MAX;
/// The kernel's default `fs.nr_open`, for when /proc/sys/fs/nr_open cannot be read.
const NR_OPEN_DEFAULT: u64 = 1_048_576;

/// The soft limit to set: the hard limit, or `nr_open` when the hard limit is unlimited (the
/// kernel refuses more than `fs.nr_open`). None when that would not raise it: never lower it.
#[cfg_attr(
    not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )),
    allow(dead_code)
)]
fn nofile_target(soft: u64, hard: u64, nr_open: Option<u64>) -> Option<u64> {
    let target = if hard == RLIM_INFINITY {
        nr_open.unwrap_or(NR_OPEN_DEFAULT)
    } else {
        hard
    };
    (soft < target).then_some(target)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod nofile {
    use std::ffi::c_int;
    use std::io;

    use super::{RLIM_INFINITY, nofile_target};

    /// `struct rlimit`; `rlim_t` is `unsigned long`, 64 bits on these targets.
    #[repr(C)]
    struct Rlimit {
        rlim_cur: u64,
        rlim_max: u64,
    }

    const RLIMIT_NOFILE: c_int = 7;

    unsafe extern "C" {
        fn getrlimit(resource: c_int, rlim: *mut Rlimit) -> c_int;
        fn setrlimit(resource: c_int, rlim: *const Rlimit) -> c_int;
    }

    fn context(what: &str, error: io::Error) -> io::Error {
        io::Error::new(error.kind(), format!("{what}: {error}"))
    }

    pub(super) fn raise() -> io::Result<Option<(u64, u64)>> {
        let mut now = Rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `now` is a live, writable `struct rlimit` with the C layout for these targets
        // (two 64-bit fields); getrlimit only writes into it and keeps no pointer.
        if unsafe { getrlimit(RLIMIT_NOFILE, &mut now) } != 0 {
            return Err(context(
                "read the open file limit",
                io::Error::last_os_error(),
            ));
        }
        let nr_open = if now.rlim_max == RLIM_INFINITY {
            std::fs::read_to_string("/proc/sys/fs/nr_open")
                .ok()
                .and_then(|s| s.trim().parse().ok())
        } else {
            None
        };
        let Some(target) = nofile_target(now.rlim_cur, now.rlim_max, nr_open) else {
            return Ok(None);
        };
        let new = Rlimit {
            rlim_cur: target,
            rlim_max: now.rlim_max,
        };
        // SAFETY: `new` is a live `struct rlimit` with the C layout for these targets;
        // setrlimit only reads it during the call and keeps no pointer.
        if unsafe { setrlimit(RLIMIT_NOFILE, &new) } != 0 {
            return Err(context(
                &format!(
                    "raise the open file limit from {} to {target} (hard {})",
                    now.rlim_cur, now.rlim_max
                ),
                io::Error::last_os_error(),
            ));
        }
        Ok(Some((target, now.rlim_max)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nofile_target_raises_to_the_hard_limit_and_never_lowers() {
        assert_eq!(nofile_target(1024, 524_288, None), Some(524_288));
        assert_eq!(nofile_target(524_288, 524_288, None), None);
        // An unlimited hard limit: fs.nr_open, else the kernel default.
        assert_eq!(
            nofile_target(1024, RLIM_INFINITY, Some(2_000_000)),
            Some(2_000_000)
        );
        assert_eq!(
            nofile_target(1024, RLIM_INFINITY, None),
            Some(NR_OPEN_DEFAULT)
        );
        assert_eq!(
            nofile_target(4_000_000, RLIM_INFINITY, Some(2_000_000)),
            None
        );
    }

    /// `connect_from` against std peers on 127.0.0.1 and ::1 only.
    #[cfg(any(
        windows,
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    mod connect_from {
        use std::io::{ErrorKind, Read, Write};
        use std::net::{IpAddr, SocketAddr, TcpListener};
        use std::time::{Duration, Instant};

        use super::super::connect_from;

        const HOSTS: [&str; 2] = ["127.0.0.1", "::1"];
        const LIMIT: Duration = Duration::from_secs(5);

        fn at(host: &str, port: u16) -> SocketAddr {
            SocketAddr::new(host.parse::<IpAddr>().unwrap(), port)
        }

        /// A port on `host` that nothing uses: bind port 0, read the port, close.
        fn free_port(host: &str) -> u16 {
            let listener = TcpListener::bind(at(host, 0)).unwrap();
            listener.local_addr().unwrap().port()
        }

        #[test]
        fn binds_the_local_port_and_returns_a_blocking_stream() {
            for host in HOSTS {
                let listener = TcpListener::bind(at(host, 0)).unwrap();
                let local = at(host, free_port(host));
                let mut stream =
                    connect_from(local, listener.local_addr().unwrap(), LIMIT).unwrap();
                let (mut peer, from) = listener.accept().unwrap();
                assert_eq!(from, local);
                assert_eq!(stream.local_addr().unwrap(), local);
                stream.write_all(b"ping").unwrap();
                let mut buf = [0u8; 4];
                peer.read_exact(&mut buf).unwrap();
                assert_eq!(&buf, b"ping");
                peer.write_all(b"pong").unwrap();
                stream.read_exact(&mut buf).unwrap();
                assert_eq!(&buf, b"pong");
                // Blocking again: with nothing to read, a read waits for its timeout instead of
                // failing at once with WouldBlock.
                let wait = Duration::from_millis(100);
                stream.set_read_timeout(Some(wait)).unwrap();
                let started = Instant::now();
                let error = stream.read(&mut buf).unwrap_err();
                assert!(
                    matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
                    "{error}"
                );
                assert!(started.elapsed() >= wait / 2, "{:?}", started.elapsed());
            }
        }

        #[test]
        fn refused_keeps_the_os_error_and_closes_the_socket() {
            // Windows retries a refused SYN for about 2 s, so one family only (L27 has both).
            let host = "127.0.0.1";
            let local = at(host, free_port(host));
            let closed = at(host, free_port(host));
            let error = connect_from(local, closed, LIMIT).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ConnectionRefused, "{error}");
            assert!(error.raw_os_error().is_some(), "{error:?}");
            // The failed socket was closed: its port can be bound again.
            TcpListener::bind(local).unwrap();
            // On Linux that bind would work beside a leaked socket too: std listeners and our
            // sockets both set SO_REUSEADDR. A socket without it shares the port with no other
            // socket bound to it, so a leaked one would make this bind fail with EADDRINUSE.
            #[cfg(target_os = "linux")]
            {
                use super::super::bound::SockAddr;
                use super::super::sys;
                let fresh = sys::open(false).unwrap();
                sys::bind_to(&fresh, &SockAddr::new(local)).unwrap();
            }
        }

        #[test]
        fn a_port_in_use_is_addr_in_use() {
            for host in HOSTS {
                let taken = TcpListener::bind(at(host, 0)).unwrap();
                let target = TcpListener::bind(at(host, 0)).unwrap();
                let error = connect_from(
                    taken.local_addr().unwrap(),
                    target.local_addr().unwrap(),
                    LIMIT,
                )
                .unwrap_err();
                assert_eq!(error.kind(), ErrorKind::AddrInUse, "{error}");
                assert!(error.raw_os_error().is_some(), "{error:?}");
            }
        }

        #[test]
        fn families_must_match() {
            let error = connect_from(at("127.0.0.1", 0), at("::1", 9), LIMIT).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error}");
        }
    }
}
