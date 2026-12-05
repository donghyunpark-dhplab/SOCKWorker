//! Linux ping sockets, raw sockets, IP_RECVERR and getifaddrs (ARCHITECTURE §2.3).
//!
//! - `PingSocket`: ICMP echo without privileges through a ping socket (SOCK_DGRAM with
//!   IPPROTO_ICMP or IPPROTO_ICMPV6, allowed by `net.ipv4.ping_group_range`). The kernel fills
//!   the identifier and the checksum and gives the socket only its own replies, so replies are
//!   matched by sequence number. ICMP errors arrive through IP_RECVERR / IPV6_RECVERR on the
//!   error queue (MSG_ERRQUEUE).
//! - `RawSocket`: SOCK_RAW for one IP protocol (CAP_NET_RAW). IPv4 reads start with the IP
//!   header, IPv6 reads do not; the IPv6 destination and hop limit come from cmsgs
//!   (ARCHITECTURE §9.3).
//! - `interfaces()` (getifaddrs) and `capabilities()`, which opens and closes test sockets
//!   instead of reading CapEff (ARCHITECTURE §10.1).
//! - `sys`: the syscalls, structs, constants and the cmsg iterator, shared with
//!   `linux_packet.rs`.
//!
//! Waking: `wake` sets a `woken` flag, then calls shutdown(SHUT_RD). A thread blocked in
//! `RawSocket::recv` gets a 0-byte read at once and, seeing the flag, returns Ok(None); every
//! later `recv` returns Ok(None) at once. The flag is what decides: an IPv6 raw socket reads only
//! the payload, so a packet with an empty payload is a real 0-byte read (`len` 0), not a wake.
//! `PingSocket::echo` waits in poll, which reports POLLRDHUP at once, and returns `Interrupted`.
//! The descriptor is closed only when the socket is dropped: the engine shares a socket through
//! `Arc`, and the last reference goes after the receiving thread has left `recv`
//! (ARCHITECTURE §9.7).
//!
//! Layouts are those of 64-bit glibc, the same on x86_64 and aarch64. On other Linux targets the
//! same API exists: opening fails with `ErrorKind::Unsupported`, `interfaces()` is empty and
//! `capabilities()` reports `NotSupportedByOs`.

use std::io;
use std::net::IpAddr;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use std::os::fd::OwnedFd;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::types::{Availability, Capabilities, InterfaceInfo, IpFamily, Reason};

/// The result of one `PingSocket::echo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EchoOutcome {
    /// The echo reply. `ttl`: the reply's IPv4 TTL or IPv6 hop limit.
    Reply { from: IpAddr, ttl: Option<u8> },
    /// No reply and no error before the timeout.
    Timeout,
    /// An ICMP error (English text of its type and code, `from` = the router that sent it), or a
    /// send that failed for lack of a route (`from` None).
    Unreachable { from: Option<IpAddr>, text: String },
    /// IPv4 time exceeded in transit or IPv6 hop limit exceeded, sent by `from`.
    TtlExpired { from: IpAddr },
}

/// One packet read by `RawSocket::recv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RawRecv {
    /// Bytes stored in the buffer (the packet is cut to the buffer's size).
    pub len: usize,
    /// The source address.
    pub from: IpAddr,
    /// IPv4: the TTL of the IP header. IPv6: the hop limit (IPV6_HOPLIMIT cmsg).
    pub hop_limit: Option<u8>,
    /// IPv4: the destination of the IP header. IPv6: the destination (IPV6_PKTINFO cmsg).
    pub to: Option<IpAddr>,
}

/// An ICMP echo socket (ping socket). Send + Sync; all methods take `&self`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) struct PingSocket {
    fd: OwnedFd,
    family: IpFamily,
    /// IPv4 IP_TTL read at open; `echo` sets it back when `ttl` is None.
    default_ttl: std::ffi::c_int,
    /// Set by `wake`: every later `echo` returns `Interrupted` without sending.
    woken: AtomicBool,
}

/// A raw IP socket for one protocol. Send + Sync; all methods take `&self`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) struct RawSocket {
    fd: OwnedFd,
    family: IpFamily,
    /// Set by `wake`: a 0-byte read is a wake only when this is set (IPv6 packets with an
    /// empty payload also read 0 bytes), and later `recv` calls return Ok(None) at once.
    woken: AtomicBool,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl PingSocket {
    /// Opens a ping socket of the family with IP_RECVERR and IP_RECVTTL (IPv6: IPV6_RECVERR and
    /// IPV6_RECVHOPLIMIT). Errors keep the OS error: EACCES means the process's groups are
    /// outside `net.ipv4.ping_group_range`.
    pub(crate) fn open(family: IpFamily) -> io::Result<PingSocket> {
        use std::os::fd::AsFd;
        use sys::*;

        let fd = match family {
            IpFamily::V4 => sys::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_ICMP)?,
            IpFamily::V6 => sys::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_ICMPV6)?,
        };
        let s = fd.as_fd();
        let default_ttl = match family {
            IpFamily::V4 => {
                set_int(s, SOL_IP, IP_RECVERR, 1)?;
                set_int(s, SOL_IP, IP_RECVTTL, 1)?;
                get_int(s, SOL_IP, IP_TTL)?
            }
            IpFamily::V6 => {
                set_int(s, SOL_IPV6, IPV6_RECVERR, 1)?;
                set_int(s, SOL_IPV6, IPV6_RECVHOPLIMIT, 1)?;
                -1
            }
        };
        Ok(PingSocket {
            fd,
            family,
            default_ttl,
            woken: AtomicBool::new(false),
        })
    }

    /// One echo; blocks until its reply or timeout; other seqs skipped.
    ///
    /// `to` must be of the socket's family (else `InvalidInput`). `ttl` None restores the
    /// default. `dont_fragment` applies to IPv4 only. Returns `Interrupted` when woken. A send
    /// that fails with ENETUNREACH or EHOSTUNREACH is `Unreachable { from: None }`; an error the
    /// kernel raises locally after the send (SO_EE_ORIGIN_LOCAL, e.g. EMSGSIZE) is `Err`.
    pub(crate) fn echo(
        &self,
        to: IpAddr,
        seq: u16,
        payload: &[u8],
        ttl: Option<u8>,
        dont_fragment: bool,
        timeout: Duration,
    ) -> io::Result<EchoOutcome> {
        use std::net::SocketAddr;
        use std::os::fd::AsFd;
        use std::sync::atomic::Ordering;
        use std::time::Instant;

        if family_of(to) != self.family {
            return Err(family_mismatch(to, self.family));
        }
        if self.woken.load(Ordering::Acquire) {
            return Err(woken());
        }
        let fd = self.fd.as_fd();
        self.set_hops(to, ttl)?;
        if self.family == IpFamily::V4 {
            let mode = if dont_fragment {
                sys::IP_PMTUDISC_DO
            } else {
                sys::IP_PMTUDISC_DONT
            };
            sys::set_int(fd, sys::SOL_IP, sys::IP_MTU_DISCOVER, mode)?;
        }
        // Errors left by earlier echoes: late ICMP errors and the local error of a failed send.
        self.drain_errors();

        let request = icmp::echo_request(self.family, seq, payload);
        let deadline = Instant::now().checked_add(timeout);
        if let Err(error) = sys::sendto(fd, &request, SocketAddr::new(to, 0), 0) {
            let text = match error.raw_os_error() {
                Some(sys::ENETUNREACH) => "Network unreachable",
                Some(sys::EHOSTUNREACH) => "No route to host",
                _ => return Err(error),
            };
            return Ok(EchoOutcome::Unreachable {
                from: None,
                text: text.to_owned(),
            });
        }

        // Replies of this socket have our payload; other datagrams are only checked for seq.
        let mut data = vec![0u8; (icmp::HEADER_LEN + payload.len()).max(MIN_REPLY_BUFFER)];
        let mut control = [0u8; CONTROL_BUFFER];
        loop {
            let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            let mut fds = [sys::PollFd::new(fd, sys::POLLIN | sys::POLLRDHUP)];
            match sys::poll(&mut fds, sys::poll_timeout_ms(left)) {
                Ok(0) => {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        return Ok(EchoOutcome::Timeout);
                    }
                    continue;
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
            // Woken: shutdown(SHUT_RD) makes poll report POLLRDHUP, but a non-blocking read of
            // the empty queue then returns EAGAIN, not 0 bytes (only a blocking read sees the
            // shutdown), so the flag and POLLRDHUP are checked here.
            if fds[0].revents & sys::POLLRDHUP != 0 || self.woken.load(Ordering::Acquire) {
                return Err(woken());
            }
            // Both queues whatever `revents` says. POLLERR stays set while an error is pending
            // in sk_err, and only a normal read clears that.
            if let Some(outcome) = self.read_errors(seq)? {
                return Ok(outcome);
            }
            if let Some(outcome) = self.read_replies(seq, &mut data, &mut control)? {
                return Ok(outcome);
            }
        }
    }

    /// Wakes a thread blocked in `echo` (it returns `Interrupted`); later echoes return
    /// `Interrupted` at once. Does not close the descriptor.
    pub(crate) fn wake(&self) {
        use std::os::fd::AsFd;
        use std::sync::atomic::Ordering;

        self.woken.store(true, Ordering::Release);
        // ENOTCONN is expected (the socket is not connected); the read side is shut anyway.
        let _ = sys::shutdown(self.fd.as_fd(), sys::SHUT_RD);
    }

    /// TTL / hop limit of the next send. None: the default.
    fn set_hops(&self, to: IpAddr, ttl: Option<u8>) -> io::Result<()> {
        use std::ffi::c_int;
        use std::os::fd::AsFd;
        use sys::*;

        let fd = self.fd.as_fd();
        match self.family {
            IpFamily::V4 => {
                set_int(
                    fd,
                    SOL_IP,
                    IP_TTL,
                    ttl.map_or(self.default_ttl, c_int::from),
                )?;
                if to.is_multicast() {
                    // -1: the default (1).
                    set_int(fd, SOL_IP, IP_MULTICAST_TTL, ttl.map_or(-1, c_int::from))?;
                }
                Ok(())
            }
            IpFamily::V6 => {
                let name = if to.is_multicast() {
                    IPV6_MULTICAST_HOPS
                } else {
                    IPV6_UNICAST_HOPS
                };
                // -1: the route's or the system's default.
                set_int(fd, SOL_IPV6, name, ttl.map_or(-1, c_int::from))
            }
        }
    }

    /// Reads the error queue until it is empty. `Some` for the first entry about `seq`.
    fn read_errors(&self, seq: u16) -> io::Result<Option<EchoOutcome>> {
        use std::os::fd::AsFd;

        // The queued data is our echo request: its first 8 bytes are all we read.
        let mut data = [0u8; icmp::HEADER_LEN];
        let mut control = [0u8; CONTROL_BUFFER];
        loop {
            let flags = sys::MSG_ERRQUEUE | sys::MSG_DONTWAIT;
            let got = match sys::recvmsg(self.fd.as_fd(), &mut data, &mut control, flags) {
                Ok(got) => got,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            let data = &data[..got.len.min(data.len())];
            let control = &control[..got.control_len];
            let Some(queued) = icmp::parse_queued_error(self.family, data, control) else {
                continue;
            };
            if let Some(result) = icmp::queued_error_outcome(&queued, seq) {
                return result.map(Some);
            }
        }
    }

    /// Discards everything on the error queue.
    fn drain_errors(&self) {
        use std::os::fd::AsFd;

        let mut data = [0u8; icmp::HEADER_LEN];
        let mut control = [0u8; CONTROL_BUFFER];
        let flags = sys::MSG_ERRQUEUE | sys::MSG_DONTWAIT;
        loop {
            match sys::recvmsg(self.fd.as_fd(), &mut data, &mut control, flags) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return,
            }
        }
    }

    /// Reads the normal queue until it is empty. `Some` for the reply to `seq`. A 0-byte read
    /// (a shut-down socket; non-blocking reads usually get EAGAIN instead) counts as woken.
    fn read_replies(
        &self,
        seq: u16,
        data: &mut [u8],
        control: &mut [u8],
    ) -> io::Result<Option<EchoOutcome>> {
        use std::os::fd::AsFd;

        loop {
            match sys::recvmsg(self.fd.as_fd(), data, control, sys::MSG_DONTWAIT) {
                Ok(got) if got.len == 0 => return Err(woken()),
                Ok(got) => {
                    let len = got.len.min(data.len());
                    if icmp::is_echo_reply(self.family, &data[..len], seq) {
                        let from = got.from.map_or(unspecified(self.family), |a| a.ip());
                        let ttl = icmp::reply_ttl(&control[..got.control_len]);
                        return Ok(Some(EchoOutcome::Reply { from, ttl }));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // A pending ICMP error (sk_err): its details are on the error queue.
                Err(e) if icmp::is_icmp_errno(&e) => {
                    if let Some(outcome) = self.read_errors(seq)? {
                        return Ok(Some(outcome));
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl RawSocket {
    /// Opens a raw socket for `protocol`. `header_included`: IP_HDRINCL (IPv4; protocol 255
    /// implies it) or IPV6_HDRINCL (IPv6, the kernel fills nothing). `local`: bind to it (port 0).
    /// SO_RCVBUF is `RAW_RCVBUF_BYTES` (the kernel caps it at net.core.rmem_max). IPv6 sockets
    /// get IPV6_RECVPKTINFO and IPV6_RECVHOPLIMIT. IPV6_CHECKSUM is not set: the engine computes
    /// upper-layer checksums (the kernel always does it for ICMPv6 without HDRINCL).
    pub(crate) fn open(
        family: IpFamily,
        protocol: u8,
        local: Option<IpAddr>,
        header_included: bool,
    ) -> io::Result<RawSocket> {
        use std::ffi::c_int;
        use std::net::SocketAddr;
        use std::os::fd::AsFd;
        use sys::*;

        if let Some(local) = local
            && family_of(local) != family
        {
            return Err(family_mismatch(local, family));
        }
        let domain = match family {
            IpFamily::V4 => AF_INET,
            IpFamily::V6 => AF_INET6,
        };
        let fd = sys::socket(domain, SOCK_RAW | SOCK_CLOEXEC, c_int::from(protocol))?;
        let s = fd.as_fd();
        if header_included {
            match family {
                IpFamily::V4 => set_int(s, SOL_IP, IP_HDRINCL, 1)?,
                IpFamily::V6 => set_int(s, SOL_IPV6, IPV6_HDRINCL, 1)?,
            }
        }
        if let Some(local) = local {
            sys::bind(s, SocketAddr::new(local, 0))?;
        }
        let rcvbuf = c_int::try_from(crate::limits::RAW_RCVBUF_BYTES).unwrap_or(c_int::MAX);
        set_int(s, SOL_SOCKET, SO_RCVBUF, rcvbuf)?;
        if family == IpFamily::V6 {
            set_int(s, SOL_IPV6, IPV6_RECVPKTINFO, 1)?;
            set_int(s, SOL_IPV6, IPV6_RECVHOPLIMIT, 1)?;
        }
        Ok(RawSocket {
            fd,
            family,
            woken: AtomicBool::new(false),
        })
    }

    /// Sends one packet to `to` (port 0). `to` must be of the socket's family.
    pub(crate) fn send_to(&self, data: &[u8], to: IpAddr) -> io::Result<usize> {
        use std::net::SocketAddr;
        use std::os::fd::AsFd;

        if family_of(to) != self.family {
            return Err(family_mismatch(to, self.family));
        }
        sys::sendto(self.fd.as_fd(), data, SocketAddr::new(to, 0), 0)
    }

    /// Ok(None) when woken (at once if `wake` was already called). IPv4 data has the IP
    /// header; IPv6 data does not, so an IPv6 packet with an empty payload is Ok(Some) with
    /// `len` 0. Blocks without a timeout; a signal does not end it.
    pub(crate) fn recv(&self, buf: &mut [u8]) -> io::Result<Option<RawRecv>> {
        use std::net::Ipv4Addr;
        use std::os::fd::AsFd;
        use std::sync::atomic::Ordering;

        if self.woken.load(Ordering::Acquire) {
            return Ok(None);
        }
        let mut control = [0u8; CONTROL_BUFFER];
        let got = loop {
            match sys::recvmsg(self.fd.as_fd(), buf, &mut control, 0) {
                Ok(got) => break got,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        };
        // A 0-byte read is a wake only when the flag says so (set before the shutdown); else it
        // is an IPv6 packet with an empty payload.
        if got.len == 0 && self.woken.load(Ordering::Acquire) {
            return Ok(None);
        }
        let len = got.len.min(buf.len());
        let from = got.from.map_or(unspecified(self.family), |a| a.ip());
        let (hop_limit, to) = match self.family {
            IpFamily::V4 if len >= 20 => {
                let dst = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
                (Some(buf[8]), Some(IpAddr::V4(dst)))
            }
            IpFamily::V4 => (None, None),
            IpFamily::V6 => ipv6_cmsgs(&control[..got.control_len]),
        };
        Ok(Some(RawRecv {
            len,
            from,
            hop_limit,
            to,
        }))
    }

    /// Wakes a thread blocked in `recv` (it returns Ok(None)), and every later `recv` returns
    /// Ok(None) at once. Sets the flag first, then shuts the read side. Does not close the
    /// descriptor.
    pub(crate) fn wake(&self) {
        use std::os::fd::AsFd;
        use std::sync::atomic::Ordering;

        self.woken.store(true, Ordering::Release);
        // ENOTCONN is expected (the socket is not connected); the read side is shut anyway.
        let _ = sys::shutdown(self.fd.as_fd(), sys::SHUT_RD);
    }
}

/// Hop limit (IPV6_HOPLIMIT) and destination (IPV6_PKTINFO) of a received IPv6 packet.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn ipv6_cmsgs(control: &[u8]) -> (Option<u8>, Option<IpAddr>) {
    use std::net::Ipv6Addr;

    let mut hop_limit = None;
    let mut to = None;
    for cmsg in sys::cmsgs(control) {
        match (cmsg.level, cmsg.kind) {
            (sys::SOL_IPV6, sys::IPV6_HOPLIMIT) => hop_limit = sys::cmsg_int(cmsg.data),
            (sys::SOL_IPV6, sys::IPV6_PKTINFO) => {
                to = sys::In6Pktinfo::from_bytes(cmsg.data)
                    .map(|info| IpAddr::V6(Ipv6Addr::from(info.addr)));
            }
            _ => {}
        }
    }
    (hop_limit, to)
}

/// Control buffer of one recvmsg: room for a few small cmsgs (the largest we read is
/// IPV6_RECVERR, 16 + 44 bytes).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const CONTROL_BUFFER: usize = 256;
/// Smallest data buffer of an echo's reads.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const MIN_REPLY_BUFFER: usize = 576;

fn family_of(addr: IpAddr) -> IpFamily {
    match addr {
        IpAddr::V4(_) => IpFamily::V4,
        IpAddr::V6(_) => IpFamily::V6,
    }
}

fn family_mismatch(addr: IpAddr, family: IpFamily) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{addr} is not an {family:?} address"),
    )
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn woken() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "the socket was woken")
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn unspecified(family: IpFamily) -> IpAddr {
    use std::net::{Ipv4Addr, Ipv6Addr};

    match family {
        IpFamily::V4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpFamily::V6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    }
}

/// The network interfaces: one per name, in getifaddrs order, with their IPv4 and IPv6
/// addresses. Interfaces without an address (only an AF_PACKET entry) are included. `id` is the
/// name: Linux interface indexes can change across reboots, names do not. Empty on error.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn interfaces() -> Vec<InterfaceInfo> {
    let Ok(list) = sys::IfAddrList::get() else {
        return Vec::new();
    };
    let mut out: Vec<InterfaceInfo> = Vec::new();
    for entry in list.iter() {
        let name = entry.name.to_string_lossy();
        let index = match out.iter().position(|i| i.name == name) {
            Some(index) => index,
            None => {
                out.push(InterfaceInfo {
                    id: name.clone().into_owned(),
                    name: name.into_owned(),
                    addrs: Vec::new(),
                    is_loopback: entry.flags & sys::IFF_LOOPBACK != 0,
                    is_up: entry.flags & sys::IFF_UP != 0,
                });
                out.len() - 1
            }
        };
        if let Some(addr) = entry.addr {
            let addrs = &mut out[index].addrs;
            if !addrs.contains(&addr.ip()) {
                addrs.push(addr.ip());
            }
        }
    }
    out
}

/// What the extended kinds can do now, found by opening (and closing at once) a v4 ping socket
/// (v6 when the OS has no v4 ping), a raw ICMP socket and an AF_PACKET socket of protocol 0
/// (which receives nothing). See `probe` for how errors become reasons.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn capabilities() -> Capabilities {
    use crate::types::CaptureBackend;
    use sys::*;

    fn try_open(
        domain: std::ffi::c_int,
        kind: std::ffi::c_int,
        protocol: std::ffi::c_int,
    ) -> io::Result<()> {
        sys::socket(domain, kind | SOCK_CLOEXEC, protocol).map(drop)
    }
    fn privileged(result: io::Result<()>) -> Availability {
        match result {
            Ok(()) => Availability::Available,
            Err(e) => Availability::Unavailable(probe::privileged_failure(
                &e,
                std::env::var_os("APPIMAGE").is_some(),
                || {
                    std::fs::read_to_string("/proc/self/uid_map")
                        .map_or(true, |map| probe::is_initial_user_namespace(&map))
                },
            )),
        }
    }

    let ping = probe::ping_availability(try_open(AF_INET, SOCK_DGRAM, IPPROTO_ICMP), || {
        try_open(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)
    });
    let raw = privileged(try_open(AF_INET, SOCK_RAW, IPPROTO_ICMP));
    let nic_capture = privileged(try_open(AF_PACKET, SOCK_DGRAM, 0));
    Capabilities {
        elevated: false,
        ping,
        raw,
        nic_capture_backend: (nic_capture == Availability::Available)
            .then_some(CaptureBackend::AfPacket),
        loopback_capture: nic_capture.clone(),
        nic_capture,
    }
}

// ---- Other Linux targets: the same API, nothing supported.

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) struct PingSocket {
    never: std::convert::Infallible,
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) struct RawSocket {
    never: std::convert::Infallible,
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "ping and raw sockets are implemented for x86_64 and aarch64 Linux only",
    )
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
impl PingSocket {
    pub(crate) fn open(_family: IpFamily) -> io::Result<PingSocket> {
        Err(unsupported())
    }

    pub(crate) fn echo(
        &self,
        _to: IpAddr,
        _seq: u16,
        _payload: &[u8],
        _ttl: Option<u8>,
        _dont_fragment: bool,
        _timeout: Duration,
    ) -> io::Result<EchoOutcome> {
        match self.never {}
    }

    pub(crate) fn wake(&self) {
        match self.never {}
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
impl RawSocket {
    pub(crate) fn open(
        _family: IpFamily,
        _protocol: u8,
        _local: Option<IpAddr>,
        _header_included: bool,
    ) -> io::Result<RawSocket> {
        Err(unsupported())
    }

    pub(crate) fn send_to(&self, _data: &[u8], _to: IpAddr) -> io::Result<usize> {
        match self.never {}
    }

    pub(crate) fn recv(&self, _buf: &mut [u8]) -> io::Result<Option<RawRecv>> {
        match self.never {}
    }

    pub(crate) fn wake(&self) {
        match self.never {}
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn interfaces() -> Vec<InterfaceInfo> {
    Vec::new()
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn capabilities() -> Capabilities {
    let no = || Availability::Unavailable(Reason::NotSupportedByOs);
    Capabilities {
        elevated: false,
        ping: no(),
        raw: no(),
        nic_capture: no(),
        loopback_capture: no(),
        nic_capture_backend: None,
    }
}

/// ICMP echo bytes and error-queue entries. Pure: no OS calls.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod icmp {
    use std::io;
    use std::net::IpAddr;

    use super::sys::{self, SockExtendedErr};
    use super::{EchoOutcome, IpFamily};

    /// ICMP and ICMPv6 header: type, code, checksum, identifier, sequence.
    pub(super) const HEADER_LEN: usize = 8;
    const ECHO_REPLY_V4: u8 = 0;
    const ECHO_REQUEST_V4: u8 = 8;
    const ECHO_REQUEST_V6: u8 = 128;
    const ECHO_REPLY_V6: u8 = 129;

    /// An echo request for a ping socket: checksum and identifier 0 (the kernel fills both),
    /// the sequence in network byte order, then the payload.
    pub(super) fn echo_request(family: IpFamily, seq: u16, payload: &[u8]) -> Vec<u8> {
        let kind = match family {
            IpFamily::V4 => ECHO_REQUEST_V4,
            IpFamily::V6 => ECHO_REQUEST_V6,
        };
        let mut packet = Vec::with_capacity(HEADER_LEN + payload.len());
        packet.extend_from_slice(&[kind, 0, 0, 0, 0, 0]);
        packet.extend_from_slice(&seq.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    /// `data` (from the ICMP header on) is the echo reply to `seq`.
    pub(super) fn is_echo_reply(family: IpFamily, data: &[u8], seq: u16) -> bool {
        let reply = match family {
            IpFamily::V4 => ECHO_REPLY_V4,
            IpFamily::V6 => ECHO_REPLY_V6,
        };
        data.len() >= HEADER_LEN && data[0] == reply && data[6..8] == seq.to_be_bytes()
    }

    /// The TTL (IP_TTL cmsg) or hop limit (IPV6_HOPLIMIT cmsg) of a reply.
    pub(super) fn reply_ttl(control: &[u8]) -> Option<u8> {
        sys::cmsgs(control)
            .find(|c| {
                (c.level, c.kind) == (sys::SOL_IP, sys::IP_TTL)
                    || (c.level, c.kind) == (sys::SOL_IPV6, sys::IPV6_HOPLIMIT)
            })
            .and_then(|c| sys::cmsg_int(c.data))
    }

    /// One error-queue entry.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct QueuedError {
        pub(super) ee: SockExtendedErr,
        /// SO_EE_OFFENDER: the router that sent the ICMP error.
        pub(super) offender: Option<IpAddr>,
        /// The sequence of the echo request the error is about, when the queued data has it.
        pub(super) seq: Option<u16>,
    }

    /// Reads an error-queue entry: `data` is the start of the echo request we sent (empty for
    /// local errors), `control` the cmsgs with IP_RECVERR or IPV6_RECVERR.
    pub(super) fn parse_queued_error(
        family: IpFamily,
        data: &[u8],
        control: &[u8],
    ) -> Option<QueuedError> {
        let cmsg = sys::cmsgs(control).find(|c| {
            (c.level, c.kind) == (sys::SOL_IP, sys::IP_RECVERR)
                || (c.level, c.kind) == (sys::SOL_IPV6, sys::IPV6_RECVERR)
        })?;
        let ee = SockExtendedErr::from_bytes(cmsg.data)?;
        let offender = cmsg
            .data
            .get(size_of::<SockExtendedErr>()..)
            .and_then(sys::sockaddr_decode)
            .map(|a| a.ip());
        let request = match family {
            IpFamily::V4 => ECHO_REQUEST_V4,
            IpFamily::V6 => ECHO_REQUEST_V6,
        };
        let seq = (data.len() >= HEADER_LEN && data[0] == request)
            .then(|| u16::from_be_bytes([data[6], data[7]]));
        Some(QueuedError { ee, offender, seq })
    }

    /// What an error-queue entry means for the echo `seq`. None: not about it (other seq, or
    /// an origin we ignore such as timestamps).
    pub(super) fn queued_error_outcome(
        queued: &QueuedError,
        seq: u16,
    ) -> Option<io::Result<EchoOutcome>> {
        let ee = &queued.ee;
        match ee.origin {
            sys::SO_EE_ORIGIN_ICMP | sys::SO_EE_ORIGIN_ICMP6 => {
                if queued.seq != Some(seq) {
                    return None;
                }
                let v6 = ee.origin == sys::SO_EE_ORIGIN_ICMP6;
                Some(Ok(icmp_outcome(
                    v6,
                    ee.kind,
                    ee.code,
                    ee.info,
                    queued.offender,
                )))
            }
            // Local errors carry no data, so they cannot be matched by seq; stale ones were
            // drained before the send.
            sys::SO_EE_ORIGIN_LOCAL => {
                if queued.seq.is_some_and(|s| s != seq) {
                    return None;
                }
                let errno = i32::try_from(ee.errno).unwrap_or(i32::MAX);
                Some(Err(io::Error::from_raw_os_error(errno)))
            }
            _ => None,
        }
    }

    /// The outcome of an ICMP (`v6` false) or ICMPv6 error of `kind` and `code`.
    pub(super) fn icmp_outcome(
        v6: bool,
        kind: u8,
        code: u8,
        info: u32,
        offender: Option<IpAddr>,
    ) -> EchoOutcome {
        let ttl_expired = if v6 {
            (kind, code) == (3, 0)
        } else {
            (kind, code) == (11, 0)
        };
        match offender {
            Some(from) if ttl_expired => EchoOutcome::TtlExpired { from },
            from => EchoOutcome::Unreachable {
                from,
                text: icmp_text(v6, kind, code, info),
            },
        }
    }

    /// The English name of an ICMP (`v6` false) or ICMPv6 error. `info` is the MTU of
    /// "fragmentation needed" and "packet too big".
    pub(super) fn icmp_text(v6: bool, kind: u8, code: u8, info: u32) -> String {
        let text = if v6 {
            match (kind, code) {
                (1, 0) => "No route to destination",
                (1, 1) => "Communication administratively prohibited",
                (1, 2) => "Beyond scope of source address",
                (1, 3) => "Address unreachable",
                (1, 4) => "Port unreachable",
                (1, 5) => "Source address failed ingress/egress policy",
                (1, 6) => "Reject route to destination",
                (2, _) => return format!("Packet too big (MTU {info})"),
                (3, 0) => "Hop limit exceeded",
                (3, 1) => "Fragment reassembly time exceeded",
                (4, _) => "Parameter problem",
                _ => return format!("ICMPv6 type {kind} code {code}"),
            }
        } else {
            match (kind, code) {
                (3, 0) => "Destination net unreachable",
                (3, 1) => "Destination host unreachable",
                (3, 2) => "Destination protocol unreachable",
                (3, 3) => "Destination port unreachable",
                (3, 4) => return format!("Fragmentation needed (MTU {info})"),
                (3, 5) => "Source route failed",
                (3, 6) => "Destination net unknown",
                (3, 7) => "Destination host unknown",
                (3, 9) => "Destination net administratively prohibited",
                (3, 10) => "Destination host administratively prohibited",
                (3, 11) => "Destination net unreachable for type of service",
                (3, 12) => "Destination host unreachable for type of service",
                (3, 13) => "Communication administratively prohibited",
                (3, 14) => "Host precedence violation",
                (3, 15) => "Precedence cutoff in effect",
                (4, _) => "Source quench",
                (11, 0) => "Time to live exceeded",
                (11, 1) => "Fragment reassembly time exceeded",
                (12, _) => "Parameter problem",
                _ => return format!("ICMP type {kind} code {code}"),
            }
        };
        text.to_owned()
    }

    /// Errors a normal read of a ping socket returns for a pending ICMP error (sk_err); the
    /// details are on the error queue. The kernel's ICMP-to-errno tables (icmp_err_convert,
    /// icmpv6_err_convert, ping_err) produce only these.
    pub(super) fn is_icmp_errno(error: &io::Error) -> bool {
        matches!(
            error.raw_os_error(),
            Some(
                sys::ENETUNREACH
                    | sys::EHOSTUNREACH
                    | sys::ENOPROTOOPT
                    | sys::ECONNREFUSED
                    | sys::EMSGSIZE
                    | sys::EOPNOTSUPP
                    | sys::EHOSTDOWN
                    | sys::ENONET
                    | sys::EACCES
                    | sys::EPROTO
                    | sys::EREMOTEIO
            )
        )
    }
}

/// How `capabilities()` turns open errors into reasons. Pure: no OS calls.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod probe {
    use std::io;

    use super::sys;
    use super::{Availability, Reason};

    /// `/proc/self/uid_map` of the initial user namespace: the single line `0 0 4294967295`.
    pub(super) fn is_initial_user_namespace(uid_map: &str) -> bool {
        let mut lines = uid_map.lines().filter(|l| !l.trim().is_empty());
        match (lines.next(), lines.next()) {
            (Some(line), None) => line.split_whitespace().eq(["0", "0", "4294967295"]),
            _ => false,
        }
    }

    /// A failed ping-socket open. None: the OS has no ping socket of that family.
    pub(super) fn ping_failure(error: &io::Error) -> Option<Reason> {
        match error.raw_os_error() {
            Some(sys::EACCES) => Some(Reason::PingGroupRange),
            Some(sys::EAFNOSUPPORT | sys::EPROTONOSUPPORT) => None,
            _ => Some(Reason::Os(error.to_string())),
        }
    }

    /// Ping from the v4 open; the v6 open is tried only when the OS has no v4 ping socket.
    pub(super) fn ping_availability(
        v4: io::Result<()>,
        v6: impl FnOnce() -> io::Result<()>,
    ) -> Availability {
        let failure = match v4 {
            Ok(()) => return Availability::Available,
            Err(e) => ping_failure(&e),
        };
        let reason = match failure {
            Some(reason) => reason,
            None => match v6() {
                Ok(()) => return Availability::Available,
                Err(e) => ping_failure(&e).unwrap_or(Reason::NotSupportedByOs),
            },
        };
        Availability::Unavailable(reason)
    }

    /// A failed raw or AF_PACKET open. EPERM: an AppImage (capabilities do not apply to it),
    /// else a user namespace other than the initial one, else no CAP_NET_RAW. EACCES: a security
    /// module or seccomp.
    pub(super) fn privileged_failure(
        error: &io::Error,
        appimage: bool,
        initial_user_namespace: impl FnOnce() -> bool,
    ) -> Reason {
        match error.raw_os_error() {
            Some(sys::EPERM) if appimage => Reason::AppImage,
            Some(sys::EPERM) if !initial_user_namespace() => Reason::Namespace,
            Some(sys::EPERM) => Reason::NoCapNetRaw,
            Some(sys::EACCES) => Reason::Sandbox,
            Some(sys::EAFNOSUPPORT | sys::EPROTONOSUPPORT | sys::ESOCKTNOSUPPORT) => {
                Reason::NotSupportedByOs
            }
            _ => Reason::Os(error.to_string()),
        }
    }
}

/// Linux socket calls, structs and constants for 64-bit glibc (x86_64 and aarch64 have the same
/// layouts), shared by `linux_raw.rs` and `linux_packet.rs` (`use super::linux_raw::sys`).
///
/// Every constant, struct size and field offset was checked against the glibc and kernel
/// UAPI headers on x86_64 (glibc sys/socket.h, netinet/in.h, ifaddrs.h, net/if.h, poll.h,
/// linux/errqueue.h, linux/in6.h, linux/icmp.h) with a C program printing sizeof, offsetof and
/// the values. The structs repeat the sizes and offsets as compile-time assertions.
///
/// The safe wrappers take `BorrowedFd`, so the descriptor stays open for the call. Byte layouts
/// read from the kernel (sockaddr, cmsg, sock_extended_err, in6_pktinfo) are parsed from byte
/// slices, so their buffers need no alignment.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(
    dead_code,
    reason = "declarations shared with linux_packet.rs; some are used only there"
)]
pub(super) mod sys {
    use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
    use std::io;
    use std::marker::PhantomData;
    use std::mem::{offset_of, size_of};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
    use std::ptr;
    use std::time::Duration;

    // Address families (sa_family_t values).
    pub(crate) const AF_UNSPEC: u16 = 0;
    pub(crate) const AF_INET: c_int = 2;
    pub(crate) const AF_INET6: c_int = 10;
    pub(crate) const AF_PACKET: c_int = 17;

    // Socket types and flags.
    pub(crate) const SOCK_DGRAM: c_int = 2;
    pub(crate) const SOCK_RAW: c_int = 3;
    pub(crate) const SOCK_CLOEXEC: c_int = 0x80000;

    // Protocols and option levels (SOL_IP = IPPROTO_IP, SOL_IPV6 = IPPROTO_IPV6).
    pub(crate) const IPPROTO_ICMP: c_int = 1;
    pub(crate) const IPPROTO_UDP: c_int = 17;
    pub(crate) const IPPROTO_ICMPV6: c_int = 58;
    pub(crate) const IPPROTO_RAW: c_int = 255;
    pub(crate) const SOL_IP: c_int = 0;
    pub(crate) const SOL_IPV6: c_int = 41;
    pub(crate) const SOL_SOCKET: c_int = 1;
    pub(crate) const SO_RCVBUF: c_int = 8;

    // IPv4 options (linux/in.h through netinet/in.h).
    pub(crate) const IP_TTL: c_int = 2;
    pub(crate) const IP_HDRINCL: c_int = 3;
    pub(crate) const IP_MTU_DISCOVER: c_int = 10;
    pub(crate) const IP_RECVERR: c_int = 11;
    pub(crate) const IP_RECVTTL: c_int = 12;
    pub(crate) const IP_MULTICAST_TTL: c_int = 33;
    pub(crate) const IP_PMTUDISC_DONT: c_int = 0;
    pub(crate) const IP_PMTUDISC_DO: c_int = 2;

    // IPv6 options (linux/in6.h, netinet/in.h).
    pub(crate) const IPV6_UNICAST_HOPS: c_int = 16;
    pub(crate) const IPV6_MULTICAST_HOPS: c_int = 18;
    pub(crate) const IPV6_RECVERR: c_int = 25;
    pub(crate) const IPV6_HDRINCL: c_int = 36;
    pub(crate) const IPV6_RECVPKTINFO: c_int = 49;
    pub(crate) const IPV6_PKTINFO: c_int = 50;
    pub(crate) const IPV6_RECVHOPLIMIT: c_int = 51;
    pub(crate) const IPV6_HOPLIMIT: c_int = 52;

    // recvmsg / sendto flags.
    pub(crate) const MSG_CTRUNC: c_int = 0x8;
    pub(crate) const MSG_TRUNC: c_int = 0x20;
    pub(crate) const MSG_DONTWAIT: c_int = 0x40;
    pub(crate) const MSG_ERRQUEUE: c_int = 0x2000;

    pub(crate) const SHUT_RD: c_int = 0;

    // poll events.
    pub(crate) const POLLIN: i16 = 0x1;
    pub(crate) const POLLERR: i16 = 0x8;
    pub(crate) const POLLHUP: i16 = 0x10;
    pub(crate) const POLLNVAL: i16 = 0x20;
    /// The peer or `shutdown(SHUT_RD)` closed the read side (needs to be asked for in `events`).
    pub(crate) const POLLRDHUP: i16 = 0x2000;

    // sock_extended_err.ee_origin (linux/errqueue.h).
    pub(crate) const SO_EE_ORIGIN_NONE: u8 = 0;
    pub(crate) const SO_EE_ORIGIN_LOCAL: u8 = 1;
    pub(crate) const SO_EE_ORIGIN_ICMP: u8 = 2;
    pub(crate) const SO_EE_ORIGIN_ICMP6: u8 = 3;

    // ifa_flags (net/if.h).
    pub(crate) const IFF_UP: c_uint = 0x1;
    pub(crate) const IFF_LOOPBACK: c_uint = 0x8;

    // errno values (asm-generic, the same on x86_64 and aarch64).
    pub(crate) const EPERM: i32 = 1;
    pub(crate) const EINTR: i32 = 4;
    pub(crate) const EAGAIN: i32 = 11;
    pub(crate) const EACCES: i32 = 13;
    pub(crate) const ENODEV: i32 = 19;
    pub(crate) const EINVAL: i32 = 22;
    pub(crate) const ENONET: i32 = 64;
    pub(crate) const EPROTO: i32 = 71;
    pub(crate) const EMSGSIZE: i32 = 90;
    pub(crate) const ENOPROTOOPT: i32 = 92;
    pub(crate) const EPROTONOSUPPORT: i32 = 93;
    pub(crate) const ESOCKTNOSUPPORT: i32 = 94;
    pub(crate) const EOPNOTSUPP: i32 = 95;
    pub(crate) const EAFNOSUPPORT: i32 = 97;
    pub(crate) const ENETDOWN: i32 = 100;
    pub(crate) const ENETUNREACH: i32 = 101;
    pub(crate) const ENOTCONN: i32 = 107;
    pub(crate) const ECONNREFUSED: i32 = 111;
    pub(crate) const EHOSTDOWN: i32 = 112;
    pub(crate) const EHOSTUNREACH: i32 = 113;
    pub(crate) const EREMOTEIO: i32 = 121;

    // sockaddr_in / sockaddr_in6 sizes and offsets (the family is the first u16 of both).
    pub(crate) const SOCKADDR_IN_LEN: usize = 16;
    pub(crate) const SOCKADDR_IN6_LEN: usize = 28;
    const SIN_PORT: usize = 2;
    const SIN_ADDR: usize = 4;
    const SIN6_FLOWINFO: usize = 4;
    const SIN6_ADDR: usize = 8;
    const SIN6_SCOPE_ID: usize = 24;

    /// `struct sockaddr_storage`: room for any socket address, aligned like the C type.
    #[repr(C, align(8))]
    #[derive(Clone, Copy)]
    pub(crate) struct SockaddrStorage {
        pub(crate) bytes: [u8; 128],
    }

    impl SockaddrStorage {
        pub(crate) const fn zeroed() -> SockaddrStorage {
            SockaddrStorage { bytes: [0; 128] }
        }
    }

    /// `struct iovec`
    #[repr(C)]
    pub(crate) struct IoVec {
        pub(crate) base: *mut c_void,
        pub(crate) len: usize,
    }

    /// `struct msghdr` (glibc: `msg_iovlen` and `msg_controllen` are size_t).
    #[repr(C)]
    pub(crate) struct MsgHdr {
        pub(crate) name: *mut c_void,
        pub(crate) namelen: u32,
        pub(crate) iov: *mut IoVec,
        pub(crate) iovlen: usize,
        pub(crate) control: *mut c_void,
        pub(crate) controllen: usize,
        pub(crate) flags: c_int,
    }

    /// `struct cmsghdr`. Only its layout is used: `cmsgs` parses control bytes directly.
    #[repr(C)]
    pub(crate) struct CmsgHdr {
        pub(crate) len: usize,
        pub(crate) level: c_int,
        pub(crate) kind: c_int,
    }

    /// `struct pollfd`
    #[repr(C)]
    pub(crate) struct PollFd {
        pub(crate) fd: c_int,
        pub(crate) events: i16,
        pub(crate) revents: i16,
    }

    impl PollFd {
        pub(crate) fn new(fd: BorrowedFd<'_>, events: i16) -> PollFd {
            PollFd {
                fd: fd.as_raw_fd(),
                events,
                revents: 0,
            }
        }
    }

    /// `struct sock_extended_err` (linux/errqueue.h). The offender sockaddr follows it in the
    /// cmsg data (SO_EE_OFFENDER).
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct SockExtendedErr {
        pub(crate) errno: u32,
        pub(crate) origin: u8,
        /// ee_type: the ICMP type.
        pub(crate) kind: u8,
        pub(crate) code: u8,
        pub(crate) pad: u8,
        /// ee_info: the MTU for "fragmentation needed", "packet too big" and local EMSGSIZE.
        pub(crate) info: u32,
        pub(crate) data: u32,
    }

    impl SockExtendedErr {
        /// From the first 16 bytes of an IP_RECVERR / IPV6_RECVERR cmsg's data.
        pub(crate) fn from_bytes(bytes: &[u8]) -> Option<SockExtendedErr> {
            let b = bytes.get(..size_of::<SockExtendedErr>())?;
            Some(SockExtendedErr {
                errno: u32::from_ne_bytes([b[0], b[1], b[2], b[3]]),
                origin: b[4],
                kind: b[5],
                code: b[6],
                pad: b[7],
                info: u32::from_ne_bytes([b[8], b[9], b[10], b[11]]),
                data: u32::from_ne_bytes([b[12], b[13], b[14], b[15]]),
            })
        }
    }

    /// `struct in6_pktinfo`: the data of an IPV6_PKTINFO cmsg.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct In6Pktinfo {
        pub(crate) addr: [u8; 16],
        pub(crate) ifindex: c_uint,
    }

    impl In6Pktinfo {
        pub(crate) fn from_bytes(bytes: &[u8]) -> Option<In6Pktinfo> {
            let b = bytes.get(..size_of::<In6Pktinfo>())?;
            let mut addr = [0u8; 16];
            addr.copy_from_slice(&b[..16]);
            Some(In6Pktinfo {
                addr,
                ifindex: c_uint::from_ne_bytes([b[16], b[17], b[18], b[19]]),
            })
        }
    }

    /// `struct ifaddrs`
    #[repr(C)]
    pub(crate) struct IfAddrs {
        pub(crate) next: *mut IfAddrs,
        pub(crate) name: *mut c_char,
        pub(crate) flags: c_uint,
        pub(crate) addr: *mut c_void,
        pub(crate) netmask: *mut c_void,
        pub(crate) ifu: *mut c_void,
        pub(crate) data: *mut c_void,
    }

    const _: () = {
        assert!(size_of::<SockaddrStorage>() == 128);
        assert!(size_of::<IoVec>() == 16);
        assert!(size_of::<MsgHdr>() == 56);
        assert!(offset_of!(MsgHdr, namelen) == 8);
        assert!(offset_of!(MsgHdr, iov) == 16);
        assert!(offset_of!(MsgHdr, iovlen) == 24);
        assert!(offset_of!(MsgHdr, control) == 32);
        assert!(offset_of!(MsgHdr, controllen) == 40);
        assert!(offset_of!(MsgHdr, flags) == 48);
        assert!(size_of::<CmsgHdr>() == CMSG_HEADER);
        assert!(offset_of!(CmsgHdr, level) == 8 && offset_of!(CmsgHdr, kind) == 12);
        assert!(size_of::<PollFd>() == 8);
        assert!(size_of::<SockExtendedErr>() == 16);
        assert!(offset_of!(SockExtendedErr, info) == 8);
        assert!(size_of::<In6Pktinfo>() == 20 && offset_of!(In6Pktinfo, ifindex) == 16);
        assert!(size_of::<IfAddrs>() == 56);
        assert!(offset_of!(IfAddrs, flags) == 16 && offset_of!(IfAddrs, addr) == 24);
        assert!(offset_of!(IfAddrs, data) == 48);
    };

    /// The C functions; the safe wrappers below have the same names.
    mod c {
        use std::ffi::{c_int, c_void};

        use super::{IfAddrs, MsgHdr, PollFd};

        unsafe extern "C" {
            pub(super) fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
            pub(super) fn setsockopt(
                fd: c_int,
                level: c_int,
                name: c_int,
                value: *const c_void,
                len: u32,
            ) -> c_int;
            pub(super) fn getsockopt(
                fd: c_int,
                level: c_int,
                name: c_int,
                value: *mut c_void,
                len: *mut u32,
            ) -> c_int;
            pub(super) fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
            pub(super) fn sendto(
                fd: c_int,
                data: *const c_void,
                len: usize,
                flags: c_int,
                addr: *const c_void,
                addr_len: u32,
            ) -> isize;
            pub(super) fn recvmsg(fd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
            pub(super) fn poll(fds: *mut PollFd, count: u64, timeout: c_int) -> c_int;
            pub(super) fn shutdown(fd: c_int, how: c_int) -> c_int;
            pub(super) fn getifaddrs(list: *mut *mut IfAddrs) -> c_int;
            pub(super) fn freeifaddrs(list: *mut IfAddrs);
        }
    }

    fn check(result: c_int) -> io::Result<c_int> {
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result)
        }
    }

    fn check_len(result: isize) -> io::Result<usize> {
        usize::try_from(result).map_err(|_| io::Error::last_os_error())
    }

    /// A new socket, owned (and closed once) by the returned `OwnedFd`.
    pub(crate) fn socket(domain: c_int, kind: c_int, protocol: c_int) -> io::Result<OwnedFd> {
        // SAFETY: plain values, no memory of ours; socket returns a new descriptor or -1.
        let fd = check(unsafe { c::socket(domain, kind, protocol) })?;
        // SAFETY: `fd` was just returned by socket, so it is open and nothing else owns it.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// setsockopt with the bytes of `value` (`size_of::<T>()` of them).
    pub(crate) fn set_opt<T>(
        fd: BorrowedFd<'_>,
        level: c_int,
        name: c_int,
        value: &T,
    ) -> io::Result<()> {
        let len = u32::try_from(size_of::<T>())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: the descriptor is borrowed for the call, so it stays open. `value` is a live
        // reference to `len` bytes, which setsockopt only reads (copies) during the call.
        check(unsafe {
            c::setsockopt(
                fd.as_raw_fd(),
                level,
                name,
                ptr::from_ref(value).cast(),
                len,
            )
        })?;
        Ok(())
    }

    pub(crate) fn set_int(
        fd: BorrowedFd<'_>,
        level: c_int,
        name: c_int,
        value: c_int,
    ) -> io::Result<()> {
        set_opt(fd, level, name, &value)
    }

    /// getsockopt into `buf`; returns the length the kernel stored.
    pub(crate) fn get_opt_bytes(
        fd: BorrowedFd<'_>,
        level: c_int,
        name: c_int,
        buf: &mut [u8],
    ) -> io::Result<usize> {
        let mut len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: the descriptor is borrowed for the call. `buf` is live and writable for `len`
        // bytes and `len` is a live u32; getsockopt writes at most `len` bytes and the stored
        // length, and keeps neither pointer.
        check(unsafe {
            c::getsockopt(
                fd.as_raw_fd(),
                level,
                name,
                buf.as_mut_ptr().cast(),
                &raw mut len,
            )
        })?;
        Ok((len as usize).min(buf.len()))
    }

    pub(crate) fn get_int(fd: BorrowedFd<'_>, level: c_int, name: c_int) -> io::Result<c_int> {
        let mut buf = [0u8; size_of::<c_int>()];
        match get_opt_bytes(fd, level, name, &mut buf)? {
            4 => Ok(c_int::from_ne_bytes(buf)),
            1 => Ok(c_int::from(buf[0])),
            n => Err(io::Error::other(format!(
                "getsockopt returned {n} bytes for an int"
            ))),
        }
    }

    /// The OS form of `addr` and its length (16 or 28).
    pub(crate) fn sockaddr_encode(addr: SocketAddr) -> (SockaddrStorage, u32) {
        let mut s = SockaddrStorage::zeroed();
        let b = &mut s.bytes;
        match addr {
            SocketAddr::V4(a) => {
                b[..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
                b[SIN_PORT..SIN_PORT + 2].copy_from_slice(&a.port().to_be_bytes());
                b[SIN_ADDR..SIN_ADDR + 4].copy_from_slice(&a.ip().octets());
                (s, SOCKADDR_IN_LEN as u32)
            }
            SocketAddr::V6(a) => {
                b[..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
                b[SIN_PORT..SIN_PORT + 2].copy_from_slice(&a.port().to_be_bytes());
                // As std passes it.
                b[SIN6_FLOWINFO..SIN6_FLOWINFO + 4].copy_from_slice(&a.flowinfo().to_ne_bytes());
                b[SIN6_ADDR..SIN6_ADDR + 16].copy_from_slice(&a.ip().octets());
                b[SIN6_SCOPE_ID..SIN6_SCOPE_ID + 4].copy_from_slice(&a.scope_id().to_ne_bytes());
                (s, SOCKADDR_IN6_LEN as u32)
            }
        }
    }

    /// A sockaddr_in or sockaddr_in6 in OS form. None for other families or too few bytes.
    pub(crate) fn sockaddr_decode(bytes: &[u8]) -> Option<SocketAddr> {
        let family = u16::from_ne_bytes([*bytes.first()?, *bytes.get(1)?]);
        let port = |b: &[u8]| u16::from_be_bytes([b[SIN_PORT], b[SIN_PORT + 1]]);
        let u32_at =
            |b: &[u8], at: usize| u32::from_ne_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        if c_int::from(family) == AF_INET && bytes.len() >= SIN_ADDR + 4 {
            let ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port(bytes))))
        } else if c_int::from(family) == AF_INET6 && bytes.len() >= SOCKADDR_IN6_LEN {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[SIN6_ADDR..SIN6_ADDR + 16]);
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                port(bytes),
                u32_at(bytes, SIN6_FLOWINFO),
                u32_at(bytes, SIN6_SCOPE_ID),
            )))
        } else {
            None
        }
    }

    pub(crate) fn bind(fd: BorrowedFd<'_>, addr: SocketAddr) -> io::Result<()> {
        let (storage, len) = sockaddr_encode(addr);
        // SAFETY: the descriptor is borrowed for the call. `storage` is a live socket address
        // of `len` bytes (16 or 28) that bind only reads during the call.
        check(unsafe { c::bind(fd.as_raw_fd(), storage.bytes.as_ptr().cast(), len) })?;
        Ok(())
    }

    /// bind with the bytes of `addr` (`size_of::<T>()` of them): a socket address of a family
    /// `sockaddr_encode` does not build, such as sockaddr_ll.
    pub(crate) fn bind_as<T>(fd: BorrowedFd<'_>, addr: &T) -> io::Result<()> {
        let len = u32::try_from(size_of::<T>())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: the descriptor is borrowed for the call. `addr` is a live reference to `len`
        // bytes, which bind only reads (copies) during the call.
        check(unsafe { c::bind(fd.as_raw_fd(), ptr::from_ref(addr).cast(), len) })?;
        Ok(())
    }

    /// sendto; returns the bytes sent.
    pub(crate) fn sendto(
        fd: BorrowedFd<'_>,
        data: &[u8],
        to: SocketAddr,
        flags: c_int,
    ) -> io::Result<usize> {
        let (storage, len) = sockaddr_encode(to);
        // SAFETY: the descriptor is borrowed for the call. `data` is live for `data.len()`
        // bytes and `storage` is a live socket address of `len` bytes; sendto only reads both
        // during the call.
        check_len(unsafe {
            c::sendto(
                fd.as_raw_fd(),
                data.as_ptr().cast(),
                data.len(),
                flags,
                storage.bytes.as_ptr().cast(),
                len,
            )
        })
    }

    /// The result of `recvmsg`.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Received {
        /// The return value: bytes stored in `buf`, or the full datagram length when the call
        /// passed MSG_TRUNC (then it can exceed `buf.len()`).
        pub(crate) len: usize,
        /// msg_flags (MSG_TRUNC, MSG_CTRUNC, ...).
        pub(crate) flags: c_int,
        /// msg_name, when it is an IPv4 or IPv6 address.
        pub(crate) from: Option<SocketAddr>,
        /// Bytes of `control` the kernel filled (pass `&control[..control_len]` to `cmsgs`).
        pub(crate) control_len: usize,
    }

    /// recvmsg with one data buffer, a sockaddr_storage for the source and `control` for
    /// cmsgs (any alignment: `cmsgs` reads bytes).
    pub(crate) fn recvmsg(
        fd: BorrowedFd<'_>,
        buf: &mut [u8],
        control: &mut [u8],
        flags: c_int,
    ) -> io::Result<Received> {
        let mut name = SockaddrStorage::zeroed();
        let mut iov = IoVec {
            base: buf.as_mut_ptr().cast(),
            len: buf.len(),
        };
        let mut msg = MsgHdr {
            name: (&raw mut name).cast(),
            namelen: size_of::<SockaddrStorage>() as u32,
            iov: &raw mut iov,
            iovlen: 1,
            control: if control.is_empty() {
                ptr::null_mut()
            } else {
                control.as_mut_ptr().cast()
            },
            controllen: control.len(),
            flags: 0,
        };
        // SAFETY: the descriptor is borrowed for the call. `msg` and everything it points to
        // (`name`, `iov`, `buf` through `iov`, `control`) are live and writable for the sizes
        // given in it for the whole call; recvmsg writes within those sizes, updates the
        // lengths in `msg`, and keeps no pointer after it returns.
        let len = check_len(unsafe { c::recvmsg(fd.as_raw_fd(), &raw mut msg, flags) })?;
        let namelen = (msg.namelen as usize).min(size_of::<SockaddrStorage>());
        Ok(Received {
            len,
            flags: msg.flags,
            from: sockaddr_decode(&name.bytes[..namelen]),
            control_len: msg.controllen.min(control.len()),
        })
    }

    /// The result of `recvmsg_name`.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct ReceivedName {
        /// The return value, as in `Received::len`.
        pub(crate) len: usize,
        /// msg_flags (MSG_TRUNC, MSG_CTRUNC, ...).
        pub(crate) flags: c_int,
        /// Bytes of `name` the kernel filled, at most `name.len()` (pass `&name[..name_len]`).
        pub(crate) name_len: usize,
        /// Bytes of `control` the kernel filled.
        pub(crate) control_len: usize,
    }

    /// recvmsg like `recvmsg`, but msg_name is the caller's `name` buffer, returned as raw
    /// bytes, for address families other than IPv4 and IPv6 (sockaddr_ll). Any alignment.
    pub(crate) fn recvmsg_name(
        fd: BorrowedFd<'_>,
        buf: &mut [u8],
        name: &mut [u8],
        control: &mut [u8],
        flags: c_int,
    ) -> io::Result<ReceivedName> {
        let mut iov = IoVec {
            base: buf.as_mut_ptr().cast(),
            len: buf.len(),
        };
        let mut msg = MsgHdr {
            name: if name.is_empty() {
                ptr::null_mut()
            } else {
                name.as_mut_ptr().cast()
            },
            namelen: u32::try_from(name.len()).unwrap_or(u32::MAX),
            iov: &raw mut iov,
            iovlen: 1,
            control: if control.is_empty() {
                ptr::null_mut()
            } else {
                control.as_mut_ptr().cast()
            },
            controllen: control.len(),
            flags: 0,
        };
        // SAFETY: the descriptor is borrowed for the call. `msg` and everything it points to
        // (`name`, `iov`, `buf` through `iov`, `control`) are live and writable for the sizes
        // given in it for the whole call; recvmsg writes within those sizes (the kernel copies
        // the address out with at most `namelen` bytes), updates the lengths in `msg`, and
        // keeps no pointer after it returns.
        let len = check_len(unsafe { c::recvmsg(fd.as_raw_fd(), &raw mut msg, flags) })?;
        Ok(ReceivedName {
            len,
            flags: msg.flags,
            name_len: (msg.namelen as usize).min(name.len()),
            control_len: msg.controllen.min(control.len()),
        })
    }

    /// poll; returns how many entries have events. EINTR is `ErrorKind::Interrupted`.
    pub(crate) fn poll(fds: &mut [PollFd], timeout_ms: c_int) -> io::Result<usize> {
        // SAFETY: `fds` is a live, writable array of `fds.len()` struct pollfd for the whole
        // call; poll writes only their `revents` and keeps no pointer. A descriptor that is
        // not open is reported as POLLNVAL, not touched.
        let n = check(unsafe { c::poll(fds.as_mut_ptr(), fds.len() as u64, timeout_ms) })?;
        Ok(n as usize)
    }

    /// A poll timeout in milliseconds: `left` rounded up (the wait never ends before the
    /// deadline) and at most `c_int::MAX`; None waits without limit (-1).
    pub(crate) fn poll_timeout_ms(left: Option<Duration>) -> c_int {
        let Some(left) = left else {
            return -1;
        };
        let ms = left.as_millis() + u128::from(!left.subsec_nanos().is_multiple_of(1_000_000));
        c_int::try_from(ms).unwrap_or(c_int::MAX)
    }

    pub(crate) fn shutdown(fd: BorrowedFd<'_>, how: c_int) -> io::Result<()> {
        // SAFETY: plain values; the descriptor is borrowed for the call, so it stays open.
        check(unsafe { c::shutdown(fd.as_raw_fd(), how) })?;
        Ok(())
    }

    /// One control message: level, type and data.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct Cmsg<'a> {
        pub(crate) level: c_int,
        pub(crate) kind: c_int,
        pub(crate) data: &'a [u8],
    }

    /// `CMSG_LEN(0)`: the size of `struct cmsghdr`, where the data starts.
    pub(crate) const CMSG_HEADER: usize = 16;

    /// `CMSG_ALIGN`: control messages start at multiples of size_t.
    pub(crate) const fn cmsg_align(len: usize) -> usize {
        (len + size_of::<usize>() - 1) & !(size_of::<usize>() - 1)
    }

    /// `CMSG_SPACE(len)`: the bytes one message with `len` data bytes takes.
    pub(crate) const fn cmsg_space(len: usize) -> usize {
        CMSG_HEADER + cmsg_align(len)
    }

    /// The control messages in the filled part of a control buffer (CMSG_FIRSTHDR /
    /// CMSG_NXTHDR). Stops at a header that is too short or runs past the end (MSG_CTRUNC).
    pub(crate) fn cmsgs(control: &[u8]) -> Cmsgs<'_> {
        Cmsgs { rest: control }
    }

    pub(crate) struct Cmsgs<'a> {
        rest: &'a [u8],
    }

    impl<'a> Iterator for Cmsgs<'a> {
        type Item = Cmsg<'a>;

        fn next(&mut self) -> Option<Cmsg<'a>> {
            let rest = self.rest;
            let header = rest.get(..CMSG_HEADER)?;
            let len = usize::from_ne_bytes(header[..8].try_into().ok()?);
            let level = c_int::from_ne_bytes(header[8..12].try_into().ok()?);
            let kind = c_int::from_ne_bytes(header[12..16].try_into().ok()?);
            if len < CMSG_HEADER || len > rest.len() {
                self.rest = &[];
                return None;
            }
            self.rest = &rest[cmsg_align(len).min(rest.len())..];
            Some(Cmsg {
                level,
                kind,
                data: &rest[CMSG_HEADER..len],
            })
        }
    }

    /// An int cmsg (IP_TTL, IPV6_HOPLIMIT) as a u8. None when short or outside 0..=255.
    pub(crate) fn cmsg_int(data: &[u8]) -> Option<u8> {
        let value = c_int::from_ne_bytes(data.get(..4)?.try_into().ok()?);
        u8::try_from(value).ok()
    }

    /// The list getifaddrs returned; freed (freeifaddrs) on drop.
    pub(crate) struct IfAddrList {
        head: *mut IfAddrs,
    }

    impl IfAddrList {
        pub(crate) fn get() -> io::Result<IfAddrList> {
            let mut head: *mut IfAddrs = ptr::null_mut();
            // SAFETY: `head` is a live, writable pointer; getifaddrs stores the list it
            // allocated there (or leaves it on failure). The list is ours until freeifaddrs.
            check(unsafe { c::getifaddrs(&raw mut head) })?;
            Ok(IfAddrList { head })
        }

        pub(crate) fn iter(&self) -> IfAddrIter<'_> {
            IfAddrIter {
                next: self.head,
                _list: PhantomData,
            }
        }
    }

    impl Drop for IfAddrList {
        fn drop(&mut self) {
            if !self.head.is_null() {
                // SAFETY: `head` came from getifaddrs and is freed exactly once, here; no
                // `IfAddrEntry` borrowing the list outlives it.
                unsafe { c::freeifaddrs(self.head) };
            }
        }
    }

    /// One getifaddrs entry.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct IfAddrEntry<'a> {
        pub(crate) name: &'a CStr,
        pub(crate) flags: c_uint,
        /// The family of ifa_addr (AF_INET, AF_INET6, AF_PACKET, ...); AF_UNSPEC when null.
        pub(crate) family: u16,
        /// ifa_addr when it is an IPv4 or IPv6 address.
        pub(crate) addr: Option<SocketAddr>,
    }

    pub(crate) struct IfAddrIter<'a> {
        next: *const IfAddrs,
        _list: PhantomData<&'a IfAddrList>,
    }

    impl<'a> Iterator for IfAddrIter<'a> {
        type Item = IfAddrEntry<'a>;

        fn next(&mut self) -> Option<IfAddrEntry<'a>> {
            if self.next.is_null() {
                return None;
            }
            // SAFETY: `self.next` is a node of the list getifaddrs returned, which the borrowed
            // `IfAddrList` keeps alive for 'a; glibc links the nodes through ifa_next and ends
            // the list with null.
            let node = unsafe { &*self.next };
            self.next = node.next;
            let name = if node.name.is_null() {
                c""
            } else {
                // SAFETY: a non-null ifa_name points to a NUL-terminated name inside the same
                // allocation, alive for 'a.
                unsafe { CStr::from_ptr(node.name) }
            };
            let (family, addr) = if node.addr.is_null() {
                (AF_UNSPEC, None)
            } else {
                // SAFETY: a non-null ifa_addr points to a socket address, which starts with its
                // u16 family; read_unaligned has no alignment requirement.
                let family = unsafe { node.addr.cast::<u16>().read_unaligned() };
                let size = match c_int::from(family) {
                    AF_INET => SOCKADDR_IN_LEN,
                    AF_INET6 => SOCKADDR_IN6_LEN,
                    _ => 0,
                };
                let mut bytes = [0u8; SOCKADDR_IN6_LEN];
                // SAFETY: glibc stores a whole sockaddr_in (16 bytes) for AF_INET entries and a
                // whole sockaddr_in6 (28 bytes) for AF_INET6 ones; `size` is that size or 0, and
                // `bytes` has room for 28.
                unsafe {
                    ptr::copy_nonoverlapping(node.addr.cast::<u8>(), bytes.as_mut_ptr(), size)
                };
                (family, sockaddr_decode(&bytes[..size]))
            };
            Some(IfAddrEntry {
                name,
                flags: node.flags,
                family,
                addr,
            })
        }
    }
}

#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
mod tests {
    use std::ffi::c_int;
    use std::fs;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::Instant;

    use super::icmp::{self, QueuedError};
    use super::sys::{self, SockExtendedErr};
    use super::*;

    const LOCAL_V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const LOCAL_V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
    const PING_GROUP_RANGE: &str = "/proc/sys/net/ipv4/ping_group_range";

    // ---- Helpers

    /// One control message as the kernel lays it out (CMSG_SPACE bytes).
    fn cmsg(level: c_int, kind: c_int, data: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; sys::cmsg_space(data.len())];
        out[..8].copy_from_slice(&(sys::CMSG_HEADER + data.len()).to_ne_bytes());
        out[8..12].copy_from_slice(&level.to_ne_bytes());
        out[12..16].copy_from_slice(&kind.to_ne_bytes());
        out[16..16 + data.len()].copy_from_slice(data);
        out
    }

    fn extended_err(errno: i32, origin: u8, kind: u8, code: u8, info: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&u32::try_from(errno).unwrap().to_ne_bytes());
        out.extend_from_slice(&[origin, kind, code, 0]);
        out.extend_from_slice(&info.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out
    }

    fn sockaddr(ip: IpAddr) -> Vec<u8> {
        let (storage, len) = sys::sockaddr_encode(SocketAddr::new(ip, 0));
        storage.bytes[..len as usize].to_vec()
    }

    /// RFC 1071 checksum (`crate::checksum` is not written yet).
    fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = data
            .chunks(2)
            .map(|c| u32::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// UDP checksum with the IPv4 or IPv6 pseudo-header (0 is sent as 0xffff).
    fn udp_checksum(src: IpAddr, dst: IpAddr, segment: &[u8]) -> u16 {
        let mut pseudo = Vec::new();
        match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                pseudo.extend_from_slice(&s.octets());
                pseudo.extend_from_slice(&d.octets());
                pseudo.extend_from_slice(&[0, 17]);
                pseudo.extend_from_slice(&u16::try_from(segment.len()).unwrap().to_be_bytes());
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                pseudo.extend_from_slice(&s.octets());
                pseudo.extend_from_slice(&d.octets());
                pseudo.extend_from_slice(&u32::try_from(segment.len()).unwrap().to_be_bytes());
                pseudo.extend_from_slice(&[0, 0, 0, 17]);
            }
            _ => panic!("mixed families"),
        }
        pseudo.extend_from_slice(segment);
        match checksum(&pseudo) {
            0 => 0xffff,
            c => c,
        }
    }

    fn udp_segment(src: IpAddr, dst: IpAddr, src_port: u16, payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(8 + payload.len()).unwrap();
        let mut udp = Vec::new();
        udp.extend_from_slice(&src_port.to_be_bytes());
        udp.extend_from_slice(&9u16.to_be_bytes());
        udp.extend_from_slice(&len.to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(payload);
        let c = udp_checksum(src, dst, &udp);
        udp[6..8].copy_from_slice(&c.to_be_bytes());
        udp
    }

    /// The effective gid and the supplementary groups from /proc/self/status.
    fn gids(status: &str) -> Vec<u64> {
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .unwrap_or("")
                .to_owned()
        };
        let egid = field("Gid:").split_whitespace().nth(1).map(str::to_owned);
        egid.into_iter()
            .chain(field("Groups:").split_whitespace().map(str::to_owned))
            .map(|g| g.parse().unwrap())
            .collect()
    }

    /// The ping socket check of the kernel (ping_init_sock): the effective gid or a
    /// supplementary group is inside the range.
    fn group_range_allows(range: &str, status: &str) -> bool {
        let bounds: Vec<u64> = range
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        gids(status)
            .iter()
            .any(|g| (bounds[0]..=bounds[1]).contains(g))
    }

    fn read_number(path: &str) -> u8 {
        fs::read_to_string(path).unwrap().trim().parse().unwrap()
    }

    fn open_ping(family: IpFamily) -> Option<PingSocket> {
        match PingSocket::open(family) {
            Ok(socket) => Some(socket),
            Err(e) if e.raw_os_error() == Some(sys::EACCES) => {
                eprintln!("skipped: ping sockets are not allowed (net.ipv4.ping_group_range)");
                None
            }
            Err(e) if e.raw_os_error() == Some(sys::EAFNOSUPPORT) => {
                eprintln!("skipped: no {family:?} ping socket on this system");
                None
            }
            Err(e) => panic!("{family:?} ping socket: {e}"),
        }
    }

    fn assert_reply(outcome: EchoOutcome, to: IpAddr) {
        match outcome {
            EchoOutcome::Reply { from, ttl } => {
                assert_eq!(from, to);
                assert!(ttl.is_some_and(|t| t > 0), "ttl {ttl:?}");
            }
            other => panic!("expected a reply from {to}, got {other:?}"),
        }
    }

    // ---- Pure

    #[test]
    fn echo_request_and_reply_bytes() {
        assert_eq!(
            icmp::echo_request(IpFamily::V4, 0x1234, b"ab"),
            [8, 0, 0, 0, 0, 0, 0x12, 0x34, b'a', b'b']
        );
        assert_eq!(
            icmp::echo_request(IpFamily::V6, 1, &[]),
            [128, 0, 0, 0, 0, 0, 0, 1]
        );
        let reply_v4 = [0, 0, 0xab, 0xcd, 0, 7, 0x12, 0x34, 1];
        assert!(icmp::is_echo_reply(IpFamily::V4, &reply_v4, 0x1234));
        assert!(!icmp::is_echo_reply(IpFamily::V4, &reply_v4, 0x1235));
        assert!(!icmp::is_echo_reply(IpFamily::V6, &reply_v4, 0x1234));
        assert!(!icmp::is_echo_reply(IpFamily::V4, &reply_v4[..7], 0x1234));
        let request = icmp::echo_request(IpFamily::V4, 0x1234, &[]);
        assert!(!icmp::is_echo_reply(IpFamily::V4, &request, 0x1234));
        assert!(icmp::is_echo_reply(
            IpFamily::V6,
            &[129, 0, 0, 0, 0, 0, 0, 9],
            9
        ));
    }

    #[test]
    fn cmsgs_are_iterated_by_their_aligned_length() {
        let mut control = cmsg(sys::SOL_IP, sys::IP_TTL, &57i32.to_ne_bytes());
        assert_eq!(control.len(), 24);
        let mut pktinfo = [0u8; 20];
        pktinfo[15] = 1;
        pktinfo[16] = 3;
        control.extend(cmsg(sys::SOL_IPV6, sys::IPV6_PKTINFO, &pktinfo));
        // A header cut short by MSG_CTRUNC ends the iteration.
        control.extend_from_slice(&[0xff; 10]);
        let all: Vec<_> = sys::cmsgs(&control).collect();
        assert_eq!(all.len(), 2);
        assert_eq!((all[0].level, all[0].kind), (sys::SOL_IP, sys::IP_TTL));
        assert_eq!(sys::cmsg_int(all[0].data), Some(57));
        assert_eq!(all[1].data, pktinfo);
        let info = sys::In6Pktinfo::from_bytes(all[1].data).unwrap();
        assert_eq!(Ipv6Addr::from(info.addr), Ipv6Addr::LOCALHOST);
        assert_eq!(info.ifindex, 3);
        assert_eq!(icmp::reply_ttl(&control), Some(57));
        assert_eq!(
            ipv6_cmsgs(&control),
            (None, Some(LOCAL_V6)),
            "IP_TTL is not an IPv6 hop limit"
        );

        assert_eq!(sys::cmsgs(&[]).count(), 0);
        // cmsg_len shorter than the header, or longer than the buffer: nothing.
        let mut short = cmsg(sys::SOL_IP, sys::IP_TTL, &[0; 4]);
        short[..8].copy_from_slice(&8usize.to_ne_bytes());
        assert_eq!(sys::cmsgs(&short).count(), 0);
        let mut long = cmsg(sys::SOL_IP, sys::IP_TTL, &[0; 4]);
        long[..8].copy_from_slice(&100usize.to_ne_bytes());
        assert_eq!(sys::cmsgs(&long).count(), 0);
        // The last message may end without its padding.
        let unpadded = &cmsg(sys::SOL_IPV6, sys::IPV6_HOPLIMIT, &[3, 0, 0, 0])[..20];
        assert_eq!(ipv6_cmsgs(unpadded), (Some(3), None));
        assert_eq!(sys::cmsg_int(&300i32.to_ne_bytes()), None);
        assert_eq!(sys::cmsg_int(&[1, 0]), None);
    }

    #[test]
    fn socket_addresses_round_trip() {
        let v4: SocketAddr = "192.168.1.2:5000".parse().unwrap();
        let bytes = sockaddr(v4.ip());
        assert_eq!(bytes.len(), 16);
        assert_eq!(&bytes[..2], &2u16.to_ne_bytes());
        let (storage, len) = sys::sockaddr_encode(v4);
        assert_eq!(&storage.bytes[2..8], &[0x13, 0x88, 192, 168, 1, 2]);
        assert_eq!(
            sys::sockaddr_decode(&storage.bytes[..len as usize]),
            Some(v4)
        );

        let v6 = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            258,
            0,
            7,
        ));
        let (storage, len) = sys::sockaddr_encode(v6);
        assert_eq!(len, 28);
        assert_eq!(&storage.bytes[2..4], &[1, 2]);
        assert_eq!(storage.bytes[8], 0xfe);
        assert_eq!(&storage.bytes[24..28], &7u32.to_ne_bytes());
        assert_eq!(sys::sockaddr_decode(&storage.bytes[..28]), Some(v6));

        assert_eq!(sys::sockaddr_decode(&storage.bytes[..20]), None);
        assert_eq!(sys::sockaddr_decode(&[0; 16]), None, "AF_UNSPEC");
        assert_eq!(sys::sockaddr_decode(&[17, 0, 0, 0, 0, 0, 0, 0]), None);
        assert_eq!(sys::sockaddr_decode(&[]), None);
    }

    #[test]
    fn poll_timeout_rounds_up_and_saturates() {
        assert_eq!(sys::poll_timeout_ms(None), -1);
        assert_eq!(sys::poll_timeout_ms(Some(Duration::ZERO)), 0);
        assert_eq!(sys::poll_timeout_ms(Some(Duration::from_nanos(1))), 1);
        assert_eq!(sys::poll_timeout_ms(Some(Duration::from_micros(1500))), 2);
        assert_eq!(
            sys::poll_timeout_ms(Some(Duration::from_secs(u64::MAX))),
            c_int::MAX
        );
    }

    #[test]
    fn error_queue_entries_are_parsed_and_matched_by_seq() {
        // IPv4 time exceeded from a router, about our seq 7.
        let mut data = extended_err(sys::EHOSTUNREACH, sys::SO_EE_ORIGIN_ICMP, 11, 0, 0);
        data.extend(sockaddr("10.0.0.1".parse().unwrap()));
        let control = cmsg(sys::SOL_IP, sys::IP_RECVERR, &data);
        let request = icmp::echo_request(IpFamily::V4, 7, b"payload");
        let queued = icmp::parse_queued_error(IpFamily::V4, &request[..8], &control).unwrap();
        assert_eq!(
            queued,
            QueuedError {
                ee: SockExtendedErr {
                    errno: 113,
                    origin: sys::SO_EE_ORIGIN_ICMP,
                    kind: 11,
                    code: 0,
                    pad: 0,
                    info: 0,
                    data: 0,
                },
                offender: Some("10.0.0.1".parse().unwrap()),
                seq: Some(7),
            }
        );
        assert_eq!(
            icmp::queued_error_outcome(&queued, 7).unwrap().unwrap(),
            EchoOutcome::TtlExpired {
                from: "10.0.0.1".parse().unwrap()
            }
        );
        assert!(
            icmp::queued_error_outcome(&queued, 8).is_none(),
            "other seq"
        );

        // IPv6 address unreachable.
        let mut data = extended_err(sys::EHOSTUNREACH, sys::SO_EE_ORIGIN_ICMP6, 1, 3, 0);
        data.extend(sockaddr("2001:db8::1".parse().unwrap()));
        let control = cmsg(sys::SOL_IPV6, sys::IPV6_RECVERR, &data);
        let request = icmp::echo_request(IpFamily::V6, 0xfffe, &[]);
        let queued = icmp::parse_queued_error(IpFamily::V6, &request, &control).unwrap();
        assert_eq!(queued.seq, Some(0xfffe));
        assert_eq!(
            icmp::queued_error_outcome(&queued, 0xfffe)
                .unwrap()
                .unwrap(),
            EchoOutcome::Unreachable {
                from: Some("2001:db8::1".parse().unwrap()),
                text: "Address unreachable".to_owned()
            }
        );

        // A local error (EMSGSIZE, ee_info = MTU): no data, no offender.
        let mut data = extended_err(sys::EMSGSIZE, sys::SO_EE_ORIGIN_LOCAL, 0, 0, 1400);
        data.extend_from_slice(&[0; 16]);
        let control = cmsg(sys::SOL_IP, sys::IP_RECVERR, &data);
        let queued = icmp::parse_queued_error(IpFamily::V4, &[], &control).unwrap();
        assert_eq!(
            (queued.seq, queued.offender, queued.ee.info),
            (None, None, 1400)
        );
        let error = icmp::queued_error_outcome(&queued, 1).unwrap().unwrap_err();
        assert_eq!(error.raw_os_error(), Some(sys::EMSGSIZE));

        // Other origins (timestamps, zerocopy) are ignored; no RECVERR cmsg is no entry.
        let data = extended_err(0, sys::SO_EE_ORIGIN_NONE, 0, 0, 0);
        let control = cmsg(sys::SOL_IP, sys::IP_RECVERR, &data);
        let queued = icmp::parse_queued_error(IpFamily::V4, &[], &control).unwrap();
        assert!(icmp::queued_error_outcome(&queued, 1).is_none());
        let control = cmsg(sys::SOL_IP, sys::IP_TTL, &[64, 0, 0, 0]);
        assert!(icmp::parse_queued_error(IpFamily::V4, &[], &control).is_none());
        // A queued echo request of the other family has no seq for us.
        let mut data = extended_err(sys::EHOSTUNREACH, sys::SO_EE_ORIGIN_ICMP, 3, 1, 0);
        data.extend(sockaddr("10.0.0.1".parse().unwrap()));
        let control = cmsg(sys::SOL_IP, sys::IP_RECVERR, &data);
        let v6_request = icmp::echo_request(IpFamily::V6, 5, &[]);
        let queued = icmp::parse_queued_error(IpFamily::V4, &v6_request, &control).unwrap();
        assert_eq!(queued.seq, None);
    }

    #[test]
    fn icmp_errors_map_to_outcomes_and_text() {
        let router: IpAddr = "192.0.2.1".parse().unwrap();
        let text = |v6, kind, code, info| icmp::icmp_text(v6, kind, code, info);
        let cases = [
            (false, 3, 0, 0, "Destination net unreachable"),
            (false, 3, 1, 0, "Destination host unreachable"),
            (false, 3, 3, 0, "Destination port unreachable"),
            (false, 3, 4, 1400, "Fragmentation needed (MTU 1400)"),
            (false, 3, 13, 0, "Communication administratively prohibited"),
            (false, 11, 1, 0, "Fragment reassembly time exceeded"),
            (false, 12, 0, 0, "Parameter problem"),
            (false, 3, 8, 0, "ICMP type 3 code 8"),
            (false, 42, 1, 0, "ICMP type 42 code 1"),
            (true, 1, 0, 0, "No route to destination"),
            (true, 1, 1, 0, "Communication administratively prohibited"),
            (true, 1, 3, 0, "Address unreachable"),
            (true, 1, 4, 0, "Port unreachable"),
            (true, 2, 0, 1280, "Packet too big (MTU 1280)"),
            (true, 3, 1, 0, "Fragment reassembly time exceeded"),
            (true, 4, 2, 0, "Parameter problem"),
            (true, 1, 9, 0, "ICMPv6 type 1 code 9"),
        ];
        for (v6, kind, code, info, expected) in cases {
            assert_eq!(
                text(v6, kind, code, info),
                expected,
                "v6 {v6} type {kind} code {code}"
            );
            assert_eq!(
                icmp::icmp_outcome(v6, kind, code, info, Some(router)),
                EchoOutcome::Unreachable {
                    from: Some(router),
                    text: expected.to_owned()
                }
            );
        }
        // TTL / hop limit exceeded in transit: TtlExpired, or Unreachable without an offender.
        for (v6, kind, expected) in [
            (false, 11, "Time to live exceeded"),
            (true, 3, "Hop limit exceeded"),
        ] {
            assert_eq!(
                icmp::icmp_outcome(v6, kind, 0, 0, Some(router)),
                EchoOutcome::TtlExpired { from: router }
            );
            assert_eq!(
                icmp::icmp_outcome(v6, kind, 0, 0, None),
                EchoOutcome::Unreachable {
                    from: None,
                    text: expected.to_owned()
                }
            );
        }
        // An ICMPv6 type 3 is not "time exceeded" for IPv4 (that is port unreachable's type).
        assert_eq!(
            icmp::icmp_outcome(false, 3, 0, 0, Some(router)),
            EchoOutcome::Unreachable {
                from: Some(router),
                text: "Destination net unreachable".to_owned()
            }
        );
        let icmp_errno = |n| icmp::is_icmp_errno(&io::Error::from_raw_os_error(n));
        assert!(icmp_errno(sys::EHOSTUNREACH) && icmp_errno(sys::EMSGSIZE));
        assert!(!icmp_errno(sys::EINVAL) && !icmp_errno(sys::EAGAIN));
    }

    #[test]
    fn uid_map_of_the_initial_user_namespace() {
        assert!(probe::is_initial_user_namespace(
            "         0          0 4294967295\n"
        ));
        assert!(probe::is_initial_user_namespace("0 0 4294967295"));
        assert!(probe::is_initial_user_namespace("0\t0\t4294967295\n\n"));
        assert!(!probe::is_initial_user_namespace(
            "         0       1000          1\n"
        ));
        assert!(!probe::is_initial_user_namespace(""));
        assert!(!probe::is_initial_user_namespace("0 0 4294967295\n1 1 1\n"));
        assert!(!probe::is_initial_user_namespace("0 0 4294967295 7\n"));
    }

    #[test]
    fn open_errors_map_to_reasons() {
        let err = io::Error::from_raw_os_error;
        let never = || -> bool { panic!("the namespace is read only for EPERM without APPIMAGE") };
        assert_eq!(
            probe::privileged_failure(&err(sys::EPERM), true, never),
            Reason::AppImage
        );
        assert_eq!(
            probe::privileged_failure(&err(sys::EPERM), false, || false),
            Reason::Namespace
        );
        assert_eq!(
            probe::privileged_failure(&err(sys::EPERM), false, || true),
            Reason::NoCapNetRaw
        );
        assert_eq!(
            probe::privileged_failure(&err(sys::EACCES), false, never),
            Reason::Sandbox
        );
        for errno in [
            sys::EAFNOSUPPORT,
            sys::EPROTONOSUPPORT,
            sys::ESOCKTNOSUPPORT,
        ] {
            assert_eq!(
                probe::privileged_failure(&err(errno), false, never),
                Reason::NotSupportedByOs
            );
        }
        assert_eq!(
            probe::privileged_failure(&err(sys::EINVAL), false, never),
            Reason::Os(err(sys::EINVAL).to_string())
        );

        let unavailable = Availability::Unavailable;
        let no_v6 = || -> io::Result<()> { panic!("v6 is tried only without v4 ping") };
        assert_eq!(
            probe::ping_availability(Ok(()), no_v6),
            Availability::Available
        );
        assert_eq!(
            probe::ping_availability(Err(err(sys::EACCES)), no_v6),
            unavailable(Reason::PingGroupRange)
        );
        assert_eq!(
            probe::ping_availability(Err(err(sys::EINVAL)), no_v6),
            unavailable(Reason::Os(err(sys::EINVAL).to_string()))
        );
        let no_v4 = || Err(err(sys::EAFNOSUPPORT));
        assert_eq!(
            probe::ping_availability(no_v4(), || Ok(())),
            Availability::Available
        );
        assert_eq!(
            probe::ping_availability(no_v4(), || Err(err(sys::EACCES))),
            unavailable(Reason::PingGroupRange)
        );
        assert_eq!(
            probe::ping_availability(Err(err(sys::EPROTONOSUPPORT)), || Err(err(
                sys::EAFNOSUPPORT
            ))),
            unavailable(Reason::NotSupportedByOs)
        );
    }

    #[test]
    fn sockets_are_send_and_sync() {
        fn check<T: Send + Sync>() {}
        check::<PingSocket>();
        check::<RawSocket>();
    }

    // ---- This computer (host namespace; sends only to 127.0.0.1 and ::1)

    #[test]
    fn interfaces_include_loopback() {
        let all = interfaces();
        let lo = all
            .iter()
            .find(|i| i.name == "lo")
            .expect("no lo interface");
        assert_eq!(lo.id, "lo");
        assert!(lo.addrs.contains(&LOCAL_V4), "{lo:?}");
        assert!(lo.is_loopback && lo.is_up, "{lo:?}");
        for (i, interface) in all.iter().enumerate() {
            assert!(
                all[..i].iter().all(|other| other.name != interface.name),
                "{} twice",
                interface.name
            );
            let mut addrs = interface.addrs.clone();
            addrs.dedup();
            assert_eq!(addrs.len(), interface.addrs.len(), "{interface:?}");
        }
    }

    #[test]
    fn capabilities_ping_matches_the_group_range() {
        let caps = capabilities();
        let range = fs::read_to_string(PING_GROUP_RANGE).unwrap();
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let expected = if group_range_allows(&range, &status) {
            Availability::Available
        } else {
            Availability::Unavailable(Reason::PingGroupRange)
        };
        assert_eq!(caps.ping, expected, "ping_group_range {}", range.trim());
        assert!(!caps.elevated);
        assert_eq!(caps.loopback_capture, caps.nic_capture);
        assert_eq!(
            caps.nic_capture_backend,
            (caps.nic_capture == Availability::Available)
                .then_some(crate::types::CaptureBackend::AfPacket)
        );
        eprintln!("capabilities here: {caps:?}");
    }

    #[test]
    fn ping_loopback_v4() {
        let Some(ping) = open_ping(IpFamily::V4) else {
            return;
        };
        let wait = Duration::from_secs(2);
        assert_reply(
            ping.echo(LOCAL_V4, 1, b"sockworker", None, false, wait)
                .unwrap(),
            LOCAL_V4,
        );
        assert_reply(
            ping.echo(LOCAL_V4, 2, b"sockworker", None, false, wait)
                .unwrap(),
            LOCAL_V4,
        );
        // TTL and don't-fragment are set per call.
        assert_reply(
            ping.echo(LOCAL_V4, 3, &[0xa5; 1000], Some(5), true, wait)
                .unwrap(),
            LOCAL_V4,
        );
        assert_reply(
            ping.echo(LOCAL_V4, 4, &[], None, false, wait).unwrap(),
            LOCAL_V4,
        );
    }

    #[test]
    fn ping_loopback_v6() {
        let Some(ping) = open_ping(IpFamily::V6) else {
            return;
        };
        let wait = Duration::from_secs(2);
        let first = ping.echo(LOCAL_V6, 1, b"sockworker", None, false, wait);
        if matches!(first, Err(_) | Ok(EchoOutcome::Unreachable { .. })) {
            eprintln!("skipped: ::1 is not available here ({first:?})");
            return;
        }
        assert_reply(first.unwrap(), LOCAL_V6);
        assert_reply(
            ping.echo(LOCAL_V6, 2, b"sockworker", Some(3), false, wait)
                .unwrap(),
            LOCAL_V6,
        );
    }

    #[test]
    fn family_mismatch_is_invalid_input() {
        let error = RawSocket::open(IpFamily::V4, 1, Some(LOCAL_V6), false)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let Some(ping) = open_ping(IpFamily::V4) else {
            return;
        };
        let error = ping
            .echo(LOCAL_V6, 1, &[], None, false, Duration::from_secs(1))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn ping_after_wake_is_interrupted_at_once() {
        let Some(ping) = open_ping(IpFamily::V4) else {
            return;
        };
        let wait = Duration::from_secs(2);
        assert_reply(
            ping.echo(LOCAL_V4, 1, b"x", None, false, wait).unwrap(),
            LOCAL_V4,
        );
        ping.wake();
        let start = Instant::now();
        let error = ping.echo(LOCAL_V4, 2, b"x", None, false, wait).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert!(start.elapsed() < Duration::from_millis(100));
    }

    // ---- Privileged: only inside the namespace of scripts/test-linux-privileged.sh

    /// The script sets SOCKWORKER_NETNS=1 inside `unshare -rn`; both must hold.
    fn in_test_namespace(test: &str) -> bool {
        let netns = std::env::var("SOCKWORKER_NETNS").is_ok_and(|v| v == "1");
        let initial = fs::read_to_string("/proc/self/uid_map")
            .map_or(true, |map| probe::is_initial_user_namespace(&map));
        if netns && !initial {
            return true;
        }
        eprintln!("skipped {test}: run scripts/test-linux-privileged.sh (unshare -rn)");
        false
    }

    /// The kernel's overflow gid, which /proc shows for ids not mapped into this namespace.
    fn overflow_gid() -> String {
        fs::read_to_string("/proc/sys/kernel/overflowgid")
            .unwrap()
            .trim()
            .to_owned()
    }

    /// Lets this process's gid open ping sockets in the test namespace. Inside `unshare -rn`
    /// only gid 0 is mapped, so the namespace default ("1 0", shown as "65534 65534") cannot
    /// be written back; the namespace ends with the test run.
    struct PingAllowed {
        original: String,
    }

    impl PingAllowed {
        fn enable() -> PingAllowed {
            let original = fs::read_to_string(PING_GROUP_RANGE).unwrap();
            let status = fs::read_to_string("/proc/self/status").unwrap();
            let egid = gids(&status)[0];
            fs::write(PING_GROUP_RANGE, format!("{egid} {egid}\n"))
                .expect("write ping_group_range in the test namespace");
            PingAllowed { original }
        }
    }

    impl Drop for PingAllowed {
        fn drop(&mut self) {
            if let Err(e) = fs::write(PING_GROUP_RANGE, &self.original) {
                eprintln!(
                    "note: ping_group_range stays changed in this test namespace ({:?} cannot be \
                     written back: {e})",
                    self.original.trim()
                );
            }
        }
    }

    /// Runs `f` on a thread moved into a new, empty network namespace (lo down, ping_group_range
    /// "1 0"), which goes away with the thread.
    fn in_fresh_netns<T: Send>(f: impl FnOnce() -> T + Send) -> T {
        unsafe extern "C" {
            fn unshare(flags: c_int) -> c_int;
        }
        const CLONE_NEWNET: c_int = 0x4000_0000;
        thread::scope(|scope| {
            scope
                .spawn(|| {
                    // SAFETY: a plain value, no memory of ours. CLONE_NEWNET moves only the
                    // calling thread (this one, which ends after `f`) into a new network
                    // namespace; unlike CLONE_NEWUSER it is allowed in a multi-threaded process.
                    let result = unsafe { unshare(CLONE_NEWNET) };
                    assert_eq!(result, 0, "unshare: {}", io::Error::last_os_error());
                    f()
                })
                .join()
                .unwrap()
        })
    }

    /// Receives on `socket` until `wanted` accepts a packet; fails after 5 s (a watchdog wakes
    /// the socket).
    fn recv_until(
        socket: &Arc<RawSocket>,
        mut wanted: impl FnMut(&RawRecv, &[u8]) -> bool,
    ) -> (RawRecv, Vec<u8>) {
        let (done, done_rx) = mpsc::channel::<()>();
        let watchdog = {
            let socket = Arc::clone(socket);
            thread::spawn(move || {
                if done_rx.recv_timeout(Duration::from_secs(5))
                    == Err(mpsc::RecvTimeoutError::Timeout)
                {
                    socket.wake();
                }
            })
        };
        let mut buf = vec![0u8; 65536];
        let found = loop {
            let got = socket
                .recv(&mut buf)
                .unwrap()
                .expect("no matching packet within 5 s");
            if wanted(&got, &buf[..got.len]) {
                break (got, buf[..got.len].to_vec());
            }
        };
        done.send(()).unwrap();
        watchdog.join().unwrap();
        found
    }

    /// An address on the script's dummy0 (198.18.0.1/24) that nobody answers.
    const SILENT_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2));

    fn assert_dummy0() {
        let all = interfaces();
        let dummy = all.iter().find(|i| i.name == "dummy0");
        assert!(
            dummy.is_some_and(|d| d.is_up && d.addrs.contains(&"198.18.0.1".parse().unwrap())),
            "the script creates dummy0 with 198.18.0.1/24: {all:?}"
        );
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_raw_v4_icmp_echo_has_the_ip_header() {
        if !in_test_namespace("privileged_raw_v4_icmp_echo_has_the_ip_header") {
            return;
        }
        let socket = Arc::new(RawSocket::open(IpFamily::V4, 1, None, false).unwrap());
        let mut packet = vec![8, 0, 0, 0, 0x51, 0x57, 0x01, 0x02];
        packet.extend_from_slice(b"raw v4");
        let c = checksum(&packet);
        packet[2..4].copy_from_slice(&c.to_be_bytes());
        assert_eq!(socket.send_to(&packet, LOCAL_V4).unwrap(), packet.len());
        let ttl = read_number("/proc/sys/net/ipv4/ip_default_ttl");
        let ours = |kind: u8| {
            move |_: &RawRecv, d: &[u8]| {
                let ihl = usize::from(d[0] & 0xf) * 4;
                d.len() >= ihl + 8 && d[ihl] == kind && d[ihl + 4..ihl + 8] == [0x51, 0x57, 1, 2]
            }
        };
        // The request comes back through lo first, then the kernel's reply.
        for kind in [8, 0] {
            let (got, data) = recv_until(&socket, ours(kind));
            assert_eq!(data[0] >> 4, 4, "starts with the IPv4 header");
            assert_eq!(data[9], 1, "protocol ICMP");
            assert_eq!(got.len, 20 + packet.len());
            assert_eq!((got.from, got.to), (LOCAL_V4, Some(LOCAL_V4)));
            assert_eq!(got.hop_limit, Some(ttl));
            if kind == 8 {
                assert_eq!(data[20..], packet[..]);
            }
            assert_eq!(checksum(&data[20..]), 0);
        }
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_raw_v6_icmpv6_echo_has_no_ip_header() {
        if !in_test_namespace("privileged_raw_v6_icmpv6_echo_has_no_ip_header") {
            return;
        }
        let socket = Arc::new(RawSocket::open(IpFamily::V6, 58, None, false).unwrap());
        // The kernel computes the ICMPv6 checksum (RFC 3542).
        let mut packet = vec![128, 0, 0, 0, 0x51, 0x57, 0x03, 0x04];
        packet.extend_from_slice(b"raw v6");
        assert_eq!(socket.send_to(&packet, LOCAL_V6).unwrap(), packet.len());
        let hops = read_number("/proc/sys/net/ipv6/conf/lo/hop_limit");
        for kind in [128, 129] {
            let (got, data) = recv_until(&socket, |_, d| {
                d.len() >= 8 && d[0] == kind && d[4..8] == [0x51, 0x57, 3, 4]
            });
            assert_eq!(got.len, packet.len(), "no IPv6 header");
            assert_eq!((got.from, got.to), (LOCAL_V6, Some(LOCAL_V6)));
            assert_eq!(got.hop_limit, Some(hops));
            assert_eq!(data[4..], packet[4..]);
        }
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_raw_v4_header_included_udp() {
        if !in_test_namespace("privileged_raw_v4_header_included_udp") {
            return;
        }
        let receiver = Arc::new(RawSocket::open(IpFamily::V4, 17, None, false).unwrap());
        let sender = RawSocket::open(IpFamily::V4, 17, None, true).unwrap();
        let udp = udp_segment(LOCAL_V4, LOCAL_V4, 40001, b"hdrincl v4");
        // Total length, id and header checksum 0: the kernel fills them.
        let mut packet = vec![
            0x45, 0, 0, 0, 0, 0, 0x40, 0, 33, 17, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1,
        ];
        packet.extend_from_slice(&udp);
        assert_eq!(sender.send_to(&packet, LOCAL_V4).unwrap(), packet.len());
        let (got, data) = recv_until(&receiver, |_, d| {
            d.len() >= 28 && d[9] == 17 && d[20..22] == 40001u16.to_be_bytes()
        });
        assert_eq!(
            (got.from, got.to, got.hop_limit),
            (LOCAL_V4, Some(LOCAL_V4), Some(33))
        );
        assert_eq!(data.len(), packet.len());
        assert_eq!(
            usize::from(u16::from_be_bytes([data[2], data[3]])),
            packet.len()
        );
        assert_eq!(
            checksum(&data[..20]),
            0,
            "the kernel filled the header checksum"
        );
        assert_eq!(data[20..], udp[..]);
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_raw_v6_header_included_udp() {
        if !in_test_namespace("privileged_raw_v6_header_included_udp") {
            return;
        }
        let receiver = Arc::new(RawSocket::open(IpFamily::V6, 17, None, false).unwrap());
        let sender = RawSocket::open(IpFamily::V6, 17, None, true).unwrap();
        let udp = udp_segment(LOCAL_V6, LOCAL_V6, 40002, b"hdrincl v6");
        // IPv6 HDRINCL: the kernel fills nothing.
        let mut packet = vec![0x60, 0, 0, 0];
        packet.extend_from_slice(&u16::try_from(udp.len()).unwrap().to_be_bytes());
        packet.extend_from_slice(&[17, 42]);
        packet.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet.extend_from_slice(&udp);
        assert_eq!(sender.send_to(&packet, LOCAL_V6).unwrap(), packet.len());
        let (got, data) = recv_until(&receiver, |_, d| {
            d.len() >= 8 && d[..2] == 40002u16.to_be_bytes()
        });
        assert_eq!(
            (got.from, got.to, got.hop_limit),
            (LOCAL_V6, Some(LOCAL_V6), Some(42))
        );
        assert_eq!(data, udp, "the UDP segment without the IPv6 header");
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_raw_v6_empty_payload_is_a_packet_not_a_wake() {
        if !in_test_namespace("privileged_raw_v6_empty_payload_is_a_packet_not_a_wake") {
            return;
        }
        // Protocol 253 (experimental): only this test's packet arrives.
        let receiver = Arc::new(RawSocket::open(IpFamily::V6, 253, None, false).unwrap());
        let sender = RawSocket::open(IpFamily::V6, 253, None, true).unwrap();
        // An IPv6 header alone: payload length 0, next header 253, hop limit 7.
        let mut packet = vec![0x60, 0, 0, 0, 0, 0, 253, 7];
        packet.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        assert_eq!(sender.send_to(&packet, LOCAL_V6).unwrap(), packet.len());
        let (got, data) = recv_until(&receiver, |_, _| true);
        assert_eq!(
            got,
            RawRecv {
                len: 0,
                from: LOCAL_V6,
                hop_limit: Some(7),
                to: Some(LOCAL_V6),
            }
        );
        assert!(data.is_empty());
        receiver.wake();
        let mut buf = [0u8; 64];
        assert_eq!(
            receiver.recv(&mut buf).unwrap(),
            None,
            "a wake is still a wake"
        );
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_raw_wake_ends_a_blocked_recv() {
        if !in_test_namespace("privileged_raw_wake_ends_a_blocked_recv") {
            return;
        }
        for family in [IpFamily::V4, IpFamily::V6] {
            // Protocol 253 (experimental): nothing arrives.
            let socket = Arc::new(RawSocket::open(family, 253, None, false).unwrap());
            let (returned, returned_rx) = mpsc::channel();
            let reader = {
                let socket = Arc::clone(&socket);
                thread::spawn(move || {
                    let mut buf = vec![0u8; 65536];
                    let result = socket.recv(&mut buf);
                    returned.send(Instant::now()).unwrap();
                    result
                })
            };
            thread::sleep(Duration::from_millis(100));
            assert!(
                returned_rx.try_recv().is_err(),
                "recv returned before the wake"
            );
            let woken_at = Instant::now();
            socket.wake();
            let at = returned_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("recv not woken");
            let took = at.duration_since(woken_at);
            assert!(
                took < Duration::from_millis(100),
                "{family:?} woke after {took:?}"
            );
            assert_eq!(reader.join().unwrap().unwrap(), None);
            let mut buf = [0u8; 64];
            assert_eq!(
                socket.recv(&mut buf).unwrap(),
                None,
                "later recv returns at once"
            );
        }
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_ping_wake_interrupts_a_blocked_echo() {
        if !in_test_namespace("privileged_ping_wake_interrupts_a_blocked_echo") {
            return;
        }
        assert_dummy0();
        let _allowed = PingAllowed::enable();
        let ping = Arc::new(PingSocket::open(IpFamily::V4).unwrap());
        let (returned, returned_rx) = mpsc::channel();
        let pinger = {
            let ping = Arc::clone(&ping);
            thread::spawn(move || {
                let result = ping.echo(SILENT_V4, 1, &[0; 32], None, false, Duration::from_secs(5));
                returned.send(Instant::now()).unwrap();
                result
            })
        };
        thread::sleep(Duration::from_millis(100));
        assert!(
            returned_rx.try_recv().is_err(),
            "echo returned before the wake"
        );
        let woken_at = Instant::now();
        ping.wake();
        let at = returned_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("echo not woken");
        let took = at.duration_since(woken_at);
        assert!(took < Duration::from_millis(100), "woke after {took:?}");
        let error = pinger.join().unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        let error = ping
            .echo(SILENT_V4, 2, &[], None, false, Duration::from_secs(5))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_ping_silent_address_times_out() {
        if !in_test_namespace("privileged_ping_silent_address_times_out") {
            return;
        }
        assert_dummy0();
        let _allowed = PingAllowed::enable();
        let ping = PingSocket::open(IpFamily::V4).unwrap();
        let timeout = Duration::from_millis(300);
        let start = Instant::now();
        let outcome = ping
            .echo(SILENT_V4, 1, b"x", Some(9), true, timeout)
            .unwrap();
        let took = start.elapsed();
        assert_eq!(outcome, EchoOutcome::Timeout);
        assert!(took >= timeout && took < Duration::from_secs(2), "{took:?}");
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_ping_without_route_is_unreachable() {
        if !in_test_namespace("privileged_ping_without_route_is_unreachable") {
            return;
        }
        let _allowed = PingAllowed::enable();
        // The namespace has no default route.
        for (family, to) in [
            (IpFamily::V4, "203.0.113.1".parse::<IpAddr>().unwrap()),
            (IpFamily::V6, "2001:db8::1".parse().unwrap()),
        ] {
            let ping = PingSocket::open(family).unwrap();
            let outcome = ping
                .echo(to, 1, b"x", None, false, Duration::from_secs(1))
                .unwrap();
            assert_eq!(
                outcome,
                EchoOutcome::Unreachable {
                    from: None,
                    text: "Network unreachable".to_owned()
                },
                "{to}"
            );
        }
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_capabilities_in_the_namespace() {
        if !in_test_namespace("privileged_capabilities_in_the_namespace") {
            return;
        }
        let caps = capabilities();
        assert_eq!(caps.raw, Availability::Available);
        assert_eq!(caps.nic_capture, Availability::Available);
        assert_eq!(caps.loopback_capture, Availability::Available);
        assert_eq!(
            caps.nic_capture_backend,
            Some(crate::types::CaptureBackend::AfPacket)
        );
        assert!(!caps.elevated);
        // "1 0" cannot be written inside unshare -rn (only gid 0 is mapped: EINVAL), so the
        // ping check runs in a fresh network namespace, whose range is the kernel default.
        let (ping, range, status) = in_fresh_netns(|| {
            (
                capabilities().ping,
                fs::read_to_string(PING_GROUP_RANGE).unwrap(),
                fs::read_to_string("/proc/self/status").unwrap(),
            )
        });
        // The default "1 0" are host gids, not mapped here, so both show as the overflow gid
        // (and so do the unmapped supplementary groups in /proc/self/status).
        let overflow = overflow_gid();
        assert!(
            range.split_whitespace().all(|g| g == overflow),
            "fresh range {}",
            range.trim()
        );
        assert_eq!(gids(&status)[0], 0, "root in the namespace");
        assert_eq!(ping, Availability::Unavailable(Reason::PingGroupRange));
    }
}
