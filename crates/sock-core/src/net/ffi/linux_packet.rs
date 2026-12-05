//! Linux AF_PACKET capture, classic BPF and poll (ARCHITECTURE §2.3, §9.5).
//!
//! `CaptureHandle::start` opens `socket(AF_PACKET, SOCK_DGRAM, 0)` (protocol 0: nothing is
//! queued before bind), attaches a fixed classic BPF that drops the loopback interface's
//! outgoing copies, keeps IPv4 and IPv6 (IPv4 only for `CaptureSource::LoopbackV4`) and cuts
//! each packet to `snaplen`, asks for PACKET_AUXDATA and SO_TIMESTAMPNS, binds to the interface
//! with ETH_P_ALL and, when asked, joins PACKET_MR_PROMISC (the kernel leaves it when the socket
//! closes). SOCK_DGRAM delivers every packet from the IP header on, so packets are
//! `LinkType::Raw`; tun and WireGuard (ARPHRD_NONE) work the same.
//!
//! Packet fields
//! - `orig_len`: `tpacket_auxdata.tp_len`. The BPF return value trims the packet before
//!   recvmsg, so MSG_TRUNC would only give the trimmed length.
//! - `dir`: from `sockaddr_ll.sll_pkttype`. On the loopback interface every packet passes the
//!   socket twice (PACKET_OUTGOING, then as received). The BPF drops the outgoing copy in the
//!   kernel (`packet_dir` drops it again as a safety net), and the received one has no
//!   direction.
//! - `csum_offloaded`: TP_STATUS_CSUMNOTREADY (the checksum is filled in later by the NIC).
//!
//! Waking: AF_PACKET is woken neither by shutdown nor by close (measured), so the backend thread
//! waits in `poll([packet socket, wake pipe], CAPTURE_POLL_MS)`. `stop` and drop set a stop flag
//! and write one byte to the pipe; the thread checks the flag at every wake-up and per packet.
//! The descriptor is shared through `Arc` and closed only after the thread has been joined
//! (ARCHITECTURE §9.7).
//!
//! Layouts are those of 64-bit Linux, the same on x86_64 and aarch64 (checked with a C program
//! against the glibc and kernel UAPI headers on x86_64: linux/if_packet.h, linux/filter.h,
//! linux/if_ether.h, linux/if_arp.h, asm-generic/socket.h, net/if.h). On other Linux targets
//! `start` fails with `ErrorKind::Unsupported`.

use std::io;

use crate::types::{CaptureBackend, CaptureSource, CapturedPacket};

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use std::{
    ffi::{CString, c_int},
    io::{PipeReader, PipeWriter, Write},
    os::fd::{AsFd, OwnedFd},
    sync::Arc,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    thread::{self, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use super::linux_raw::sys::{self, PollFd};
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use crate::limits::{CAPTURE_POLL_MS, RAW_RCVBUF_BYTES};
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use crate::types::{Direction, LinkType};
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use pk::*;

/// A running capture: one AF_PACKET socket and its backend thread.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) struct CaptureHandle {
    shared: Arc<Shared>,
    /// Write end of the wake pipe; None once `finish` has run.
    wake: Option<PipeWriter>,
    /// None once `finish` has run.
    thread: Option<JoinHandle<io::Result<()>>>,
}

/// What the handle and the backend thread share. The socket closes when the last of them drops
/// it, which is after the thread has left poll and recvmsg.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
struct Shared {
    fd: OwnedFd,
    stop: AtomicBool,
    /// tp_drops summed over all PACKET_STATISTICS reads (each read resets the kernel counters).
    dropped: AtomicU64,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl CaptureHandle {
    /// Opens the socket and starts the backend thread; every packet goes to `on_packet` on that
    /// thread (the engine only copies and queues there).
    pub(crate) fn start(
        source: &CaptureSource,
        promiscuous: bool,
        snaplen: u32,
        on_packet: Box<dyn FnMut(CapturedPacket) + Send>,
    ) -> io::Result<CaptureHandle> {
        if snaplen == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the capture snaplen must be at least 1",
            ));
        }
        let (iface, v4_only) = match source {
            CaptureSource::Interface { id } => (id.clone(), false),
            CaptureSource::LoopbackV4 => (loopback_name(), true),
        };
        // Before the socket, so an unknown name is NotFound (ENODEV) with or without
        // CAP_NET_RAW.
        let ifindex = if_index(&iface)?;

        let fd = sys::socket(sys::AF_PACKET, sys::SOCK_DGRAM | sys::SOCK_CLOEXEC, 0)?;
        let program = filter_program(v4_only, snaplen);
        let fprog = SockFprog {
            len: u16::try_from(program.len()).expect("a short fixed program"),
            filter: program.as_ptr(),
        };
        sys::set_opt(fd.as_fd(), sys::SOL_SOCKET, SO_ATTACH_FILTER, &fprog)?;
        sys::set_int(fd.as_fd(), SOL_PACKET, PACKET_AUXDATA, 1)?;
        sys::set_int(fd.as_fd(), sys::SOL_SOCKET, SO_TIMESTAMPNS, 1)?;
        // The kernel caps it at net.core.rmem_max (no SO_RCVBUFFORCE).
        let rcvbuf = c_int::try_from(RAW_RCVBUF_BYTES).unwrap_or(c_int::MAX);
        sys::set_int(fd.as_fd(), sys::SOL_SOCKET, sys::SO_RCVBUF, rcvbuf)?;
        let addr = SockaddrLl {
            family: sys::AF_PACKET as u16,
            protocol: ETH_P_ALL.to_be(),
            ifindex,
            hatype: 0,
            pkttype: 0,
            halen: 0,
            addr: [0; 8],
        };
        // The interface may have gone away since if_nametoindex.
        sys::bind_as(fd.as_fd(), &addr).map_err(|e| {
            if e.raw_os_error() == Some(sys::ENODEV) {
                no_such_device()
            } else {
                e
            }
        })?;
        if promiscuous {
            let mreq = PacketMreq {
                ifindex,
                kind: PACKET_MR_PROMISC,
                alen: 0,
                address: [0; 8],
            };
            sys::set_opt(fd.as_fd(), SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq)?;
        }
        // bind to an interface that is down succeeds but leaves ENETDOWN as the socket error
        // (packet_do_bind); fail here instead of in the thread. Reading SO_ERROR clears it.
        let pending = sys::get_int(fd.as_fd(), sys::SOL_SOCKET, SO_ERROR)?;
        if pending != 0 {
            return Err(io::Error::from_raw_os_error(pending));
        }

        let (wake_rx, wake_tx) = io::pipe()?;
        let shared = Arc::new(Shared {
            fd,
            stop: AtomicBool::new(false),
            dropped: AtomicU64::new(0),
        });
        let thread = {
            let shared = Arc::clone(&shared);
            let mut on_packet = on_packet;
            thread::Builder::new()
                .name(format!("sock-cap-{iface}"))
                .spawn(move || run(&shared, &wake_rx, &iface, snaplen, &mut *on_packet))?
        };
        Ok(CaptureHandle {
            shared,
            wake: Some(wake_tx),
            thread: Some(thread),
        })
    }

    pub(crate) fn backend(&self) -> CaptureBackend {
        CaptureBackend::AfPacket
    }

    /// Packets the kernel dropped since the start (PACKET_STATISTICS tp_drops, summed: each
    /// read resets the kernel counter). When the read fails, the total so far.
    pub(crate) fn kernel_dropped(&self) -> Option<u64> {
        let mut stats = [0u8; size_of::<TpacketStats>()];
        if let Ok(len) = sys::get_opt_bytes(
            self.shared.fd.as_fd(),
            SOL_PACKET,
            PACKET_STATISTICS,
            &mut stats,
        ) && let Some(drops) = stats_drops(&stats[..len])
        {
            let drops = u64::from(drops);
            return Some(self.shared.dropped.fetch_add(drops, Ordering::SeqCst) + drops);
        }
        Some(self.shared.dropped.load(Ordering::SeqCst))
    }

    /// The backend thread ended on its own (an error); `stop` returns that error.
    pub(crate) fn is_finished(&self) -> bool {
        self.thread.as_ref().is_some_and(JoinHandle::is_finished)
    }

    /// Stops (wake pipe), joins, and returns the error that ended the capture early, if any.
    pub(crate) fn stop(mut self) -> io::Result<()> {
        self.finish()
    }

    fn finish(&mut self) -> io::Result<()> {
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(mut wake) = self.wake.take() {
            // Fails only when the thread has already ended and closed the read end.
            let _ = wake.write_all(&[1]);
        }
        thread
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("the capture thread panicked")))
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl Drop for CaptureHandle {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

/// The backend thread: waits in poll and reads until the stop flag is set or an error ends it.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn run(
    shared: &Shared,
    wake: &PipeReader,
    iface: &str,
    snaplen: u32,
    on_packet: &mut dyn FnMut(CapturedPacket),
) -> io::Result<()> {
    let stopped = || shared.stop.load(Ordering::SeqCst);
    let mut buf = vec![0u8; snaplen as usize];
    // sockaddr_ll is 20 bytes; the kernel may report up to 32 hardware address bytes.
    let mut name = [0u8; 64];
    let mut control = [0u8; CONTROL_BUFFER];
    let timeout = c_int::try_from(CAPTURE_POLL_MS).unwrap_or(c_int::MAX);
    loop {
        if stopped() {
            return Ok(());
        }
        let mut fds = [
            PollFd::new(shared.fd.as_fd(), sys::POLLIN),
            PollFd::new(wake.as_fd(), sys::POLLIN),
        ];
        match sys::poll(&mut fds, timeout) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
        if stopped() {
            return Ok(());
        }
        let revents = fds[0].revents;
        if revents & sys::POLLNVAL != 0 {
            return Err(io::Error::other(
                "the capture socket is not open (POLLNVAL)",
            ));
        }
        // POLLERR: a pending socket error (ENETDOWN), which recvmsg returns.
        if revents & (sys::POLLIN | sys::POLLERR) == 0 {
            continue;
        }
        loop {
            if stopped() {
                return Ok(());
            }
            let got = match sys::recvmsg_name(
                shared.fd.as_fd(),
                &mut buf,
                &mut name,
                &mut control,
                sys::MSG_DONTWAIT,
            ) {
                Ok(got) => got,
                Err(e) if e.raw_os_error() == Some(sys::EAGAIN) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            let data = &buf[..got.len.min(buf.len())];
            if let Some(packet) = packet_from(
                data,
                &name[..got.name_len],
                &control[..got.control_len],
                iface,
            ) {
                on_packet(packet);
            }
        }
    }
}

/// One received packet as a `CapturedPacket`; None when it is dropped (the outgoing copy on
/// the loopback interface). `data` is what recvmsg stored, `name` the sockaddr_ll bytes and
/// `control` the filled control buffer.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn packet_from(data: &[u8], name: &[u8], control: &[u8], iface: &str) -> Option<CapturedPacket> {
    let dir = match parse_sockaddr_ll(name) {
        Some(link) => match packet_dir(link.hatype, link.pkttype) {
            Verdict::Keep(dir) => dir,
            Verdict::Drop => return None,
        },
        None => None,
    };
    let anc = parse_control(control);
    let received = u32::try_from(data.len()).unwrap_or(u32::MAX);
    Some(CapturedPacket {
        at: anc.at.unwrap_or_else(SystemTime::now),
        dir,
        iface: iface.to_owned(),
        link: LinkType::Raw,
        data: data.to_vec(),
        orig_len: anc.aux.map_or(received, |aux| aux.len),
        csum_offloaded: anc
            .aux
            .is_some_and(|aux| aux.status & TP_STATUS_CSUMNOTREADY != 0),
    })
}

/// What to do with a packet of this link type and packet type.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Keep(Option<Direction>),
    Drop,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn packet_dir(hatype: u16, pkttype: u8) -> Verdict {
    if hatype == ARPHRD_LOOPBACK {
        // Each loopback packet is seen as outgoing and again as received; keep it once.
        return if pkttype == PACKET_OUTGOING {
            Verdict::Drop
        } else {
            Verdict::Keep(None)
        };
    }
    Verdict::Keep(match pkttype {
        PACKET_OUTGOING => Some(Direction::Tx),
        PACKET_HOST | PACKET_BROADCAST | PACKET_MULTICAST | PACKET_OTHERHOST => Some(Direction::Rx),
        _ => None,
    })
}

/// The fields of a received sockaddr_ll that capture uses.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LinkInfo {
    ifindex: i32,
    hatype: u16,
    pkttype: u8,
}

/// A sockaddr_ll in OS form. None for another family or too few bytes.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn parse_sockaddr_ll(bytes: &[u8]) -> Option<LinkInfo> {
    let u16_at = |at: usize| Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?));
    let family = u16_at(0)?;
    if c_int::from(family) != sys::AF_PACKET {
        return None;
    }
    let at = SLL_IFINDEX;
    Some(LinkInfo {
        ifindex: i32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?),
        hatype: u16_at(SLL_HATYPE)?,
        pkttype: *bytes.get(SLL_PKTTYPE)?,
    })
}

/// The fields of tpacket_auxdata that capture uses.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Aux {
    status: u32,
    /// Length of the packet before the BPF trimmed it.
    len: u32,
}

/// The control messages of one packet.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Ancillary {
    at: Option<SystemTime>,
    aux: Option<Aux>,
}

/// PACKET_AUXDATA and SCM_TIMESTAMPNS from a filled control buffer; others are ignored.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn parse_control(control: &[u8]) -> Ancillary {
    let mut out = Ancillary::default();
    for cmsg in sys::cmsgs(control) {
        let u32_at = |at: usize| {
            Some(u32::from_ne_bytes(
                cmsg.data.get(at..at + 4)?.try_into().ok()?,
            ))
        };
        let i64_at = |at: usize| {
            Some(i64::from_ne_bytes(
                cmsg.data.get(at..at + 8)?.try_into().ok()?,
            ))
        };
        match (cmsg.level, cmsg.kind) {
            (SOL_PACKET, PACKET_AUXDATA) => {
                if let (Some(status), Some(len)) = (u32_at(AUX_STATUS), u32_at(AUX_LEN)) {
                    out.aux = Some(Aux { status, len });
                }
            }
            (sys::SOL_SOCKET, SCM_TIMESTAMPNS) => {
                out.at = match (i64_at(TS_SEC), i64_at(TS_NSEC)) {
                    (Some(sec), Some(nsec)) => timespec_time(sec, nsec),
                    _ => None,
                };
            }
            _ => {}
        }
    }
    out
}

/// A CLOCK_REALTIME timespec as a time; None before the epoch or with nanoseconds out of range.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn timespec_time(sec: i64, nsec: i64) -> Option<SystemTime> {
    let sec = u64::try_from(sec).ok()?;
    let nsec = u32::try_from(nsec).ok().filter(|n| *n < 1_000_000_000)?;
    UNIX_EPOCH.checked_add(Duration::new(sec, nsec))
}

/// tp_drops of a tpacket_stats read. None when short.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn stats_drops(bytes: &[u8]) -> Option<u32> {
    let at = STATS_DROPS;
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The fixed classic BPF. First, on the loopback interface (ancillary hatype), drop the
/// PACKET_OUTGOING copy (ancillary pkttype): every loopback packet passes the socket twice, and
/// dropping the outgoing copy here, in the kernel, means it takes no receive-buffer space and is
/// not counted in PACKET_STATISTICS tp_drops (`kernel_dropped`); `packet_dir` keeps its
/// user-space drop as a safety net. Then load the packet's protocol (the ancillary field,
/// already in host order), keep IPv4 and IPv6 (`v4_only`: IPv4) cut to `snaplen`, drop
/// everything else.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn filter_program(v4_only: bool, snaplen: u32) -> Vec<SockFilter> {
    let op = |code: u16, jt: u8, jf: u8, k: u32| SockFilter { code, jt, jf, k };
    let ancillary = |field: u32| op(BPF_LD | BPF_H | BPF_ABS, 0, 0, SKF_AD_OFF + field);
    let is = |value: u32, jt: u8, jf: u8| op(BPF_JMP | BPF_JEQ | BPF_K, jt, jf, value);
    let keep = op(BPF_RET | BPF_K, 0, 0, snaplen);
    let drop = op(BPF_RET | BPF_K, 0, 0, 0);
    // The protocol part starts at 4; its last instruction is `drop`.
    let protocol: Vec<SockFilter> = if v4_only {
        // 5: IPv4 → 6 (keep), else 7 (drop).
        vec![
            ancillary(SKF_AD_PROTOCOL),
            is(u32::from(ETH_P_IP), 0, 1),
            keep,
            drop,
        ]
    } else {
        // 5: IPv4 → 7 (keep), else 6. 6: IPv6 → 7, else 8 (drop).
        vec![
            ancillary(SKF_AD_PROTOCOL),
            is(u32::from(ETH_P_IP), 1, 0),
            is(u32::from(ETH_P_IPV6), 0, 1),
            keep,
            drop,
        ]
    };
    // 3 jumps to the final `drop`, the protocol part's last instruction: 3 + 1 + to_drop.
    let to_drop = u8::try_from(protocol.len() - 1).expect("a short fixed program");
    let mut program = vec![
        // 1: loopback → 2, else 4 (the protocol part).
        ancillary(SKF_AD_HATYPE),
        is(u32::from(ARPHRD_LOOPBACK), 0, 2),
        // 3: outgoing → the final drop, else 4.
        ancillary(SKF_AD_PKTTYPE),
        is(u32::from(PACKET_OUTGOING), to_drop, 0),
    ];
    program.extend(protocol);
    program
}

/// The loopback interface's name (the first `is_loopback` interface), "lo" when none is found.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn loopback_name() -> String {
    super::linux_raw::interfaces()
        .into_iter()
        .find(|i| i.is_loopback)
        .map_or_else(|| "lo".to_owned(), |i| i.name)
}

/// "No such device": `NotFound` carrying ENODEV. std gives ENODEV no `ErrorKind` (it is
/// `Uncategorized`), and the engine reports `NotFound` as `BadTarget` (ARCHITECTURE §9.6). The
/// text stays "No such device (os error 19)".
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn no_such_device() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        io::Error::from_raw_os_error(sys::ENODEV),
    )
}

/// if_nametoindex; an unknown name (or one with a NUL byte) is `NotFound` carrying ENODEV
/// (`no_such_device`).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn if_index(name: &str) -> io::Result<i32> {
    let name = CString::new(name).map_err(|_| no_such_device())?;
    // SAFETY: `name` is a live NUL-terminated string that if_nametoindex only reads during the
    // call; it returns the index or 0.
    let index = unsafe { if_nametoindex(name.as_ptr()) };
    match i32::try_from(index) {
        Ok(index) if index > 0 => Ok(index),
        _ => Err(no_such_device()),
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
unsafe extern "C" {
    /// unsigned int if_nametoindex(const char *ifname) (net/if.h)
    fn if_nametoindex(name: *const std::ffi::c_char) -> std::ffi::c_uint;
}

/// recvmsg control buffer: room for PACKET_AUXDATA (CMSG_SPACE 40) and SCM_TIMESTAMPNS (32).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const CONTROL_BUFFER: usize = 128;

/// AF_PACKET declarations, checked against the glibc and kernel UAPI headers (values in the
/// comments' files).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod pk {
    use std::ffi::c_int;
    use std::mem::{offset_of, size_of};

    use super::sys;

    // asm-generic/socket.h (64-bit: the _OLD values, timespec of two 64-bit fields).
    pub(super) const SO_ERROR: c_int = 4;
    pub(super) const SO_ATTACH_FILTER: c_int = 26;
    pub(super) const SO_TIMESTAMPNS: c_int = 35;
    pub(super) const SCM_TIMESTAMPNS: c_int = SO_TIMESTAMPNS;

    // linux/socket.h, linux/if_packet.h.
    pub(super) const SOL_PACKET: c_int = 263;
    pub(super) const PACKET_ADD_MEMBERSHIP: c_int = 1;
    pub(super) const PACKET_STATISTICS: c_int = 6;
    pub(super) const PACKET_AUXDATA: c_int = 8;
    pub(super) const PACKET_MR_PROMISC: u16 = 1;
    pub(super) const PACKET_HOST: u8 = 0;
    pub(super) const PACKET_BROADCAST: u8 = 1;
    pub(super) const PACKET_MULTICAST: u8 = 2;
    pub(super) const PACKET_OTHERHOST: u8 = 3;
    pub(super) const PACKET_OUTGOING: u8 = 4;
    pub(super) const TP_STATUS_CSUMNOTREADY: u32 = 0x8;

    // linux/if_ether.h, linux/if_arp.h.
    pub(super) const ETH_P_ALL: u16 = 0x0003;
    pub(super) const ETH_P_IP: u16 = 0x0800;
    pub(super) const ETH_P_IPV6: u16 = 0x86DD;
    pub(super) const ARPHRD_LOOPBACK: u16 = 772;

    // linux/filter.h, linux/bpf_common.h.
    pub(super) const BPF_LD: u16 = 0x00;
    pub(super) const BPF_H: u16 = 0x08;
    pub(super) const BPF_ABS: u16 = 0x20;
    pub(super) const BPF_JMP: u16 = 0x05;
    pub(super) const BPF_JEQ: u16 = 0x10;
    pub(super) const BPF_K: u16 = 0x00;
    pub(super) const BPF_RET: u16 = 0x06;
    /// SKF_AD_OFF (-0x1000) as the u32 `k` field.
    pub(super) const SKF_AD_OFF: u32 = 0xFFFF_F000;
    pub(super) const SKF_AD_PROTOCOL: u32 = 0;
    pub(super) const SKF_AD_PKTTYPE: u32 = 4;
    pub(super) const SKF_AD_HATYPE: u32 = 28;

    /// struct sockaddr_ll.
    #[repr(C)]
    pub(super) struct SockaddrLl {
        pub(super) family: u16,
        /// Network byte order.
        pub(super) protocol: u16,
        pub(super) ifindex: c_int,
        pub(super) hatype: u16,
        pub(super) pkttype: u8,
        pub(super) halen: u8,
        pub(super) addr: [u8; 8],
    }

    /// struct tpacket_auxdata.
    #[repr(C)]
    pub(super) struct TpacketAuxdata {
        pub(super) status: u32,
        pub(super) len: u32,
        pub(super) snaplen: u32,
        pub(super) mac: u16,
        pub(super) net: u16,
        pub(super) vlan_tci: u16,
        pub(super) vlan_tpid: u16,
    }

    /// struct tpacket_stats.
    #[repr(C)]
    pub(super) struct TpacketStats {
        pub(super) packets: u32,
        pub(super) drops: u32,
    }

    /// struct packet_mreq.
    #[repr(C)]
    pub(super) struct PacketMreq {
        pub(super) ifindex: c_int,
        pub(super) kind: u16,
        pub(super) alen: u16,
        pub(super) address: [u8; 8],
    }

    /// struct sock_filter.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct SockFilter {
        pub(super) code: u16,
        pub(super) jt: u8,
        pub(super) jf: u8,
        pub(super) k: u32,
    }

    /// struct sock_fprog.
    #[repr(C)]
    pub(super) struct SockFprog {
        pub(super) len: u16,
        pub(super) filter: *const SockFilter,
    }

    /// struct timespec (64-bit).
    #[repr(C)]
    pub(super) struct Timespec {
        pub(super) sec: i64,
        pub(super) nsec: i64,
    }

    // Byte offsets for parsing what the kernel wrote.
    pub(super) const SLL_IFINDEX: usize = offset_of!(SockaddrLl, ifindex);
    pub(super) const SLL_HATYPE: usize = offset_of!(SockaddrLl, hatype);
    pub(super) const SLL_PKTTYPE: usize = offset_of!(SockaddrLl, pkttype);
    pub(super) const AUX_STATUS: usize = offset_of!(TpacketAuxdata, status);
    pub(super) const AUX_LEN: usize = offset_of!(TpacketAuxdata, len);
    pub(super) const STATS_DROPS: usize = offset_of!(TpacketStats, drops);
    pub(super) const TS_SEC: usize = offset_of!(Timespec, sec);
    pub(super) const TS_NSEC: usize = offset_of!(Timespec, nsec);

    // Measured with a C program against the glibc and kernel UAPI headers on x86_64.
    const _: () = {
        assert!(size_of::<SockaddrLl>() == 20);
        assert!(offset_of!(SockaddrLl, protocol) == 2 && SLL_IFINDEX == 4);
        assert!(SLL_HATYPE == 8 && SLL_PKTTYPE == 10);
        assert!(offset_of!(SockaddrLl, halen) == 11 && offset_of!(SockaddrLl, addr) == 12);
        assert!(size_of::<TpacketAuxdata>() == 20);
        assert!(AUX_STATUS == 0 && AUX_LEN == 4);
        assert!(offset_of!(TpacketAuxdata, snaplen) == 8);
        assert!(offset_of!(TpacketAuxdata, mac) == 12 && offset_of!(TpacketAuxdata, net) == 14);
        assert!(offset_of!(TpacketAuxdata, vlan_tci) == 16);
        assert!(offset_of!(TpacketAuxdata, vlan_tpid) == 18);
        assert!(size_of::<TpacketStats>() == 8 && STATS_DROPS == 4);
        assert!(size_of::<PacketMreq>() == 16);
        assert!(offset_of!(PacketMreq, kind) == 4 && offset_of!(PacketMreq, alen) == 6);
        assert!(offset_of!(PacketMreq, address) == 8);
        assert!(size_of::<SockFilter>() == 8);
        assert!(offset_of!(SockFilter, jt) == 2 && offset_of!(SockFilter, jf) == 3);
        assert!(offset_of!(SockFilter, k) == 4);
        assert!(size_of::<SockFprog>() == 16 && offset_of!(SockFprog, filter) == 8);
        assert!(size_of::<Timespec>() == 16 && TS_SEC == 0 && TS_NSEC == 8);
        assert!(sys::AF_PACKET == 17 && sys::SOL_SOCKET == 1 && sys::SO_RCVBUF == 8);
        assert!(BPF_LD | BPF_H | BPF_ABS == 0x28);
        assert!(BPF_JMP | BPF_JEQ | BPF_K == 0x15);
        assert!(BPF_RET | BPF_K == 0x06);
    };
}

// ---- Other Linux targets: the same API, nothing supported.

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) struct CaptureHandle {
    never: std::convert::Infallible,
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
impl CaptureHandle {
    pub(crate) fn start(
        _source: &CaptureSource,
        _promiscuous: bool,
        _snaplen: u32,
        _on_packet: Box<dyn FnMut(CapturedPacket) + Send>,
    ) -> io::Result<CaptureHandle> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "AF_PACKET capture is implemented for x86_64 and aarch64 Linux only",
        ))
    }

    pub(crate) fn backend(&self) -> CaptureBackend {
        match self.never {}
    }

    pub(crate) fn kernel_dropped(&self) -> Option<u64> {
        match self.never {}
    }

    pub(crate) fn is_finished(&self) -> bool {
        match self.never {}
    }

    pub(crate) fn stop(self) -> io::Result<()> {
        match self.never {}
    }
}

#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
mod tests {
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
    use std::process::Command;
    use std::sync::mpsc;
    use std::time::Instant;

    use super::*;
    use crate::limits::CAPTURE_SNAPLEN;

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

    /// A sockaddr_ll as recvmsg stores it (Ethernet: 6 address bytes).
    fn sockaddr_ll(ifindex: i32, hatype: u16, pkttype: u8) -> Vec<u8> {
        let mut out = vec![0u8; 20];
        out[..2].copy_from_slice(&(sys::AF_PACKET as u16).to_ne_bytes());
        out[2..4].copy_from_slice(&ETH_P_IP.to_be_bytes());
        out[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        out[8..10].copy_from_slice(&hatype.to_ne_bytes());
        out[10] = pkttype;
        out[11] = 6;
        out[12..18].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
        out
    }

    fn auxdata(status: u32, len: u32, snaplen: u32) -> Vec<u8> {
        let mut out = vec![0u8; 20];
        out[..4].copy_from_slice(&status.to_ne_bytes());
        out[4..8].copy_from_slice(&len.to_ne_bytes());
        out[8..12].copy_from_slice(&snaplen.to_ne_bytes());
        out
    }

    fn timespec(sec: i64, nsec: i64) -> Vec<u8> {
        [sec.to_ne_bytes(), nsec.to_ne_bytes()].concat()
    }

    // ---- Pure

    /// The loopback check that starts every program: 3 jumps `to_drop` to the final `ret 0`.
    fn loopback_check(to_drop: u8) -> [(u16, u8, u8, u32); 4] {
        [
            (0x28, 0, 0, 0xFFFF_F000 + 28),
            (0x15, 0, 2, 772),
            (0x28, 0, 0, 0xFFFF_F000 + 4),
            (0x15, to_drop, 0, 4),
        ]
    }

    #[test]
    fn filter_program_keeps_ipv4_and_ipv6() {
        let ops: Vec<_> = filter_program(false, 1500)
            .iter()
            .map(|f| (f.code, f.jt, f.jf, f.k))
            .collect();
        let mut expected = loopback_check(4).to_vec();
        expected.extend([
            (0x28, 0, 0, 0xFFFF_F000),
            (0x15, 1, 0, 0x0800),
            (0x15, 0, 1, 0x86DD),
            (0x06, 0, 0, 1500),
            (0x06, 0, 0, 0),
        ]);
        assert_eq!(ops, expected);
    }

    #[test]
    fn filter_program_of_loopback_v4_keeps_ipv4_only() {
        let ops: Vec<_> = filter_program(true, CAPTURE_SNAPLEN)
            .iter()
            .map(|f| (f.code, f.jt, f.jf, f.k))
            .collect();
        let mut expected = loopback_check(3).to_vec();
        expected.extend([
            (0x28, 0, 0, 0xFFFF_F000),
            (0x15, 0, 1, 0x0800),
            (0x06, 0, 0, CAPTURE_SNAPLEN),
            (0x06, 0, 0, 0),
        ]);
        assert_eq!(ops, expected);
    }

    /// Runs a program of ancillary loads, `jeq #k` and `ret #k` on a packet's (hatype, pkttype,
    /// protocol), like the kernel's classic BPF; panics on anything else.
    fn run_filter(program: &[SockFilter], hatype: u16, pkttype: u8, protocol: u16) -> u32 {
        let (mut pc, mut a) = (0usize, 0u32);
        loop {
            let f = program[pc];
            pc += 1;
            match f.code {
                0x28 => {
                    a = match f.k.wrapping_sub(SKF_AD_OFF) {
                        SKF_AD_PROTOCOL => u32::from(protocol),
                        SKF_AD_PKTTYPE => u32::from(pkttype),
                        SKF_AD_HATYPE => u32::from(hatype),
                        k => panic!("ancillary field {k}"),
                    }
                }
                0x15 => pc += usize::from(if a == f.k { f.jt } else { f.jf }),
                0x06 => return f.k,
                code => panic!("opcode {code:#x}"),
            }
        }
    }

    #[test]
    fn filter_program_drops_loopback_outgoing_copies_in_the_kernel() {
        const ETHER: u16 = 1;
        const ETH_P_ARP: u16 = 0x0806;
        let both = filter_program(false, 1500);
        let v4 = filter_program(true, 1500);
        for program in [&both, &v4] {
            let run = |hatype, pkttype, protocol| run_filter(program, hatype, pkttype, protocol);
            assert_eq!(run(ARPHRD_LOOPBACK, PACKET_OUTGOING, ETH_P_IP), 0);
            assert_eq!(run(ARPHRD_LOOPBACK, PACKET_HOST, ETH_P_IP), 1500);
            assert_eq!(run(ETHER, PACKET_OUTGOING, ETH_P_IP), 1500);
            assert_eq!(run(ETHER, PACKET_OTHERHOST, ETH_P_IP), 1500);
            assert_eq!(run(ETHER, PACKET_HOST, ETH_P_ARP), 0);
        }
        assert_eq!(run_filter(&both, ETHER, PACKET_HOST, ETH_P_IPV6), 1500);
        assert_eq!(
            run_filter(&both, ARPHRD_LOOPBACK, PACKET_OUTGOING, ETH_P_IPV6),
            0
        );
        assert_eq!(run_filter(&v4, ETHER, PACKET_HOST, ETH_P_IPV6), 0);
        assert_eq!(run_filter(&v4, ARPHRD_LOOPBACK, PACKET_HOST, ETH_P_IPV6), 0);
    }

    #[test]
    fn sockaddr_ll_is_parsed() {
        assert_eq!(
            parse_sockaddr_ll(&sockaddr_ll(7, 1, PACKET_OTHERHOST)),
            Some(LinkInfo {
                ifindex: 7,
                hatype: 1,
                pkttype: PACKET_OTHERHOST,
            })
        );
        let mut inet = sockaddr_ll(7, 1, 0);
        inet[..2].copy_from_slice(&(sys::AF_INET as u16).to_ne_bytes());
        assert_eq!(parse_sockaddr_ll(&inet), None, "another family");
        assert_eq!(
            parse_sockaddr_ll(&sockaddr_ll(7, 1, 0)[..10]),
            None,
            "short"
        );
        assert_eq!(parse_sockaddr_ll(&[]), None);
    }

    #[test]
    fn auxdata_and_timestamp_cmsgs_are_parsed() {
        let control = [
            cmsg(SOL_PACKET, PACKET_AUXDATA, &auxdata(0x8 | 0x1, 1028, 100)),
            cmsg(
                sys::SOL_SOCKET,
                SCM_TIMESTAMPNS,
                &timespec(1_764_800_000, 123_456_789),
            ),
        ]
        .concat();
        assert_eq!(control.len(), 40 + 32);
        assert!(control.len() <= CONTROL_BUFFER);
        let anc = parse_control(&control);
        assert_eq!(
            anc.aux,
            Some(Aux {
                status: 0x9,
                len: 1028,
            })
        );
        assert_eq!(
            anc.at,
            Some(UNIX_EPOCH + Duration::new(1_764_800_000, 123_456_789))
        );

        // Other messages are skipped; bad timestamps and short auxdata are ignored.
        let control = [
            cmsg(sys::SOL_SOCKET, 29, &timespec(5, 0)),
            cmsg(sys::SOL_SOCKET, SCM_TIMESTAMPNS, &timespec(-1, 0)),
            cmsg(SOL_PACKET, PACKET_AUXDATA, &[0; 6]),
        ]
        .concat();
        assert_eq!(parse_control(&control), Ancillary::default());
        assert_eq!(timespec_time(1, 1_000_000_000), None);
        assert_eq!(parse_control(&[]), Ancillary::default());
    }

    #[test]
    fn pkttype_maps_to_direction() {
        const ETHER: u16 = 1;
        const NONE: u16 = 0xFFFE;
        let rx = Verdict::Keep(Some(Direction::Rx));
        assert_eq!(
            packet_dir(ETHER, PACKET_OUTGOING),
            Verdict::Keep(Some(Direction::Tx))
        );
        for pkttype in [
            PACKET_HOST,
            PACKET_BROADCAST,
            PACKET_MULTICAST,
            PACKET_OTHERHOST,
        ] {
            assert_eq!(packet_dir(ETHER, pkttype), rx);
            assert_eq!(packet_dir(NONE, pkttype), rx);
        }
        assert_eq!(packet_dir(ETHER, 5), Verdict::Keep(None), "PACKET_LOOPBACK");
        assert_eq!(packet_dir(ETHER, 7), Verdict::Keep(None), "PACKET_KERNEL");
        // Loopback: the outgoing copy is dropped, the received one has no direction.
        assert_eq!(packet_dir(ARPHRD_LOOPBACK, PACKET_OUTGOING), Verdict::Drop);
        assert_eq!(
            packet_dir(ARPHRD_LOOPBACK, PACKET_HOST),
            Verdict::Keep(None)
        );
    }

    #[test]
    fn packets_are_built_from_data_name_and_control() {
        let data = [0x45u8; 100];
        let control = cmsg(SOL_PACKET, PACKET_AUXDATA, &auxdata(0x8, 1028, 100));
        let p = packet_from(
            &data,
            &sockaddr_ll(3, 1, PACKET_OUTGOING),
            &control,
            "veth1",
        )
        .unwrap();
        assert_eq!(p.dir, Some(Direction::Tx));
        assert_eq!((p.iface.as_str(), p.link), ("veth1", LinkType::Raw));
        assert_eq!(
            (p.data.len(), p.orig_len, p.csum_offloaded),
            (100, 1028, true)
        );
        let age = SystemTime::now().duration_since(p.at).unwrap();
        assert!(age < Duration::from_secs(1), "no timestamp: now");

        // Without auxdata the received length is the original length.
        let p = packet_from(&data[..40], &sockaddr_ll(3, 1, PACKET_HOST), &[], "veth0").unwrap();
        assert_eq!(
            (p.orig_len, p.csum_offloaded, p.dir),
            (40, false, Some(Direction::Rx))
        );

        let lo = sockaddr_ll(1, ARPHRD_LOOPBACK, PACKET_OUTGOING);
        assert_eq!(packet_from(&data, &lo, &control, "lo"), None);
        assert_eq!(packet_from(&data, &[], &control, "lo").unwrap().dir, None);
    }

    #[test]
    fn statistics_drops_are_read() {
        let stats = [10u32.to_ne_bytes(), 3u32.to_ne_bytes()].concat();
        assert_eq!(stats_drops(&stats), Some(3));
        assert_eq!(stats_drops(&stats[..6]), None);
    }

    #[test]
    fn handle_is_send_and_sync() {
        fn check<T: Send + Sync>() {}
        check::<CaptureHandle>();
    }

    // ---- Normal (host)

    fn ignore_packets() -> Box<dyn FnMut(CapturedPacket) + Send> {
        Box::new(|_| {})
    }

    #[test]
    fn start_without_cap_net_raw_is_permission_denied() {
        match CaptureHandle::start(&CaptureSource::LoopbackV4, false, 128, ignore_packets()) {
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}"),
            // The runner has CAP_NET_RAW (only lo is captured, nothing is changed).
            Ok(handle) => handle.stop().unwrap(),
        }
    }

    #[test]
    fn unknown_interface_is_not_found() {
        for id in ["swnoif9", "a-name-longer-than-ifnamsiz", "nul\0name", ""] {
            let source = CaptureSource::Interface { id: id.to_owned() };
            let e = CaptureHandle::start(&source, false, 128, ignore_packets())
                .err()
                .unwrap();
            assert_eq!(e.kind(), io::ErrorKind::NotFound, "{id:?}: {e}");
            let inner = e
                .get_ref()
                .and_then(|i| i.downcast_ref::<io::Error>())
                .and_then(io::Error::raw_os_error);
            assert_eq!(inner, Some(sys::ENODEV), "{id:?}: {e}");
        }
    }

    #[test]
    fn zero_snaplen_is_invalid_input() {
        let e = CaptureHandle::start(&CaptureSource::LoopbackV4, false, 0, ignore_packets())
            .err()
            .unwrap();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    // ---- Privileged: only inside the namespace of scripts/test-linux-privileged.sh

    /// The script sets SOCKWORKER_NETNS=1 inside `unshare -rn`; both must hold.
    fn in_test_namespace(test: &str) -> bool {
        let netns = std::env::var("SOCKWORKER_NETNS").is_ok_and(|v| v == "1");
        // The initial user namespace maps the single line `0 0 4294967295`.
        let initial = fs::read_to_string("/proc/self/uid_map").map_or(true, |map| {
            let mut lines = map.lines().filter(|l| !l.trim().is_empty());
            match (lines.next(), lines.next()) {
                (Some(line), None) => line.split_whitespace().eq(["0", "0", "4294967295"]),
                _ => false,
            }
        });
        if netns && !initial {
            return true;
        }
        eprintln!("skipped {test}: run scripts/test-linux-privileged.sh (unshare -rn)");
        false
    }

    /// A capture whose packets go to the returned channel.
    fn capture(
        source: CaptureSource,
        promiscuous: bool,
        snaplen: u32,
    ) -> (CaptureHandle, mpsc::Receiver<CapturedPacket>) {
        let (tx, rx) = mpsc::channel();
        let on_packet = Box::new(move |p: CapturedPacket| {
            let _ = tx.send(p);
        });
        let handle = CaptureHandle::start(&source, promiscuous, snaplen, on_packet).unwrap();
        (handle, rx)
    }

    /// Waits for the packets in flight, stops the capture and returns what it saw.
    fn finish(handle: CaptureHandle, rx: &mpsc::Receiver<CapturedPacket>) -> Vec<CapturedPacket> {
        thread::sleep(Duration::from_millis(300));
        handle.stop().unwrap();
        rx.try_iter().collect()
    }

    fn interface(id: &str) -> CaptureSource {
        CaptureSource::Interface { id: id.to_owned() }
    }

    /// Destination address and UDP destination port of an IPv4 or IPv6 UDP packet.
    fn udp_dst(data: &[u8]) -> Option<(IpAddr, u16)> {
        let (dst, udp) = match data.first()? >> 4 {
            4 if *data.get(9)? == 17 => {
                let ihl = usize::from(data[0] & 0xf) * 4;
                let dst: [u8; 4] = data.get(16..20)?.try_into().ok()?;
                (IpAddr::from(dst), ihl)
            }
            6 if *data.get(6)? == 17 => {
                let dst: [u8; 16] = data.get(24..40)?.try_into().ok()?;
                (IpAddr::from(dst), 40)
            }
            _ => return None,
        };
        let port = u16::from_be_bytes(data.get(udp + 2..udp + 4)?.try_into().ok()?);
        Some((dst, port))
    }

    fn to(packets: &[CapturedPacket], addr: SocketAddr) -> Vec<&CapturedPacket> {
        packets
            .iter()
            .filter(|p| udp_dst(&p.data) == Some((addr.ip(), addr.port())))
            .collect()
    }

    fn ip(args: &[&str]) -> String {
        let out = Command::new("ip").args(args).output().expect("run ip");
        assert!(out.status.success(), "ip {args:?}: {out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// The promiscuity counter of `ip -d -o link show dev <name>` (`... promiscuity 1 ...`).
    /// A PACKET_MR_PROMISC membership raises the counter only: the PROMISC flag in `<...>`
    /// shows just what `ip link set promisc on` asked for (dev->gflags).
    fn promiscuity(name: &str) -> u32 {
        let line = ip(&["-d", "-o", "link", "show", "dev", name]);
        let mut words = line.split_whitespace();
        words
            .find(|w| *w == "promiscuity")
            .and_then(|_| words.next())
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("no promiscuity in {line:?}"))
    }

    fn assert_veth() {
        let all = super::super::linux_raw::interfaces();
        let up = |name: &str| all.iter().any(|i| i.name == name && i.is_up);
        assert!(
            up("veth0") && up("veth1"),
            "the script creates veth0 and veth1, both up: {all:?}"
        );
    }

    fn assert_recent(p: &CapturedPacket) {
        let now = SystemTime::now();
        let gap = now.duration_since(p.at).unwrap_or_else(|e| e.duration());
        assert!(gap < Duration::from_secs(1), "at {:?}, now {now:?}", p.at);
    }

    /// Deletes the interface when dropped (also when the test fails).
    struct DeleteLink(&'static str);

    impl Drop for DeleteLink {
        fn drop(&mut self) {
            let _ = Command::new("ip")
                .args(["link", "del", self.0])
                .stderr(std::process::Stdio::null())
                .status();
        }
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_capture_loopback_v4_sees_each_datagram_once() {
        if !in_test_namespace("privileged_capture_loopback_v4_sees_each_datagram_once") {
            return;
        }
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let receiver6 = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let dst = receiver.local_addr().unwrap();
        let dst6 = receiver6.local_addr().unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sender6 = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let payload = b"capture v4 #";

        let (handle, rx) = capture(CaptureSource::LoopbackV4, false, CAPTURE_SNAPLEN);
        assert_eq!(handle.backend(), CaptureBackend::AfPacket);
        for _ in 0..3 {
            sender.send_to(payload, dst).unwrap();
        }
        sender6.send_to(b"capture v6", dst6).unwrap();
        let packets = finish(handle, &rx);

        let ours = to(&packets, dst);
        assert_eq!(ours.len(), 3, "each datagram once: {packets:?}");
        for p in ours {
            assert_eq!(p.dir, None);
            assert_eq!((p.iface.as_str(), p.link), ("lo", LinkType::Raw));
            assert_eq!(p.data[0] >> 4, 4, "starts with the IPv4 header");
            assert_eq!(p.data.len(), 20 + 8 + payload.len());
            assert_eq!(p.orig_len as usize, p.data.len());
            assert_eq!(&p.data[28..], payload);
            assert_recent(p);
        }
        assert!(
            packets.iter().all(|p| p.data[0] >> 4 == 4),
            "LoopbackV4 keeps IPv4 only: {packets:?}"
        );

        // Interface "lo" also sees IPv6.
        let (handle, rx) = capture(interface("lo"), false, CAPTURE_SNAPLEN);
        sender6.send_to(b"capture v6", dst6).unwrap();
        let packets = finish(handle, &rx);
        let ours = to(&packets, dst6);
        assert_eq!(ours.len(), 1, "{packets:?}");
        assert_eq!(ours[0].data[0] >> 4, 6);
        assert_eq!(ours[0].dir, None);
        assert_eq!(ours[0].orig_len, 40 + 8 + 10);
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_capture_snaplen_cuts_and_keeps_the_original_length() {
        if !in_test_namespace("privileged_capture_snaplen_cuts_and_keeps_the_original_length") {
            return;
        }
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let dst = receiver.local_addr().unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (handle, rx) = capture(CaptureSource::LoopbackV4, false, 100);
        sender.send_to(&[0x5a; 1000], dst).unwrap();
        let packets = finish(handle, &rx);
        let ours = to(&packets, dst);
        assert_eq!(ours.len(), 1, "{packets:?}");
        assert_eq!(ours[0].data.len(), 100);
        assert_eq!(ours[0].orig_len, 1028);
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_capture_veth_directions_offload_and_ip_only() {
        if !in_test_namespace("privileged_capture_veth_directions_offload_and_ip_only") {
            return;
        }
        assert_veth();
        // 10.99.0.9: a permanent neighbour with a foreign MAC on veth1 (the script); 10.99.0.8
        // has no neighbour entry, so sending to it makes veth1 send an ARP request.
        let known: SocketAddr = "10.99.0.9:9999".parse().unwrap();
        let unknown: SocketAddr = "10.99.0.8:9999".parse().unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let (tx_side, tx_rx) = capture(interface("veth1"), false, CAPTURE_SNAPLEN);
        let (rx_side, rx_rx) = capture(interface("veth0"), false, CAPTURE_SNAPLEN);
        sender.send_to(b"to the neighbour", known).unwrap();
        sender.send_to(b"to nobody", unknown).unwrap();
        let on_veth0 = finish(rx_side, &rx_rx);
        let on_veth1 = finish(tx_side, &tx_rx);

        let sent = to(&on_veth1, known);
        assert_eq!(sent.len(), 1, "{on_veth1:?}");
        assert_eq!(sent[0].dir, Some(Direction::Tx));
        assert_eq!(sent[0].iface, "veth1");
        assert!(
            sent[0].csum_offloaded,
            "veth sends with TX checksum offload (CHECKSUM_PARTIAL)"
        );
        assert_eq!(sent[0].orig_len, 20 + 8 + 16);

        let received = to(&on_veth0, known);
        assert_eq!(received.len(), 1, "{on_veth0:?}");
        assert_eq!(received[0].dir, Some(Direction::Rx), "PACKET_OTHERHOST");
        assert_eq!(received[0].iface, "veth0");

        // The datagram to 10.99.0.8 waits for ARP; the ARP request is filtered out.
        assert!(to(&on_veth1, unknown).is_empty(), "{on_veth1:?}");
        assert!(
            !ip(&["neigh", "show", "10.99.0.8", "dev", "veth1"])
                .trim()
                .is_empty(),
            "ARP resolution of 10.99.0.8 was started"
        );
        for p in on_veth0.iter().chain(&on_veth1) {
            assert!(
                matches!(p.data.first().map(|b| b >> 4), Some(4 | 6)),
                "IPv4 or IPv6 only: {p:?}"
            );
        }
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_capture_promiscuous_mode_ends_with_the_capture() {
        if !in_test_namespace("privileged_capture_promiscuous_mode_ends_with_the_capture") {
            return;
        }
        assert_veth();
        assert_eq!(promiscuity("veth0"), 0);
        let (plain, _plain_rx) = capture(interface("veth0"), false, CAPTURE_SNAPLEN);
        assert_eq!(promiscuity("veth0"), 0, "only when asked");
        let (handle, _rx) = capture(interface("veth0"), true, CAPTURE_SNAPLEN);
        assert_eq!(promiscuity("veth0"), 1);
        handle.stop().unwrap();
        assert_eq!(promiscuity("veth0"), 0, "left when the socket closed");
        plain.stop().unwrap();
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_capture_stops_at_once_and_drop_ends_the_thread() {
        if !in_test_namespace("privileged_capture_stops_at_once_and_drop_ends_the_thread") {
            return;
        }
        let (handle, _rx) = capture(CaptureSource::LoopbackV4, false, CAPTURE_SNAPLEN);
        thread::sleep(Duration::from_millis(50));
        assert!(!handle.is_finished());
        let start = Instant::now();
        handle.stop().unwrap();
        let took = start.elapsed();
        assert!(took < Duration::from_millis(200), "stop took {took:?}");

        // The closure is dropped when the thread ends, so its guard reports the end.
        struct Ended(mpsc::Sender<()>);
        impl Drop for Ended {
            fn drop(&mut self) {
                let _ = self.0.send(());
            }
        }
        let (ended_tx, ended_rx) = mpsc::channel();
        let ended = Ended(ended_tx);
        let on_packet = Box::new(move |_: CapturedPacket| {
            let _ = &ended;
        });
        let handle =
            CaptureHandle::start(&interface("lo"), false, CAPTURE_SNAPLEN, on_packet).unwrap();
        thread::sleep(Duration::from_millis(50));
        let start = Instant::now();
        drop(handle);
        let took = start.elapsed();
        assert_eq!(ended_rx.try_recv(), Ok(()), "the thread ended within drop");
        assert!(took < Duration::from_millis(200), "drop took {took:?}");
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_capture_counts_kernel_drops() {
        if !in_test_namespace("privileged_capture_counts_kernel_drops") {
            return;
        }
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let dst = receiver.local_addr().unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        // The first packet blocks the backend thread until the test has filled the socket.
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let mut blocked = false;
        let on_packet = Box::new(move |_: CapturedPacket| {
            if !blocked {
                blocked = true;
                let _ = release_rx.recv_timeout(Duration::from_secs(10));
            }
        });
        let handle = CaptureHandle::start(
            &CaptureSource::LoopbackV4,
            false,
            CAPTURE_SNAPLEN,
            on_packet,
        )
        .unwrap();
        assert_eq!(handle.kernel_dropped(), Some(0));
        let mut sent = 0;
        let mut dropped = 0;
        // The socket buffer is at most 2 × rmem_max; small loopback packets take about 1 KiB
        // each, twice per datagram (outgoing and received copy).
        while sent < 400_000 {
            for _ in 0..1000 {
                sender.send_to(b"x", dst).unwrap();
            }
            sent += 1000;
            dropped = handle.kernel_dropped().unwrap();
            if dropped > 0 {
                break;
            }
        }
        release_tx.send(()).unwrap();
        assert!(dropped > 0, "no kernel drops after {sent} datagrams");
        // The total only grows: reading resets the kernel counter, not the sum.
        assert!(handle.kernel_dropped().unwrap() >= dropped);
        handle.stop().unwrap();
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_capture_of_a_down_interface_fails_at_start() {
        if !in_test_namespace("privileged_capture_of_a_down_interface_fails_at_start") {
            return;
        }
        let link = DeleteLink("dummy8");
        ip(&["link", "add", "dummy8", "type", "dummy"]);
        for promiscuous in [false, true] {
            let e = CaptureHandle::start(
                &interface("dummy8"),
                promiscuous,
                CAPTURE_SNAPLEN,
                ignore_packets(),
            )
            .err()
            .expect("start on a down interface fails");
            assert_eq!(e.raw_os_error(), Some(sys::ENETDOWN), "{e}");
        }
        drop(link);
    }

    #[test]
    #[ignore = "privileged: scripts/test-linux-privileged.sh"]
    fn privileged_capture_ends_with_enetdown_when_the_interface_goes() {
        if !in_test_namespace("privileged_capture_ends_with_enetdown_when_the_interface_goes") {
            return;
        }
        let link = DeleteLink("dummy9");
        ip(&["link", "add", "dummy9", "type", "dummy"]);
        ip(&["link", "set", "dummy9", "up"]);
        let (handle, _rx) = capture(interface("dummy9"), false, CAPTURE_SNAPLEN);
        thread::sleep(Duration::from_millis(50));
        assert!(!handle.is_finished());
        ip(&["link", "del", "dummy9"]);
        let start = Instant::now();
        while !handle.is_finished() && start.elapsed() < Duration::from_secs(1) {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(handle.is_finished(), "the capture did not end within 1 s");
        let e = handle.stop().expect_err("stop returns the error");
        assert_eq!(e.raw_os_error(), Some(sys::ENETDOWN), "{e}");
        drop(link);
    }
}
