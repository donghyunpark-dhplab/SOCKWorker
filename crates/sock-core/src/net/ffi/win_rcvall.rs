//! Windows SIO_RCVALL capture (ARCHITECTURE §9.4).
//!
//! A raw IPv4 socket bound to 127.0.0.1, or to a network interface's IPv4 address when Packet
//! Monitor cannot be used, receives every IP packet of that address after
//! `WSAIoctl(SIO_RCVALL)`. No direction (`dir` None), no kernel loss count, IPv4 only (an IPv6
//! socket is not opened: ::1 shows nothing, as measured).
//!
//! The receive thread is woken with CancelIoEx, and the socket is closed only after that thread
//! has left recvfrom (ARCHITECTURE §9.7): both hold it through an `Arc`, and `stop` joins.

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::net::Ipv4Addr;
use std::os::windows::io::{AsRawSocket, FromRawSocket, OwnedSocket, RawSocket};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Instant, SystemTime};

use crate::limits::{CAPTURE_SNAPLEN, CLOSE_DEADLINE_MS, CLOSE_REWAKE_MS, RAW_RCVBUF_BYTES};
use crate::net::shared::millis;
use crate::types::{CapturedPacket, LinkType};

use super::win_pktmon::OnPacket;

/// `SOCKET` (`UINT_PTR`).
type Socket = usize;

const AF_INET: u16 = 2;
const SOCK_RAW: i32 = 3;
const IPPROTO_IP: i32 = 0;
const SOL_SOCKET: i32 = 0xffff;
const SO_RCVBUF: i32 = 0x1002;
/// mstcpip.h: `_WSAIOW(IOC_VENDOR, 1)`
const SIO_RCVALL: u32 = 0x9800_0001;
const RCVALL_OFF: u32 = 0;
/// Every packet, with the NIC in promiscuous mode when it supports that.
const RCVALL_ON: u32 = 1;
/// Every IP packet the NIC receives, without promiscuous mode.
const RCVALL_IPLEVEL: u32 = 3;
/// As std creates its sockets: a blocked call can be cancelled with CancelIoEx.
const WSA_FLAG_OVERLAPPED: u32 = 0x01;
const WSA_FLAG_NO_HANDLE_INHERIT: u32 = 0x80;
const INVALID_SOCKET: Socket = !0;
const SOCKET_ERROR: i32 = -1;
/// The packet was larger than the buffer: it is cut to the buffer.
const WSAEMSGSIZE: i32 = 10040;
/// MAKEWORD(2, 2)
const WINSOCK_2_2: u16 = 0x0202;
/// Larger than 64 KiB on purpose: outgoing LSO packets can be larger (as measured).
const RECV_BUF_BYTES: usize = CAPTURE_SNAPLEN as usize;

/// `struct sockaddr_in`; `port` and `addr` in network byte order.
#[repr(C)]
struct SockaddrIn {
    family: u16,
    port: u16,
    addr: [u8; 4],
    zero: [u8; 8],
}

const _: () = assert!(size_of::<SockaddrIn>() == 16);

// The same declarations as in `net/ffi/mod.rs` where the names meet.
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
    fn setsockopt(socket: Socket, level: i32, name: i32, value: *const c_void, len: i32) -> i32;
    fn WSAIoctl(
        socket: Socket,
        code: u32,
        in_buffer: *const c_void,
        in_len: u32,
        out_buffer: *mut c_void,
        out_len: u32,
        returned: *mut u32,
        overlapped: *mut c_void,
        completion: *const c_void,
    ) -> i32;
    fn recvfrom(
        socket: Socket,
        buffer: *mut c_void,
        len: i32,
        flags: i32,
        from: *mut c_void,
        from_len: *mut i32,
    ) -> i32;
}

fn last_error() -> io::Error {
    // SAFETY: no arguments and no memory of ours; it reads the calling thread's last WinSock error.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn context(what: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{what}: {error}"))
}

fn raw(socket: &OwnedSocket) -> Socket {
    // A SOCKET value: RawSocket is u64 on every Windows target, SOCKET pointer-sized.
    socket.as_raw_socket() as Socket
}

/// WSAStartup, once per process; WSACleanup is never called (as in `net/ffi/mod.rs`).
fn start_winsock() -> io::Result<()> {
    static STARTED: OnceLock<i32> = OnceLock::new();
    let code = *STARTED.get_or_init(|| {
        // Room for a WSADATA (408 bytes on 64-bit Windows), 8-byte aligned; nothing is read.
        let mut data = [0u64; 64];
        // SAFETY: `data` is live and writable for the whole call and larger than the WSADATA
        // that WSAStartup writes into it; it keeps no pointer to it.
        unsafe { WSAStartup(WINSOCK_2_2, data.as_mut_ptr().cast()) }
    });
    if code == 0 {
        Ok(())
    } else {
        Err(context("start WinSock", io::Error::from_raw_os_error(code)))
    }
}

/// A raw IPv4 socket of protocol 0 (needs administrator rights), not inherited by children.
fn open_raw() -> io::Result<OwnedSocket> {
    start_winsock()?;
    let flags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT;
    // SAFETY: plain values and a null WSAPROTOCOL_INFOW pointer, which WSASocketW accepts; no
    // memory of ours is used.
    let socket = unsafe {
        WSASocketW(
            i32::from(AF_INET),
            SOCK_RAW,
            IPPROTO_IP,
            ptr::null_mut(),
            0,
            flags,
        )
    };
    if socket == INVALID_SOCKET {
        return Err(context("open a raw IPv4 socket", last_error()));
    }
    // SAFETY: `socket` was just returned by WSASocketW, so it is open, and nothing else owns it;
    // the OwnedSocket closes it exactly once.
    Ok(unsafe { OwnedSocket::from_raw_socket(socket as RawSocket) })
}

fn set_receive_buffer(socket: &OwnedSocket, bytes: usize) -> io::Result<()> {
    let value = i32::try_from(bytes).unwrap_or(i32::MAX);
    // SAFETY: an open socket borrowed for the call; the value points to the live i32 `value`
    // and the length is its size; setsockopt only reads it during the call.
    let result = unsafe {
        setsockopt(
            raw(socket),
            SOL_SOCKET,
            SO_RCVBUF,
            (&raw const value).cast(),
            size_of::<i32>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        return Err(context(
            &format!("set the receive buffer to {bytes} bytes"),
            last_error(),
        ));
    }
    Ok(())
}

fn bind_to(socket: &OwnedSocket, addr: Ipv4Addr) -> io::Result<()> {
    let name = SockaddrIn {
        family: AF_INET,
        port: 0,
        addr: addr.octets(),
        zero: [0; 8],
    };
    // SAFETY: an open socket borrowed for the call; `name` is a live sockaddr_in of the size
    // passed (16 bytes), which bind only reads during the call.
    let result = unsafe {
        bind(
            raw(socket),
            (&raw const name).cast(),
            size_of::<SockaddrIn>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        return Err(context(
            &format!("bind a raw socket to {addr}"),
            last_error(),
        ));
    }
    Ok(())
}

fn set_rcvall(socket: &OwnedSocket, mode: u32) -> io::Result<()> {
    let mut returned: u32 = 0;
    // SAFETY: an open socket borrowed for the call. The input is the live u32 `mode` of the size
    // passed; there is no output buffer (null, 0); `returned` is a live u32. With a null
    // OVERLAPPED and completion routine the call is synchronous and keeps no pointer.
    let result = unsafe {
        WSAIoctl(
            raw(socket),
            SIO_RCVALL,
            (&raw const mode).cast(),
            size_of::<u32>() as u32,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
            ptr::null(),
        )
    };
    if result == SOCKET_ERROR {
        return Err(context(
            &format!("WSAIoctl(SIO_RCVALL, {mode})"),
            last_error(),
        ));
    }
    Ok(())
}

/// One packet into `buffer`: its length, and whether it was cut to the buffer.
fn receive(socket: &OwnedSocket, buffer: &mut [u8]) -> io::Result<(usize, bool)> {
    let len = i32::try_from(buffer.len()).unwrap_or(i32::MAX);
    // SAFETY: an open socket borrowed for the call; `buffer` is live and writable for at least
    // `len` bytes; the address out values are null, which recvfrom accepts. CancelIoEx from
    // another thread ends the call with an error; the socket is not closed meanwhile (the caller
    // holds it).
    let n = unsafe {
        recvfrom(
            raw(socket),
            buffer.as_mut_ptr().cast(),
            len,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if n >= 0 {
        return Ok((n as usize, false));
    }
    let error = last_error();
    if error.raw_os_error() == Some(WSAEMSGSIZE) {
        return Ok((buffer.len(), true));
    }
    Err(error)
}

/// SIO_RCVALL on one IPv4 address: the socket and its receive thread.
pub(super) struct RcvallCapture {
    socket: Arc<OwnedSocket>,
    stop: Arc<AtomicBool>,
    /// Disconnected once the receive thread has let go of the socket.
    ended: Receiver<()>,
    /// None once joined (or given up on).
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl RcvallCapture {
    /// Opens the socket, binds it to `addr`, switches SIO_RCVALL on (RCVALL_ON when
    /// `promiscuous`, else RCVALL_IPLEVEL) and starts the receive thread.
    pub(super) fn start(
        addr: Ipv4Addr,
        iface: String,
        promiscuous: bool,
        snaplen: usize,
        on_packet: OnPacket,
    ) -> io::Result<RcvallCapture> {
        let socket = open_raw()?;
        set_receive_buffer(&socket, RAW_RCVBUF_BYTES)?;
        bind_to(&socket, addr)?;
        set_rcvall(
            &socket,
            if promiscuous {
                RCVALL_ON
            } else {
                RCVALL_IPLEVEL
            },
        )?;
        let socket = Arc::new(socket);
        let stop = Arc::new(AtomicBool::new(false));
        let (ended_tx, ended) = mpsc::channel();
        let receiver = ReceiveThread {
            socket: socket.clone(),
            stop: stop.clone(),
            bound: addr,
            iface,
            snaplen,
            on_packet,
            _ended: ended_tx,
        };
        // When spawning fails the closure, and with it the receiver's socket, is dropped.
        let thread = thread::Builder::new()
            .name("sock-cap-rcvall".to_string())
            .spawn(move || receiver.run())
            .map_err(|e| context("start the SIO_RCVALL receive thread", e))?;
        Ok(RcvallCapture {
            socket,
            stop,
            ended,
            thread: Some(thread),
        })
    }

    /// The receive thread ended by itself: an error, which `stop` returns.
    pub(super) fn is_finished(&self) -> bool {
        self.thread.as_ref().is_some_and(JoinHandle::is_finished)
    }

    pub(super) fn stop(mut self) -> io::Result<()> {
        self.finish()
    }

    /// Wakes the receive thread with CancelIoEx (again every `CLOSE_REWAKE_MS`: it may enter
    /// recvfrom right after a cancel found nothing to cancel), joins it, switches SIO_RCVALL off.
    /// A thread that does not end within `CLOSE_DEADLINE_MS` is left running with its socket.
    fn finish(&mut self) -> io::Result<()> {
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        self.stop.store(true, Ordering::SeqCst);
        let started = Instant::now();
        loop {
            super::cancel_io(&*self.socket);
            match self.ended.recv_timeout(millis(CLOSE_REWAKE_MS)) {
                Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {
                    if started.elapsed() >= millis(CLOSE_DEADLINE_MS) {
                        // Not joined: the thread keeps its reference, so the socket is closed
                        // only when it leaves recvfrom.
                        drop(thread);
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!(
                                "the SIO_RCVALL receive thread did not end within {CLOSE_DEADLINE_MS} ms; left running"
                            ),
                        ));
                    }
                }
            }
        }
        let received = match thread.join() {
            Ok(result) => result,
            Err(_) => Err(io::Error::other("the SIO_RCVALL receive thread panicked")),
        };
        // The thread has let go of the socket: nothing else uses it now.
        let off = set_rcvall(&self.socket, RCVALL_OFF);
        received.and(off)
    }
}

impl Drop for RcvallCapture {
    fn drop(&mut self) {
        // After `stop` this does nothing. Otherwise (dropped without `stop`) it still wakes and
        // joins the thread; there is nobody to tell an error to.
        let _ = self.finish();
    }
}

/// What the receive thread owns.
struct ReceiveThread {
    // Dropped first (fields drop in order), before `_ended` reports the end.
    socket: Arc<OwnedSocket>,
    stop: Arc<AtomicBool>,
    bound: Ipv4Addr,
    iface: String,
    snaplen: usize,
    on_packet: OnPacket,
    _ended: Sender<()>,
}

impl ReceiveThread {
    /// Until stopped (Ok) or until recvfrom fails (that error).
    fn run(mut self) -> io::Result<()> {
        let mut buffer = vec![0u8; RECV_BUF_BYTES];
        loop {
            let received = receive(&self.socket, &mut buffer);
            // The stop flag first: CancelIoEx ends the call with an error (WSAEINTR).
            if self.stop.load(Ordering::SeqCst) {
                return Ok(());
            }
            let (n, _cut) = received.map_err(|e| context("receive (SIO_RCVALL)", e))?;
            let at = SystemTime::now();
            let packet = packet_of(&buffer[..n], self.bound, &self.iface, self.snaplen, at);
            (self.on_packet)(packet);
        }
    }
}

/// One received IP packet. Its length on the wire is what was received (at least: a packet cut
/// to the buffer is longer). An IPv4 packet from the bound address of a network interface is
/// outgoing, so its checksums may not be filled in yet (offload); loopback is never offloaded.
fn packet_of(
    data: &[u8],
    bound: Ipv4Addr,
    iface: &str,
    snaplen: usize,
    at: SystemTime,
) -> CapturedPacket {
    let outgoing = !bound.is_loopback()
        && data.first().is_some_and(|b| b >> 4 == 4)
        && data.get(12..16) == Some(&bound.octets()[..]);
    CapturedPacket {
        at,
        dir: None,
        iface: iface.to_string(),
        link: LinkType::Raw,
        data: data[..data.len().min(snaplen)].to_vec(),
        orig_len: u32::try_from(data.len()).unwrap_or(u32::MAX),
        csum_offloaded: outgoing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4(src: [u8; 4], dst: [u8; 4], len: usize) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.resize(len, 0xAB);
        p
    }

    #[test]
    fn packets_are_raw_without_direction_and_cut_to_the_snaplen() {
        let at = SystemTime::now();
        let data = ipv4([127, 0, 0, 1], [127, 0, 0, 1], 100);
        let p = packet_of(&data, Ipv4Addr::LOCALHOST, "loopback", 60, at);
        assert_eq!(p.link, LinkType::Raw);
        assert_eq!(p.dir, None);
        assert_eq!(p.iface, "loopback");
        assert_eq!(p.data, data[..60]);
        assert_eq!(p.orig_len, 100);
        assert_eq!(p.at, at);
        assert!(!p.csum_offloaded, "loopback is never offloaded");
    }

    #[test]
    fn packets_from_the_bound_interface_address_may_be_offloaded() {
        let at = SystemTime::now();
        let bound = Ipv4Addr::new(192, 0, 2, 10);
        let sent = ipv4([192, 0, 2, 10], [198, 51, 100, 1], 40);
        let received = ipv4([198, 51, 100, 1], [192, 0, 2, 10], 40);
        assert!(packet_of(&sent, bound, "Wi-Fi", 100, at).csum_offloaded);
        assert!(!packet_of(&received, bound, "Wi-Fi", 100, at).csum_offloaded);
        assert!(!packet_of(&[0x45; 10], bound, "Wi-Fi", 100, at).csum_offloaded);
    }

    /// Without elevation the raw socket is refused (WSAEACCES) before anything is bound.
    #[test]
    fn a_raw_socket_needs_elevation() {
        if super::super::win_pktmon::is_elevated().unwrap() {
            return;
        }
        let error = open_raw().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert_eq!(
            error.raw_os_error(),
            None,
            "the message carries the context"
        );
        assert!(error.to_string().contains("10013"), "{error}");
    }
}
