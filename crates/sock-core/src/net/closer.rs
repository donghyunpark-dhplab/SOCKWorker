//! The closer thread (ARCHITECTURE §5.6). It does the wakes that take time, so the control
//! thread stays free for other sessions: `shutdown` and `CancelIoEx` on connections (the cost of
//! one `CancelIoEx` grows with the number of threads doing I/O), and the connect or datagram to
//! ourselves that wakes an accept or a UDP receive. The control thread has already set the stop
//! flags; each finished wake is reported back as `Woken`, while the control thread runs.

use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender};
use std::time::Instant;

use crate::limits::WAKE_CONNECT_TIMEOUT_MS;
use crate::types::{ConnId, SessionId};

use super::shared::{CtlMsg, WakeTarget, millis, self_addr};

pub(crate) enum CloserMsg {
    Wake(WakeJob),
    Stop,
}

pub(crate) struct WakeJob {
    pub session: SessionId,
    pub life: u64,
    pub what: WakeWhat,
}

/// The handles are shared with the control thread, which keeps its own until the threads have
/// ended; so a handle given to `CancelIoEx` here is never a closed or reused one.
pub(crate) enum WakeWhat {
    Conn {
        conn: ConnId,
        stream: Arc<TcpStream>,
    },
    Accept {
        listener: Arc<TcpListener>,
        local: SocketAddr,
    },
    Udp {
        socket: Arc<UdpSocket>,
        local: SocketAddr,
    },
}

pub(crate) fn run(rx: Receiver<CloserMsg>, ctl: Sender<CtlMsg>) {
    while let Ok(CloserMsg::Wake(job)) = rx.recv() {
        let target = match &job.what {
            WakeWhat::Conn { conn, .. } => WakeTarget::Conn(*conn),
            WakeWhat::Accept { .. } | WakeWhat::Udp { .. } => WakeTarget::Session,
        };
        // Nothing in `wake` panics; should it ever, the control thread still hears of the wake
        // (and wakes again or gives up on the threads later).
        let _ = panic::catch_unwind(AssertUnwindSafe(|| wake(&job.what)));
        let woken = CtlMsg::Woken {
            session: job.session,
            life: job.life,
            target,
            at: Instant::now(),
        };
        // Once the control thread has ended (a shutdown that gave up on threads), the wakes
        // already queued are still done, so the threads given up on do end: an accept thread
        // that is never woken would stay blocked for good and keep its port. `Stop` comes after
        // them.
        let _ = ctl.send(woken);
    }
}

pub(crate) fn wake(what: &WakeWhat) {
    match what {
        WakeWhat::Conn { stream, .. } => {
            // From here on a read returns 0 or an error and a write fails at once. It also sends
            // FIN. It fails only when the connection is already gone, which is what we want.
            let _ = stream.shutdown(Shutdown::Both);
            // A read or write that was already blocked does not notice the shutdown on Windows.
            #[cfg(windows)]
            super::ffi::cancel_io(&**stream);
        }
        WakeWhat::Accept { listener, local } => {
            // Any accepted connection makes the accept thread look at its stop flag. Ours is
            // closed at once, so it does not linger. A failure is covered by CancelIoEx below
            // and by the control thread waking again.
            let _ = TcpStream::connect_timeout(&self_addr(*local), millis(WAKE_CONNECT_TIMEOUT_MS));
            #[cfg(windows)]
            super::ffi::cancel_io(&**listener);
            #[cfg(not(windows))]
            let _ = listener;
        }
        WakeWhat::Udp { socket, local } => {
            // The receive thread looks at its stop flag after every datagram.
            let _ = socket.send_to(&[], self_addr(*local));
            #[cfg(windows)]
            super::ffi::cancel_io(&**socket);
        }
    }
}
