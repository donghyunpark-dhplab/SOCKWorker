//! Small pieces shared by the engine's threads: messages to the control thread, thread
//! bookkeeping, stop signals, send queues, the event gate and flow control.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::limits::{SEND_QUEUE_BYTES, SINK_BACKLOG_MAX_BYTES, SOCKET_THREAD_STACK_BYTES};
use crate::types::{
    CloseReason, Command, ConnId, CoreError, DataChunk, Event, EventSink, SessionId,
};

use super::emitter::EmitMsg;
use super::tls;

/// Locks a mutex. Engine code never panics while holding one of its locks, so a poisoned lock
/// still holds consistent data and is used as is.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn millis(ms: u32) -> Duration {
    Duration::from_millis(u64::from(ms))
}

/// Messages to the control thread.
pub(crate) enum CtlMsg {
    Cmd(Command),
    /// `Engine::shutdown`: close everything and end before `deadline`.
    Shutdown {
        deadline: Instant,
    },
    /// The connect thread of a TCP client connected.
    Connected {
        session: SessionId,
        life: u64,
        stream: TcpStream,
        peer: SocketAddr,
        /// TLS client (ARCHITECTURE §8.1): the finished handshake. None for TCP.
        tls: Option<Box<tls::Ready>>,
    },
    /// The connect thread of a TCP client gave up.
    /// Also a ping session's thread that failed before Open (ARCHITECTURE §9.2).
    ConnectFailed {
        session: SessionId,
        life: u64,
        error: CoreError,
    },
    /// The accept thread of a TCP server accepted a connection.
    Accepted {
        session: SessionId,
        life: u64,
        stream: TcpStream,
        peer: SocketAddr,
    },
    /// The handshake thread of a TLS server connection has finished (ARCHITECTURE §8.1). Not sent
    /// when the connection was being closed.
    Handshaken {
        session: SessionId,
        life: u64,
        conn: ConnId,
        result: Result<Box<tls::Ready>, CoreError>,
    },
    /// A problem of the accept thread that does not end the session.
    Notice {
        session: SessionId,
        life: u64,
        error: CoreError,
    },
    /// The closer thread has done a wake (`shutdown`, `CancelIoEx`, self-connect or self-send).
    Woken {
        session: SessionId,
        life: u64,
        target: WakeTarget,
        at: Instant,
    },
    /// A counted socket thread has ended (always the last thing it sends).
    ThreadDone {
        session: SessionId,
        life: u64,
        unit: Unit,
        cause: Option<CloseReason>,
    },
}

/// What the closer thread woke: one connection, or the session's own threads (accept, UDP).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WakeTarget {
    Conn(ConnId),
    Session,
}

/// Which socket thread ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unit {
    Accept,
    UdpRecv,
    UdpWriter,
    Reader(ConnId),
    Writer(ConnId),
    /// The handshake thread of a TLS server connection (ARCHITECTURE §8.1).
    Handshake(ConnId),
}

/// Identifies one life of a session (a reopened session id gets a new `life`) and reaches the
/// control thread.
#[derive(Clone)]
pub(crate) struct Owner {
    pub session: SessionId,
    pub life: u64,
    pub ctl: Sender<CtlMsg>,
}

impl Owner {
    /// The guard reports `ThreadDone` when it is dropped, also when the thread unwinds. It first
    /// drops `token`, so the thread has left `live_threads` before the control thread hears of it.
    pub(crate) fn done_guard(&self, unit: Unit, token: CountToken) -> DoneGuard {
        DoneGuard {
            owner: self.clone(),
            unit,
            cause: None,
            token: Some(token),
        }
    }

    /// Returns false when the control thread is gone.
    pub(crate) fn send(&self, msg: CtlMsg) -> bool {
        self.ctl.send(msg).is_ok()
    }
}

pub(crate) struct DoneGuard {
    owner: Owner,
    unit: Unit,
    cause: Option<CloseReason>,
    token: Option<CountToken>,
}

impl DoneGuard {
    /// Why the thread ended on its own (peer closed, I/O error). The first cause is kept.
    pub(crate) fn set_cause(&mut self, cause: CloseReason) {
        if self.cause.is_none() {
            self.cause = Some(cause);
        }
    }
}

impl Drop for DoneGuard {
    fn drop(&mut self) {
        drop(self.token.take());
        // Fails only when the control thread has already ended; then nobody waits for this.
        let _ = self.owner.ctl.send(CtlMsg::ThreadDone {
            session: self.owner.session,
            life: self.owner.life,
            unit: self.unit,
            cause: self.cause.take(),
        });
    }
}

/// Numbers the control thread keeps for `Engine`.
#[derive(Default)]
pub(crate) struct Stats {
    /// TCP connections that exist now (from ConnOpened to ConnClosed; a TLS server connection from
    /// its accept, ARCHITECTURE §8.1), for the shutdown deadline.
    pub conns: AtomicUsize,
    /// Threads given up on through the forced path (connections and session-level thread groups).
    pub forced: AtomicUsize,
}

/// Counts the engine's running threads (`Engine::live_threads`).
#[derive(Clone, Default)]
pub(crate) struct ThreadCounter(Arc<AtomicUsize>);

/// Held by a counted thread; dropping it takes the thread off the count.
pub(crate) struct CountToken(Arc<AtomicUsize>);

impl Drop for CountToken {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ThreadCounter {
    pub(crate) fn get(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }

    fn token(&self) -> CountToken {
        self.0.fetch_add(1, Ordering::SeqCst);
        CountToken(self.0.clone())
    }

    /// A core thread (control, emitter, closer), counted until its closure has returned or
    /// unwound.
    pub(crate) fn spawn<F>(&self, name: String, body: F) -> io::Result<JoinHandle<()>>
    where
        F: FnOnce() + Send + 'static,
    {
        let token = self.token();
        // When spawning fails, std drops the closure and with it the token, which restores the count.
        thread::Builder::new().name(name).spawn(move || {
            let _token = token;
            body();
        })
    }

    /// A socket thread with `SOCKET_THREAD_STACK_BYTES` of stack. The body passes the token to
    /// its `DoneGuard` (`Owner::done_guard`).
    pub(crate) fn spawn_socket<F>(&self, name: String, body: F) -> io::Result<JoinHandle<()>>
    where
        F: FnOnce(CountToken) + Send + 'static,
    {
        let token = self.token();
        thread::Builder::new()
            .name(name)
            .stack_size(SOCKET_THREAD_STACK_BYTES)
            .spawn(move || body(token))
    }
}

/// Spawns a thread that is neither counted nor joined (the TCP client's connect thread,
/// ARCHITECTURE §5.1).
pub(crate) fn spawn_detached<F>(name: String, body: F) -> io::Result<()>
where
    F: FnOnce() + Send + 'static,
{
    thread::Builder::new().name(name).spawn(body).map(drop)
}

/// A stop flag that sleeping threads can wait on.
#[derive(Default)]
pub(crate) struct Stop {
    flag: AtomicBool,
    lock: Mutex<()>,
    cv: Condvar,
}

impl Stop {
    pub(crate) fn set(&self) {
        self.flag.store(true, Ordering::SeqCst);
        // Taking the lock orders this notify after a sleeper's flag check.
        let _guard = lock(&self.lock);
        self.cv.notify_all();
    }

    pub(crate) fn is_set(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    /// Sleeps for `duration` unless stopped first. Returns true when stopped.
    pub(crate) fn sleep(&self, duration: Duration) -> bool {
        let deadline = Instant::now() + duration;
        let mut guard = lock(&self.lock);
        loop {
            if self.is_set() {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            guard = self
                .cv
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// Bytes waiting to be written, bounded by `SEND_QUEUE_BYTES`. An item counts until it has been
/// written completely (`written`).
pub(crate) struct SendQueue<T> {
    state: Mutex<QueueState<T>>,
    cv: Condvar,
}

struct QueueState<T> {
    items: VecDeque<T>,
    bytes: usize,
}

impl<T> SendQueue<T> {
    fn new() -> SendQueue<T> {
        SendQueue {
            state: Mutex::new(QueueState {
                items: VecDeque::new(),
                bytes: 0,
            }),
            cv: Condvar::new(),
        }
    }

    /// Adds an item of `len` bytes. Fails with the pending byte count when the queue would then
    /// hold more than `SEND_QUEUE_BYTES`.
    pub(crate) fn push(&self, item: T, len: usize) -> Result<(), usize> {
        let mut state = lock(&self.state);
        if state.bytes + len > SEND_QUEUE_BYTES {
            return Err(state.bytes);
        }
        state.bytes += len;
        state.items.push_back(item);
        self.cv.notify_one();
        Ok(())
    }

    /// Waits for the next item without waking up while the queue is empty. None once `stop` is set.
    pub(crate) fn pop(&self, stop: &Stop) -> Option<T> {
        let mut state = lock(&self.state);
        loop {
            if stop.is_set() {
                return None;
            }
            if let Some(item) = state.items.pop_front() {
                return Some(item);
            }
            state = self.cv.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// `n` bytes of a popped item have left the queue.
    pub(crate) fn written(&self, n: usize) {
        let mut state = lock(&self.state);
        state.bytes = state.bytes.saturating_sub(n);
    }

    /// Wakes a waiting `pop` so that it sees the stop flag.
    fn wake(&self) {
        // Taking the lock orders this notify after the waiter's stop check.
        let _state = lock(&self.state);
        self.cv.notify_all();
    }
}

/// The way to the emitter. Counts the data bytes sent to it that it has not handed to the sink
/// yet (for flow control).
#[derive(Clone)]
pub(crate) struct EmitTx {
    tx: Sender<EmitMsg>,
    pending: Arc<AtomicUsize>,
}

impl EmitTx {
    pub(crate) fn new(tx: Sender<EmitMsg>, pending: Arc<AtomicUsize>) -> EmitTx {
        EmitTx { tx, pending }
    }

    pub(crate) fn chunk(&self, chunk: DataChunk) {
        let len = chunk.bytes.len();
        self.pending.fetch_add(len, Ordering::SeqCst);
        if self.tx.send(EmitMsg::Chunk(chunk)).is_err() {
            // The emitter has ended (engine shut down); the data has nowhere to go.
            self.pending.fetch_sub(len, Ordering::SeqCst);
        }
    }

    pub(crate) fn event(&self, event: Event) {
        // Fails only after the emitter has ended (engine shut down).
        let _ = self.tx.send(EmitMsg::Event(event));
    }

    pub(crate) fn stop(&self) {
        let _ = self.tx.send(EmitMsg::Stop);
    }
}

/// TCP flow control (ARCHITECTURE §5.5): behind while the data not yet taken by the sink (held by
/// the engine plus the sink's own `backlog_bytes`) is above `SINK_BACKLOG_MAX_BYTES`.
pub(crate) struct Backlog {
    pending: Arc<AtomicUsize>,
    sink: Arc<dyn EventSink>,
}

impl Backlog {
    pub(crate) fn new(pending: Arc<AtomicUsize>, sink: Arc<dyn EventSink>) -> Backlog {
        Backlog { pending, sink }
    }

    pub(crate) fn behind(&self) -> bool {
        let held = self.pending.load(Ordering::SeqCst);
        held.saturating_add(self.sink.backlog_bytes()) > SINK_BACKLOG_MAX_BYTES
    }
}

/// Lets a socket thread emit data and notices until the control thread seals it. Sealing is only
/// needed when a thread misses its close deadline; its late output is then dropped so that no
/// event follows `ConnClosed` or `Closed`.
pub(crate) struct Gate {
    open: Mutex<bool>,
    emit: EmitTx,
}

impl Gate {
    pub(crate) fn chunk(&self, chunk: DataChunk) {
        let open = lock(&self.open);
        if *open {
            self.emit.chunk(chunk);
        }
    }

    pub(crate) fn event(&self, event: Event) {
        let open = lock(&self.open);
        if *open {
            self.emit.event(event);
        }
    }

    pub(crate) fn seal(&self) {
        *lock(&self.open) = false;
    }
}

/// What the control thread shares with the socket threads of one TCP connection or UDP session.
pub(crate) struct IoShared<T> {
    pub stop: Stop,
    pub queue: SendQueue<T>,
    pub gate: Gate,
}

impl<T> IoShared<T> {
    pub(crate) fn new(emit: EmitTx) -> IoShared<T> {
        IoShared {
            stop: Stop::default(),
            queue: SendQueue::new(),
            gate: Gate {
                open: Mutex::new(true),
                emit,
            },
        }
    }

    /// Sets the stop flag and wakes a writer waiting for data.
    pub(crate) fn halt(&self) {
        self.stop.set();
        self.queue.wake();
    }
}

/// The address to send to or connect to in order to reach a socket bound to `local`: loopback
/// of the same family when it is bound to every address.
pub(crate) fn self_addr(local: SocketAddr) -> SocketAddr {
    match local.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), local.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), local.port())
        }
        _ => local,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    fn emit_tx() -> EmitTx {
        EmitTx::new(mpsc::channel().0, Arc::new(AtomicUsize::new(0)))
    }

    #[test]
    fn queue_bounds_pending_bytes() {
        let queue: SendQueue<u8> = SendQueue::new();
        assert_eq!(queue.push(1, SEND_QUEUE_BYTES - 10), Ok(()));
        assert_eq!(queue.push(2, 11), Err(SEND_QUEUE_BYTES - 10));
        assert_eq!(queue.push(3, 10), Ok(()));
        let stop = Stop::default();
        assert_eq!(queue.pop(&stop), Some(1));
        // A popped item still counts until it is written.
        assert_eq!(queue.push(4, 1), Err(SEND_QUEUE_BYTES));
        queue.written(SEND_QUEUE_BYTES - 10);
        assert_eq!(queue.push(4, 1), Ok(()));
    }

    #[test]
    fn pop_returns_none_after_stop() {
        let shared: Arc<IoShared<u8>> = Arc::new(IoShared::new(emit_tx()));
        let waiter = {
            let shared = shared.clone();
            thread::spawn(move || shared.queue.pop(&shared.stop))
        };
        thread::sleep(Duration::from_millis(20));
        shared.halt();
        assert_eq!(waiter.join().unwrap(), None);
    }

    #[test]
    fn stop_wakes_sleeper() {
        let stop = Arc::new(Stop::default());
        let sleeper = {
            let stop = stop.clone();
            thread::spawn(move || {
                let started = Instant::now();
                (stop.sleep(Duration::from_secs(30)), started.elapsed())
            })
        };
        thread::sleep(Duration::from_millis(20));
        stop.set();
        let (stopped, slept) = sleeper.join().unwrap();
        assert!(stopped);
        assert!(slept < Duration::from_secs(5));
        assert!(!Stop::default().sleep(Duration::from_millis(1)));
    }

    #[test]
    fn self_addr_uses_loopback_for_unspecified() {
        let any4: SocketAddr = "0.0.0.0:7".parse().unwrap();
        let any6: SocketAddr = "[::]:7".parse().unwrap();
        let lo4: SocketAddr = "127.0.0.1:7".parse().unwrap();
        let lo6: SocketAddr = "[::1]:7".parse().unwrap();
        assert_eq!(self_addr(any4), lo4);
        assert_eq!(self_addr(any6), lo6);
        assert_eq!(self_addr(lo4), lo4);
        assert_eq!(self_addr(lo6), lo6);
    }

    #[test]
    fn counter_follows_threads() {
        let counter = ThreadCounter::default();
        let handle = counter
            .spawn("t".to_string(), || thread::sleep(Duration::from_millis(20)))
            .unwrap();
        assert_eq!(counter.get(), 1);
        handle.join().unwrap();
        assert_eq!(counter.get(), 0);
        // A socket thread leaves the count when its done guard reports.
        let (ctl, rx) = mpsc::channel();
        let owner = Owner {
            session: SessionId(1),
            life: 0,
            ctl,
        };
        let seen = counter.clone();
        let handle = counter
            .spawn_socket("s".to_string(), move |token| {
                let _done = owner.done_guard(Unit::Accept, token);
            })
            .unwrap();
        assert!(matches!(rx.recv().unwrap(), CtlMsg::ThreadDone { .. }));
        assert_eq!(seen.get(), 0);
        handle.join().unwrap();
    }

    struct Behind(usize);

    impl EventSink for Behind {
        fn emit(&self, _: Event) {}
        fn backlog_bytes(&self) -> usize {
            self.0
        }
    }

    #[test]
    fn backlog_adds_held_and_sink_bytes() {
        let pending = Arc::new(AtomicUsize::new(0));
        let half = SINK_BACKLOG_MAX_BYTES / 2;
        let backlog = Backlog::new(pending.clone(), Arc::new(Behind(half)));
        assert!(!backlog.behind());
        pending.store(half, Ordering::SeqCst);
        assert!(!backlog.behind());
        pending.store(half + 1, Ordering::SeqCst);
        assert!(backlog.behind());
        let backlog = Backlog::new(Arc::new(AtomicUsize::new(0)), Arc::new(Behind(usize::MAX)));
        assert!(backlog.behind());
    }
}
