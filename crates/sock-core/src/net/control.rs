//! The control thread (ARCHITECTURE §5.1). It owns every session, runs the commands and the repeat
//! timers, and emits every event except data chunks and socket-thread notices.
//!
//! Ordering rests on two facts. All events reach the sink through one FIFO channel. And the
//! control thread emits `ConnClosed` and `Closed` only after the socket threads concerned have
//! sent their last message (`ThreadDone`), so nothing of theirs can follow. A thread leaves
//! `live_threads` just before that message.
//!
//! Closing: the control thread sets the stop flags and wakes Condvar waiters itself (cheap); the
//! closer thread does the rest (`shutdown`, `CancelIoEx`, connect or send to ourselves) and
//! reports `Woken`. A unit that has not ended `CLOSE_REWAKE_MS` after a wake is woken again; one
//! that has not ended `CLOSE_DEADLINE_MS` after its first wake is given up on (forced path, with a
//! Notice). Those checks run only when no message is waiting, so pending `ThreadDone`s count first.
//! A TLS connection's first wake is put off for its close_notify (`Conn::start_closing`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::mem;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use crate::limits::{
    BATCH_INTERVAL_MS, CAPTURE_SNAPLEN, CAPTURE_SNAPLEN_MIN, CLOSE_DEADLINE_MS, CLOSE_PER_CONN_MS,
    CLOSE_REWAKE_MS, CONNECT_TIMEOUT_MS_MAX, CONNECT_TIMEOUT_MS_MIN, CONTROL_DRAIN_MAX,
    MAX_CLIENTS_MAX, MAX_CLIENTS_MIN, MAX_SEND_BYTES, RAW_MAX_PACKET_BYTES, REPEAT_COUNT_MAX,
    REPEAT_INTERVAL_MS_MAX, REPEAT_INTERVAL_MS_MIN, SEND_QUEUE_BYTES, TLS_CLOSE_NOTIFY_WAIT_MS,
    TTL_MAX, TTL_MIN, UDP_MAX_PAYLOAD,
};
use crate::types::{
    CaptureConfig, CloseReason, Command, ConnId, CoreError, ErrorCode, Event, EventSink,
    PingConfig, RawIpConfig, Repeat, SendId, SendOutcome, SendTarget, SessionId, SessionKind,
    SessionState, TcpClientConfig, TcpServerConfig, UdpConfig,
};

use super::capture::{self, CaptureJob, CaptureShared};
use super::closer::{self, CloserMsg, WakeJob, WakeWhat};
use super::conn::{self, ConnIo, TcpShared};
use super::error_map::{core_error, io_error, io_error_as};
use super::ffi::RawSocket;
use super::ping::{self, PingJob, PingLink};
use super::raw::{self, RawIo, RawShared};
use super::shared::{
    Backlog, CtlMsg, EmitTx, IoShared, Owner, Stats, Stop, ThreadCounter, Unit, WakeTarget, millis,
};
use super::tcp_client::{self, ConnectJob};
use super::tcp_server;
use super::tls;
use super::udp::{self, UdpIo, UdpShared};

/// Everything the control thread is connected to.
pub(crate) struct Wiring {
    pub rx: Receiver<CtlMsg>,
    pub ctl_tx: Sender<CtlMsg>,
    pub emit: EmitTx,
    pub closer: Sender<CloserMsg>,
    pub threads: ThreadCounter,
    pub stats: Arc<Stats>,
    /// Data bytes on their way to the sink, and the sink: for the readers' flow control.
    pub pending: Arc<AtomicUsize>,
    pub sink: Arc<dyn EventSink>,
}

pub(crate) struct Control {
    rx: Receiver<CtlMsg>,
    out: Out,
    sessions: HashMap<SessionId, Session>,
    next_life: u64,
    /// Set by `Shutdown`: end before this.
    shutdown: Option<Instant>,
}

/// The control thread's outputs, kept apart from `sessions` so both can be borrowed at once.
struct Out {
    emit: EmitTx,
    ctl_tx: Sender<CtlMsg>,
    closer: Sender<CloserMsg>,
    threads: ThreadCounter,
    stats: Arc<Stats>,
    pending: Arc<AtomicUsize>,
    sink: Arc<dyn EventSink>,
    next_conn: u64,
}

impl Out {
    fn emit(&self, event: Event) {
        self.emit.event(event);
    }

    fn state(&self, session: SessionId, state: SessionState) {
        self.emit(Event::SessionState {
            session,
            state,
            at: SystemTime::now(),
        });
    }

    fn notice(&self, session: SessionId, error: CoreError) {
        self.emit(Event::Notice {
            session: Some(session),
            error,
        });
    }

    fn send_done(&self, session: SessionId, send: SendId, times: u32, outcome: SendOutcome) {
        self.emit(Event::SendDone {
            session,
            send,
            times,
            outcome,
        });
    }

    fn owner(&self, session: SessionId, life: u64) -> Owner {
        Owner {
            session,
            life,
            ctl: self.ctl_tx.clone(),
        }
    }

    fn backlog(&self) -> Backlog {
        Backlog::new(self.pending.clone(), self.sink.clone())
    }

    fn new_conn_id(&mut self) -> ConnId {
        self.next_conn += 1;
        ConnId(self.next_conn)
    }

    /// Hands a wake to the closer thread; `Woken` follows. Should the closer be gone, wakes here
    /// and returns when.
    fn wake(&self, session: SessionId, life: u64, what: WakeWhat) -> Option<Instant> {
        let job = WakeJob {
            session,
            life,
            what,
        };
        match self.closer.send(CloserMsg::Wake(job)) {
            Ok(()) => None,
            Err(returned) => {
                if let CloserMsg::Wake(job) = returned.0 {
                    closer::wake(&job.what);
                }
                Some(Instant::now())
            }
        }
    }
}

/// A socket thread, until its `ThreadDone` has arrived. Socket threads are not joined: one leaves
/// `live_threads` just before its `ThreadDone` and then only unwinds, so joining would just keep
/// the control thread waiting (thread exits are serialized by the OS when thousands end at once).
enum Worker {
    Running,
    Done,
}

impl Worker {
    /// The JoinHandle is dropped: the thread runs detached.
    fn started(handle: JoinHandle<()>) -> Worker {
        drop(handle);
        Worker::Running
    }
}

impl Worker {
    fn is_done(&self) -> bool {
        matches!(self, Worker::Done)
    }

    fn finish(&mut self) {
        *self = Worker::Done;
    }
}

/// What a due closing timer asks for.
enum Due {
    Nothing,
    Rewake,
    Force,
}

/// A closing connection, or the session-level threads of a closing session.
struct Closing {
    reason: CloseReason,
    /// A wake is with the closer and its `Woken` has not arrived yet.
    waiting: bool,
    /// The first wake done: the forced path counts from here. TLS: set when the first wake is put
    /// off (`put_off_until`).
    first_wake: Option<Instant>,
    /// The latest wake done: a rewake counts from here.
    last_wake: Option<Instant>,
    /// TLS (ARCHITECTURE §8.4): no wake yet; the first one is put off until this time, for the
    /// writer to send close_notify and the reader to read off what the peer still sends. Ending
    /// threads make it unneeded; a wake asked for replaces it.
    put_off: Option<Instant>,
}

impl Closing {
    fn new(reason: CloseReason) -> Closing {
        Closing {
            reason,
            waiting: false,
            first_wake: None,
            last_wake: None,
            put_off: None,
        }
    }

    /// A wake was asked for: `Woken` follows, or it was done at `at` already.
    fn asked(&mut self, done_at: Option<Instant>) {
        self.put_off = None;
        match done_at {
            None => self.waiting = true,
            Some(at) => self.woke(at),
        }
    }

    fn woke(&mut self, at: Instant) {
        self.waiting = false;
        self.first_wake.get_or_insert(at);
        self.last_wake = Some(at);
    }

    /// TLS: the first wake comes at `until`; the forced time counts from `force_from`, as if
    /// woken then (`Conn::start_closing`).
    fn put_off_until(&mut self, force_from: Instant, until: Instant) {
        self.first_wake.get_or_insert(force_from);
        self.put_off = Some(until);
    }

    /// When the next wake is due: the put-off first one, else a rewake.
    fn next_wake(&self) -> Option<Instant> {
        match self.put_off {
            Some(until) => Some(until),
            None => Some(self.last_wake? + millis(CLOSE_REWAKE_MS)),
        }
    }

    fn timer(&self) -> Option<Instant> {
        if self.waiting {
            return None;
        }
        let force = self.first_wake? + millis(CLOSE_DEADLINE_MS);
        Some(force.min(self.next_wake()?))
    }

    fn due(&self, now: Instant) -> Due {
        let (false, Some(first), Some(next)) = (self.waiting, self.first_wake, self.next_wake())
        else {
            return Due::Nothing;
        };
        if now >= first + millis(CLOSE_DEADLINE_MS) {
            Due::Force
        } else if now >= next {
            Due::Rewake
        } else {
            Due::Nothing
        }
    }
}

/// One TCP connection, client or server side.
struct Conn {
    session: SessionId,
    life: u64,
    id: ConnId,
    peer: SocketAddr,
    /// The control thread's own handle, shared with the closer's jobs, kept until both threads
    /// have ended.
    stream: Arc<TcpStream>,
    shared: Arc<TcpShared>,
    reader: Worker,
    writer: Worker,
    closing: Option<Closing>,
    /// TLS (ARCHITECTURE §8.1): the connection shared with the reader and writer. None for TCP, and
    /// for a TLS server connection until its handshake has finished.
    tls: Option<Arc<tls::Link>>,
    /// The handshake thread of a TLS server connection; Done for every other connection.
    handshake: Worker,
    /// TLS server: the local address while the handshake runs, before ConnOpened. None once
    /// opened, and for every other connection.
    pending: Option<SocketAddr>,
}

impl Conn {
    /// Opened (ConnOpened emitted) and not closing.
    fn is_open(&self) -> bool {
        self.closing.is_none() && self.pending.is_none()
    }

    fn workers_done(&self) -> bool {
        self.reader.is_done() && self.writer.is_done() && self.handshake.is_done()
    }

    /// Starts closing for `reason` unless already closing: stop flag and Condvar here, the rest
    /// on the closer thread.
    ///
    /// TLS (ARCHITECTURE §8.4): close_notify is queued before the writer is stopped, so that the
    /// writer's last flush sends it, followed by our FIN (`shutdown(Write)`); meanwhile the reader
    /// reads off what the peer still sends until the peer ends. The first wake (`shutdown`,
    /// `CancelIoEx`) is put off until both threads have ended, which makes it unneeded, or at
    /// most `TLS_CLOSE_NOTIFY_WAIT_MS`. That wait is inside the close deadline (ARCHITECTURE §5.6),
    /// `CLOSE_DEADLINE_MS + conns × CLOSE_PER_CONN_MS` from now (`conns`: the connections of the
    /// session), which is when the forced path comes then: the put-off wakes of all the
    /// session's connections fall due at once, and the closer does them one by one.
    fn start_closing(&mut self, reason: CloseReason, conns: usize, out: &Out) {
        if self.closing.is_some() {
            return;
        }
        let now = Instant::now();
        let put_off = self.queue_close_notify(now);
        self.shared.halt();
        let mut closing = Closing::new(reason);
        if !self.workers_done() {
            match put_off {
                Some(until) => {
                    let per_conn = u64::from(CLOSE_PER_CONN_MS)
                        .saturating_mul(u64::try_from(conns).unwrap_or(u64::MAX));
                    closing.put_off_until(now + Duration::from_millis(per_conn), until);
                }
                None => closing.asked(self.wake(out)),
            }
        }
        self.closing = Some(closing);
    }

    /// TLS: queues close_notify when there is a writer to send it. Returns until when the first
    /// wake is put off.
    fn queue_close_notify(&self, now: Instant) -> Option<Instant> {
        match &self.tls {
            Some(link) if !self.writer.is_done() => {
                let until = now + millis(TLS_CLOSE_NOTIFY_WAIT_MS);
                link.send_close_notify(until);
                Some(until)
            }
            _ => None,
        }
    }

    fn wake(&self, out: &Out) -> Option<Instant> {
        let what = WakeWhat::Conn {
            conn: self.id,
            stream: self.stream.clone(),
        };
        out.wake(self.session, self.life, what)
    }

    /// Rewakes or forces when due (`force`: give up now). Returns true when forced.
    fn on_timer(&mut self, now: Instant, out: &Out, force: bool) -> bool {
        let Some(closing) = &self.closing else {
            return false;
        };
        let due = if force { Due::Force } else { closing.due(now) };
        match due {
            Due::Nothing => false,
            Due::Rewake => {
                let done_at = self.wake(out);
                if let Some(closing) = &mut self.closing {
                    closing.asked(done_at);
                }
                false
            }
            Due::Force => {
                // TLS: given up on before the put-off first wake (a late control thread, or the
                // shutdown deadline). Woken once anyway, so that the threads left running end.
                if closing.put_off.is_some() {
                    let _ = self.wake(out);
                }
                self.shared.gate.seal();
                self.shared.halt();
                self.reader.finish();
                self.writer.finish();
                self.handshake.finish();
                true
            }
        }
    }
}

struct RepeatJob {
    send: SendId,
    target: SendTarget,
    data: Arc<[u8]>,
    interval: Duration,
    /// 0 = until cancelled.
    count: u32,
    /// Ticks queued so far.
    times: u32,
    next: Instant,
}

struct Session {
    id: SessionId,
    life: u64,
    kind: Kind,
    /// Set when the session starts closing. Also tracks the wakes of the session-level threads.
    closing: Option<Closing>,
    repeats: Vec<RepeatJob>,
}

enum Kind {
    Client(Client),
    Server(Server),
    Udp(Udp),
    Ping(Ping),
    Raw(Raw),
    Capture(Capture),
}

/// "a UDP" and so on, for messages.
fn kind_label(kind: &Kind) -> &'static str {
    match kind {
        Kind::Client(_) | Kind::Server(_) => "a TCP",
        Kind::Udp(_) => "a UDP",
        Kind::Ping(_) => "a ping",
        Kind::Raw(_) => "a raw IP",
        Kind::Capture(_) => "a capture",
    }
}

struct Client {
    nodelay: bool,
    ttl: Option<u32>,
    /// None while connecting, and after the connection has closed.
    conn: Option<Conn>,
}

struct Server {
    local: SocketAddr,
    /// The control thread's own handle of the listener, for the closer.
    listener: Arc<TcpListener>,
    max_clients: u32,
    nodelay: bool,
    ttl: Option<u32>,
    stop: Arc<Stop>,
    accept: Worker,
    /// TLS server (ARCHITECTURE §8.1): the configuration every accepted connection's handshake
    /// uses.
    tls: Option<Arc<tls::ServerSetup>>,
    conns: BTreeMap<ConnId, Conn>,
    /// The connections in `conns` that are closing.
    closing: BTreeSet<ConnId>,
}

struct Udp {
    local: SocketAddr,
    /// The control thread's own handle, for the closer.
    socket: Arc<UdpSocket>,
    shared: Arc<UdpShared>,
    recv: Worker,
    writer: Worker,
}

/// A ping session (ARCHITECTURE §9.2). Its thread is detached: nothing here waits for it.
struct Ping {
    link: Arc<PingLink>,
}

/// A raw IP session (ARCHITECTURE §9.3): a receive and a writer thread, like UDP.
struct Raw {
    cfg: RawIpConfig,
    /// The control thread's own reference, for `wake`. The socket closes when the threads and
    /// this have let go of it (ARCHITECTURE §9.7).
    socket: Arc<RawSocket>,
    shared: Arc<RawShared>,
    recv: Worker,
    writer: Worker,
}

impl Raw {
    /// The control thread calls `wake` (one `CancelIoEx` on Windows) itself instead of the closer
    /// thread; one socket per session keeps it cheap.
    fn wake(&self) -> Instant {
        self.socket.wake();
        Instant::now()
    }
}

/// A capture session (ARCHITECTURE §9.6): its capture thread owns the OS backend, from start to
/// stop (`net::capture`); this thread never holds it.
struct Capture {
    shared: Arc<CaptureShared>,
    /// Reports as `Unit::UdpRecv`.
    thread: Worker,
}

impl Session {
    fn new(id: SessionId, life: u64, kind: Kind) -> Session {
        Session {
            id,
            life,
            kind,
            closing: None,
            repeats: Vec::new(),
        }
    }

    /// Open, and for a client also connected (a ping session: its thread is about to emit Open, or has).
    fn is_open(&self) -> bool {
        self.closing.is_none()
            && match &self.kind {
                Kind::Client(client) => client.conn.is_some(),
                Kind::Ping(ping) => ping.link.is_open(),
                Kind::Server(_) | Kind::Udp(_) | Kind::Raw(_) | Kind::Capture(_) => true,
            }
    }

    /// The connections that take data (not closing).
    fn open_conns(&self) -> Vec<&Conn> {
        match &self.kind {
            Kind::Client(client) => client.conn.iter().filter(|c| c.is_open()).collect(),
            Kind::Server(server) => server.conns.values().filter(|c| c.is_open()).collect(),
            Kind::Udp(_) | Kind::Ping(_) | Kind::Raw(_) | Kind::Capture(_) => Vec::new(),
        }
    }

    fn conn_mut(&mut self, id: ConnId) -> Option<&mut Conn> {
        match &mut self.kind {
            Kind::Client(client) => client.conn.as_mut().filter(|c| c.id == id),
            Kind::Server(server) => server.conns.get_mut(&id),
            Kind::Udp(_) | Kind::Ping(_) | Kind::Raw(_) | Kind::Capture(_) => None,
        }
    }

    fn has_conns(&self) -> bool {
        match &self.kind {
            Kind::Client(client) => client.conn.is_some(),
            Kind::Server(server) => !server.conns.is_empty(),
            Kind::Udp(_) | Kind::Ping(_) | Kind::Raw(_) | Kind::Capture(_) => false,
        }
    }

    /// Starts closing one connection. A client closes with it.
    fn close_conn(&mut self, id: ConnId, reason: CloseReason, out: &Out) {
        match &mut self.kind {
            Kind::Client(client) => {
                if client.conn.as_ref().is_some_and(|c| c.id == id) {
                    self.start_closing(reason, out);
                }
            }
            Kind::Server(server) => {
                let conns = server.conns.len();
                if let Some(conn) = server.conns.get_mut(&id) {
                    conn.start_closing(reason, conns, out);
                    server.closing.insert(id);
                }
            }
            Kind::Udp(_) | Kind::Ping(_) | Kind::Raw(_) | Kind::Capture(_) => {}
        }
    }

    /// Starts closing the session and everything in it. Nothing happens when already closing.
    fn start_closing(&mut self, reason: CloseReason, out: &Out) {
        if self.closing.is_some() {
            return;
        }
        let (id, life) = (self.id, self.life);
        let mut closing = Closing::new(reason.clone());
        match &mut self.kind {
            Kind::Client(client) => {
                if let Some(conn) = &mut client.conn {
                    conn.start_closing(reason, 1, out);
                }
            }
            Kind::Server(server) => {
                server.stop.set();
                if !server.accept.is_done() {
                    closing.asked(out.wake(id, life, server_wake(server)));
                }
                let conns = server.conns.len();
                for (conn_id, conn) in &mut server.conns {
                    conn.start_closing(reason.clone(), conns, out);
                    server.closing.insert(*conn_id);
                }
            }
            Kind::Udp(udp) => {
                udp.shared.halt();
                if !(udp.recv.is_done() && udp.writer.is_done()) {
                    closing.asked(out.wake(id, life, udp_wake(udp)));
                }
            }
            // Gate, stop flag, wake; the detached thread is not waited for (ARCHITECTURE §9.7).
            Kind::Ping(ping) => ping.link.close(),
            Kind::Raw(raw) => {
                raw.shared.halt();
                if !(raw.recv.is_done() && raw.writer.is_done()) {
                    closing.asked(Some(raw.wake()));
                }
            }
            Kind::Capture(capture) => {
                // Gate closed and stop flag set here; the capture thread stops the backend. The
                // wake is done at once, without the closer.
                capture.shared.close();
                if !capture.thread.is_done() {
                    closing.asked(Some(Instant::now()));
                }
            }
        }
        self.closing = Some(closing);
    }

    /// The session-level threads (not the connections') have ended.
    fn own_workers_done(&self) -> bool {
        match &self.kind {
            // A ping thread is detached like a connect thread: never waited for.
            Kind::Client(_) | Kind::Ping(_) => true,
            Kind::Server(server) => server.accept.is_done(),
            Kind::Udp(udp) => udp.recv.is_done() && udp.writer.is_done(),
            Kind::Raw(raw) => raw.recv.is_done() && raw.writer.is_done(),
            Kind::Capture(capture) => capture.thread.is_done(),
        }
    }

    /// Rewakes or forces the session-level threads when due (`force`: give up now). Returns
    /// true when forced.
    fn on_timer(&mut self, now: Instant, out: &Out, force: bool) -> bool {
        if self.own_workers_done() {
            return false;
        }
        let Some(closing) = &self.closing else {
            return false;
        };
        let (id, life) = (self.id, self.life);
        let due = if force { Due::Force } else { closing.due(now) };
        match due {
            Due::Nothing => false,
            Due::Rewake => {
                let done_at = match &self.kind {
                    Kind::Server(server) => out.wake(id, life, server_wake(server)),
                    Kind::Udp(udp) => out.wake(id, life, udp_wake(udp)),
                    Kind::Raw(raw) => Some(raw.wake()),
                    // Stop flag and Condvar again; the gate is closed already.
                    Kind::Capture(capture) => {
                        capture.shared.halt();
                        Some(Instant::now())
                    }
                    Kind::Client(_) | Kind::Ping(_) => return false,
                };
                if let Some(closing) = &mut self.closing {
                    closing.asked(done_at);
                }
                false
            }
            Due::Force => {
                match &mut self.kind {
                    Kind::Server(server) => server.accept.finish(),
                    Kind::Udp(udp) => {
                        udp.shared.gate.seal();
                        udp.recv.finish();
                        udp.writer.finish();
                    }
                    Kind::Raw(raw) => {
                        raw.shared.gate.seal();
                        raw.recv.finish();
                        raw.writer.finish();
                    }
                    // Its gate was closed when closing began.
                    Kind::Capture(capture) => capture.thread.finish(),
                    Kind::Client(_) | Kind::Ping(_) => {}
                }
                true
            }
        }
    }

    fn next_timer(&self) -> Option<Instant> {
        let mut timers: Vec<Instant> = Vec::new();
        if self.is_open() {
            timers.extend(self.repeats.iter().map(|job| job.next));
        }
        if !self.own_workers_done()
            && let Some(closing) = &self.closing
        {
            timers.extend(closing.timer());
        }
        match &self.kind {
            Kind::Client(client) => {
                timers.extend(
                    client
                        .conn
                        .iter()
                        .filter_map(|c| c.closing.as_ref()?.timer()),
                );
            }
            Kind::Server(server) => {
                timers.extend(
                    server
                        .closing
                        .iter()
                        .filter_map(|id| server.conns.get(id)?.closing.as_ref()?.timer()),
                );
            }
            Kind::Udp(_) | Kind::Ping(_) | Kind::Raw(_) | Kind::Capture(_) => {}
        }
        timers.into_iter().min()
    }
}

fn server_wake(server: &Server) -> WakeWhat {
    WakeWhat::Accept {
        listener: server.listener.clone(),
        local: server.local,
    }
}

fn udp_wake(udp: &Udp) -> WakeWhat {
    WakeWhat::Udp {
        socket: udp.socket.clone(),
        local: udp.local,
    }
}

impl Control {
    pub(crate) fn new(wiring: Wiring) -> Control {
        Control {
            rx: wiring.rx,
            out: Out {
                emit: wiring.emit,
                ctl_tx: wiring.ctl_tx,
                closer: wiring.closer,
                threads: wiring.threads,
                stats: wiring.stats,
                pending: wiring.pending,
                sink: wiring.sink,
                next_conn: 0,
            },
            sessions: HashMap::new(),
            next_life: 0,
            shutdown: None,
        }
    }

    /// Runs until `Shutdown` has closed every session. Sleeps without timeout when no repeat or
    /// close is in progress.
    pub(crate) fn run(mut self) {
        loop {
            let first = match self.next_timer() {
                None => match self.rx.recv() {
                    Ok(msg) => Some(msg),
                    Err(_) => break,
                },
                Some(at) => match self
                    .rx
                    .recv_timeout(at.saturating_duration_since(Instant::now()))
                {
                    Ok(msg) => Some(msg),
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(RecvTimeoutError::Disconnected) => break,
                },
            };
            // Whether every waiting message has been handled.
            let mut drained = true;
            if let Some(msg) = first {
                self.handle(msg);
                drained = false;
                for _ in 1..CONTROL_DRAIN_MAX {
                    match self.rx.try_recv() {
                        Ok(msg) => self.handle(msg),
                        Err(TryRecvError::Empty | TryRecvError::Disconnected) => {
                            drained = true;
                            break;
                        }
                    }
                }
            }
            let now = Instant::now();
            self.run_repeats(now);
            if drained {
                self.closing_timers(now);
            }
            if let Some(deadline) = self.shutdown {
                if self.sessions.is_empty() {
                    break;
                }
                if Instant::now() >= deadline {
                    self.force_all();
                    break;
                }
            }
        }
    }

    fn next_timer(&self) -> Option<Instant> {
        self.sessions
            .values()
            .filter_map(Session::next_timer)
            .chain(self.shutdown)
            .min()
    }

    fn handle(&mut self, msg: CtlMsg) {
        match msg {
            CtlMsg::Cmd(cmd) => {
                // Commands after shutdown are ignored (the engine also drops them).
                if self.shutdown.is_none() {
                    self.command(cmd);
                }
            }
            CtlMsg::Shutdown { deadline } => self.begin_shutdown(deadline),
            CtlMsg::Connected {
                session,
                life,
                stream,
                peer,
                tls,
            } => self.on_connected(session, life, stream, peer, tls),
            CtlMsg::Handshaken {
                session,
                life,
                conn,
                result,
            } => self.on_handshaken(session, life, conn, result),
            CtlMsg::ConnectFailed {
                session,
                life,
                error,
            } => self.on_connect_failed(session, life, error),
            CtlMsg::Accepted {
                session,
                life,
                stream,
                peer,
            } => self.on_accepted(session, life, stream, peer),
            CtlMsg::Notice {
                session,
                life,
                error,
            } => {
                if self.live(session, life).is_some() {
                    self.out.notice(session, error);
                }
            }
            CtlMsg::Woken {
                session,
                life,
                target,
                at,
            } => {
                let Some(s) = self.live(session, life) else {
                    return;
                };
                let closing = match target {
                    WakeTarget::Session => s.closing.as_mut(),
                    WakeTarget::Conn(id) => s.conn_mut(id).and_then(|c| c.closing.as_mut()),
                };
                if let Some(closing) = closing {
                    closing.woke(at);
                }
            }
            CtlMsg::ThreadDone {
                session,
                life,
                unit,
                cause,
            } => self.on_thread_done(session, life, unit, cause),
        }
    }

    /// The session if it is in the given life.
    fn live(&mut self, id: SessionId, life: u64) -> Option<&mut Session> {
        self.sessions.get_mut(&id).filter(|s| s.life == life)
    }

    /// A connect thread, or a ping or capture thread before Open, gave up: Opening → Closed. A
    /// session that is closing already keeps its reason: a capture closed while its backend
    /// was starting ends Closed(ByUser), as a TCP client or a ping session closed while starting
    /// does (those are gone by now, so their failure is not heard of).
    fn on_connect_failed(&mut self, id: SessionId, life: u64, error: CoreError) {
        let Some(session) = self.live(id, life) else {
            return;
        };
        let reason = match session.closing.take() {
            Some(closing) => closing.reason,
            None => CloseReason::Failed(error),
        };
        self.sessions.remove(&id);
        self.out.state(id, SessionState::Closed { reason });
    }

    fn command(&mut self, cmd: Command) {
        match cmd {
            Command::Open { session, kind } => self.open(session, kind),
            Command::Close { session } => self.close(session),
            Command::Send {
                session,
                send,
                target,
                data,
                repeat,
            } => self.send(session, send, target, data, repeat),
            Command::CancelSend { session, send } => self.cancel_send(session, send),
            Command::Disconnect { session, conn } => self.disconnect(session, conn),
        }
    }

    // ----- Open -----

    fn open(&mut self, id: SessionId, kind: SessionKind) {
        if self.sessions.contains_key(&id) {
            let message = format!("open session {}: the session is not closed yet", id.0);
            self.out
                .notice(id, core_error(ErrorCode::SessionExists, message));
            return;
        }
        self.out.state(id, SessionState::Opening);
        if let Err(problem) = check_config(&kind) {
            let error = core_error(ErrorCode::Io, format!("open session {}: {problem}", id.0));
            self.out.state(
                id,
                SessionState::Closed {
                    reason: CloseReason::Failed(error),
                },
            );
            return;
        }
        let life = self.next_life;
        self.next_life += 1;
        let opened = match kind {
            SessionKind::TcpClient(cfg) => self.open_client(id, life, cfg, None),
            SessionKind::TcpServer(cfg) => self.open_server(id, life, cfg, None),
            SessionKind::Udp(cfg) => self.open_udp(id, life, cfg),
            // The TCP sessions with a TLS setup (ARCHITECTURE §8.1).
            SessionKind::TlsClient(cfg) => {
                let (tcp, params) = tls::ClientParams::split(cfg);
                self.open_client(id, life, tcp, Some(params))
            }
            SessionKind::TlsServer(cfg) => tls::ServerSetup::new(&cfg)
                .and_then(|setup| self.open_server(id, life, cfg.tcp, Some(Arc::new(setup)))),
            SessionKind::Ping(cfg) => self.open_ping(id, life, cfg),
            SessionKind::RawIp(cfg) => self.open_raw(id, life, cfg),
            SessionKind::Capture(cfg) => self.open_capture(id, life, cfg),
        };
        match opened {
            Ok(session) => {
                self.sessions.insert(id, session);
                // A thread that could not be started has already put the session into closing.
                self.try_finalize(id);
            }
            Err(error) => self.out.state(
                id,
                SessionState::Closed {
                    reason: CloseReason::Failed(error),
                },
            ),
        }
    }

    /// `tls`: a TLS client, whose connect thread also does the handshake (ARCHITECTURE §8.1).
    fn open_client(
        &mut self,
        id: SessionId,
        life: u64,
        cfg: TcpClientConfig,
        tls: Option<tls::ClientParams>,
    ) -> Result<Session, CoreError> {
        let job = ConnectJob {
            owner: self.out.owner(id, life),
            host: cfg.host,
            port: cfg.port,
            timeout: millis(cfg.connect_timeout_ms),
            local_ip: cfg.local_ip,
            local_port: cfg.local_port,
            tls,
        };
        tcp_client::spawn(job)
            .map_err(|e| io_error_as(ErrorCode::Io, "start connect thread", &e))?;
        let client = Client {
            nodelay: cfg.nodelay,
            ttl: cfg.ttl,
            conn: None,
        };
        Ok(Session::new(id, life, Kind::Client(client)))
    }

    /// `tls`: a TLS server, whose connections do a handshake before ConnOpened (ARCHITECTURE §8.1).
    fn open_server(
        &mut self,
        id: SessionId,
        life: u64,
        cfg: TcpServerConfig,
        tls: Option<Arc<tls::ServerSetup>>,
    ) -> Result<Session, CoreError> {
        let listening = tcp_server::start(self.out.owner(id, life), cfg.bind, &self.out.threads)?;
        // Before any ConnOpened, which can only come from this thread later.
        self.out.state(
            id,
            SessionState::Open {
                local: listening.local,
            },
        );
        let server = Server {
            local: listening.local,
            listener: listening.listener,
            max_clients: cfg.max_clients,
            nodelay: cfg.nodelay,
            ttl: cfg.ttl,
            stop: listening.stop,
            accept: Worker::started(listening.handle),
            tls,
            conns: BTreeMap::new(),
            closing: BTreeSet::new(),
        };
        Ok(Session::new(id, life, Kind::Server(server)))
    }

    fn open_udp(&mut self, id: SessionId, life: u64, cfg: UdpConfig) -> Result<Session, CoreError> {
        let bind = cfg.bind;
        let socket = UdpSocket::bind(bind).map_err(|e| io_error(&format!("bind {bind}"), &e))?;
        let local = socket
            .local_addr()
            .map_err(|e| io_error(&format!("local address of socket {bind}"), &e))?;
        let clone = |what: &str| {
            socket.try_clone().map_err(|e| {
                io_error_as(
                    ErrorCode::Io,
                    &format!("duplicate socket {local} for the {what}"),
                    &e,
                )
            })
        };
        let recv_socket = clone("receiver")?;
        let ctl_socket = clone("control thread")?;
        let mut notices = Vec::new();
        if cfg.broadcast
            && let Err(e) = socket.set_broadcast(true)
        {
            notices.push(io_error_as(
                ErrorCode::Io,
                &format!("set broadcast on {local}"),
                &e,
            ));
        }
        if let Some(ttl) = cfg.ttl {
            if !ttl_applies(local) {
                notices.push(ttl_not_applied(ttl, local));
            } else if let Err(e) = socket.set_ttl(ttl) {
                notices.push(io_error_as(
                    ErrorCode::Io,
                    &format!("set ttl {ttl} on {local}"),
                    &e,
                ));
            }
        }
        // Before the threads start: their data must follow Open.
        self.out.state(id, SessionState::Open { local });
        for error in notices {
            self.out.notice(id, error);
        }
        let shared: Arc<UdpShared> = Arc::new(IoShared::new(self.out.emit.clone()));
        let io = |out: &Out| UdpIo {
            owner: out.owner(id, life),
            local,
            shared: shared.clone(),
        };
        let threads = &self.out.threads;
        let writer_io = io(&self.out);
        let writer = threads.spawn_socket(format!("sock-udp-tx-{}", id.0), move |token| {
            udp::run_writer(socket, writer_io, token)
        });
        let recv_io = io(&self.out);
        let recv = threads.spawn_socket(format!("sock-udp-rx-{}", id.0), move |token| {
            udp::run_recv(recv_socket, recv_io, token)
        });
        let mut failure = None;
        let mut worker = |spawned: std::io::Result<JoinHandle<()>>, what: &str| match spawned {
            Ok(handle) => Worker::started(handle),
            Err(e) => {
                failure = Some(io_error_as(
                    ErrorCode::Io,
                    &format!("start UDP {what} thread for {local}"),
                    &e,
                ));
                Worker::Done
            }
        };
        let writer = worker(writer, "send");
        let recv = worker(recv, "receive");
        let udp = Udp {
            local,
            socket: Arc::new(ctl_socket),
            shared,
            recv,
            writer,
        };
        let mut session = Session::new(id, life, Kind::Udp(udp));
        if let Some(error) = failure {
            session.start_closing(CloseReason::Failed(error), &self.out);
        }
        Ok(session)
    }

    /// The ping thread resolves, opens and emits Open itself (ARCHITECTURE §9.2); a failure before
    /// Open comes back as `ConnectFailed`.
    fn open_ping(
        &mut self,
        id: SessionId,
        life: u64,
        cfg: PingConfig,
    ) -> Result<Session, CoreError> {
        let link = Arc::new(PingLink::new(self.out.emit.clone()));
        let job = PingJob {
            owner: self.out.owner(id, life),
            cfg,
            link: link.clone(),
        };
        ping::spawn(job).map_err(|e| io_error_as(ErrorCode::Io, "start ping thread", &e))?;
        Ok(Session::new(id, life, Kind::Ping(Ping { link })))
    }

    /// Like UDP: the socket here, then Open, then the two threads (ARCHITECTURE §9.3).
    fn open_raw(
        &mut self,
        id: SessionId,
        life: u64,
        cfg: RawIpConfig,
    ) -> Result<Session, CoreError> {
        let local = raw::local_addr(&cfg);
        let socket = RawSocket::open(cfg.family, cfg.protocol, cfg.local, cfg.header_included)
            .map_err(|e| raw::open_error(&cfg, local, &e))?;
        let socket = Arc::new(socket);
        // Before the threads start: their data must follow Open.
        self.out.state(id, SessionState::Open { local });
        let shared: Arc<RawShared> = Arc::new(IoShared::new(self.out.emit.clone()));
        let io = |out: &Out| RawIo {
            owner: out.owner(id, life),
            local,
            shared: shared.clone(),
        };
        let threads = &self.out.threads;
        let (writer_socket, writer_io) = (socket.clone(), io(&self.out));
        let writer = threads.spawn_socket(format!("sock-raw-tx-{}", id.0), move |token| {
            raw::run_writer(writer_socket, writer_io, token)
        });
        let (recv_socket, recv_io) = (socket.clone(), io(&self.out));
        let recv = threads.spawn_socket(format!("sock-raw-rx-{}", id.0), move |token| {
            raw::run_recv(recv_socket, recv_io, token)
        });
        let mut failure = None;
        let mut worker = |spawned: std::io::Result<JoinHandle<()>>, what: &str| match spawned {
            Ok(handle) => Worker::started(handle),
            Err(e) => {
                failure = Some(io_error_as(
                    ErrorCode::Io,
                    &format!("start raw IP {what} thread for {local}"),
                    &e,
                ));
                Worker::Done
            }
        };
        let writer = worker(writer, "send");
        let recv = worker(recv, "receive");
        let raw = Raw {
            cfg,
            socket,
            shared,
            recv,
            writer,
        };
        let mut session = Session::new(id, life, Kind::Raw(raw));
        if let Some(error) = failure {
            session.start_closing(CloseReason::Failed(error), &self.out);
        }
        Ok(session)
    }

    /// The capture thread starts the backend and emits Open itself (`net::capture`); a failure
    /// before Open comes back as `ConnectFailed`.
    fn open_capture(
        &mut self,
        id: SessionId,
        life: u64,
        cfg: CaptureConfig,
    ) -> Result<Session, CoreError> {
        let shared = Arc::new(CaptureShared::new(self.out.emit.clone()));
        let job = CaptureJob {
            owner: self.out.owner(id, life),
            config: cfg,
            shared: shared.clone(),
            backlog: self.out.backlog(),
        };
        let handle = self
            .out
            .threads
            .spawn_socket(format!("sock-cap-{}", id.0), move |token| {
                capture::run(job, token)
            })
            .map_err(|e| io_error_as(ErrorCode::Io, "start capture thread", &e))?;
        let capture = Capture {
            shared,
            thread: Worker::started(handle),
        };
        Ok(Session::new(id, life, Kind::Capture(capture)))
    }

    // ----- connections -----

    fn on_connected(
        &mut self,
        id: SessionId,
        life: u64,
        stream: TcpStream,
        peer: SocketAddr,
        tls: Option<Box<tls::Ready>>,
    ) {
        let Some(session) = self.sessions.get_mut(&id) else {
            return;
        };
        if session.life != life || session.closing.is_some() {
            return;
        }
        let Kind::Client(client) = &mut session.kind else {
            return;
        };
        let (nodelay, ttl) = (client.nodelay, client.ttl);
        match prepare_conn(&mut self.out, id, life, stream, peer) {
            Err(error) => {
                // Like a failed connect: no ConnOpened, Opening → Closed.
                self.sessions.remove(&id);
                self.out.state(
                    id,
                    SessionState::Closed {
                        reason: CloseReason::Failed(error),
                    },
                );
            }
            Ok(mut prepared) => {
                let tls_info = tls.map(|ready| {
                    let tls::Ready { conn, info } = *ready;
                    prepared.conn.tls = Some(Arc::new(tls::Link::new(conn)));
                    info
                });
                let notices =
                    apply_options(&prepared.conn.stream, nodelay, ttl, prepared.conn.id, peer);
                self.out.emit(Event::ConnOpened {
                    session: id,
                    conn: prepared.conn.id,
                    peer,
                    local: prepared.local,
                    at: SystemTime::now(),
                });
                // The connection's next event, before Open and the notices (ARCHITECTURE §5.3).
                if let Some(info) = tls_info {
                    self.out.emit(Event::ConnTls {
                        session: id,
                        conn: prepared.conn.id,
                        info: Box::new(info),
                    });
                }
                self.out.state(
                    id,
                    SessionState::Open {
                        local: prepared.local,
                    },
                );
                for error in notices {
                    self.out.notice(id, error);
                }
                let (conn, failure) = launch_conn(&self.out, prepared);
                client.conn = Some(conn);
                if let Some(reason) = failure {
                    session.start_closing(reason, &self.out);
                }
                self.try_finalize(id);
            }
        }
    }

    fn on_accepted(&mut self, id: SessionId, life: u64, stream: TcpStream, peer: SocketAddr) {
        let Some(session) = self.sessions.get_mut(&id) else {
            return;
        };
        if session.life != life || session.closing.is_some() {
            return;
        }
        let Kind::Server(server) = &mut session.kind else {
            return;
        };
        let connected = server.conns.len();
        if connected >= server.max_clients as usize {
            drop(stream);
            let message = format!(
                "accept {peer} on {}: {connected} of {} clients are connected; closed the new connection",
                server.local, server.max_clients
            );
            self.out
                .notice(id, core_error(ErrorCode::MaxClients, message));
            return;
        }
        if let Some(setup) = &server.tls {
            // TLS (ARCHITECTURE §8.1): ConnOpened waits for the handshake.
            match start_handshake(&mut self.out, id, life, stream, peer, setup.clone()) {
                Ok(conn) => {
                    server.conns.insert(conn.id, conn);
                }
                Err(error) => self.out.notice(id, error),
            }
            return;
        }
        let (nodelay, ttl) = (server.nodelay, server.ttl);
        match prepare_conn(&mut self.out, id, life, stream, peer) {
            Err(error) => self.out.notice(id, error),
            Ok(prepared) => {
                let notices =
                    apply_options(&prepared.conn.stream, nodelay, ttl, prepared.conn.id, peer);
                self.out.emit(Event::ConnOpened {
                    session: id,
                    conn: prepared.conn.id,
                    peer,
                    local: prepared.local,
                    at: SystemTime::now(),
                });
                for error in notices {
                    self.out.notice(id, error);
                }
                let (conn, failure) = launch_conn(&self.out, prepared);
                let conn_id = conn.id;
                server.conns.insert(conn_id, conn);
                if let Some(reason) = failure {
                    session.close_conn(conn_id, reason, &self.out);
                    self.try_finalize_conn(id, conn_id);
                }
            }
        }
    }

    /// TLS server (ARCHITECTURE §8.1): a connection's handshake has finished. Success: ConnOpened,
    /// ConnTls, then the reader and writer. Failure: the connection closes without ConnOpened,
    /// and its error becomes a Notice once its thread has ended (`try_finalize_conn`).
    fn on_handshaken(
        &mut self,
        id: SessionId,
        life: u64,
        conn_id: ConnId,
        result: Result<Box<tls::Ready>, CoreError>,
    ) {
        let out = &self.out;
        let Some(session) = self.sessions.get_mut(&id) else {
            return;
        };
        if session.life != life || session.closing.is_some() {
            return;
        }
        let Kind::Server(server) = &mut session.kind else {
            return;
        };
        let (nodelay, ttl) = (server.nodelay, server.ttl);
        let failure = match (server.conns.get_mut(&conn_id), result) {
            (Some(conn), Ok(ready)) if conn.closing.is_none() && conn.pending.is_some() => {
                open_handshaken(out, conn, *ready, nodelay, ttl)
            }
            (Some(conn), Err(error)) if conn.closing.is_none() && conn.pending.is_some() => {
                Some(CloseReason::Failed(error))
            }
            // Gone, closing or already opened: nothing to do.
            _ => None,
        };
        if let Some(reason) = failure {
            session.close_conn(conn_id, reason, out);
            self.try_finalize_conn(id, conn_id);
        }
    }

    fn on_thread_done(&mut self, id: SessionId, life: u64, unit: Unit, cause: Option<CloseReason>) {
        let out = &self.out;
        let Some(session) = self.sessions.get_mut(&id).filter(|s| s.life == life) else {
            return;
        };
        let unexpected = |what: String| {
            cause.clone().unwrap_or_else(|| {
                CloseReason::Failed(core_error(
                    ErrorCode::Io,
                    format!("{what} thread ended unexpectedly"),
                ))
            })
        };
        match unit {
            Unit::Accept | Unit::UdpRecv | Unit::UdpWriter => {
                // A raw IP session's threads and a capture session's thread report as the
                // UDP ones.
                let what = match (&session.kind, unit) {
                    (Kind::Raw(_), Unit::UdpRecv) => "raw IP receive".to_string(),
                    (Kind::Raw(_), Unit::UdpWriter) => "raw IP send".to_string(),
                    (Kind::Capture(_), Unit::UdpRecv) => "capture".to_string(),
                    _ => format!("{unit:?}"),
                };
                match (&mut session.kind, unit) {
                    (Kind::Server(server), Unit::Accept) => server.accept.finish(),
                    (Kind::Udp(udp), Unit::UdpRecv) => udp.recv.finish(),
                    (Kind::Udp(udp), Unit::UdpWriter) => udp.writer.finish(),
                    (Kind::Raw(raw), Unit::UdpRecv) => raw.recv.finish(),
                    (Kind::Raw(raw), Unit::UdpWriter) => raw.writer.finish(),
                    (Kind::Capture(capture), Unit::UdpRecv) => capture.thread.finish(),
                    _ => return,
                }
                if session.closing.is_none() {
                    session.start_closing(unexpected(what), out);
                }
                self.try_finalize(id);
            }
            Unit::Reader(conn_id) | Unit::Writer(conn_id) | Unit::Handshake(conn_id) => {
                let Some(conn) = session.conn_mut(conn_id) else {
                    return;
                };
                match unit {
                    Unit::Reader(_) => conn.reader.finish(),
                    Unit::Writer(_) => conn.writer.finish(),
                    _ => conn.handshake.finish(),
                }
                // TLS (ARCHITECTURE §8.4): a writer that has ended while closing has sent
                // close_notify and our FIN; the reader goes on reading off until the peer ends or
                // the put-off wake comes, so nothing is woken here.
                // A handshake thread that ended after its successful Handshaken leaves an open
                // connection.
                let handshook = matches!(unit, Unit::Handshake(_)) && conn.pending.is_none();
                if conn.closing.is_none() && !handshook {
                    session.close_conn(conn_id, unexpected(format!("{unit:?}")), out);
                }
                self.try_finalize_conn(id, conn_id);
            }
        }
    }

    /// Emits ConnClosed when the connection's threads have both ended, then sees whether the
    /// session is done.
    fn try_finalize_conn(&mut self, id: SessionId, conn_id: ConnId) {
        let Some(session) = self.sessions.get_mut(&id) else {
            return;
        };
        let finished = match &mut session.kind {
            Kind::Client(client) => client
                .conn
                .take_if(|c| c.id == conn_id && c.closing.is_some() && c.workers_done()),
            Kind::Server(server) => {
                let done = server
                    .conns
                    .get(&conn_id)
                    .is_some_and(|c| c.closing.is_some() && c.workers_done());
                if done {
                    server.closing.remove(&conn_id);
                    server.conns.remove(&conn_id)
                } else {
                    None
                }
            }
            Kind::Udp(_) | Kind::Ping(_) | Kind::Raw(_) | Kind::Capture(_) => None,
        };
        let Some(conn) = finished else {
            return;
        };
        let Conn {
            id: conn_id,
            closing,
            pending,
            ..
        } = conn;
        let Some(closing) = closing else {
            return;
        };
        self.out.stats.conns.fetch_sub(1, Ordering::SeqCst);
        if pending.is_some() {
            // TLS server (ARCHITECTURE §8.1): no ConnOpened, so no ConnClosed. A failed handshake
            // is a Notice.
            if let CloseReason::Failed(error) = closing.reason {
                self.out.notice(id, error);
            }
            self.try_finalize(id);
            return;
        }
        if let (Kind::Client(_), Some(session_closing)) = (&session.kind, &mut session.closing) {
            // The client's Closed carries its connection's reason (ARCHITECTURE §5.3, item 6).
            session_closing.reason = closing.reason.clone();
        }
        self.out.emit(Event::ConnClosed {
            session: id,
            conn: conn_id,
            reason: closing.reason,
            at: SystemTime::now(),
        });
        self.try_finalize(id);
    }

    /// Emits Closed when the session is closing and everything in it has ended.
    fn try_finalize(&mut self, id: SessionId) {
        let Some(session) = self.sessions.get(&id) else {
            return;
        };
        if session.closing.is_none() || session.has_conns() || !session.own_workers_done() {
            return;
        }
        let Some(Session {
            kind,
            closing: Some(closing),
            repeats,
            ..
        }) = self.sessions.remove(&id)
        else {
            return;
        };
        // Release the sockets (and the port) before the app hears of Closed.
        drop(kind);
        for job in repeats {
            self.out
                .send_done(id, job.send, job.times, SendOutcome::Cancelled);
        }
        self.out.state(
            id,
            SessionState::Closed {
                reason: closing.reason,
            },
        );
    }

    // ----- Close, Disconnect, shutdown -----

    fn close(&mut self, id: SessionId) {
        match self.sessions.get_mut(&id) {
            None => {
                let message = format!("close session {}: no such session", id.0);
                self.out
                    .notice(id, core_error(ErrorCode::SessionNotFound, message));
            }
            Some(session) => {
                session.start_closing(CloseReason::ByUser, &self.out);
                self.try_finalize(id);
            }
        }
    }

    fn disconnect(&mut self, id: SessionId, conn_id: ConnId) {
        let Some(session) = self.sessions.get_mut(&id) else {
            let message = format!(
                "disconnect connection #{} of session {}: no such session",
                conn_id.0, id.0
            );
            self.out
                .notice(id, core_error(ErrorCode::SessionNotFound, message));
            return;
        };
        let known = match &session.kind {
            Kind::Udp(_) | Kind::Ping(_) | Kind::Raw(_) | Kind::Capture(_) => {
                let message = format!(
                    "disconnect connection #{} of session {}: {} session has no connections",
                    conn_id.0,
                    id.0,
                    kind_label(&session.kind)
                );
                self.out
                    .notice(id, core_error(ErrorCode::BadTarget, message));
                return;
            }
            // A TLS connection in its handshake has had no ConnOpened (ARCHITECTURE §8.1).
            Kind::Server(server) => server
                .conns
                .get(&conn_id)
                .is_some_and(|c| c.pending.is_none()),
            Kind::Client(client) => client.conn.as_ref().is_some_and(|c| c.id == conn_id),
        };
        if !known {
            let message = format!(
                "disconnect connection #{} of session {}: no such connection",
                conn_id.0, id.0
            );
            self.out
                .notice(id, core_error(ErrorCode::NoSuchConn, message));
            return;
        }
        // A connection that is already closing just keeps closing.
        session.close_conn(conn_id, CloseReason::ByUser, &self.out);
        self.try_finalize_conn(id, conn_id);
    }

    fn begin_shutdown(&mut self, deadline: Instant) {
        // Leave the emitter one batch interval to deliver the last events before
        // Engine::shutdown stops waiting.
        self.shutdown = Some(
            deadline
                .checked_sub(millis(BATCH_INTERVAL_MS))
                .unwrap_or(deadline),
        );
        let ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        for id in ids {
            if let Some(session) = self.sessions.get_mut(&id) {
                session.start_closing(CloseReason::ByUser, &self.out);
            }
            self.try_finalize(id);
        }
    }

    /// The shutdown deadline has come: give up on whatever has not ended.
    fn force_all(&mut self) {
        let ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        let now = Instant::now();
        for id in ids {
            if let Some(session) = self.sessions.get_mut(&id) {
                session.start_closing(CloseReason::ByUser, &self.out);
            }
            self.closing_timers_of(id, now, true);
        }
    }

    // ----- timers -----

    /// Rewakes or forces closing connections and session-level threads that are due. Called
    /// only when no message is waiting.
    fn closing_timers(&mut self, now: Instant) {
        let ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        for id in ids {
            self.closing_timers_of(id, now, false);
        }
    }

    /// `force`: give up on every thread of the session that has not ended.
    fn closing_timers_of(&mut self, id: SessionId, now: Instant, force: bool) {
        let out = &self.out;
        let Some(session) = self.sessions.get_mut(&id) else {
            return;
        };
        let forced_own = session.on_timer(now, out, force);
        let mut forced_conns = Vec::new();
        match &mut session.kind {
            Kind::Client(client) => {
                if let Some(conn) = &mut client.conn
                    && conn.on_timer(now, out, force)
                {
                    forced_conns.push(conn.id);
                }
            }
            Kind::Server(server) => {
                let closing: Vec<ConnId> = server.closing.iter().copied().collect();
                for conn_id in closing {
                    if let Some(conn) = server.conns.get_mut(&conn_id)
                        && conn.on_timer(now, out, force)
                    {
                        forced_conns.push(conn_id);
                    }
                }
            }
            Kind::Udp(_) | Kind::Ping(_) | Kind::Raw(_) | Kind::Capture(_) => {}
        }
        if !forced_own && forced_conns.is_empty() {
            return;
        }
        out.stats.forced.fetch_add(
            forced_conns.len() + usize::from(forced_own),
            Ordering::SeqCst,
        );
        let mut parts = Vec::new();
        if !forced_conns.is_empty() {
            parts.push(format!(
                "the threads of {} connection(s)",
                forced_conns.len()
            ));
        }
        match (&session.kind, forced_own) {
            (Kind::Server(_), true) => parts.push("the accept thread".to_string()),
            (Kind::Udp(_), true) => parts.push("the UDP threads".to_string()),
            (Kind::Raw(_), true) => parts.push("the raw IP threads".to_string()),
            (Kind::Capture(_), true) => parts.push("the capture thread".to_string()),
            _ => {}
        }
        let message = format!(
            "close session {}: {} did not end in time ({CLOSE_DEADLINE_MS} ms after being woken); left running",
            id.0,
            parts.join(" and ")
        );
        out.notice(id, core_error(ErrorCode::Io, message));
        for conn_id in forced_conns {
            self.try_finalize_conn(id, conn_id);
        }
        self.try_finalize(id);
    }

    fn run_repeats(&mut self, now: Instant) {
        for (id, session) in &mut self.sessions {
            run_repeats(session, &self.out, *id, now);
        }
    }

    // ----- Send -----

    fn send(
        &mut self,
        id: SessionId,
        send: SendId,
        target: SendTarget,
        data: Vec<u8>,
        repeat: Option<Repeat>,
    ) {
        let Some(session) = self.sessions.get_mut(&id) else {
            let message = format!("send on session {}: no such session", id.0);
            let error = core_error(ErrorCode::SessionNotFound, message);
            self.out.send_done(id, send, 0, SendOutcome::Failed(error));
            return;
        };
        let data: Arc<[u8]> = Arc::from(data);
        let checked = check_send(session, id, target, &data, repeat)
            .and_then(|()| match (&session.kind, target) {
                // Source address and checksums, once for every tick (ARCHITECTURE §9.3).
                (Kind::Raw(raw), SendTarget::Host(to)) => raw::prepare(&raw.cfg, id, to, data),
                _ => Ok(data),
            })
            .and_then(|data| enqueue(session, &self.out, id, target, &data).map(|()| data));
        let data = match checked {
            Ok(data) => data,
            Err(error) => {
                self.out.send_done(id, send, 0, SendOutcome::Failed(error));
                return;
            }
        };
        match repeat {
            Some(repeat) if repeat.count != 1 => {
                let interval = millis(repeat.interval_ms);
                session.repeats.push(RepeatJob {
                    send,
                    target,
                    data,
                    interval,
                    count: repeat.count,
                    times: 1,
                    next: Instant::now() + interval,
                });
            }
            _ => self.out.send_done(id, send, 1, SendOutcome::Completed),
        }
    }

    fn cancel_send(&mut self, id: SessionId, send: SendId) {
        let Some(session) = self.sessions.get_mut(&id) else {
            return;
        };
        if let Some(pos) = session.repeats.iter().position(|job| job.send == send) {
            let job = session.repeats.remove(pos);
            self.out
                .send_done(id, send, job.times, SendOutcome::Cancelled);
        }
    }
}

/// When the tick after one due at `next` is due (ARCHITECTURE §5.1): tick k at start + k ×
/// interval. A job that would still be more than one interval behind is rescheduled from `now`
/// instead of catching up in a burst.
pub(crate) fn next_tick(next: Instant, interval: Duration, now: Instant) -> Instant {
    let following = next + interval;
    if following + interval <= now {
        now + interval
    } else {
        following
    }
}

fn run_repeats(session: &mut Session, out: &Out, id: SessionId, now: Instant) {
    if !session.is_open() || session.repeats.is_empty() {
        return;
    }
    let mut jobs = mem::take(&mut session.repeats);
    jobs.retain_mut(|job| {
        while job.next <= now {
            match enqueue(session, out, id, job.target, &job.data) {
                Ok(()) => {
                    job.times += 1;
                    if job.count != 0 && job.times >= job.count {
                        out.send_done(id, job.send, job.times, SendOutcome::Completed);
                        return false;
                    }
                }
                Err(error) => {
                    out.send_done(id, job.send, job.times, SendOutcome::Failed(error));
                    return false;
                }
            }
            job.next = next_tick(job.next, job.interval, now);
        }
        true
    });
    session.repeats = jobs;
}

/// The checks before anything is queued (ARCHITECTURE §5.4, Send), in the order listed there.
fn check_send(
    session: &Session,
    id: SessionId,
    target: SendTarget,
    data: &[u8],
    repeat: Option<Repeat>,
) -> Result<(), CoreError> {
    let sid = id.0;
    if !session.is_open() {
        let message = format!("send on session {sid}: the session is not open");
        return Err(core_error(ErrorCode::NotConnected, message));
    }
    // `Host` is for RawIp sessions only (ARCHITECTURE §5.4); a ping session takes no target, and a
    // capture session sends nothing.
    let fits = matches!(
        (&session.kind, target),
        (Kind::Udp(_), SendTarget::Datagram(_))
            | (
                Kind::Client(_) | Kind::Server(_),
                SendTarget::Conn(_) | SendTarget::AllConns
            )
            | (Kind::Raw(_), SendTarget::Host(_))
    );
    if !fits {
        let kind = kind_label(&session.kind);
        let message =
            format!("send on session {sid}: target {target:?} does not fit {kind} session");
        return Err(core_error(ErrorCode::BadTarget, message));
    }
    if let SendTarget::Conn(conn_id) = target
        && !session.open_conns().iter().any(|c| c.id == conn_id)
    {
        let message = format!(
            "send to connection #{} of session {sid}: no such connection",
            conn_id.0
        );
        return Err(core_error(ErrorCode::NoSuchConn, message));
    }
    let limit = match session.kind {
        Kind::Udp(_) => UDP_MAX_PAYLOAD,
        Kind::Raw(_) => RAW_MAX_PACKET_BYTES,
        Kind::Client(_) | Kind::Server(_) | Kind::Ping(_) | Kind::Capture(_) => MAX_SEND_BYTES,
    };
    if data.len() > limit {
        let message = format!(
            "send on session {sid}: {} bytes is over the limit of {limit}",
            data.len()
        );
        return Err(core_error(ErrorCode::DataTooLarge, message));
    }
    if target == SendTarget::AllConns && session.open_conns().is_empty() {
        let message = format!("send to all connections of session {sid}: no connection is open");
        return Err(core_error(ErrorCode::NotConnected, message));
    }
    if let Some(repeat) = repeat {
        let interval_ok =
            (REPEAT_INTERVAL_MS_MIN..=REPEAT_INTERVAL_MS_MAX).contains(&repeat.interval_ms);
        if !interval_ok || repeat.count > REPEAT_COUNT_MAX {
            let message = format!(
                "send on session {sid}: repeat interval {} ms (allowed {REPEAT_INTERVAL_MS_MIN}..={REPEAT_INTERVAL_MS_MAX}) \
                 or count {} (allowed 0..={REPEAT_COUNT_MAX}) is out of range",
                repeat.interval_ms, repeat.count
            );
            return Err(core_error(ErrorCode::Io, message));
        }
    }
    Ok(())
}

/// Queues one tick. Checks again what may have changed since the Send (connections, open state).
fn enqueue(
    session: &Session,
    out: &Out,
    id: SessionId,
    target: SendTarget,
    data: &Arc<[u8]>,
) -> Result<(), CoreError> {
    let sid = id.0;
    if !session.is_open() {
        let message = format!("send on session {sid}: the session is not open");
        return Err(core_error(ErrorCode::NotConnected, message));
    }
    let queue_full = |what: String, pending: usize| {
        let message = format!(
            "send {} bytes to {what}: send queue full ({pending} bytes not yet written, limit {SEND_QUEUE_BYTES})",
            data.len(),
        );
        core_error(ErrorCode::QueueFull, message)
    };
    match (&session.kind, target) {
        (Kind::Udp(udp), SendTarget::Datagram(to)) => udp
            .shared
            .queue
            .push((to, data.clone()), data.len())
            .map_err(|pending| queue_full(format!("{to} from session {sid}"), pending)),
        (Kind::Raw(raw), SendTarget::Host(to)) => raw
            .shared
            .queue
            .push((to, data.clone()), data.len())
            .map_err(|pending| queue_full(format!("{to} from session {sid}"), pending)),
        (Kind::Udp(_) | Kind::Ping(_) | Kind::Raw(_) | Kind::Capture(_), _)
        | (_, SendTarget::Datagram(_) | SendTarget::Host(_)) => {
            let message =
                format!("send on session {sid}: target {target:?} does not fit the session");
            Err(core_error(ErrorCode::BadTarget, message))
        }
        (_, SendTarget::Conn(conn_id)) => {
            let conns = session.open_conns();
            let Some(conn) = conns.iter().find(|c| c.id == conn_id) else {
                let message = format!(
                    "send to connection #{} of session {sid}: no such connection",
                    conn_id.0
                );
                return Err(core_error(ErrorCode::NoSuchConn, message));
            };
            push_conn(conn, data).map_err(|pending| queue_full(conn_label(conn), pending))
        }
        (_, SendTarget::AllConns) => {
            let conns = session.open_conns();
            if conns.is_empty() {
                let message =
                    format!("send to all connections of session {sid}: no connection is open");
                return Err(core_error(ErrorCode::NotConnected, message));
            }
            for conn in conns {
                // Skip a full connection with a notice; the tick still counts (ARCHITECTURE §5.5).
                if let Err(pending) = push_conn(conn, data) {
                    out.notice(id, queue_full(conn_label(conn), pending));
                }
            }
            Ok(())
        }
    }
}

/// Empty TCP data is not written (ARCHITECTURE §5.4).
fn push_conn(conn: &Conn, data: &Arc<[u8]>) -> Result<(), usize> {
    if data.is_empty() {
        return Ok(());
    }
    conn.shared.queue.push(data.clone(), data.len())
}

fn conn_label(conn: &Conn) -> String {
    format!("connection #{} ({})", conn.id.0, conn.peer)
}

/// Range checks of ARCHITECTURE §4 for Open.
fn check_config(kind: &SessionKind) -> Result<(), String> {
    let ttl = match kind {
        SessionKind::TcpClient(cfg) => {
            if !(CONNECT_TIMEOUT_MS_MIN..=CONNECT_TIMEOUT_MS_MAX).contains(&cfg.connect_timeout_ms)
            {
                return Err(format!(
                    "connect timeout {} ms is outside {CONNECT_TIMEOUT_MS_MIN}..={CONNECT_TIMEOUT_MS_MAX}",
                    cfg.connect_timeout_ms
                ));
            }
            cfg.ttl
        }
        SessionKind::TcpServer(cfg) => {
            if !(MAX_CLIENTS_MIN..=MAX_CLIENTS_MAX).contains(&cfg.max_clients) {
                return Err(format!(
                    "max clients {} is outside {MAX_CLIENTS_MIN}..={MAX_CLIENTS_MAX}",
                    cfg.max_clients
                ));
            }
            cfg.ttl
        }
        SessionKind::Udp(cfg) => cfg.ttl,
        // ARCHITECTURE §8.2: the TCP checks, ALPN names of 1..=255 bytes, a server name that is not
        // empty.
        SessionKind::TlsClient(cfg) => {
            check_alpn(&cfg.alpn)?;
            if cfg.server_name.as_deref() == Some("") {
                return Err("the TLS server name is empty".to_string());
            }
            return check_config(&SessionKind::TcpClient(cfg.tcp.clone()));
        }
        SessionKind::TlsServer(cfg) => {
            check_alpn(&cfg.alpn)?;
            return check_config(&SessionKind::TcpServer(cfg.tcp.clone()));
        }
        SessionKind::Ping(cfg) => {
            ping::check_config(cfg)?;
            cfg.ttl.map(u32::from)
        }
        SessionKind::RawIp(cfg) => {
            raw::check_config(cfg)?;
            None
        }
        SessionKind::Capture(cfg) => {
            // The pcap header's snaplen is the largest cut (ARCHITECTURE §9.6); the smallest is the
            // app's bound (ARCHITECTURE §4).
            if !(CAPTURE_SNAPLEN_MIN..=CAPTURE_SNAPLEN).contains(&cfg.snaplen) {
                return Err(format!(
                    "snaplen {} is outside {CAPTURE_SNAPLEN_MIN}..={CAPTURE_SNAPLEN}",
                    cfg.snaplen
                ));
            }
            None
        }
    };
    match ttl {
        Some(ttl) if !(TTL_MIN..=TTL_MAX).contains(&ttl) => {
            Err(format!("ttl {ttl} is outside {TTL_MIN}..={TTL_MAX}"))
        }
        _ => Ok(()),
    }
}

/// ALPN protocol names are 1..=255 bytes (RFC 7301).
fn check_alpn(names: &[String]) -> Result<(), String> {
    match names.iter().find(|name| !(1..=255).contains(&name.len())) {
        Some(name) => Err(format!(
            "ALPN name {name:?} is {} bytes, allowed 1..=255",
            name.len()
        )),
        None => Ok(()),
    }
}

/// `nodelay` and `ttl` per connection; a failure is a notice (ARCHITECTURE §5.8).
fn apply_options(
    stream: &TcpStream,
    nodelay: bool,
    ttl: Option<u32>,
    id: ConnId,
    peer: SocketAddr,
) -> Vec<CoreError> {
    let what = format!("connection #{} ({peer})", id.0);
    let mut notices = Vec::new();
    if nodelay && let Err(e) = stream.set_nodelay(true) {
        notices.push(io_error_as(
            ErrorCode::Io,
            &format!("set nodelay on {what}"),
            &e,
        ));
    }
    if let Some(ttl) = ttl {
        if !ttl_applies(peer) {
            notices.push(ttl_not_applied(ttl, &what));
        } else if let Err(e) = stream.set_ttl(ttl) {
            notices.push(io_error_as(
                ErrorCode::Io,
                &format!("set ttl {ttl} on {what}"),
                &e,
            ));
        }
    }
    notices
}

/// TTL is set only on IPv4 traffic, decided by address family the same way on every OS: std has
/// no IPv6 hop limit, and on an IPv6 socket Windows rejects `IP_TTL` (os error 10022) while Linux
/// takes it and leaves the hop limit alone. An IPv4-mapped address is IPv4 traffic (Linux `[::]`
/// listeners are dual-stack), and `IP_TTL` does apply to it.
fn ttl_applies(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(_) => true,
        IpAddr::V6(ip) => ip.to_ipv4_mapped().is_some(),
    }
}

fn ttl_not_applied(ttl: u32, what: impl std::fmt::Display) -> CoreError {
    core_error(
        ErrorCode::Io,
        format!(
            "set ttl {ttl} on {what}: not applied, TTL applies to IPv4 only (IPv6 hop limit is not supported)"
        ),
    )
}

/// A connection whose handles exist but whose threads have not started.
struct Prepared {
    conn: Conn,
    local: SocketAddr,
    reader: (TcpStream, ConnIo),
    writer: (TcpStream, ConnIo),
}

/// Everything that can fail before ConnOpened is emitted.
fn prepare_conn(
    out: &mut Out,
    id: SessionId,
    life: u64,
    stream: TcpStream,
    peer: SocketAddr,
) -> Result<Prepared, CoreError> {
    let local = stream
        .local_addr()
        .map_err(|e| io_error(&format!("local address of the connection with {peer}"), &e))?;
    let clone = |what: &str| {
        stream.try_clone().map_err(|e| {
            io_error_as(
                ErrorCode::Io,
                &format!("duplicate socket of the connection with {peer} for the {what}"),
                &e,
            )
        })
    };
    let reader_stream = clone("reader")?;
    let writer_stream = clone("writer")?;
    let conn_id = out.new_conn_id();
    let shared: Arc<TcpShared> = Arc::new(IoShared::new(out.emit.clone()));
    let io = || ConnIo {
        owner: out.owner(id, life),
        conn: conn_id,
        peer,
        shared: shared.clone(),
    };
    let (reader_io, writer_io) = (io(), io());
    Ok(Prepared {
        conn: Conn {
            session: id,
            life,
            id: conn_id,
            peer,
            stream: Arc::new(stream),
            shared,
            reader: Worker::Done,
            writer: Worker::Done,
            closing: None,
            tls: None,
            handshake: Worker::Done,
            pending: None,
        },
        local,
        reader: (reader_stream, reader_io),
        writer: (writer_stream, writer_io),
    })
}

/// Starts the threads, after ConnOpened. Returns the reason to close the connection at once
/// when a thread could not be started.
fn launch_conn(out: &Out, prepared: Prepared) -> (Conn, Option<CloseReason>) {
    let Prepared {
        mut conn,
        reader,
        writer,
        ..
    } = prepared;
    out.stats.conns.fetch_add(1, Ordering::SeqCst);
    let failure = start_threads(out, &mut conn, reader, writer);
    (conn, failure.map(CloseReason::Failed))
}

/// Starts a connection's writer and reader: the TLS ones when it has a TLS link (ARCHITECTURE
/// §8.1). Returns the error when a thread could not be started.
fn start_threads(
    out: &Out,
    conn: &mut Conn,
    reader: (TcpStream, ConnIo),
    writer: (TcpStream, ConnIo),
) -> Option<CoreError> {
    let cid = conn.id.0;
    let mut failure = None;
    let (writer_stream, writer_io) = writer;
    let link = conn.tls.clone();
    let spawned = match link.clone() {
        None => out
            .threads
            .spawn_socket(format!("sock-wr-{cid}"), move |token| {
                conn::run_writer(writer_stream, writer_io, token)
            }),
        Some(link) => out
            .threads
            .spawn_socket(format!("sock-wr-{cid}"), move |token| {
                conn::run_tls_writer(writer_stream, writer_io, link, token)
            }),
    };
    match spawned {
        Ok(handle) => conn.writer = Worker::started(handle),
        Err(e) => {
            failure = Some(io_error_as(
                ErrorCode::Io,
                &format!("start writer thread of connection #{cid}"),
                &e,
            ))
        }
    }
    let (reader_stream, reader_io) = reader;
    let backlog = out.backlog();
    let spawned = match link {
        None => out
            .threads
            .spawn_socket(format!("sock-rd-{cid}"), move |token| {
                conn::run_reader(reader_stream, reader_io, backlog, token)
            }),
        Some(link) => out
            .threads
            .spawn_socket(format!("sock-rd-{cid}"), move |token| {
                conn::run_tls_reader(reader_stream, reader_io, link, backlog, token)
            }),
    };
    match spawned {
        Ok(handle) => conn.reader = Worker::started(handle),
        Err(e) => {
            failure = Some(io_error_as(
                ErrorCode::Io,
                &format!("start reader thread of connection #{cid}"),
                &e,
            ))
        }
    }
    failure
}

/// TLS server (ARCHITECTURE §8.1): registers an accepted connection for its handshake and starts
/// its handshake thread. No ConnOpened until `Handshaken`; meanwhile the usual connection wake
/// (`shutdown`, `CancelIoEx`) stops it, and it counts toward `max_clients`.
fn start_handshake(
    out: &mut Out,
    id: SessionId,
    life: u64,
    stream: TcpStream,
    peer: SocketAddr,
    setup: Arc<tls::ServerSetup>,
) -> Result<Conn, CoreError> {
    let local = stream
        .local_addr()
        .map_err(|e| io_error(&format!("local address of the connection with {peer}"), &e))?;
    let handshake_stream = stream.try_clone().map_err(|e| {
        io_error_as(
            ErrorCode::Io,
            &format!("duplicate socket of the connection with {peer} for the TLS handshake"),
            &e,
        )
    })?;
    let conn_id = out.new_conn_id();
    let shared: Arc<TcpShared> = Arc::new(IoShared::new(out.emit.clone()));
    let io = ConnIo {
        owner: out.owner(id, life),
        conn: conn_id,
        peer,
        shared: shared.clone(),
    };
    let handle = out
        .threads
        .spawn_socket(format!("sock-hs-{}", conn_id.0), move |token| {
            conn::run_tls_handshake(handshake_stream, io, setup, token)
        })
        .map_err(|e| {
            io_error_as(
                ErrorCode::Io,
                &format!("start TLS handshake thread of the connection with {peer}"),
                &e,
            )
        })?;
    out.stats.conns.fetch_add(1, Ordering::SeqCst);
    Ok(Conn {
        session: id,
        life,
        id: conn_id,
        peer,
        stream: Arc::new(stream),
        shared,
        reader: Worker::Done,
        writer: Worker::Done,
        closing: None,
        tls: None,
        handshake: Worker::started(handle),
        pending: Some(local),
    })
}

/// TLS server (ARCHITECTURE §8.1): the handshake succeeded. ConnOpened, ConnTls, the option
/// notices, then the reader and writer. Returns the reason to close when they could not be started.
fn open_handshaken(
    out: &Out,
    conn: &mut Conn,
    ready: tls::Ready,
    nodelay: bool,
    ttl: Option<u32>,
) -> Option<CloseReason> {
    let local = conn.pending.take()?;
    let (session, life, conn_id, peer) = (conn.session, conn.life, conn.id, conn.peer);
    let tls::Ready {
        conn: tls_conn,
        info,
    } = ready;
    conn.tls = Some(Arc::new(tls::Link::new(tls_conn)));
    let notices = apply_options(&conn.stream, nodelay, ttl, conn_id, peer);
    out.emit(Event::ConnOpened {
        session,
        conn: conn_id,
        peer,
        local,
        at: SystemTime::now(),
    });
    out.emit(Event::ConnTls {
        session,
        conn: conn_id,
        info: Box::new(info),
    });
    for error in notices {
        out.notice(session, error);
    }
    let clone = |what: &str| {
        conn.stream.try_clone().map_err(|e| {
            io_error_as(
                ErrorCode::Io,
                &format!("duplicate socket of the connection with {peer} for the {what}"),
                &e,
            )
        })
    };
    let streams = clone("reader").and_then(|reader| Ok((reader, clone("writer")?)));
    let (reader_stream, writer_stream) = match streams {
        Ok(streams) => streams,
        Err(error) => return Some(CloseReason::Failed(error)),
    };
    let io = || ConnIo {
        owner: out.owner(session, life),
        conn: conn_id,
        peer,
        shared: conn.shared.clone(),
    };
    let (reader_io, writer_io) = (io(), io());
    start_threads(
        out,
        conn,
        (reader_stream, reader_io),
        (writer_stream, writer_io),
    )
    .map(CloseReason::Failed)
}

#[cfg(test)]
mod tests {
    use super::super::emitter::EmitMsg;
    use super::*;

    /// L21 (ARCHITECTURE §5.1): the schedule with made-up times, including a stall far longer than
    /// an interval (which the control thread cannot be made to do from outside).
    #[test]
    fn repeat_schedule_does_not_burst_after_a_stall() {
        let start = Instant::now();
        let interval = Duration::from_millis(50);
        let at = |ms: u64| start + Duration::from_millis(ms);
        // On time: fixed rate, no drift.
        assert_eq!(next_tick(at(50), interval, at(50)), at(100));
        // Late by less than an interval: the next one keeps the grid (one catch-up at most).
        assert_eq!(next_tick(at(50), interval, at(95)), at(100));
        assert_eq!(next_tick(at(50), interval, at(140)), at(100));
        // Late by more than an interval: rescheduled from now, no burst.
        assert_eq!(next_tick(at(50), interval, at(150)), at(200));
        assert_eq!(next_tick(at(50), interval, at(400)), at(450));

        // Ticks fired by one control-thread wakeup after a 350 ms stall.
        let mut next = at(50);
        let now = at(400);
        let mut fired = 0;
        while next <= now {
            fired += 1;
            next = next_tick(next, interval, now);
        }
        assert_eq!(fired, 1);
        assert_eq!(next, at(450));
    }

    /// TTL by address family: IPv4 and IPv4-mapped IPv6 take it, plain IPv6 does not.
    #[test]
    fn ttl_applies_to_ipv4_traffic_only() {
        let applies = |s: &str| ttl_applies(s.parse().unwrap());
        assert!(applies("127.0.0.1:1"));
        assert!(applies("[::ffff:127.0.0.1]:1"));
        assert!(!applies("[::1]:1"));
        assert!(!applies("[::]:1"));
    }

    struct Quiet;

    impl EventSink for Quiet {
        fn emit(&self, _: Event) {}
    }

    /// The control thread's state without its thread; what it emits arrives on the receiver.
    fn control() -> (Control, Receiver<EmitMsg>) {
        let (ctl_tx, rx) = std::sync::mpsc::channel();
        let (emit_tx, events) = std::sync::mpsc::channel();
        let pending = Arc::new(AtomicUsize::new(0));
        let control = Control::new(Wiring {
            rx,
            ctl_tx,
            emit: EmitTx::new(emit_tx, pending.clone()),
            closer: std::sync::mpsc::channel().0,
            threads: ThreadCounter::default(),
            stats: Arc::new(Stats::default()),
            pending,
            sink: Arc::new(Quiet),
        });
        (control, events)
    }

    fn closed(events: &Receiver<EmitMsg>) -> Vec<(SessionId, CloseReason)> {
        events
            .try_iter()
            .filter_map(|msg| match msg {
                EmitMsg::Event(Event::SessionState {
                    session,
                    state: SessionState::Closed { reason },
                    ..
                }) => Some((session, reason)),
                _ => None,
            })
            .collect()
    }

    /// A capture whose backend fails to start after the user's Close ends Closed(ByUser),
    /// as a TCP client or a ping session closed while starting does. The capture thread reports
    /// such a failure as `ConnectFailed`, without ThreadDone. Not closing: Closed(Failed).
    #[test]
    fn a_start_failure_after_close_keeps_the_close_reason() {
        let (mut control, events) = control();
        let error = core_error(
            ErrorCode::NeedsElevation,
            "start capture on loopback (127.0.0.1): needs administrator rights".to_string(),
        );
        for (id, close_first) in [(SessionId(1), true), (SessionId(2), false)] {
            let capture = Capture {
                shared: Arc::new(CaptureShared::new(control.out.emit.clone())),
                // The capture thread is still starting its backend.
                thread: Worker::Running,
            };
            control
                .sessions
                .insert(id, Session::new(id, 7, Kind::Capture(capture)));
            if close_first {
                control.close(id);
                assert!(closed(&events).is_empty(), "Closed before the thread ended");
            }
            control.handle(CtlMsg::ConnectFailed {
                session: id,
                life: 7,
                error: error.clone(),
            });
            assert!(!control.sessions.contains_key(&id));
        }
        assert_eq!(
            closed(&events),
            [
                (SessionId(1), CloseReason::ByUser),
                (SessionId(2), CloseReason::Failed(error))
            ]
        );
    }
}
