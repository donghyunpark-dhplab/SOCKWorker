//! Helpers for the real-socket tests: an event collector, std peers, and the order checker (L9).
//! Every wait has a limit taken from `limits.rs`; nothing waits forever.
//!
//! Shared by two test binaries (ARCHITECTURE §15.2), each of which sets `crate::PERF`:
//! `loopback.rs` (results and order) and `perf.rs` (deadlines and the forced path, ignored unless
//! asked for). Each uses a different part of this module.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{ErrorKind, Read};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{
    Arc, Condvar, Mutex, Once, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
};
use std::thread;
use std::time::{Duration, Instant};

use sock_core::limits::{
    CLOSE_DEADLINE_MS, CLOSE_PER_CONN_MS, CONNECT_TIMEOUT_MS_DEFAULT, MAX_CLIENTS_DEFAULT,
};
use sock_core::{
    CloseReason, Command, ConnId, CoreError, DataChunk, Direction, Engine, ErrorCode, Event,
    EventSink, Repeat, SendId, SendOutcome, SendTarget, SessionId, SessionKind, SessionState,
    TcpClientConfig, TcpServerConfig, TlsClientAuth, TlsClientConfig, TlsIdentity, TlsInfo,
    TlsServerConfig, TlsServerIdentity, TlsVerify, TlsVersions, UdpConfig,
};

pub const HOSTS: [&str; 2] = ["127.0.0.1", "::1"];

pub fn ms(value: u32) -> Duration {
    Duration::from_millis(u64::from(value))
}

/// Upper bound for "eventually" in these tests: `CONNECT_TIMEOUT_MS_DEFAULT`.
pub fn patience() -> Duration {
    ms(CONNECT_TIMEOUT_MS_DEFAULT)
}

/// True in the perf suite (`perf.rs`): the deadlines of ARCHITECTURE §4 are asserted, everything
/// must have ended when `shutdown` returns, and the forced path must never be taken. In the
/// loopback suite results are waited for up to `patience()` instead, and the forced path is
/// accepted: under heavy load it can be taken legitimately (ARCHITECTURE §15.2).
pub fn strict() -> bool {
    crate::PERF
}

/// The close deadline of a session with `conns` connections (ARCHITECTURE §5.6).
pub fn close_deadline(conns: usize) -> Duration {
    ms(CLOSE_DEADLINE_MS) + ms(CLOSE_PER_CONN_MS) * u32::try_from(conns).unwrap()
}

/// The Notice of the forced path (ARCHITECTURE §5.6: threads that did not end in time are left
/// running). Its text is the engine's (`net::control`).
pub fn is_forced_notice(error: &CoreError) -> bool {
    error.code == ErrorCode::Io && error.message.contains("did not end in time")
}

/// `live_threads` right after `Engine::shutdown`: 0. Strictly at once. Otherwise within
/// `patience()`: threads given up on through the forced path, and the engine's own threads when
/// `shutdown` stopped waiting at its deadline, end a little later. Once it is 0 the emitter has
/// delivered every event.
pub fn threads_after_shutdown(engine: &Engine) {
    if strict() {
        assert_eq!(engine.live_threads(), 0, "threads left after shutdown");
    } else {
        wait_until("every thread to end after shutdown", patience(), || {
            engine.live_threads() == 0
        });
    }
}

pub fn addr(host: &str, port: u16) -> SocketAddr {
    SocketAddr::new(host.parse::<IpAddr>().unwrap(), port)
}

// ----- session kinds -----

pub fn server(host: &str) -> SessionKind {
    server_with(host, MAX_CLIENTS_DEFAULT, false, None)
}

pub fn server_with(host: &str, max_clients: u32, nodelay: bool, ttl: Option<u32>) -> SessionKind {
    SessionKind::TcpServer(TcpServerConfig {
        bind: addr(host, 0),
        max_clients,
        nodelay,
        ttl,
    })
}

pub fn client(host: &str, port: u16) -> SessionKind {
    client_with(host, port, CONNECT_TIMEOUT_MS_DEFAULT, false, None)
}

pub fn client_with(
    host: &str,
    port: u16,
    connect_timeout_ms: u32,
    nodelay: bool,
    ttl: Option<u32>,
) -> SessionKind {
    SessionKind::TcpClient(TcpClientConfig {
        host: host.to_string(),
        port,
        connect_timeout_ms,
        nodelay,
        ttl,
        local_ip: None,
        local_port: 0,
    })
}

/// A client that connects from `local_ip` (a literal, or None) and `local_port` (ARCHITECTURE
/// §5.7). The tests give 127.0.0.1 or ::1 whenever they give a port, so nothing binds an
/// unspecified address (ARCHITECTURE §15.5).
pub fn client_from(host: &str, port: u16, local_ip: Option<&str>, local_port: u16) -> SessionKind {
    SessionKind::TcpClient(TcpClientConfig {
        host: host.to_string(),
        port,
        connect_timeout_ms: CONNECT_TIMEOUT_MS_DEFAULT,
        nodelay: false,
        ttl: None,
        local_ip: local_ip.map(|ip| ip.parse().unwrap()),
        local_port,
    })
}

pub fn udp(host: &str) -> SessionKind {
    udp_with(host, None)
}

pub fn udp_with(host: &str, ttl: Option<u32>) -> SessionKind {
    SessionKind::Udp(UdpConfig {
        bind: addr(host, 0),
        broadcast: false,
        ttl,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tag {
    Client,
    Server,
    Udp,
    /// TLS sessions follow the TCP rules, and every connection's next event after ConnOpened is
    /// its ConnTls (ARCHITECTURE §5.3).
    TlsClient,
    TlsServer,
    /// Ping, RawIp, Capture (ARCHITECTURE §3.2).
    Extended,
}

fn tag_of(kind: &SessionKind) -> Tag {
    match kind {
        SessionKind::TcpClient(_) => Tag::Client,
        SessionKind::TcpServer(_) => Tag::Server,
        SessionKind::Udp(_) => Tag::Udp,
        SessionKind::TlsClient(_) => Tag::TlsClient,
        SessionKind::TlsServer(_) => Tag::TlsServer,
        SessionKind::Ping(_) | SessionKind::RawIp(_) | SessionKind::Capture(_) => Tag::Extended,
    }
}

// ----- std peers -----

/// A port on `host` that nothing listens on: bind port 0, read the port, close.
pub fn closed_tcp_port(host: &str) -> u16 {
    let listener = TcpListener::bind(addr(host, 0)).unwrap();
    listener.local_addr().unwrap().port()
}

pub fn closed_udp_port(host: &str) -> u16 {
    let socket = UdpSocket::bind(addr(host, 0)).unwrap();
    socket.local_addr().unwrap().port()
}

pub fn accept_within(listener: &TcpListener, limit: Duration) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + limit;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                return stream;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("accept: {e}"),
        }
    }
}

/// Reads exactly `n` bytes within `limit`.
pub fn read_exactly(stream: &mut TcpStream, n: usize, limit: Duration) -> Vec<u8> {
    let deadline = Instant::now() + limit;
    let mut got = Vec::with_capacity(n);
    let mut buf = vec![0u8; 65536];
    while got.len() < n {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "read {} of {n} bytes before the time limit",
            got.len()
        );
        stream.set_read_timeout(Some(left)).unwrap();
        let want = (n - got.len()).min(buf.len());
        match stream.read(&mut buf[..want]) {
            Ok(0) => panic!("peer closed after {} of {n} bytes", got.len()),
            Ok(k) => got.extend_from_slice(&buf[..k]),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(e) => panic!("read: {e}"),
        }
    }
    got
}

/// Waits until the other side has closed the connection (EOF or reset), reading what still
/// comes. Returns how many bytes that was.
pub fn expect_closed(stream: &mut TcpStream, limit: Duration) -> usize {
    let deadline = Instant::now() + limit;
    let mut buf = vec![0u8; 65536];
    let mut total = 0;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "the connection was not closed in time");
        stream.set_read_timeout(Some(left)).unwrap();
        match stream.read(&mut buf) {
            Ok(0) => return total,
            Ok(n) => total += n,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(_) => return total,
        }
    }
}

/// Polls `condition` (for values that are not events, like `live_threads`).
pub fn wait_until(what: &str, limit: Duration, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + limit;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(1));
    }
}

// ----- events -----

#[derive(Clone, Debug)]
pub struct Stamped {
    pub at: Instant,
    pub event: Event,
}

#[derive(Default)]
pub struct Collector {
    events: Mutex<Vec<Stamped>>,
    cv: Condvar,
    /// When set, `backlog_bytes` reports the Rx bytes received and not yet `consume`d, like a
    /// receiver that falls behind (L17).
    track_backlog: AtomicBool,
    rx_seen: AtomicUsize,
    consumed: AtomicUsize,
}

impl EventSink for Collector {
    fn emit(&self, event: Event) {
        // Stamped on arrival, before waiting for the lock a polling test may hold (L19 checks
        // the spacing of these stamps).
        let at = Instant::now();
        if let Event::Data(chunks) = &event {
            let rx: usize = chunks
                .iter()
                .filter(|c| c.dir == Direction::Rx)
                .map(|c| c.bytes.len())
                .sum();
            self.rx_seen.fetch_add(rx, Ordering::SeqCst);
        }
        self.events.lock().unwrap().push(Stamped { at, event });
        self.cv.notify_all();
    }

    fn backlog_bytes(&self) -> usize {
        if !self.track_backlog.load(Ordering::SeqCst) {
            return 0;
        }
        let seen = self.rx_seen.load(Ordering::SeqCst);
        seen.saturating_sub(self.consumed.load(Ordering::SeqCst))
    }
}

impl Collector {
    pub fn snapshot(&self) -> Vec<Stamped> {
        self.events.lock().unwrap().clone()
    }

    /// From now on report a backlog of the Rx bytes not yet consumed.
    pub fn fall_behind(&self) {
        self.consumed
            .store(self.rx_seen.load(Ordering::SeqCst), Ordering::SeqCst);
        self.track_backlog.store(true, Ordering::SeqCst);
    }

    /// The receiver catches up: no backlog any more.
    pub fn catch_up(&self) {
        self.track_backlog.store(false, Ordering::SeqCst);
    }

    /// Rx bytes delivered so far.
    pub fn rx_seen(&self) -> usize {
        self.rx_seen.load(Ordering::SeqCst)
    }

    pub fn wait_for<T>(
        &self,
        limit: Duration,
        mut found: impl FnMut(&[Stamped]) -> Option<T>,
    ) -> Option<T> {
        let deadline = Instant::now() + limit;
        let mut events = self.events.lock().unwrap();
        loop {
            if let Some(value) = found(&events) {
                return Some(value);
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            events = self.cv.wait_timeout(events, deadline - now).unwrap().0;
        }
    }
}

pub fn chunks(events: &[Stamped]) -> impl Iterator<Item = &DataChunk> {
    events.iter().flat_map(|s| match &s.event {
        Event::Data(chunks) => chunks.as_slice(),
        _ => &[],
    })
}

/// The bytes of one session's chunks in one direction, optionally of one connection, in order.
pub fn bytes_of(
    events: &[Stamped],
    session: SessionId,
    conn: Option<ConnId>,
    dir: Direction,
) -> Vec<u8> {
    chunks(events)
        .filter(|c| c.session == session && c.dir == dir && (conn.is_none() || c.conn == conn))
        .flat_map(|c| c.bytes.iter().copied())
        .collect()
}

/// Like `bytes_of(..).len()` without copying.
pub fn count_bytes(
    events: &[Stamped],
    session: SessionId,
    conn: Option<ConnId>,
    dir: Direction,
) -> usize {
    chunks(events)
        .filter(|c| c.session == session && c.dir == dir && (conn.is_none() || c.conn == conn))
        .map(|c| c.bytes.len())
        .sum()
}

pub fn notices(events: &[Stamped], session: SessionId, code: ErrorCode) -> Vec<String> {
    events
        .iter()
        .filter_map(|s| match &s.event {
            Event::Notice {
                session: Some(id),
                error,
            } if *id == session && error.code == code => Some(error.message.clone()),
            _ => None,
        })
        .collect()
}

fn reason_name(reason: &CloseReason) -> String {
    match reason {
        CloseReason::ByUser => "ByUser".to_string(),
        CloseReason::ByPeer => "ByPeer".to_string(),
        CloseReason::Failed(e) => format!("Failed({:?})", e.code),
    }
}

/// The non-data events of one session as short names, e.g. "Closed(ByUser)". The forced path's
/// Notice is left out: the loopback suite accepts the forced path, and the perf suite checks
/// `Engine::forced_closes` instead.
pub fn lifecycle(events: &[Stamped], session: SessionId) -> Vec<String> {
    events
        .iter()
        .filter_map(|s| match &s.event {
            Event::SessionState {
                session: id, state, ..
            } if *id == session => Some(match state {
                SessionState::Opening => "Opening".to_string(),
                SessionState::Open { .. } => "Open".to_string(),
                SessionState::Closed { reason } => format!("Closed({})", reason_name(reason)),
            }),
            Event::ConnOpened { session: id, .. } if *id == session => {
                Some("ConnOpened".to_string())
            }
            Event::ConnClosed {
                session: id,
                reason,
                ..
            } if *id == session => Some(format!("ConnClosed({})", reason_name(reason))),
            Event::SendDone { session: id, .. } if *id == session => Some("SendDone".to_string()),
            Event::Notice {
                session: Some(id),
                error,
            } if *id == session && !is_forced_notice(error) => {
                Some(format!("Notice({:?})", error.code))
            }
            _ => None,
        })
        .collect()
}

fn describe(event: &Event) -> String {
    match event {
        Event::Data(chunks) => {
            let parts: Vec<String> = chunks
                .iter()
                .map(|c| {
                    format!(
                        "s{} {:?} {:?} {}B",
                        c.session.0,
                        c.conn,
                        c.dir,
                        c.bytes.len()
                    )
                })
                .collect();
            format!("Data[{}]", parts.join(", "))
        }
        other => format!("{other:?}"),
    }
}

/// Events with their arrival time after `t0`, for failure messages about time.
pub fn timed_dump(events: &[Stamped], t0: Instant) -> String {
    events
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let at = s.at.saturating_duration_since(t0);
            format!(
                "{i:3} +{:>9.3}ms: {}",
                at.as_secs_f64() * 1e3,
                describe(&s.event)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn dump(events: &[Stamped]) -> String {
    events
        .iter()
        .enumerate()
        .map(|(i, s)| format!("{i:3}: {}", describe(&s.event)))
        .collect::<Vec<_>>()
        .join("\n")
}

// ----- the harness -----

/// Tests with a thousand connections run alone: the cost of `CancelIoEx` grows with the number of
/// threads in the process, so they would slow the others down and be slowed down by them.
static EXCLUSIVE: RwLock<()> = RwLock::new(());

/// One Send as the harness submitted it.
#[derive(Clone, Copy, Debug)]
pub struct SentRecord {
    pub session: SessionId,
    pub send: SendId,
    /// Which Open of the session it followed (1 = the first; 0 = none).
    pub life: u32,
    /// Submitted after a Close or Disconnect of that life: its SendDone may come after Closed.
    pub after_close: bool,
}

/// An engine with a collecting sink. Records every Open (for the order checker) and every Send
/// (each must get exactly one SendDone, in its own life).
pub struct Harness {
    pub engine: Engine,
    pub sink: Arc<Collector>,
    pub opens: HashMap<SessionId, VecDeque<Tag>>,
    pub sends: Vec<SentRecord>,
    /// Per session: Opens submitted, and whether a Close or Disconnect followed the last one.
    lives: HashMap<SessionId, (u32, bool)>,
    next_send: u64,
    /// Last, so the engine is shut down before the turn ends.
    _shared: Option<RwLockReadGuard<'static, ()>>,
    _alone: Option<RwLockWriteGuard<'static, ()>>,
}

impl Harness {
    pub fn start() -> Harness {
        let shared = EXCLUSIVE.read().unwrap_or_else(PoisonError::into_inner);
        Harness::with_turn(Some(shared), None)
    }

    /// For tests with very many connections: no other harness runs meanwhile.
    pub fn start_alone() -> Harness {
        let alone = EXCLUSIVE.write().unwrap_or_else(PoisonError::into_inner);
        Harness::with_turn(None, Some(alone))
    }

    fn with_turn(
        shared: Option<RwLockReadGuard<'static, ()>>,
        alone: Option<RwLockWriteGuard<'static, ()>>,
    ) -> Harness {
        // Once per test process, like the app: L14 and L15 need more descriptors than a soft
        // limit of 1024 allows.
        static RAISE: Once = Once::new();
        RAISE.call_once(|| {
            if let Err(e) = sock_core::raise_open_file_limit() {
                eprintln!("{e}");
            }
        });
        let sink = Arc::new(Collector::default());
        Harness {
            engine: Engine::new(sink.clone()),
            sink,
            opens: HashMap::new(),
            sends: Vec::new(),
            lives: HashMap::new(),
            next_send: 0,
            _shared: shared,
            _alone: alone,
        }
    }

    /// An Open that the engine accepts (it emits Opening).
    pub fn open(&mut self, id: u32, kind: SessionKind) -> SessionId {
        let session = SessionId(id);
        self.opens
            .entry(session)
            .or_default()
            .push_back(tag_of(&kind));
        let life = self.lives.entry(session).or_default();
        *life = (life.0 + 1, false);
        self.engine.submit(Command::Open { session, kind });
        session
    }

    pub fn submit(&self, cmd: Command) {
        self.engine.submit(cmd);
    }

    pub fn close(&mut self, session: SessionId) {
        self.lives.entry(session).or_default().1 = true;
        self.submit(Command::Close { session });
    }

    pub fn disconnect(&mut self, session: SessionId, conn: ConnId) {
        self.lives.entry(session).or_default().1 = true;
        self.submit(Command::Disconnect { session, conn });
    }

    pub fn cancel(&self, session: SessionId, send: SendId) {
        self.submit(Command::CancelSend { session, send });
    }

    pub fn send(
        &mut self,
        session: SessionId,
        target: SendTarget,
        data: &[u8],
        repeat: Option<Repeat>,
    ) -> SendId {
        self.next_send += 1;
        let send = SendId(self.next_send);
        let (life, after_close) = self.lives.get(&session).copied().unwrap_or_default();
        self.sends.push(SentRecord {
            session,
            send,
            life,
            after_close,
        });
        self.submit(Command::Send {
            session,
            send,
            target,
            data: data.to_vec(),
            repeat,
        });
        send
    }

    pub fn wait<T>(
        &self,
        what: &str,
        limit: Duration,
        found: impl FnMut(&[Stamped]) -> Option<T>,
    ) -> T {
        match self.sink.wait_for(limit, found) {
            Some(value) => value,
            None => panic!(
                "timed out waiting for {what}; events:\n{}",
                dump(&self.sink.snapshot())
            ),
        }
    }

    pub fn wait_open(&self, session: SessionId) -> SocketAddr {
        self.wait("Open", patience(), |events| {
            events.iter().find_map(|s| match &s.event {
                Event::SessionState {
                    session: id,
                    state: SessionState::Open { local },
                    ..
                } if *id == session => Some(*local),
                _ => None,
            })
        })
    }

    /// The `nth` (from 1) Closed of the session and when it arrived.
    pub fn wait_closed_nth(
        &self,
        session: SessionId,
        nth: usize,
        limit: Duration,
    ) -> (CloseReason, Instant) {
        self.wait("Closed", limit, |events| {
            events
                .iter()
                .filter_map(|s| match &s.event {
                    Event::SessionState {
                        session: id,
                        state: SessionState::Closed { reason },
                        ..
                    } if *id == session => Some((reason.clone(), s.at)),
                    _ => None,
                })
                .nth(nth - 1)
        })
    }

    pub fn wait_closed(&self, session: SessionId) -> CloseReason {
        self.wait_closed_nth(session, 1, patience()).0
    }

    /// The first `n` connections of the session, with their peers.
    pub fn wait_conns(&self, session: SessionId, n: usize) -> Vec<(ConnId, SocketAddr)> {
        self.wait("ConnOpened", patience(), |events| {
            let conns: Vec<(ConnId, SocketAddr)> = events
                .iter()
                .filter_map(|s| match &s.event {
                    Event::ConnOpened {
                        session: id,
                        conn,
                        peer,
                        ..
                    } if *id == session => Some((*conn, *peer)),
                    _ => None,
                })
                .collect();
            (conns.len() >= n).then(|| conns[..n].to_vec())
        })
    }

    pub fn wait_conn_closed(&self, session: SessionId, conn: ConnId) -> CloseReason {
        self.wait("ConnClosed", patience(), |events| {
            events.iter().find_map(|s| match &s.event {
                Event::ConnClosed {
                    session: id,
                    conn: c,
                    reason,
                    ..
                } if *id == session && *c == conn => Some(reason.clone()),
                _ => None,
            })
        })
    }

    pub fn wait_send_done(&self, session: SessionId, send: SendId) -> (u32, SendOutcome) {
        self.wait("SendDone", patience(), |events| {
            events.iter().find_map(|s| match &s.event {
                Event::SendDone {
                    session: id,
                    send: sid,
                    times,
                    outcome,
                } if *id == session && *sid == send => Some((*times, outcome.clone())),
                _ => None,
            })
        })
    }

    pub fn wait_notice(&self, session: SessionId, code: ErrorCode) -> String {
        self.wait("Notice", patience(), |events| {
            notices(events, session, code).into_iter().next()
        })
    }

    /// Waits until the chunks so far add up to exactly `expected`.
    pub fn wait_bytes(
        &self,
        session: SessionId,
        conn: Option<ConnId>,
        dir: Direction,
        expected: &[u8],
    ) {
        self.wait("bytes", patience(), |events| {
            (bytes_of(events, session, conn, dir) == expected).then_some(())
        });
    }

    /// Shuts the engine down, then checks: no thread left (`threads_after_shutdown`), strictly
    /// also no forced path, then the order rules (L9) and exactly one SendDone per Send.
    pub fn finish(self) -> Vec<Stamped> {
        let shut_at = Instant::now();
        self.engine.shutdown();
        threads_after_shutdown(&self.engine);
        if strict() {
            let forced = self.engine.forced_closes();
            if forced != 0 {
                let events = self.sink.snapshot();
                let t0 = events.first().map_or(shut_at, |e| e.at);
                panic!(
                    "forced path taken ({forced}); shutdown at +{:?}; events:\n{}",
                    shut_at.saturating_duration_since(t0),
                    timed_dump(&events, t0)
                );
            }
        }
        let events = self.sink.snapshot();
        verify(&events, &self.opens, &self.sends);
        events
    }

    /// `live_threads` once the Closed (or ConnClosed) of what was closed has arrived
    /// (ARCHITECTURE §5.1): the threads have left it by then, except on the forced path, whose
    /// threads end later.
    pub fn threads_back_to(&self, expected: usize) {
        if strict() || self.engine.forced_closes() == 0 {
            assert_eq!(self.engine.live_threads(), expected);
        } else {
            wait_until("threads given up on to end", patience(), || {
                self.engine.live_threads() == expected
            });
        }
    }
}

/// Connects `n` std clients, retrying a refused connect (a full accept backlog) until `limit`.
pub fn connect_many(to: SocketAddr, n: usize, limit: Duration) -> Vec<TcpStream> {
    let deadline = Instant::now() + limit;
    let mut peers = Vec::with_capacity(n);
    while peers.len() < n {
        match TcpStream::connect(to) {
            Ok(stream) => peers.push(stream),
            Err(e) => {
                assert!(
                    Instant::now() < deadline,
                    "connect {} of {n}: {e}",
                    peers.len() + 1
                );
                thread::sleep(Duration::from_millis(1));
            }
        }
    }
    peers
}

/// The L9 checks plus "exactly one SendDone per Send".
pub fn verify(events: &[Stamped], opens: &HashMap<SessionId, VecDeque<Tag>>, sends: &[SentRecord]) {
    if let Err(problem) = check_order(events, opens, sends, true) {
        panic!("order check: {problem}\nevents:\n{}", dump(events));
    }
    for sent in sends {
        let n = events
            .iter()
            .filter(|s| matches!(&s.event, Event::SendDone { session, send, .. } if *session == sent.session && *send == sent.send))
            .count();
        assert_eq!(
            n,
            1,
            "SendDone count of {:?} (rule 5)\nevents:\n{}",
            sent.send,
            dump(events)
        );
    }
}

// ----- the order checker (L9, L20; ARCHITECTURE §5.3) -----

#[derive(Default)]
struct Life {
    /// Which Open of the session this is (1 = the first).
    number: u32,
    tag: Option<Tag>,
    open_seen: bool,
    /// true while open.
    conns: HashMap<ConnId, bool>,
    conns_opened: usize,
    last_conn_reason: Option<CloseReason>,
    /// TLS: connections whose ConnOpened has come and whose ConnTls has not yet.
    awaiting_tls: HashSet<ConnId>,
}

fn is_client(tag: Option<Tag>) -> bool {
    matches!(tag, Some(Tag::Client | Tag::TlsClient))
}

fn is_tls(tag: Option<Tag>) -> bool {
    matches!(tag, Some(Tag::TlsClient | Tag::TlsServer))
}

/// Checks the rules on an event list. `opens` gives, per session, the kinds of the Opens that
/// the engine accepted, in order; `sends` the Sends submitted (with their life). With
/// `require_closed`, every session must end with Closed. Rule 4 (byte order) is checked by the
/// tests that compare bytes.
pub fn check_order(
    events: &[Stamped],
    opens: &HashMap<SessionId, VecDeque<Tag>>,
    sends: &[SentRecord],
    require_closed: bool,
) -> Result<(), String> {
    let mut tags = opens.clone();
    let mut lives: HashMap<SessionId, Life> = HashMap::new();
    let mut life_count: HashMap<SessionId, u32> = HashMap::new();
    let mut seen_conns: HashSet<ConnId> = HashSet::new();
    let mut done_sends: HashSet<(SessionId, SendId)> = HashSet::new();
    let sent: HashMap<(SessionId, SendId), SentRecord> =
        sends.iter().map(|s| ((s.session, s.send), *s)).collect();
    for (i, stamped) in events.iter().enumerate() {
        let fail = |rule: &str| Err(format!("event {i} {}: {rule}", describe(&stamped.event)));
        match &stamped.event {
            Event::SessionState { session, state, .. } => match state {
                SessionState::Opening => {
                    if lives.contains_key(session) {
                        return fail("Opening while the session is open (rule 1)");
                    }
                    let tag = tags.get_mut(session).and_then(VecDeque::pop_front);
                    let number = life_count.entry(*session).or_default();
                    *number += 1;
                    lives.insert(
                        *session,
                        Life {
                            number: *number,
                            tag,
                            ..Life::default()
                        },
                    );
                }
                SessionState::Open { local } => {
                    let Some(life) = lives.get_mut(session) else {
                        return fail("Open without Opening (rule 1)");
                    };
                    if life.open_seen {
                        return fail("a second Open (rule 1)");
                    }
                    // Ping and raw IP sessions have no port: their Open carries port 0.
                    if local.port() == 0 && life.tag != Some(Tag::Extended) {
                        return fail("Open with port 0");
                    }
                    match life.tag {
                        Some(Tag::Client | Tag::TlsClient) if life.conns_opened != 1 => {
                            return fail("client Open not right after its ConnOpened (rule 6)");
                        }
                        Some(Tag::Server | Tag::TlsServer | Tag::Udp) if life.conns_opened != 0 => {
                            return fail("ConnOpened before Open (rule 7)");
                        }
                        _ => {}
                    }
                    if !life.awaiting_tls.is_empty() {
                        return fail("client Open before the ConnTls of its connection (12.13)");
                    }
                    life.open_seen = true;
                }
                SessionState::Closed { reason } => {
                    let Some(life) = lives.remove(session) else {
                        return fail("Closed without Opening (rule 1)");
                    };
                    if life.conns.values().any(|open| *open) {
                        return fail("Closed before every ConnClosed (rule 3)");
                    }
                    if !life.open_seen {
                        // A client closed while connecting, or an extended kind closed while
                        // starting (a capture whose backend was being started,
                        // ARCHITECTURE §9.6).
                        let closed_while_connecting = (is_client(life.tag)
                            || life.tag == Some(Tag::Extended))
                            && *reason == CloseReason::ByUser;
                        if !matches!(reason, CloseReason::Failed(_)) && !closed_while_connecting {
                            return fail("Closed without Open must be Failed (rule 8)");
                        }
                    }
                    if is_client(life.tag)
                        && life.conns_opened > 0
                        && life.last_conn_reason.as_ref() != Some(reason)
                    {
                        return fail("client Closed reason differs from its ConnClosed (rule 6)");
                    }
                    // Rule 5: every Send of this life (not sent after a Close) is done before
                    // Closed, including the Cancelled ones of running repeats.
                    let late = sends.iter().find(|s| {
                        s.session == *session
                            && s.life == life.number
                            && !s.after_close
                            && !done_sends.contains(&(s.session, s.send))
                    });
                    if let Some(late) = late {
                        return fail(&format!(
                            "Closed before the SendDone of {:?} (rule 5)",
                            late.send
                        ));
                    }
                }
            },
            Event::ConnOpened { session, conn, .. } => {
                let Some(life) = lives.get_mut(session) else {
                    return fail("ConnOpened outside the session's life (rule 1)");
                };
                if !seen_conns.insert(*conn) {
                    return fail("ConnId used twice");
                }
                match life.tag {
                    Some(Tag::Client | Tag::TlsClient)
                        if life.open_seen || life.conns_opened > 0 =>
                    {
                        return fail("client ConnOpened after Open or twice (rule 6)");
                    }
                    Some(Tag::Server | Tag::TlsServer) if !life.open_seen => {
                        return fail("server ConnOpened before Open (rule 7)");
                    }
                    Some(Tag::Udp) => return fail("ConnOpened in a UDP session"),
                    _ => {}
                }
                life.conns.insert(*conn, true);
                life.conns_opened += 1;
                if is_tls(life.tag) {
                    life.awaiting_tls.insert(*conn);
                }
            }
            Event::ConnClosed {
                session,
                conn,
                reason,
                ..
            } => {
                let Some(life) = lives.get_mut(session) else {
                    return fail("ConnClosed outside the session's life (rule 1)");
                };
                match life.conns.get_mut(conn) {
                    Some(open) if *open => *open = false,
                    _ => return fail("ConnClosed for a connection that is not open (rule 2)"),
                }
                if life.awaiting_tls.contains(conn) {
                    return fail("ConnClosed before the connection's ConnTls (12.13)");
                }
                life.last_conn_reason = Some(reason.clone());
            }
            Event::Data(data) => {
                for chunk in data {
                    let Some(life) = lives.get(&chunk.session) else {
                        return fail("Data outside the session's life (rule 1)");
                    };
                    if !life.open_seen {
                        return fail("Data before Open (rules 6, 7)");
                    }
                    match chunk.conn {
                        Some(conn) => {
                            if life.tag == Some(Tag::Udp) {
                                return fail("UDP chunk with a connection");
                            }
                            if life.conns.get(&conn) != Some(&true) {
                                return fail("Data outside its connection's life (rule 2)");
                            }
                            if life.awaiting_tls.contains(&conn) {
                                return fail("Data before the connection's ConnTls (12.13)");
                            }
                        }
                        None => {
                            if matches!(
                                life.tag,
                                Some(Tag::Client | Tag::Server | Tag::TlsClient | Tag::TlsServer)
                            ) {
                                return fail("TCP chunk without a connection");
                            }
                        }
                    }
                }
            }
            Event::SendDone {
                session,
                send,
                outcome,
                ..
            } => {
                if !done_sends.insert((*session, *send)) {
                    return fail("a second SendDone for one Send (rule 5)");
                }
                let unknown = matches!(outcome, SendOutcome::Failed(e) if e.code == ErrorCode::SessionNotFound);
                match lives.get(session) {
                    None if !unknown => {
                        return fail("SendDone outside the session's life (rules 1, 5)");
                    }
                    None => {}
                    Some(_) if unknown => {
                        return fail("SessionNotFound while the session is open (rule 1)");
                    }
                    Some(life) => {
                        if let Some(record) = sent.get(&(*session, *send))
                            && record.life != life.number
                        {
                            return fail("SendDone of an earlier life of the session (rule 1)");
                        }
                    }
                }
            }
            Event::Notice { session, error } => {
                if let Some(session) = session {
                    let open = lives.contains_key(session);
                    if !open && error.code != ErrorCode::SessionNotFound {
                        return fail("Notice outside the session's life (rule 1)");
                    }
                    if open && error.code == ErrorCode::SessionNotFound {
                        return fail("SessionNotFound while the session is open (rule 1)");
                    }
                }
            }
            // ARCHITECTURE §5.3: "right after its ConnOpened" means the connection's next event;
            // other connections' Data and Notices may come in between.
            Event::ConnTls { session, conn, .. } => {
                let Some(life) = lives.get_mut(session) else {
                    return fail("ConnTls outside the session's life (rule 1)");
                };
                if !is_tls(life.tag) {
                    return fail("ConnTls in a session that is not TLS");
                }
                if !life.awaiting_tls.remove(conn) {
                    return fail("ConnTls that is not the next event after its ConnOpened (12.13)");
                }
            }
            // Extended kinds: not checked here yet (ARCHITECTURE §5.3).
            Event::Ping(_) | Event::Packets { .. } | Event::CaptureStats { .. } => {}
        }
    }
    if require_closed && !lives.is_empty() {
        let mut open: Vec<u32> = lives.keys().map(|s| s.0).collect();
        open.sort_unstable();
        return Err(format!(
            "sessions without Closed at the end (rule 1): {open:?}"
        ));
    }
    Ok(())
}

// ----- TLS (ARCHITECTURE §15.3) -----

/// Certificates made with rcgen for one test, as PEM files in a folder of their own under the
/// build's temporary folder (`CARGO_TARGET_TMPDIR`), removed on drop: a CA, a server certificate
/// it signed (localhost, 127.0.0.1, ::1), a client certificate it signed, and a second CA that
/// signed nothing used here.
pub struct Pki {
    dir: PathBuf,
    pub ca: PathBuf,
    pub other_ca: PathBuf,
    pub server: TlsIdentity,
    pub client: TlsIdentity,
    /// DER of the server certificate.
    pub server_der: Vec<u8>,
}

fn common_name(name: &str) -> rcgen::DistinguishedName {
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, name);
    dn
}

fn ca(name: &str) -> (rcgen::Certificate, rcgen::Issuer<'static, rcgen::KeyPair>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.distinguished_name = common_name(name);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let cert = params.self_signed(&key).unwrap();
    (cert, rcgen::Issuer::new(params, key))
}

impl Pki {
    pub fn new(test: &str) -> Pki {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("tls-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, text: &str| {
            let path = dir.join(name);
            std::fs::write(&path, text).unwrap();
            path
        };
        let (ca_cert, issuer) = ca("SockWorker test CA");
        let (other_cert, _) = ca("SockWorker other CA");
        let leaf = |names: &[&str], cn: &str, usage| {
            let key = rcgen::KeyPair::generate().unwrap();
            let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
            let mut params = rcgen::CertificateParams::new(names).unwrap();
            params.distinguished_name = common_name(cn);
            params.extended_key_usages = vec![usage];
            (params.signed_by(&key, &issuer).unwrap(), key)
        };
        let (server_cert, server_key) = leaf(
            &["localhost", "127.0.0.1", "::1"],
            "SockWorker test server",
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        );
        let (client_cert, client_key) = leaf(
            &["client.test"],
            "SockWorker test client",
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        );
        Pki {
            ca: write("ca.pem", &ca_cert.pem()),
            other_ca: write("other-ca.pem", &other_cert.pem()),
            server: TlsIdentity {
                cert_pem: write("server.pem", &server_cert.pem()),
                key_pem: write("server-key.pem", &server_key.serialize_pem()),
            },
            client: TlsIdentity {
                cert_pem: write("client.pem", &client_cert.pem()),
                key_pem: write("client-key.pem", &client_key.serialize_pem()),
            },
            server_der: server_cert.der().to_vec(),
            dir,
        }
    }
}

impl Drop for Pki {
    fn drop(&mut self) {
        // Leftovers in the build's temporary folder are harmless; the next build reuses it.
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A TLS server with a self-signed certificate, no client auth, any version, no ALPN.
pub fn tls_server_cfg(host: &str) -> TlsServerConfig {
    TlsServerConfig {
        tcp: TcpServerConfig {
            bind: addr(host, 0),
            max_clients: MAX_CLIENTS_DEFAULT,
            nodelay: false,
            ttl: None,
        },
        identity: TlsServerIdentity::SelfSigned,
        client_auth: TlsClientAuth::None,
        versions: TlsVersions::Any,
        alpn: Vec::new(),
    }
}

/// A TLS client that does not check the certificate, any version, no ALPN, no client certificate.
pub fn tls_client_cfg(host: &str, port: u16) -> TlsClientConfig {
    TlsClientConfig {
        tcp: TcpClientConfig {
            host: host.to_string(),
            port,
            connect_timeout_ms: CONNECT_TIMEOUT_MS_DEFAULT,
            nodelay: false,
            ttl: None,
            local_ip: None,
            local_port: 0,
        },
        server_name: None,
        verify: TlsVerify::Off,
        versions: TlsVersions::Any,
        alpn: Vec::new(),
        identity: None,
    }
}

/// The ConnTls events of one session so far.
pub fn conn_tls(events: &[Stamped], session: SessionId) -> Vec<(ConnId, TlsInfo)> {
    events
        .iter()
        .filter_map(|s| match &s.event {
            Event::ConnTls {
                session: id,
                conn,
                info,
            } if *id == session => Some((*conn, (**info).clone())),
            _ => None,
        })
        .collect()
}

impl Harness {
    /// The first `n` ConnTls of the session.
    pub fn wait_tls(&self, session: SessionId, n: usize) -> Vec<(ConnId, TlsInfo)> {
        self.wait("ConnTls", patience(), |events| {
            let all = conn_tls(events, session);
            (all.len() >= n).then(|| all[..n].to_vec())
        })
    }
}

/// SHA-256 with the same provider as the engine, for comparing certificate fingerprints.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let hash = provider
        .cipher_suites
        .iter()
        .filter_map(|suite| suite.tls13())
        .map(|suite| suite.common.hash_provider)
        .find(|hash| hash.algorithm() == rustls::crypto::hash::HashAlgorithm::SHA256)
        .unwrap();
    <[u8; 32]>::try_from(hash.hash(data).as_ref()).unwrap()
}

fn test_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn pem_certs(path: &Path) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    use rustls::pki_types::pem::PemObject;
    rustls::pki_types::CertificateDer::pem_file_iter(path)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

fn pem_key(path: &Path) -> rustls::pki_types::PrivateKeyDer<'static> {
    use rustls::pki_types::pem::PemObject;
    rustls::pki_types::PrivateKeyDer::from_pem_file(path).unwrap()
}

/// A test-side TLS peer (rustls over a std socket).
pub type PeerServer = rustls::StreamOwned<rustls::ServerConnection, TcpStream>;
pub type PeerClient = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

/// Accepts the engine client's connection as a rustls server with the PKI's server certificate
/// and finishes the handshake.
pub fn peer_server(listener: &TcpListener, pki: &Pki) -> PeerServer {
    let config = rustls::ServerConfig::builder_with_provider(test_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            pem_certs(&pki.server.cert_pem),
            pem_key(&pki.server.key_pem),
        )
        .unwrap();
    let stream = accept_within(listener, patience());
    let conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
    finish_handshake(rustls::StreamOwned::new(conn, stream))
}

/// Connects to an engine server as a rustls client that trusts the PKI's CA, and finishes the
/// handshake.
pub fn peer_client(to: SocketAddr, pki: &Pki) -> PeerClient {
    let mut roots = rustls::RootCertStore::empty();
    for cert in pem_certs(&pki.ca) {
        roots.add(cert).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(test_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::IpAddress(to.ip().into());
    let conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    let stream = TcpStream::connect(to).unwrap();
    finish_handshake(rustls::StreamOwned::new(conn, stream))
}

fn finish_handshake<C, D>(
    mut peer: rustls::StreamOwned<C, TcpStream>,
) -> rustls::StreamOwned<C, TcpStream>
where
    C: std::ops::DerefMut<Target = rustls::ConnectionCommon<D>>,
    D: rustls::SideData,
{
    peer.sock.set_read_timeout(Some(patience())).unwrap();
    peer.sock.set_write_timeout(Some(patience())).unwrap();
    while peer.conn.is_handshaking() {
        peer.conn.complete_io(&mut peer.sock).unwrap();
    }
    peer
}

/// Reads until the engine ends the TLS stream. Ok: it sent close_notify. Err: how it ended
/// otherwise (UnexpectedEof: TCP ended without close_notify).
pub fn peer_read_to_end<C, D>(
    peer: &mut rustls::StreamOwned<C, TcpStream>,
    limit: Duration,
) -> (Vec<u8>, std::io::Result<()>)
where
    C: std::ops::DerefMut<Target = rustls::ConnectionCommon<D>>,
    D: rustls::SideData,
{
    let deadline = Instant::now() + limit;
    let mut data = Vec::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "the TLS stream did not end in time");
        peer.sock.set_read_timeout(Some(left)).unwrap();
        match peer.read(&mut buf) {
            Ok(0) => return (data, Ok(())),
            Ok(n) => data.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return (data, Err(e)),
        }
    }
}
