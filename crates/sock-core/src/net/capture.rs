//! Packet capture sessions (ARCHITECTURE §9.6).
//!
//! Each session has one counted thread, the capture thread (it reports as `Unit::UdpRecv`). It
//! owns the OS backend (`ffi::CaptureHandle`) from start to stop, so the control thread never
//! calls `stop` nor drops the handle:
//! - It starts the backend. A failure is told like a failed TCP connect (`ConnectFailed`):
//!   Opening → Closed(Failed), no Open. No administrator rights is NeedsElevation.
//! - Then it emits `Open` (unspecified IPv4 address, port 0) and moves the packets that the
//!   backend hands to `on_packet` (on the backend's thread) to the emitter in batches, like data
//!   chunks (`BATCH_INTERVAL_MS`, `BATCH_MAX_BYTES`). `on_packet` applies the filter and the queue
//!   limit (`CAPTURE_QUEUE_BYTES`: a packet that does not fit is dropped and counted).
//! - Once a second it emits `CaptureStats` when the counts have changed, and looks whether the
//!   backend has ended by itself (`is_finished`): then it stops it and the session closes as
//!   Failed with the backend's error.
//! - Close: the control thread closes the gate (nothing more reaches the sink) and sets the stop
//!   flag; the capture thread stops the backend (which wakes and joins the backend's thread and
//!   puts back what start changed) and ends, so `ThreadDone` follows the stop. A stop error goes
//!   to the control thread as a notice, which it emits before Closed.

use std::io;
use std::mem;
use std::net::{Ipv4Addr, SocketAddr};
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Instant, SystemTime};

use crate::limits::{
    BACKLOG_POLL_MS, BATCH_INTERVAL_MS, BATCH_MAX_BYTES, CAPTURE_QUEUE_BYTES,
    CAPTURE_STATS_INTERVAL_MS,
};
use crate::packet;
use crate::types::{
    CaptureBackend, CaptureConfig, CaptureFilter, CaptureSource, CapturedPacket, CloseReason,
    CoreError, ErrorCode, Event, SessionId, SessionState,
};

use super::error_map::{code_of, core_error, io_error, io_error_as};
use super::ffi::CaptureHandle;
use super::shared::{
    Backlog, CountToken, CtlMsg, EmitTx, Gate, IoShared, Owner, Unit, lock, millis,
};

type OnPacket = Box<dyn FnMut(CapturedPacket) + Send>;

/// What the control thread, the capture thread and `on_packet` share.
pub(crate) struct CaptureShared {
    /// The stop flag and the gate (its send queue is not used).
    io: IoShared<()>,
    held: Mutex<Held>,
    /// Wakes the capture thread: first packet of a batch, a full batch, stop.
    cv: Condvar,
}

/// Packets waiting to be emitted.
#[derive(Default)]
struct Held {
    packets: Vec<CapturedPacket>,
    /// Bytes of `packets` (`data` lengths).
    bytes: usize,
    /// When the oldest held packet arrived. None while nothing is held.
    since: Option<Instant>,
    /// Packets that did not fit under `CAPTURE_QUEUE_BYTES`.
    dropped: u64,
}

/// Why `wait` returned.
#[derive(Debug, PartialEq, Eq)]
enum Wake {
    Stop,
    Stats,
    /// The held packets are due: the batch interval has passed or the batch is full.
    Due,
}

impl CaptureShared {
    pub(crate) fn new(emit: EmitTx) -> CaptureShared {
        CaptureShared {
            io: IoShared::new(emit),
            held: Mutex::new(Held::default()),
            cv: Condvar::new(),
        }
    }

    /// Close: nothing of this session reaches the sink any more, and the capture thread stops.
    pub(crate) fn close(&self) {
        self.io.gate.seal();
        self.halt();
    }

    /// Sets the stop flag and wakes the capture thread (also again, as a rewake).
    pub(crate) fn halt(&self) {
        self.io.stop.set();
        // Taking the lock orders this notify after the capture thread's flag check.
        let _held = lock(&self.held);
        self.cv.notify_all();
    }

    fn gate(&self) -> &Gate {
        &self.io.gate
    }

    /// From `on_packet`: holds the packet, or drops and counts it when it does not fit.
    fn offer(&self, packet: CapturedPacket) {
        let len = packet.data.len();
        let mut held = lock(&self.held);
        if held.bytes + len > CAPTURE_QUEUE_BYTES {
            held.dropped += 1;
            return;
        }
        let before = held.bytes;
        held.bytes += len;
        held.packets.push(packet);
        if held.since.is_none() {
            // The batch interval starts.
            held.since = Some(Instant::now());
            self.cv.notify_one();
        } else if before < BATCH_MAX_BYTES && held.bytes >= BATCH_MAX_BYTES {
            self.cv.notify_one();
        }
    }

    /// Sleeps until stopped, the stats are due (`next_stats`) or the held packets are due. Does
    /// not wake while nothing is held and nothing is due.
    fn wait(&self, next_stats: Instant) -> Wake {
        let mut held = lock(&self.held);
        loop {
            if self.io.stop.is_set() {
                return Wake::Stop;
            }
            let now = Instant::now();
            if now >= next_stats {
                return Wake::Stats;
            }
            let due = held.since.map(|since| {
                if held.bytes >= BATCH_MAX_BYTES {
                    since
                } else {
                    since + millis(BATCH_INTERVAL_MS)
                }
            });
            if due.is_some_and(|at| now >= at) {
                return Wake::Due;
            }
            let until = due.map_or(next_stats, |at| at.min(next_stats));
            held = self
                .cv
                .wait_timeout(held, until - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Takes the held packets, oldest first.
    fn take(&self) -> Vec<CapturedPacket> {
        let mut held = lock(&self.held);
        held.bytes = 0;
        held.since = None;
        mem::take(&mut held.packets)
    }

    fn dropped(&self) -> u64 {
        lock(&self.held).dropped
    }
}

/// The `on_packet` of a session: the filter (ARCHITECTURE §9.6, in the engine), then the queue. An
/// empty filter takes every packet without decoding it.
fn packet_sink(shared: Arc<CaptureShared>, filter: CaptureFilter) -> OnPacket {
    let filter = (filter != CaptureFilter::default()).then_some(filter);
    Box::new(move |packet: CapturedPacket| {
        if let Some(filter) = &filter
            && !packet::matches(filter, &packet::decode(packet.link, &packet.data))
        {
            return;
        }
        shared.offer(packet);
    })
}

/// The counts last emitted in CaptureStats.
#[derive(Default)]
struct Reported {
    last: Option<(Option<u64>, u64)>,
}

impl Reported {
    /// The CaptureStats to emit for these counts; None when they are what was emitted last.
    fn next(
        &mut self,
        session: SessionId,
        kernel_dropped: Option<u64>,
        app_dropped: u64,
    ) -> Option<Event> {
        let counts = (kernel_dropped, app_dropped);
        if self.last == Some(counts) {
            return None;
        }
        self.last = Some(counts);
        Some(Event::CaptureStats {
            session,
            kernel_dropped,
            app_dropped,
        })
    }
}

/// Everything the capture thread needs.
pub(crate) struct CaptureJob {
    pub owner: Owner,
    pub config: CaptureConfig,
    pub shared: Arc<CaptureShared>,
    /// Flow control as for TCP reading (ARCHITECTURE §5.5): while the receiver is behind, packets
    /// stay held, and the queue limit drops what does not fit.
    pub backlog: Backlog,
}

/// What the capture thread needs of a started backend: `CaptureHandle`, or a stand-in in tests.
trait Backend {
    fn backend(&self) -> CaptureBackend;
    fn kernel_dropped(&self) -> Option<u64>;
    fn is_finished(&self) -> bool;
    fn stop(self) -> io::Result<()>;
}

impl Backend for CaptureHandle {
    fn backend(&self) -> CaptureBackend {
        CaptureHandle::backend(self)
    }

    fn kernel_dropped(&self) -> Option<u64> {
        CaptureHandle::kernel_dropped(self)
    }

    fn is_finished(&self) -> bool {
        CaptureHandle::is_finished(self)
    }

    fn stop(self) -> io::Result<()> {
        CaptureHandle::stop(self)
    }
}

/// The capture thread's body.
pub(crate) fn run(job: CaptureJob, token: CountToken) {
    let source = job.config.source.clone();
    let (promiscuous, snaplen) = (job.config.promiscuous, job.config.snaplen);
    pump(job, token, move |on_packet| {
        CaptureHandle::start(&source, promiscuous, snaplen, on_packet)
    });
}

fn pump<B: Backend>(
    job: CaptureJob,
    token: CountToken,
    start: impl FnOnce(OnPacket) -> io::Result<B>,
) {
    let CaptureJob {
        owner,
        config,
        shared,
        backlog,
    } = job;
    let session = owner.session;
    let place = place_of(&config.source);
    let on_packet = packet_sink(shared.clone(), config.filter.clone());
    let backend = match panic::catch_unwind(AssertUnwindSafe(|| start(on_packet))) {
        Ok(Ok(backend)) => backend,
        Ok(Err(e)) => return failed_to_start(&owner, token, start_error(&place, &e)),
        Err(_) => {
            let error = core_error(ErrorCode::Io, format!("start {place}: the start panicked"));
            return failed_to_start(&owner, token, error);
        }
    };
    let mut done = owner.done_guard(Unit::UdpRecv, token);
    let gate = shared.gate();
    gate.event(Event::SessionState {
        session,
        state: SessionState::Open {
            local: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        },
        at: SystemTime::now(),
    });
    if matches!(config.source, CaptureSource::Interface { .. })
        && backend.backend() == CaptureBackend::Rcvall
    {
        let message = format!(
            "{place}: Packet Monitor cannot be used, so SIO_RCVALL captures instead: IPv4 only, and incoming packets may be missing (firewall)"
        );
        gate.event(notice(session, core_error(ErrorCode::Unsupported, message)));
    }
    let mut reported = Reported::default();
    if let Some(stats) = reported.next(session, backend.kernel_dropped(), shared.dropped()) {
        gate.event(stats);
    }
    let mut next_stats = Instant::now() + millis(CAPTURE_STATS_INTERVAL_MS);
    let ended_by_itself = loop {
        match shared.wait(next_stats) {
            Wake::Stop => break false,
            Wake::Stats => {
                if let Some(stats) =
                    reported.next(session, backend.kernel_dropped(), shared.dropped())
                {
                    gate.event(stats);
                }
                if backend.is_finished() {
                    break true;
                }
                next_stats = Instant::now() + millis(CAPTURE_STATS_INTERVAL_MS);
            }
            Wake::Due => {
                if backlog.behind() {
                    if shared.io.stop.sleep(millis(BACKLOG_POLL_MS)) {
                        break false;
                    }
                    continue;
                }
                emit_packets(gate, session, shared.take());
            }
        }
    };
    let kernel_dropped = backend.kernel_dropped();
    let stopped = backend.stop();
    if ended_by_itself && !shared.io.stop.is_set() {
        // Still open: what is left goes out, then the session closes with the backend's error.
        emit_packets(gate, session, shared.take());
        if let Some(stats) = reported.next(session, kernel_dropped, shared.dropped()) {
            gate.event(stats);
        }
        let error = match stopped {
            Err(e) => io_error(&place, &e),
            Ok(()) => core_error(
                ErrorCode::Io,
                format!("{place}: the capture ended by itself"),
            ),
        };
        done.set_cause(CloseReason::Failed(error));
    } else if let Err(e) = stopped {
        // Closing, the gate is closed: the control thread emits it, before Closed.
        owner.send(CtlMsg::Notice {
            session,
            life: owner.life,
            error: io_error(&format!("stop {place}"), &e),
        });
    }
    drop(done);
}

/// Before Open: off the thread count first (the Closed that follows finds this thread gone,
/// ARCHITECTURE §9.6), then told like a failed TCP connect.
fn failed_to_start(owner: &Owner, token: CountToken, error: CoreError) {
    drop(token);
    owner.send(CtlMsg::ConnectFailed {
        session: owner.session,
        life: owner.life,
        error,
    });
}

/// No administrator rights (Linux: no CAP_NET_RAW) is NeedsElevation; an unknown interface id
/// is BadTarget.
fn start_error(place: &str, error: &io::Error) -> CoreError {
    let code = match error.kind() {
        io::ErrorKind::PermissionDenied => ErrorCode::NeedsElevation,
        io::ErrorKind::NotFound => ErrorCode::BadTarget,
        io::ErrorKind::Unsupported => ErrorCode::Unsupported,
        kind => code_of(kind),
    };
    io_error_as(code, &format!("start {place}"), error)
}

fn place_of(source: &CaptureSource) -> String {
    match source {
        CaptureSource::LoopbackV4 => "capture on loopback (127.0.0.1)".to_string(),
        CaptureSource::Interface { id } => format!("capture on interface {id}"),
    }
}

fn notice(session: SessionId, error: CoreError) -> Event {
    Event::Notice {
        session: Some(session),
        error,
    }
}

fn emit_packets(gate: &Gate, session: SessionId, packets: Vec<CapturedPacket>) {
    if !packets.is_empty() {
        gate.event(Event::Packets { session, packets });
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::mpsc::{self, Receiver};
    use std::time::Duration;

    use super::*;
    use crate::limits::CAPTURE_SNAPLEN;
    use crate::net::emitter::EmitMsg;
    use crate::net::shared::ThreadCounter;
    use crate::types::{EventSink, LinkType};

    const PATIENCE: Duration = Duration::from_secs(5);
    const SESSION: SessionId = SessionId(7);

    struct Sink {
        backlog: usize,
    }

    impl EventSink for Sink {
        fn emit(&self, _: Event) {}
        fn backlog_bytes(&self) -> usize {
            self.backlog
        }
    }

    fn shared() -> (Arc<CaptureShared>, Receiver<EmitMsg>) {
        let (tx, rx) = mpsc::channel();
        let emit = EmitTx::new(tx, Arc::new(AtomicUsize::new(0)));
        (Arc::new(CaptureShared::new(emit)), rx)
    }

    fn packet(len: usize) -> CapturedPacket {
        CapturedPacket {
            at: SystemTime::now(),
            dir: None,
            iface: "test".to_string(),
            link: LinkType::Raw,
            data: vec![0xEE; len],
            orig_len: u32::try_from(len).unwrap(),
            csum_offloaded: false,
        }
    }

    /// An IPv4 packet 127.0.0.1 → 127.0.0.1 of `proto` with ports 1000 → 2000 (TCP and UDP).
    fn ipv4(proto: u8) -> CapturedPacket {
        let l4: Vec<u8> = match proto {
            6 => {
                let mut t = vec![0x03, 0xE8, 0x07, 0xD0, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02];
                t.resize(20, 0);
                t
            }
            17 => vec![0x03, 0xE8, 0x07, 0xD0, 0, 8, 0, 0],
            _ => vec![8, 0, 0, 0, 0, 1, 0, 1],
        };
        let total = u16::try_from(20 + l4.len()).unwrap();
        let mut p = vec![
            0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, proto, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1,
        ];
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p.extend(l4);
        CapturedPacket {
            data: p,
            ..packet(0)
        }
    }

    fn config(source: CaptureSource, filter: CaptureFilter) -> CaptureConfig {
        CaptureConfig {
            source,
            filter,
            promiscuous: false,
            snaplen: CAPTURE_SNAPLEN,
        }
    }

    /// The next event the gate let through.
    fn next_event(rx: &Receiver<EmitMsg>) -> Event {
        match rx.recv_timeout(PATIENCE) {
            Ok(EmitMsg::Event(event)) => event,
            Ok(EmitMsg::Chunk(_) | EmitMsg::Stop) => panic!("not an event"),
            Err(e) => panic!("no event: {e}"),
        }
    }

    fn no_more_events(rx: &Receiver<EmitMsg>) {
        if let Ok(EmitMsg::Event(event)) = rx.try_recv() {
            panic!("unexpected {event:?}");
        }
    }

    /// A started backend: counts set by the test, a stop result chosen by the test.
    struct Fake {
        kind: CaptureBackend,
        kernel: Arc<AtomicU64>,
        finished: Arc<AtomicBool>,
        stopped: Arc<AtomicBool>,
        result: io::Result<()>,
    }

    impl Backend for Fake {
        fn backend(&self) -> CaptureBackend {
            self.kind
        }
        fn kernel_dropped(&self) -> Option<u64> {
            Some(self.kernel.load(Ordering::SeqCst))
        }
        fn is_finished(&self) -> bool {
            self.finished.load(Ordering::SeqCst)
        }
        fn stop(self) -> io::Result<()> {
            self.stopped.store(true, Ordering::SeqCst);
            self.result
        }
    }

    /// A capture thread on a counted thread with a fake backend.
    struct Run {
        shared: Arc<CaptureShared>,
        events: Receiver<EmitMsg>,
        ctl: Receiver<CtlMsg>,
        threads: ThreadCounter,
        on_packet: Arc<Mutex<Option<OnPacket>>>,
        kernel: Arc<AtomicU64>,
        finished: Arc<AtomicBool>,
        stopped: Arc<AtomicBool>,
    }

    impl Run {
        fn start(
            source: CaptureSource,
            filter: CaptureFilter,
            kind: CaptureBackend,
            started: io::Result<()>,
            stop_result: io::Result<()>,
            backlog: usize,
        ) -> Run {
            let (shared, events) = shared();
            let (ctl_tx, ctl) = mpsc::channel();
            let job = CaptureJob {
                owner: Owner {
                    session: SESSION,
                    life: 3,
                    ctl: ctl_tx,
                },
                config: config(source, filter),
                shared: shared.clone(),
                backlog: Backlog::new(Arc::new(AtomicUsize::new(0)), Arc::new(Sink { backlog })),
            };
            let run = Run {
                shared,
                events,
                ctl,
                threads: ThreadCounter::default(),
                on_packet: Arc::default(),
                kernel: Arc::default(),
                finished: Arc::default(),
                stopped: Arc::default(),
            };
            let fake = Fake {
                kind,
                kernel: run.kernel.clone(),
                finished: run.finished.clone(),
                stopped: run.stopped.clone(),
                result: stop_result,
            };
            let slot = run.on_packet.clone();
            run.threads
                .spawn_socket("capture-test".to_string(), move |token| {
                    pump(job, token, move |on_packet| {
                        *lock(&slot) = Some(on_packet);
                        started.map(|()| fake)
                    });
                })
                .unwrap();
            run
        }

        fn feed(&self, packet: CapturedPacket) {
            let mut slot = lock(&self.on_packet);
            (slot.as_mut().expect("started"))(packet);
        }

        /// The capture thread's last message, after which it has left the thread count.
        fn last_message(&self) -> CtlMsg {
            let msg = self.ctl.recv_timeout(PATIENCE).expect("a message");
            let deadline = Instant::now() + PATIENCE;
            while self.threads.get() != 0 {
                assert!(Instant::now() < deadline, "the thread did not end");
                std::thread::yield_now();
            }
            msg
        }
    }

    fn expect_open(rx: &Receiver<EmitMsg>) {
        match next_event(rx) {
            Event::SessionState {
                session: SESSION,
                state: SessionState::Open { local },
                ..
            } => assert_eq!(local, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))),
            other => panic!("not Open: {other:?}"),
        }
    }

    fn expect_stats(rx: &Receiver<EmitMsg>, kernel: Option<u64>, app: u64) {
        assert_eq!(
            next_event(rx),
            Event::CaptureStats {
                session: SESSION,
                kernel_dropped: kernel,
                app_dropped: app,
            }
        );
    }

    fn expect_packets(rx: &Receiver<EmitMsg>) -> Vec<CapturedPacket> {
        match next_event(rx) {
            Event::Packets {
                session: SESSION,
                packets,
            } => packets,
            other => panic!("not Packets: {other:?}"),
        }
    }

    #[test]
    fn an_empty_filter_queues_every_packet_in_order() {
        let (shared, _rx) = shared();
        let mut sink = packet_sink(shared.clone(), CaptureFilter::default());
        // Not even a packet: an empty filter does not look at it.
        for len in [3, 0, 70_000] {
            sink(packet(len));
        }
        let lens: Vec<usize> = shared.take().iter().map(|p| p.data.len()).collect();
        assert_eq!(lens, [3, 0, 70_000]);
        assert!(shared.take().is_empty());
        assert_eq!(shared.dropped(), 0);
    }

    #[test]
    fn the_filter_keeps_matching_packets_only() {
        let (shared, _rx) = shared();
        let udp_port = CaptureFilter {
            protocol: Some(17),
            host: Some(IpAddr::from(Ipv4Addr::LOCALHOST)),
            port: Some(2000),
        };
        let mut sink = packet_sink(shared.clone(), udp_port);
        for proto in [6, 17, 1] {
            sink(ipv4(proto));
        }
        // Not an IP packet: no address, no protocol, so no match.
        sink(packet(30));
        let kept: Vec<u8> = shared.take().iter().map(|p| p.data[9]).collect();
        assert_eq!(kept, [17]);
        let mut sink = packet_sink(
            shared.clone(),
            CaptureFilter {
                port: Some(1000),
                ..CaptureFilter::default()
            },
        );
        for proto in [6, 17, 1] {
            sink(ipv4(proto));
        }
        let kept: Vec<u8> = shared.take().iter().map(|p| p.data[9]).collect();
        assert_eq!(kept, [6, 17]);
    }

    #[test]
    fn the_queue_drops_new_packets_over_its_limit() {
        let (shared, _rx) = shared();
        shared.offer(packet(CAPTURE_QUEUE_BYTES - 10));
        shared.offer(packet(11));
        shared.offer(packet(10));
        shared.offer(packet(1));
        assert_eq!(shared.dropped(), 2);
        let lens: Vec<usize> = shared.take().iter().map(|p| p.data.len()).collect();
        assert_eq!(lens, [CAPTURE_QUEUE_BYTES - 10, 10]);
        // Room again once taken; the count keeps adding up.
        shared.offer(packet(11));
        assert_eq!(shared.take().len(), 1);
        assert_eq!(shared.dropped(), 2);
    }

    #[test]
    fn wait_follows_batches_stats_and_stop() {
        let (shared, _rx) = shared();
        let far = Instant::now() + Duration::from_secs(60);
        // Nothing held: the stats time.
        let soon = Instant::now() + Duration::from_millis(30);
        assert_eq!(shared.wait(soon), Wake::Stats);
        assert!(Instant::now() >= soon);
        // A small batch: due after the batch interval.
        let started = Instant::now();
        shared.offer(packet(10));
        assert_eq!(shared.wait(far), Wake::Due);
        assert!(started.elapsed() >= millis(BATCH_INTERVAL_MS));
        assert_eq!(shared.take().len(), 1);
        // A full batch: due at once.
        shared.offer(packet(BATCH_MAX_BYTES));
        let started = Instant::now();
        assert_eq!(shared.wait(far), Wake::Due);
        assert!(started.elapsed() < millis(BATCH_INTERVAL_MS));
        // A packet arriving during the wait starts the batch interval.
        shared.take();
        let waiter = {
            let shared = shared.clone();
            std::thread::spawn(move || shared.wait(far))
        };
        std::thread::sleep(Duration::from_millis(20));
        shared.offer(packet(1));
        assert_eq!(waiter.join().unwrap(), Wake::Due);
        // Stop wins over everything, also while sleeping.
        let waiter = {
            let shared = shared.clone();
            std::thread::spawn(move || {
                let started = Instant::now();
                (shared.wait(far), started.elapsed())
            })
        };
        shared.take();
        std::thread::sleep(Duration::from_millis(20));
        shared.halt();
        let (wake, slept) = waiter.join().unwrap();
        assert_eq!(wake, Wake::Stop);
        assert!(slept < PATIENCE);
        shared.offer(packet(1));
        assert_eq!(shared.wait(far), Wake::Stop);
    }

    #[test]
    fn stats_are_emitted_only_when_they_change() {
        let mut reported = Reported::default();
        let stats = |kernel, app| Event::CaptureStats {
            session: SESSION,
            kernel_dropped: kernel,
            app_dropped: app,
        };
        assert_eq!(reported.next(SESSION, Some(0), 0), Some(stats(Some(0), 0)));
        assert_eq!(reported.next(SESSION, Some(0), 0), None);
        assert_eq!(reported.next(SESSION, Some(2), 0), Some(stats(Some(2), 0)));
        assert_eq!(reported.next(SESSION, Some(2), 1), Some(stats(Some(2), 1)));
        assert_eq!(reported.next(SESSION, Some(2), 1), None);
        let mut rcvall = Reported::default();
        assert_eq!(rcvall.next(SESSION, None, 0), Some(stats(None, 0)));
        assert_eq!(rcvall.next(SESSION, None, 0), None);
    }

    /// Open, the first stats, batches in order, changed stats; Close: the gate is closed, the
    /// backend is stopped, then the thread ends (ThreadDone after it left the count).
    #[test]
    fn a_capture_runs_in_order_and_stops_on_close() {
        let run = Run::start(
            CaptureSource::LoopbackV4,
            CaptureFilter::default(),
            CaptureBackend::Rcvall,
            Ok(()),
            Ok(()),
            0,
        );
        expect_open(&run.events);
        expect_stats(&run.events, Some(0), 0);
        run.feed(packet(10));
        run.feed(packet(20));
        let lens: Vec<usize> = expect_packets(&run.events)
            .iter()
            .map(|p| p.data.len())
            .collect();
        assert_eq!(lens, [10, 20]);
        run.kernel.store(3, Ordering::SeqCst);
        expect_stats(&run.events, Some(3), 0);
        run.feed(packet(5));
        assert_eq!(expect_packets(&run.events).len(), 1);
        // Close as the control thread does it; a packet still coming from the backend is held
        // but never passes the closed gate.
        run.shared.close();
        run.feed(packet(7));
        match run.last_message() {
            CtlMsg::ThreadDone {
                session: SESSION,
                life: 3,
                unit: Unit::UdpRecv,
                cause: None,
            } => {}
            _ => panic!("not the ThreadDone of the capture thread"),
        }
        assert!(run.stopped.load(Ordering::SeqCst));
        // Whatever came after Close did not pass the gate.
        no_more_events(&run.events);
        assert!(run.ctl.try_recv().is_err());
    }

    #[test]
    fn a_start_failure_is_a_failed_connect_without_events() {
        let denied = io::Error::new(
            io::ErrorKind::PermissionDenied,
            "needs administrator rights",
        );
        let run = Run::start(
            CaptureSource::LoopbackV4,
            CaptureFilter::default(),
            CaptureBackend::Rcvall,
            Err(denied),
            Ok(()),
            0,
        );
        match run.last_message() {
            CtlMsg::ConnectFailed {
                session: SESSION,
                life: 3,
                error,
            } => {
                assert_eq!(error.code, ErrorCode::NeedsElevation);
                assert_eq!(
                    error.message,
                    "start capture on loopback (127.0.0.1): needs administrator rights"
                );
            }
            _ => panic!("not ConnectFailed"),
        }
        no_more_events(&run.events);
        // No ThreadDone follows: the session is gone after ConnectFailed.
        assert!(run.ctl.try_recv().is_err());
        let unknown = io::Error::new(
            io::ErrorKind::NotFound,
            "interface {x}: no network interface has this id",
        );
        assert_eq!(
            start_error("capture on interface {x}", &unknown).code,
            ErrorCode::BadTarget
        );
    }

    #[test]
    fn an_interface_on_sio_rcvall_is_told_once() {
        let run = Run::start(
            CaptureSource::Interface {
                id: "{X}".to_string(),
            },
            CaptureFilter::default(),
            CaptureBackend::Rcvall,
            Ok(()),
            Ok(()),
            0,
        );
        expect_open(&run.events);
        match next_event(&run.events) {
            Event::Notice {
                session: Some(SESSION),
                error,
            } => {
                assert_eq!(error.code, ErrorCode::Unsupported);
                assert!(
                    error.message.starts_with("capture on interface {X}: "),
                    "{}",
                    error.message
                );
            }
            other => panic!("not the notice: {other:?}"),
        }
        expect_stats(&run.events, Some(0), 0);
        run.shared.close();
        assert!(matches!(run.last_message(), CtlMsg::ThreadDone { .. }));
    }

    /// A stop error on Close goes to the control thread (the gate is closed), before ThreadDone.
    #[test]
    fn a_stop_error_on_close_reaches_the_control_thread() {
        let run = Run::start(
            CaptureSource::LoopbackV4,
            CaptureFilter::default(),
            CaptureBackend::Pktmon,
            Ok(()),
            Err(io::Error::other(
                "stop the PktMon driver again: access denied",
            )),
            0,
        );
        expect_open(&run.events);
        run.shared.close();
        match run.ctl.recv_timeout(PATIENCE).expect("a message") {
            CtlMsg::Notice {
                session: SESSION,
                error,
                ..
            } => assert_eq!(
                error.message,
                "stop capture on loopback (127.0.0.1): stop the PktMon driver again: access denied"
            ),
            _ => panic!("not the notice"),
        }
        assert!(matches!(
            run.last_message(),
            CtlMsg::ThreadDone { cause: None, .. }
        ));
    }

    /// The backend ends by itself: at the next stats tick the thread stops it, emits what is
    /// left and ends with the backend's error as the cause.
    #[test]
    fn a_backend_that_ends_by_itself_fails_the_session() {
        let run = Run::start(
            CaptureSource::LoopbackV4,
            CaptureFilter::default(),
            CaptureBackend::Rcvall,
            Ok(()),
            Err(io::Error::other(
                "receive (SIO_RCVALL): the network is down",
            )),
            0,
        );
        expect_open(&run.events);
        expect_stats(&run.events, Some(0), 0);
        run.finished.store(true, Ordering::SeqCst);
        // Held when the backend is seen finished: still emitted.
        run.feed(packet(4));
        let lens: Vec<usize> = expect_packets(&run.events)
            .iter()
            .map(|p| p.data.len())
            .collect();
        assert_eq!(lens, [4]);
        match run.last_message() {
            CtlMsg::ThreadDone {
                cause: Some(CloseReason::Failed(error)),
                ..
            } => {
                assert_eq!(error.code, ErrorCode::Io);
                assert_eq!(
                    error.message,
                    "capture on loopback (127.0.0.1): receive (SIO_RCVALL): the network is down"
                );
            }
            _ => panic!("not a failed ThreadDone"),
        }
        assert!(run.stopped.load(Ordering::SeqCst));
    }

    /// While the receiver is behind, packets stay held and the queue limit applies.
    #[test]
    fn packets_wait_while_the_receiver_is_behind() {
        let run = Run::start(
            CaptureSource::LoopbackV4,
            CaptureFilter::default(),
            CaptureBackend::Rcvall,
            Ok(()),
            Ok(()),
            usize::MAX,
        );
        expect_open(&run.events);
        expect_stats(&run.events, Some(0), 0);
        run.feed(packet(CAPTURE_QUEUE_BYTES));
        run.feed(packet(1));
        expect_stats(&run.events, Some(0), 1);
        assert_eq!(lock(&run.shared.held).packets.len(), 1);
        run.shared.close();
        assert!(matches!(run.last_message(), CtlMsg::ThreadDone { .. }));
        no_more_events(&run.events);
    }
}
