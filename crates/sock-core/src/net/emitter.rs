//! The emitter thread: the only caller of `EventSink::emit`. It batches data chunks and merges
//! repeated notices (ARCHITECTURE §5.2).

use std::collections::HashMap;
use std::mem;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Instant;

use crate::limits::{BATCH_INTERVAL_MS, BATCH_MAX_BYTES, NOTICE_REPEAT_MS};
use crate::types::{CoreError, DataChunk, ErrorCode, Event, EventSink, SessionId, SessionState};

use super::shared::millis;

pub(crate) enum EmitMsg {
    /// One read or one write. Held and sent in a batch.
    Chunk(DataChunk),
    /// Any other event. Held chunks go out first.
    Event(Event),
    /// Emit what is held and end.
    Stop,
}

/// Runs until `Stop` arrives or every sender is gone. Sleeps without timeout while nothing is
/// held: no chunk, and no dropped notice waiting for its window to end. `pending` counts the
/// chunk bytes sent here and not yet handed to the sink.
pub(crate) fn run(rx: Receiver<EmitMsg>, sink: Arc<dyn EventSink>, pending: Arc<AtomicUsize>) {
    let mut out = Out {
        sink,
        pending,
        notices: Notices::default(),
    };
    let mut batch = Batch::default();
    loop {
        let wake = match (batch.deadline, out.notices.due()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let msg = match wake {
            None => match rx.recv() {
                Ok(msg) => msg,
                Err(_) => break,
            },
            Some(wake) => {
                let now = Instant::now();
                if now >= wake {
                    out.on_time(&mut batch, now);
                    continue;
                }
                match rx.recv_timeout(wake - now) {
                    Ok(msg) => msg,
                    Err(RecvTimeoutError::Timeout) => {
                        out.on_time(&mut batch, Instant::now());
                        continue;
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        };
        match msg {
            EmitMsg::Chunk(chunk) => {
                if batch.push(chunk) {
                    batch.flush(&out);
                }
            }
            EmitMsg::Event(event) => {
                batch.flush(&out);
                let now = Instant::now();
                for held in out.notices.ahead_of(&event, now) {
                    out.emit(held);
                }
                if let Some(event) = out.notices.pass(event, now) {
                    out.emit(event);
                }
            }
            EmitMsg::Stop => break,
        }
    }
    batch.flush(&out);
    for held in out.notices.take_all(Instant::now()) {
        out.emit(held);
    }
}

struct Out {
    sink: Arc<dyn EventSink>,
    pending: Arc<AtomicUsize>,
    notices: Notices,
}

impl Out {
    /// A panic in the sink drops that one event (ARCHITECTURE §5.2); the engine goes on.
    fn emit(&self, event: Event) {
        let sink = &self.sink;
        let _ = panic::catch_unwind(AssertUnwindSafe(|| sink.emit(event)));
    }

    /// Sends what is due at `now`: the batch once its interval has passed, and the notices
    /// whose window has ended. Held chunks go out before any notice.
    fn on_time(&mut self, batch: &mut Batch, now: Instant) {
        let notices = self.notices.take_due(now);
        if !notices.is_empty() || batch.deadline.is_some_and(|deadline| now >= deadline) {
            batch.flush(self);
        }
        for notice in notices {
            self.emit(notice);
        }
    }
}

#[derive(Default)]
struct Batch {
    chunks: Vec<DataChunk>,
    bytes: usize,
    /// When the oldest held chunk must go out. None while nothing is held.
    deadline: Option<Instant>,
}

impl Batch {
    /// Holds a chunk. Returns true when the batch has reached `BATCH_MAX_BYTES`.
    fn push(&mut self, chunk: DataChunk) -> bool {
        if self.deadline.is_none() {
            self.deadline = Some(Instant::now() + millis(BATCH_INTERVAL_MS));
        }
        self.bytes += chunk.bytes.len();
        self.chunks.push(chunk);
        self.bytes >= BATCH_MAX_BYTES
    }

    fn flush(&mut self, out: &Out) {
        self.deadline = None;
        let bytes = mem::take(&mut self.bytes);
        if !self.chunks.is_empty() {
            out.emit(Event::Data(mem::take(&mut self.chunks)));
        }
        out.pending.fetch_sub(bytes, Ordering::SeqCst);
    }
}

/// Lets one Notice per session and code through every `NOTICE_REPEAT_MS` (ARCHITECTURE §5.2). The
/// others in that window are dropped, and none is lost: the next one that goes out says how many
/// were dropped meanwhile, "(+N similar)". If no other notice comes, the last one dropped goes
/// out by itself when the window ends (`take_due`), counting the ones dropped before it.
#[derive(Default)]
struct Notices {
    seen: HashMap<Key, Seen>,
    /// When the first held notice must go out. None while nothing is held. Set when a notice is
    /// first held in a window, and worked out again whenever held notices are taken.
    due: Option<Instant>,
}

type Key = (Option<SessionId>, ErrorCode);

struct Seen {
    /// When the last notice of this kind went out: the start of the window.
    last: Instant,
    /// The last notice dropped in this window, if any.
    held: Option<Held>,
}

struct Held {
    error: CoreError,
    /// How many were dropped in this window before `error`.
    before: usize,
}

impl Notices {
    fn pass(&mut self, event: Event, now: Instant) -> Option<Event> {
        let Event::Notice { session, mut error } = event else {
            return Some(event);
        };
        let window = millis(NOTICE_REPEAT_MS);
        match self.seen.get_mut(&(session, error.code)) {
            Some(seen) if now.duration_since(seen.last) < window => {
                match &mut seen.held {
                    Some(held) => {
                        held.before += 1;
                        held.error = error;
                    }
                    None => {
                        seen.held = Some(Held { error, before: 0 });
                        let end = seen.last + window;
                        self.due = Some(self.due.map_or(end, |due| due.min(end)));
                    }
                }
                return None;
            }
            Some(seen) => {
                // The window has ended and this one came before the held one could go out
                // (the emitter was busy). It goes out instead, counting every one dropped.
                let dropped = seen.held.take().map_or(0, |held| held.before + 1);
                if dropped > 0 {
                    error.message = format!("{} (+{dropped} similar)", error.message);
                }
                seen.last = now;
                if dropped > 0 {
                    self.recompute_due();
                }
            }
            None => {
                // Forget quiet entries now and then, so ended sessions do not pile up.
                if self.seen.len() >= 1024 {
                    self.seen
                        .retain(|_, s| s.held.is_some() || now.duration_since(s.last) < window);
                }
                self.seen.insert(
                    (session, error.code),
                    Seen {
                        last: now,
                        held: None,
                    },
                );
            }
        }
        Some(Event::Notice { session, error })
    }

    /// When the emitter must wake to send a held notice. None while nothing is held.
    fn due(&self) -> Option<Instant> {
        self.due
    }

    /// The held notices whose window has ended by `now`. `now` begins their next window.
    fn take_due(&mut self, now: Instant) -> Vec<Event> {
        let window = millis(NOTICE_REPEAT_MS);
        self.release(now, |_, seen| now.duration_since(seen.last) >= window)
    }

    /// The held notices that must go out before `event`: those of its session when `event`
    /// begins or ends a life of that session, so that none comes after `Closed` or carries over
    /// into the next life (ARCHITECTURE §5.3, item 1).
    fn ahead_of(&mut self, event: &Event, now: Instant) -> Vec<Event> {
        match event {
            Event::SessionState {
                session,
                state: SessionState::Opening | SessionState::Closed { .. },
                ..
            } => self.release(now, |key, _| key.0 == Some(*session)),
            _ => Vec::new(),
        }
    }

    /// Every held notice, when the emitter ends.
    fn take_all(&mut self, now: Instant) -> Vec<Event> {
        self.release(now, |_, _| true)
    }

    /// Sends the held notices of the entries `which` picks, oldest window first. Each sent one
    /// begins a new window at `now`.
    fn release(&mut self, now: Instant, which: impl Fn(&Key, &Seen) -> bool) -> Vec<Event> {
        if self.due.is_none() {
            return Vec::new();
        }
        let mut out: Vec<(Instant, Event)> = Vec::new();
        for (key, seen) in &mut self.seen {
            if seen.held.is_none() || !which(key, seen) {
                continue;
            }
            let Some(Held { mut error, before }) = seen.held.take() else {
                continue;
            };
            // `seen.last` is still the start of the window the notice was dropped in.
            if before > 0 {
                error.message = format!("{} (+{before} similar)", error.message);
            }
            out.push((
                seen.last,
                Event::Notice {
                    session: key.0,
                    error,
                },
            ));
            seen.last = now;
        }
        // Also when nothing went out, so that a stale `due` cannot wake the emitter again.
        self.recompute_due();
        out.sort_by_key(|(start, _)| *start);
        out.into_iter().map(|(_, event)| event).collect()
    }

    fn recompute_due(&mut self) {
        let window = millis(NOTICE_REPEAT_MS);
        self.due = self
            .seen
            .values()
            .filter(|seen| seen.held.is_some())
            .map(|seen| seen.last + window)
            .min();
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::mpsc::{self, Sender};
    use std::sync::{Condvar, Mutex};
    use std::thread;
    use std::time::{Duration, SystemTime};

    use super::*;
    use crate::types::{CloseReason, Direction};

    #[derive(Default)]
    struct Sink {
        events: Mutex<Vec<(Instant, Event)>>,
        cv: Condvar,
    }

    impl EventSink for Sink {
        fn emit(&self, event: Event) {
            if matches!(&event, Event::Notice { error, .. } if error.message == "panic") {
                panic!("sink panics on purpose");
            }
            self.events.lock().unwrap().push((Instant::now(), event));
            self.cv.notify_all();
        }
    }

    impl Sink {
        fn wait_len(&self, n: usize) -> Vec<(Instant, Event)> {
            let guard = self.events.lock().unwrap();
            let (guard, _) = self
                .cv
                .wait_timeout_while(guard, Duration::from_secs(5), |events| events.len() < n)
                .unwrap();
            guard.clone()
        }
    }

    fn chunk(len: usize) -> DataChunk {
        DataChunk {
            session: SessionId(1),
            conn: None,
            peer: SocketAddr::from(([127, 0, 0, 1], 9)),
            dir: Direction::Rx,
            at: SystemTime::now(),
            bytes: vec![7; len],
        }
    }

    fn notice(session: u32, code: ErrorCode, message: &str) -> Event {
        Event::Notice {
            session: Some(SessionId(session)),
            error: CoreError {
                code,
                message: message.to_string(),
            },
        }
    }

    struct Running {
        tx: Sender<EmitMsg>,
        sink: Arc<Sink>,
        pending: Arc<AtomicUsize>,
        handle: thread::JoinHandle<()>,
    }

    fn start() -> Running {
        let (tx, rx) = mpsc::channel();
        let sink = Arc::new(Sink::default());
        let pending = Arc::new(AtomicUsize::new(0));
        let handle = {
            let sink: Arc<dyn EventSink> = sink.clone();
            let pending = pending.clone();
            thread::spawn(move || run(rx, sink, pending))
        };
        Running {
            tx,
            sink,
            pending,
            handle,
        }
    }

    impl Running {
        fn chunk(&self, len: usize) {
            self.pending.fetch_add(len, Ordering::SeqCst);
            self.tx.send(EmitMsg::Chunk(chunk(len))).unwrap();
        }
    }

    fn sizes(event: &Event) -> Vec<usize> {
        match event {
            Event::Data(chunks) => chunks.iter().map(|c| c.bytes.len()).collect(),
            other => panic!("expected Data, got {other:?}"),
        }
    }

    #[test]
    fn other_event_flushes_held_chunks_first() {
        let r = start();
        for len in [1, 2, 3] {
            r.chunk(len);
        }
        r.tx.send(EmitMsg::Event(notice(1, ErrorCode::Io, "x")))
            .unwrap();
        let events = r.sink.wait_len(2);
        assert_eq!(sizes(&events[0].1), vec![1, 2, 3]);
        assert_eq!(events[1].1, notice(1, ErrorCode::Io, "x"));
        r.tx.send(EmitMsg::Stop).unwrap();
        r.handle.join().unwrap();
        assert_eq!(r.pending.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn full_batch_goes_out_at_once() {
        let r = start();
        let half = BATCH_MAX_BYTES / 2;
        let started = Instant::now();
        r.chunk(half);
        r.chunk(half);
        r.chunk(5);
        let events = r.sink.wait_len(2);
        // The first two fill a batch and go out without the third, although all three were sent
        // back to back. They are not merged into one chunk.
        assert_eq!(sizes(&events[0].1), vec![half, half]);
        // The rest goes out when the interval has passed.
        assert_eq!(sizes(&events[1].1), vec![5]);
        assert!(events[1].0 - started >= millis(BATCH_INTERVAL_MS));
        drop(r.tx);
        r.handle.join().unwrap();
        assert_eq!(r.pending.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn stop_flushes_and_ends() {
        let r = start();
        r.chunk(4);
        r.tx.send(EmitMsg::Stop).unwrap();
        r.handle.join().unwrap();
        let events = r.sink.wait_len(1);
        assert_eq!(events.len(), 1);
        assert_eq!(sizes(&events[0].1), vec![4]);
    }

    #[test]
    fn a_panicking_emit_loses_only_that_event() {
        let r = start();
        r.tx.send(EmitMsg::Event(notice(1, ErrorCode::Io, "panic")))
            .unwrap();
        r.tx.send(EmitMsg::Event(notice(2, ErrorCode::Io, "after")))
            .unwrap();
        let events = r.sink.wait_len(1);
        assert_eq!(events[0].1, notice(2, ErrorCode::Io, "after"));
        r.tx.send(EmitMsg::Stop).unwrap();
        r.handle.join().unwrap();
    }

    #[test]
    fn notices_repeat_once_per_window() {
        let mut notices = Notices::default();
        let t0 = Instant::now();
        let window = millis(NOTICE_REPEAT_MS);
        let unreachable = |m: &str| notice(1, ErrorCode::PeerUnreachable, m);
        assert!(notices.pass(unreachable("a"), t0).is_some());
        assert!(notices.pass(unreachable("b"), t0 + window / 2).is_none());
        assert!(notices.pass(unreachable("c"), t0 + window / 2).is_none());
        // Other sessions, other codes and other events are not affected.
        assert!(
            notices
                .pass(notice(2, ErrorCode::PeerUnreachable, "x"), t0)
                .is_some()
        );
        assert!(notices.pass(notice(1, ErrorCode::Io, "x"), t0).is_some());
        assert!(notices.pass(Event::Data(Vec::new()), t0).is_some());
        let later = notices.pass(unreachable("d"), t0 + window);
        assert_eq!(later, Some(unreachable("d (+2 similar)")));
        assert!(notices.pass(unreachable("e"), t0 + window).is_none());
    }

    fn state(session: u32, state: SessionState) -> Event {
        Event::SessionState {
            session: SessionId(session),
            state,
            at: SystemTime::now(),
        }
    }

    fn closed(session: u32) -> Event {
        state(
            session,
            SessionState::Closed {
                reason: CloseReason::ByUser,
            },
        )
    }

    #[test]
    fn nothing_dropped_means_nothing_at_window_end() {
        let mut notices = Notices::default();
        let t0 = Instant::now();
        let window = millis(NOTICE_REPEAT_MS);
        let unreachable = |m: &str| notice(1, ErrorCode::PeerUnreachable, m);
        assert!(notices.pass(unreachable("a"), t0).is_some());
        // A notice that passes after its window holds nothing either.
        assert!(notices.pass(unreachable("b"), t0 + window).is_some());
        // Nothing to wake for.
        assert_eq!(notices.due(), None);
        assert!(notices.take_due(t0 + window * 2).is_empty());
        assert!(notices.take_due(t0 + window * 10).is_empty());
        assert!(notices.ahead_of(&closed(1), t0 + window * 10).is_empty());
        assert!(notices.take_all(t0 + window * 10).is_empty());
    }

    #[test]
    fn one_dropped_goes_out_alone_when_the_window_ends() {
        let mut notices = Notices::default();
        let t0 = Instant::now();
        let window = millis(NOTICE_REPEAT_MS);
        let unreachable = |m: &str| notice(1, ErrorCode::PeerUnreachable, m);
        assert!(notices.pass(unreachable("a"), t0).is_some());
        assert!(notices.pass(unreachable("b"), t0 + window / 2).is_none());
        assert_eq!(notices.due(), Some(t0 + window));
        // Not before the window ends.
        assert!(
            notices
                .take_due(t0 + window - Duration::from_millis(1))
                .is_empty()
        );
        assert_eq!(notices.take_due(t0 + window), vec![unreachable("b")]);
        assert_eq!(notices.due(), None);
        assert!(notices.take_due(t0 + window * 3).is_empty());
    }

    #[test]
    fn many_dropped_the_last_goes_out_counting_the_others() {
        let mut notices = Notices::default();
        let t0 = Instant::now();
        let window = millis(NOTICE_REPEAT_MS);
        let step = window / 10;
        let unreachable = |m: &str| notice(1, ErrorCode::PeerUnreachable, m);
        assert!(notices.pass(unreachable("a"), t0).is_some());
        for (i, m) in ["b", "c", "d", "e"].into_iter().enumerate() {
            let at = t0 + step * (i as u32 + 1);
            assert!(notices.pass(unreachable(m), at).is_none());
        }
        // k = 4 dropped: the last one, with the 3 before it.
        assert_eq!(
            notices.take_due(t0 + window),
            vec![unreachable("e (+3 similar)")]
        );
        assert_eq!(notices.due(), None);
    }

    #[test]
    fn the_time_a_held_notice_goes_out_begins_the_next_window() {
        let mut notices = Notices::default();
        let t0 = Instant::now();
        let window = millis(NOTICE_REPEAT_MS);
        let unreachable = |m: &str| notice(1, ErrorCode::PeerUnreachable, m);
        assert!(notices.pass(unreachable("a"), t0).is_some());
        assert!(notices.pass(unreachable("b"), t0 + window / 4).is_none());
        // The emitter wakes late, half a window after the first window ended.
        let sent = t0 + window + window / 2;
        assert_eq!(notices.take_due(sent), vec![unreachable("b")]);
        // Past where a window begun at t0 + window would end, but inside the one begun at
        // `sent`: dropped, and held until that window ends.
        let c = t0 + window * 2 + Duration::from_millis(1);
        assert!(notices.pass(unreachable("c"), c).is_none());
        assert!(notices.pass(unreachable("d"), c).is_none());
        assert_eq!(notices.due(), Some(sent + window));
        assert!(
            notices
                .take_due(sent + window - Duration::from_millis(1))
                .is_empty()
        );
        assert_eq!(
            notices.take_due(sent + window),
            vec![unreachable("d (+1 similar)")]
        );
    }

    #[test]
    fn held_notices_of_other_sessions_and_codes_are_apart() {
        let mut notices = Notices::default();
        let t0 = Instant::now();
        let window = millis(NOTICE_REPEAT_MS);
        let ms = Duration::from_millis;
        let s1 = |m: &str| notice(1, ErrorCode::PeerUnreachable, m);
        let s1_io = |m: &str| notice(1, ErrorCode::Io, m);
        let s2 = |m: &str| notice(2, ErrorCode::PeerUnreachable, m);
        assert!(notices.pass(s1("a"), t0).is_some());
        assert!(notices.pass(s1("b"), t0 + ms(1)).is_none());
        assert!(notices.pass(s1("c"), t0 + ms(2)).is_none());
        // Same session, other code: its own window.
        assert!(notices.pass(s1_io("x"), t0 + ms(3)).is_some());
        // Other session, same code: its own window, begun half a window later.
        assert!(notices.pass(s2("p"), t0 + window / 2).is_some());
        assert!(notices.pass(s2("q"), t0 + window / 2 + ms(1)).is_none());
        assert_eq!(notices.due(), Some(t0 + window));
        // Only session 1's window has ended.
        assert_eq!(notices.take_due(t0 + window), vec![s1("c (+1 similar)")]);
        assert_eq!(notices.due(), Some(t0 + window / 2 + window));
        // Session 1's other code was not touched by that: its window ends on its own.
        assert!(notices.pass(s1_io("y"), t0 + window).is_none());
        // A notice that comes when the window has ended, before the held one went out, goes
        // out in its place and counts it.
        assert_eq!(
            notices.pass(s1_io("z"), t0 + ms(3) + window),
            Some(s1_io("z (+1 similar)"))
        );
        assert_eq!(notices.take_due(t0 + window / 2 + window), vec![s2("q")]);
        assert_eq!(notices.due(), None);
    }

    #[test]
    fn held_notices_go_out_before_their_session_closes_or_reopens() {
        let mut notices = Notices::default();
        let t0 = Instant::now();
        let window = millis(NOTICE_REPEAT_MS);
        let ms = Duration::from_millis;
        let s1 = |m: &str| notice(1, ErrorCode::PeerUnreachable, m);
        let s2 = |m: &str| notice(2, ErrorCode::PeerUnreachable, m);
        let gone = |m: &str| notice(3, ErrorCode::SessionNotFound, m);
        assert!(notices.pass(s1("a"), t0).is_some());
        assert!(notices.pass(s1("b"), t0 + ms(1)).is_none());
        assert!(notices.pass(s1("c"), t0 + ms(2)).is_none());
        assert!(notices.pass(s2("p"), t0).is_some());
        assert!(notices.pass(s2("q"), t0 + ms(1)).is_none());
        // Events that neither begin nor end a life of session 1 leave it alone.
        let open = state(
            1,
            SessionState::Open {
                local: SocketAddr::from(([127, 0, 0, 1], 9)),
            },
        );
        assert!(notices.ahead_of(&open, t0 + ms(3)).is_empty());
        assert!(notices.ahead_of(&s1("d"), t0 + ms(3)).is_empty());
        // Session 1 closes inside the window: its held notice goes first; session 2's stays.
        assert_eq!(
            notices.ahead_of(&closed(1), t0 + ms(4)),
            vec![s1("c (+1 similar)")]
        );
        assert!(notices.ahead_of(&closed(1), t0 + ms(5)).is_empty());
        assert_eq!(notices.due(), Some(t0 + window));
        assert_eq!(notices.take_due(t0 + window), vec![s2("q")]);
        // Answers for a closed session held when the session opens again go out before Opening.
        assert!(notices.pass(gone("x"), t0).is_some());
        assert!(notices.pass(gone("y"), t0 + ms(1)).is_none());
        assert_eq!(
            notices.ahead_of(&state(3, SessionState::Opening), t0 + ms(2)),
            vec![gone("y")]
        );
        assert_eq!(notices.due(), None);
    }

    #[test]
    fn the_rest_goes_out_when_the_emitter_ends() {
        let mut notices = Notices::default();
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let engine = |m: &str| Event::Notice {
            session: None,
            error: CoreError {
                code: ErrorCode::Io,
                message: m.to_string(),
            },
        };
        let s2 = |m: &str| notice(2, ErrorCode::PeerUnreachable, m);
        assert!(notices.pass(engine("a"), t0).is_some());
        assert!(notices.pass(s2("p"), t0 + ms(1)).is_some());
        assert!(notices.pass(engine("b"), t0 + ms(2)).is_none());
        assert!(notices.pass(s2("q"), t0 + ms(3)).is_none());
        assert!(notices.pass(s2("r"), t0 + ms(4)).is_none());
        // Oldest window first.
        assert_eq!(
            notices.take_all(t0 + ms(5)),
            vec![engine("b"), s2("r (+1 similar)")]
        );
        assert_eq!(notices.due(), None);
    }

    #[test]
    fn the_emitter_wakes_for_a_held_notice() {
        let r = start();
        let started = Instant::now();
        for m in ["a", "b", "c"] {
            r.tx.send(EmitMsg::Event(notice(1, ErrorCode::PeerUnreachable, m)))
                .unwrap();
        }
        // Nothing else is sent: the window's end alone brings the held one.
        let events = r.sink.wait_len(2);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].1, notice(1, ErrorCode::PeerUnreachable, "a"));
        assert_eq!(
            events[1].1,
            notice(1, ErrorCode::PeerUnreachable, "c (+1 similar)")
        );
        assert!(events[1].0 - started >= millis(NOTICE_REPEAT_MS));
        r.tx.send(EmitMsg::Stop).unwrap();
        r.handle.join().unwrap();
    }

    #[test]
    fn the_emitter_sends_held_notices_before_closed_and_at_stop() {
        let r = start();
        for m in ["a", "b"] {
            r.tx.send(EmitMsg::Event(notice(1, ErrorCode::PeerUnreachable, m)))
                .unwrap();
        }
        for m in ["x", "y"] {
            r.tx.send(EmitMsg::Event(notice(2, ErrorCode::Io, m)))
                .unwrap();
        }
        let end = closed(1);
        r.tx.send(EmitMsg::Event(end.clone())).unwrap();
        r.tx.send(EmitMsg::Stop).unwrap();
        r.handle.join().unwrap();
        let events: Vec<Event> = r.sink.wait_len(5).into_iter().map(|(_, e)| e).collect();
        assert_eq!(
            events,
            vec![
                notice(1, ErrorCode::PeerUnreachable, "a"),
                notice(2, ErrorCode::Io, "x"),
                notice(1, ErrorCode::PeerUnreachable, "b"),
                end,
                notice(2, ErrorCode::Io, "y"),
            ]
        );
    }
}
