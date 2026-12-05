//! Socket engine (ARCHITECTURE §5.1).
//!
//! Threads: one control thread (`net::control`), one emitter thread (`net::emitter`), one closer
//! thread (`net::closer`), plus the socket threads of each session. `submit` only queues;
//! everything else happens on those threads.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::{Duration, Instant};

use crate::limits::{CLOSE_PER_CONN_MS, SHUTDOWN_DEADLINE_MS};
use crate::net::closer::{self, CloserMsg};
use crate::net::control::{Control, Wiring};
use crate::net::emitter;
use crate::net::error_map::{core_error, io_error_as};
use crate::net::shared::{CtlMsg, EmitTx, Stats, ThreadCounter, lock, millis};
use crate::types::{Command, ErrorCode, Event, EventSink};

pub struct Engine {
    /// None when the engine could not start its threads.
    ctl: Option<Sender<CtlMsg>>,
    /// False once `shutdown` has been called.
    accepting: AtomicBool,
    threads: ThreadCounter,
    stats: Arc<Stats>,
    finished: Arc<Finished>,
    /// The control, closer and emitter threads.
    core: Mutex<Vec<JoinHandle<()>>>,
    /// `shutdown` called from the sink (on this thread) must not wait for this thread.
    emitter: Option<ThreadId>,
}

// `Engine` must be `Send` (ARCHITECTURE §5.1).
const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<Engine>();
};

impl Engine {
    pub fn new(sink: Arc<dyn EventSink>) -> Engine {
        let threads = ThreadCounter::default();
        let stats = Arc::new(Stats::default());
        let finished = Arc::new(Finished::default());
        let pending = Arc::new(AtomicUsize::new(0));
        let mut core = Vec::new();
        let stopped = |core: Vec<JoinHandle<()>>, emitter: Option<ThreadId>| Engine {
            ctl: None,
            accepting: AtomicBool::new(true),
            threads: threads.clone(),
            stats: stats.clone(),
            finished: finished.clone(),
            core: Mutex::new(core),
            emitter,
        };

        let (emit_tx, emit_rx) = mpsc::channel();
        let emit = EmitTx::new(emit_tx, pending.clone());
        let spawned = {
            let finished = finished.clone();
            let sink = sink.clone();
            let pending = pending.clone();
            threads.spawn("sock-emitter".to_string(), move || {
                let _finished = FinishGuard(finished);
                emitter::run(emit_rx, sink, pending);
            })
        };
        let emitter_id = match spawned {
            Ok(handle) => {
                let id = handle.thread().id();
                core.push(handle);
                id
            }
            Err(e) => {
                // No thread can deliver events, so this one goes to the sink from the caller's
                // thread (ARCHITECTURE §3.6). Nothing else will ever call the sink.
                sink.emit(start_failure("emitter", &e));
                return stopped(core, None);
            }
        };

        let (ctl_tx, ctl_rx) = mpsc::channel();
        let (closer_tx, closer_rx) = mpsc::channel();
        let spawned = {
            let finished = finished.clone();
            let ctl_tx = ctl_tx.clone();
            threads.spawn("sock-closer".to_string(), move || {
                let _finished = FinishGuard(finished);
                closer::run(closer_rx, ctl_tx);
            })
        };
        match spawned {
            Ok(handle) => core.push(handle),
            Err(e) => {
                emit.event(start_failure("closer", &e));
                emit.stop();
                return stopped(core, Some(emitter_id));
            }
        }

        let control = Control::new(Wiring {
            rx: ctl_rx,
            ctl_tx: ctl_tx.clone(),
            emit: emit.clone(),
            closer: closer_tx.clone(),
            threads: threads.clone(),
            stats: stats.clone(),
            pending,
            sink,
        });
        let spawned = {
            let finished = finished.clone();
            let exit = ControlExit {
                emit: emit.clone(),
                closer: closer_tx.clone(),
            };
            threads.spawn("sock-control".to_string(), move || {
                let _finished = FinishGuard(finished);
                // Dropped before `_finished`: the closer and the emitter end too.
                let _exit = exit;
                control.run();
            })
        };
        match spawned {
            Ok(handle) => {
                core.push(handle);
                Engine {
                    ctl: Some(ctl_tx),
                    accepting: AtomicBool::new(true),
                    threads,
                    stats,
                    finished,
                    core: Mutex::new(core),
                    emitter: Some(emitter_id),
                }
            }
            Err(e) => {
                emit.event(start_failure("control", &e));
                emit.stop();
                let _ = closer_tx.send(CloserMsg::Stop);
                stopped(core, Some(emitter_id))
            }
        }
    }

    /// Never blocks: queues the command for the engine's control thread.
    pub fn submit(&self, cmd: Command) {
        if !self.accepting.load(Ordering::SeqCst) {
            return;
        }
        if let Some(ctl) = &self.ctl {
            // Fails only when the control thread has ended, i.e. after shutdown.
            let _ = ctl.send(CtlMsg::Cmd(cmd));
        }
    }

    /// Closes every session and waits up to SHUTDOWN_DEADLINE_MS. Idempotent. Commands submitted afterwards are ignored.
    ///
    /// The wait grows with the number of connections (ARCHITECTURE §5.6). Called from the
    /// sink, it starts the shutdown and returns at once (it cannot wait for its own thread).
    pub fn shutdown(&self) {
        if !self.accepting.swap(false, Ordering::SeqCst) {
            return;
        }
        let conns = u64::try_from(self.stats.conns.load(Ordering::SeqCst)).unwrap_or(u64::MAX);
        let per_conn = u64::from(CLOSE_PER_CONN_MS).saturating_mul(conns);
        let deadline =
            Instant::now() + millis(SHUTDOWN_DEADLINE_MS) + Duration::from_millis(per_conn);
        if let Some(ctl) = &self.ctl {
            let _ = ctl.send(CtlMsg::Shutdown { deadline });
        }
        if self.emitter == Some(thread::current().id()) {
            return;
        }
        let mut core = lock(&self.core);
        if self.finished.wait(core.len(), deadline) {
            // All three are past their last step; joining only waits for them to unwind.
            for handle in core.drain(..) {
                let _ = handle.join();
            }
        } else {
            // Give up on them (they no longer hold anything the caller needs).
            core.clear();
        }
    }

    /// Threads owned by the engine that are still running (for tests).
    #[doc(hidden)]
    pub fn live_threads(&self) -> usize {
        self.threads.get()
    }

    /// How many connections (and session-level thread groups) were given up on through the
    /// forced path because their threads did not end in time (for tests; should stay 0).
    #[doc(hidden)]
    pub fn forced_closes(&self) -> usize {
        self.stats.forced.load(Ordering::SeqCst)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn start_failure(which: &str, error: &std::io::Error) -> Event {
    Event::Notice {
        session: None,
        error: io_error_as(
            ErrorCode::Io,
            &format!("start engine {which} thread"),
            error,
        ),
    }
}

/// Counts the core threads that have finished.
#[derive(Default)]
struct Finished {
    count: Mutex<usize>,
    cv: Condvar,
}

impl Finished {
    /// Waits until `n` threads have finished or `deadline` has passed. True when they have.
    fn wait(&self, n: usize, deadline: Instant) -> bool {
        let mut count = lock(&self.count);
        while *count < n {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            count = self
                .cv
                .wait_timeout(count, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        true
    }
}

struct FinishGuard(Arc<Finished>);

impl Drop for FinishGuard {
    fn drop(&mut self) {
        *lock(&self.0.count) += 1;
        self.0.cv.notify_all();
    }
}

/// When the control thread ends, also by a panic: says so in a Notice if it panicked
/// (ARCHITECTURE §5.2), then ends the closer and lets the emitter deliver what it holds and end.
struct ControlExit {
    emit: EmitTx,
    closer: Sender<CloserMsg>,
}

impl Drop for ControlExit {
    fn drop(&mut self) {
        if thread::panicking() {
            let message =
                "the engine's control thread panicked; sessions no longer work".to_string();
            self.emit.event(Event::Notice {
                session: None,
                error: core_error(ErrorCode::Io, message),
            });
        }
        let _ = self.closer.send(CloserMsg::Stop);
        self.emit.stop();
    }
}
