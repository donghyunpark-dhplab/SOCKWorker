//! The reader and writer threads of one TCP connection (client or server side), and for TLS
//! (ARCHITECTURE §8.1) their TLS variants and the handshake thread of a server connection.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use crate::limits::{BACKLOG_POLL_MS, READ_BUF_BYTES, WRITE_CHUNK_BYTES};
use crate::types::{CloseReason, ConnId, DataChunk, Direction, ErrorCode, Event};

use super::error_map::{core_error, io_error, is_interrupted};
use super::shared::{Backlog, CountToken, CtlMsg, DoneGuard, IoShared, Owner, Unit, millis};
use super::tls::{self, End, Link};

/// Items are the `data` of one Send (shared by all ticks and connections of that Send).
pub(crate) type TcpShared = IoShared<Arc<[u8]>>;

/// What a socket thread of one connection needs.
pub(crate) struct ConnIo {
    pub owner: Owner,
    pub conn: ConnId,
    pub peer: SocketAddr,
    pub shared: Arc<TcpShared>,
}

impl ConnIo {
    fn chunk(&self, dir: Direction, bytes: &[u8]) -> DataChunk {
        DataChunk {
            session: self.owner.session,
            conn: Some(self.conn),
            peer: self.peer,
            dir,
            at: SystemTime::now(),
            bytes: bytes.to_vec(),
        }
    }
}

/// Reads until the peer closes, an error, or the stop flag. One read is one Rx chunk. While the
/// sink is behind (ARCHITECTURE §5.5) it does not read and looks again every `BACKLOG_POLL_MS`;
/// otherwise it never wakes up on its own.
pub(crate) fn run_reader(mut stream: TcpStream, io: ConnIo, backlog: Backlog, token: CountToken) {
    let mut done = io.owner.done_guard(Unit::Reader(io.conn), token);
    let mut buf = vec![0u8; READ_BUF_BYTES];
    loop {
        while backlog.behind() {
            if io.shared.stop.sleep(millis(BACKLOG_POLL_MS)) {
                break;
            }
        }
        if io.shared.stop.is_set() {
            break;
        }
        match stream.read(&mut buf) {
            // The stop flag first: a wake (CancelIoEx, shutdown) ends a blocked read this way,
            // and after a local shutdown a read returns 0 (Linux; Windows when the read starts
            // after it). Neither is the peer closing.
            Ok(0) | Err(_) if io.shared.stop.is_set() => break,
            Ok(0) => {
                done.set_cause(CloseReason::ByPeer);
                break;
            }
            Ok(n) => io.shared.gate.chunk(io.chunk(Direction::Rx, &buf[..n])),
            Err(e) if is_interrupted(&e) => {}
            Err(e) => {
                let error = io_error(&format!("read from {}", io.peer), &e);
                done.set_cause(CloseReason::Failed(error));
                break;
            }
        }
    }
    drop(stream);
    drop(done);
}

/// Writes queued data in pieces of at most `WRITE_CHUNK_BYTES`. One successful write is one Tx
/// chunk.
pub(crate) fn run_writer(mut stream: TcpStream, io: ConnIo, token: CountToken) {
    let mut done = io.owner.done_guard(Unit::Writer(io.conn), token);
    'items: while let Some(data) = io.shared.queue.pop(&io.shared.stop) {
        let mut pos = 0;
        while pos < data.len() {
            if io.shared.stop.is_set() {
                break 'items;
            }
            let piece = &data[pos..data.len().min(pos + WRITE_CHUNK_BYTES)];
            match stream.write(piece) {
                Ok(0) => {
                    let error = core_error(
                        ErrorCode::Io,
                        format!("write to {}: the socket accepted no bytes", io.peer),
                    );
                    done.set_cause(CloseReason::Failed(error));
                    break 'items;
                }
                Ok(n) => {
                    // Off the queue before the Tx chunk goes out: a sink that has seen the
                    // chunk must find those bytes no longer counted as unwritten.
                    io.shared.queue.written(n);
                    io.shared.gate.chunk(io.chunk(Direction::Tx, &piece[..n]));
                    pos += n;
                }
                // The stop flag first. A write cancelled while blocked (CancelIoEx) may still
                // reach the peer on Windows, but it is not a Tx chunk (ARCHITECTURE §5.6).
                Err(e) if io.shared.stop.is_set() => {
                    if is_interrupted(&e) {
                        io.shared.gate.event(cancelled_write(&io, piece.len()));
                    }
                    break 'items;
                }
                Err(e) if is_interrupted(&e) => {}
                Err(e) => {
                    let error = io_error(&format!("write to {}", io.peer), &e);
                    done.set_cause(CloseReason::Failed(error));
                    break 'items;
                }
            }
        }
    }
    drop(stream);
    drop(done);
}

fn cancelled_write(io: &ConnIo, len: usize) -> Event {
    let message = format!(
        "write to {} (connection #{}): cancelled while closing; up to {len} bytes may have been sent without a Tx chunk",
        io.peer, io.conn.0
    );
    Event::Notice {
        session: Some(io.owner.session),
        error: core_error(ErrorCode::Io, message),
    }
}

// ----- TLS (ARCHITECTURE §8.1) -----

/// The TLS reader. It reads its own socket handle without the lock, then feeds the bytes to the
/// shared connection under the lock; one socket read is one Rx chunk of plaintext. When rustls
/// has something to send (an alert, a KeyUpdate answer) it wakes the writer, the only thread that
/// writes to the socket. TCP ending without close_notify is `Notice{TlsNoCloseNotify}` before the
/// connection closes ByPeer. Once closing with close_notify queued, it reads off what still comes
/// in (`read_off`).
pub(crate) fn run_tls_reader(
    mut stream: TcpStream,
    io: ConnIo,
    link: Arc<Link>,
    backlog: Backlog,
    token: CountToken,
) {
    let mut done = io.owner.done_guard(Unit::Reader(io.conn), token);
    let mut buf = vec![0u8; READ_BUF_BYTES];
    // First what came in with the handshake's last flight.
    let mut next = Some(link.receive(&[]));
    loop {
        let received = match next.take() {
            Some(received) => received,
            None => {
                while backlog.behind() {
                    if io.shared.stop.sleep(millis(BACKLOG_POLL_MS)) {
                        break;
                    }
                }
                if io.shared.stop.is_set() {
                    // Closing with close_notify queued: what still comes is read off.
                    if let Some(until) = link.closing_until() {
                        read_off(&mut stream, &link, &mut buf, until, 0);
                    }
                    break;
                }
                match stream.read(&mut buf) {
                    // The stop flag first, as for TCP: a 0 from our own shutdown is not the
                    // peer ending without close_notify.
                    Ok(0) | Err(_) if io.shared.stop.is_set() => break,
                    // Closing with close_notify queued: these bytes and what follows are read
                    // off, not Rx.
                    Ok(n) if io.shared.stop.is_set() => {
                        if let Some(until) = link.closing_until() {
                            read_off(&mut stream, &link, &mut buf, until, n);
                            break;
                        }
                        link.receive(&buf[..n])
                    }
                    Ok(0) => link.end_of_stream(),
                    Ok(n) => link.receive(&buf[..n]),
                    Err(e) if is_interrupted(&e) => continue,
                    Err(e) => {
                        let error = io_error(&format!("read from {}", io.peer), &e);
                        done.set_cause(CloseReason::Failed(error));
                        break;
                    }
                }
            }
        };
        match received {
            // A TLS error after the handshake is Io, a certificate alert from the peer
            // TlsCertificate (ARCHITECTURE §8.5). The plaintext of the good records before the
            // bad one is Rx first.
            Err(problem) => {
                if !problem.plaintext.is_empty() {
                    io.shared
                        .gate
                        .chunk(io.chunk(Direction::Rx, &problem.plaintext));
                }
                let message = format!(
                    "TLS from {} (connection #{}): {}",
                    io.peer, io.conn.0, problem.message
                );
                done.set_cause(CloseReason::Failed(core_error(problem.code, message)));
                break;
            }
            Ok(received) => {
                if !received.plaintext.is_empty() {
                    io.shared
                        .gate
                        .chunk(io.chunk(Direction::Rx, &received.plaintext));
                }
                if received.wants_write {
                    wake_writer(&io);
                }
                match received.end {
                    End::Open => {}
                    End::CloseNotify => {
                        done.set_cause(CloseReason::ByPeer);
                        break;
                    }
                    End::NoCloseNotify => {
                        io.shared.gate.event(no_close_notify(&io));
                        done.set_cause(CloseReason::ByPeer);
                        break;
                    }
                }
            }
        }
    }
    drop(stream);
    drop(done);
}

/// Closing with close_notify queued (ARCHITECTURE §8.4): reads and throws away what still comes in
/// until the peer ends (TCP end, or its close_notify) or `until`, so that the socket is not shut
/// down or closed with unread bytes. Windows resets such a connection, and a peer that has not
/// read our close_notify yet then loses it. None of it is Rx, and nothing is sent in answer. `n`:
/// bytes already read into `buf`. Reads that start here end by their own timeout at `until`; one
/// that started before closing is ended by the wake the control thread does then.
fn read_off(stream: &mut TcpStream, link: &Link, buf: &mut [u8], until: Instant, mut n: usize) {
    // After a TLS error the rest is only read, not decoded.
    let mut decoding = true;
    loop {
        if n > 0 && decoding {
            match link.receive(&buf[..n]) {
                Ok(received) if received.end != End::Open => return,
                Ok(_) => {}
                Err(_) => decoding = false,
            }
        }
        let Some(left) = tls::time_left(until) else {
            return;
        };
        // Fails only when the socket is gone.
        if stream.set_read_timeout(Some(left)).is_err() {
            return;
        }
        n = match stream.read(buf) {
            Ok(0) => return,
            Ok(n) => n,
            // The timeout, the wake, or the connection is gone: the connection is closing
            // either way, so there is nothing to report.
            Err(_) => return,
        };
    }
}

/// An empty item asks the TLS writer to flush what rustls has to send (ARCHITECTURE §8.1). Sends
/// with empty data never reach a connection's queue (`push_conn`), so it means nothing else.
fn wake_writer(io: &ConnIo) {
    let empty: Arc<[u8]> = Arc::from(&[][..]);
    // Pushing 0 bytes always fits under the queue limit.
    let _ = io.shared.queue.push(empty, 0);
}

fn no_close_notify(io: &ConnIo) -> Event {
    let message = format!(
        "read from {} (connection #{}): the peer closed the connection without a TLS close_notify",
        io.peer, io.conn.0
    );
    Event::Notice {
        session: Some(io.owner.session),
        error: core_error(ErrorCode::TlsNoCloseNotify, message),
    }
}

/// The TLS writer: encrypts queued data in pieces of at most `WRITE_CHUNK_BYTES` under the lock
/// and writes the TLS bytes outside it. A piece whose TLS bytes were all written is one Tx chunk
/// of plaintext. When stopped it sends what is left to send, which is the close_notify that the
/// control thread queued before stopping it, then shuts the socket down for sending
/// (ARCHITECTURE §8.4).
pub(crate) fn run_tls_writer(
    mut stream: TcpStream,
    io: ConnIo,
    link: Arc<Link>,
    token: CountToken,
) {
    let mut done = io.owner.done_guard(Unit::Writer(io.conn), token);
    // What the handshake left to send (TLS 1.3 session tickets) goes first.
    let mut failed = !flush(&mut stream, &io, &link, &mut done);
    // close_notify is queued: the control thread sets the stop flag right after.
    let mut closing = false;
    'items: while !failed && let Some(data) = io.shared.queue.pop(&io.shared.stop) {
        if data.is_empty() {
            failed = !flush(&mut stream, &io, &link, &mut done);
            continue;
        }
        let mut pos = 0;
        while pos < data.len() {
            if io.shared.stop.is_set() {
                break 'items;
            }
            let piece = &data[pos..data.len().min(pos + WRITE_CHUNK_BYTES)];
            let (n, sealed) = match link.seal(piece) {
                // Closed between the stop check above and the seal: nothing after close_notify,
                // neither on the wire nor as a Tx chunk.
                Ok(None) => {
                    closing = true;
                    break 'items;
                }
                Ok(Some((0, _))) => {
                    let message = format!("TLS to {}: no bytes were taken", io.peer);
                    done.set_cause(CloseReason::Failed(core_error(ErrorCode::Io, message)));
                    failed = true;
                    break 'items;
                }
                Ok(Some(sealed)) => sealed,
                Err(e) => {
                    let message = format!("TLS to {}: {e}", io.peer);
                    done.set_cause(CloseReason::Failed(core_error(ErrorCode::Io, message)));
                    failed = true;
                    break 'items;
                }
            };
            match send_all(&mut stream, &sealed, &io) {
                Ok(()) => {
                    // As for TCP: off the queue before the Tx chunk goes out.
                    io.shared.queue.written(n);
                    io.shared.gate.chunk(io.chunk(Direction::Tx, &piece[..n]));
                    pos += n;
                }
                // A write cancelled while closing (ARCHITECTURE §5.6).
                Err(Unsent::Stopped { cancelled }) => {
                    if cancelled {
                        io.shared.gate.event(cancelled_write(&io, n));
                    }
                    break 'items;
                }
                Err(Unsent::Failed(e)) => {
                    let error = io_error(&format!("write to {}", io.peer), &e);
                    done.set_cause(CloseReason::Failed(error));
                    failed = true;
                    break 'items;
                }
            }
        }
    }
    if !failed && (closing || io.shared.stop.is_set()) {
        // Closing: close_notify (and any alert), then our FIN (SD_SEND, SHUT_WR) and nothing
        // more (ARCHITECTURE §8.4). The reader reads off what the peer still sends. Best effort:
        // the connection may have been woken already (the writer was not done within
        // TLS_CLOSE_NOTIFY_WAIT_MS, or the forced path); then nothing goes out.
        if send_all(&mut stream, &link.pending(), &io).is_ok() {
            // Fails only when the connection is gone already.
            let _ = stream.shutdown(Shutdown::Write);
        }
    }
    drop(stream);
    drop(done);
}

enum Unsent {
    /// The stop flag was set when the write failed; `cancelled`: it was a cancelled blocked write.
    Stopped {
        cancelled: bool,
    },
    Failed(std::io::Error),
}

/// Writes all of `bytes`, repeating short writes. Like the TCP writer, the stop flag is looked at
/// only when a write fails.
fn send_all(stream: &mut TcpStream, mut bytes: &[u8], io: &ConnIo) -> Result<(), Unsent> {
    while !bytes.is_empty() {
        match stream.write(bytes) {
            Ok(0) => {
                let e = std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "the socket accepted no bytes",
                );
                return Err(Unsent::Failed(e));
            }
            Ok(n) => bytes = &bytes[n..],
            Err(e) if io.shared.stop.is_set() => {
                return Err(Unsent::Stopped {
                    cancelled: is_interrupted(&e),
                });
            }
            Err(e) if is_interrupted(&e) => {}
            Err(e) => return Err(Unsent::Failed(e)),
        }
    }
    Ok(())
}

/// Writes what rustls has to send. False when the writer must end.
fn flush(stream: &mut TcpStream, io: &ConnIo, link: &Link, done: &mut DoneGuard) -> bool {
    let pending = link.pending();
    if pending.is_empty() {
        return true;
    }
    match send_all(stream, &pending, io) {
        Ok(()) => true,
        Err(Unsent::Stopped { .. }) => false,
        Err(Unsent::Failed(e)) => {
            let error = io_error(&format!("write to {}", io.peer), &e);
            done.set_cause(CloseReason::Failed(error));
            false
        }
    }
}

/// The handshake thread of a TLS server connection (ARCHITECTURE §8.1). It reports the result
/// unless the connection is being closed (then a failure is only the wake).
pub(crate) fn run_tls_handshake(
    mut stream: TcpStream,
    io: ConnIo,
    setup: Arc<tls::ServerSetup>,
    token: CountToken,
) {
    let done = io.owner.done_guard(Unit::Handshake(io.conn), token);
    let result = tls::server_handshake(&setup, &mut stream, io.peer);
    drop(stream);
    if !io.shared.stop.is_set() {
        io.owner.send(CtlMsg::Handshaken {
            session: io.owner.session,
            life: io.owner.life,
            conn: io.conn,
            result: result.map(Box::new),
        });
    }
    drop(done);
}

#[cfg(test)]
mod tests {
    use std::net::{Shutdown, TcpListener};
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc::{self, Receiver};
    use std::time::Duration;

    use super::*;
    use crate::limits::TLS_CLOSE_NOTIFY_WAIT_MS;
    use crate::net::emitter::EmitMsg;
    use crate::net::shared::{EmitTx, ThreadCounter};
    use crate::types::{EventSink, SessionId};

    const PATIENCE: Duration = Duration::from_secs(10);

    struct Quiet;

    impl EventSink for Quiet {
        fn emit(&self, _: Event) {}
    }

    /// A connection's socket thread under test: its shared state and what it sends out.
    struct Under {
        shared: Arc<TcpShared>,
        events: Receiver<EmitMsg>,
        ctl: Receiver<CtlMsg>,
        _threads: ThreadCounter,
    }

    impl Under {
        fn start(
            peer: SocketAddr,
            body: impl FnOnce(ConnIo, Backlog, CountToken) + Send + 'static,
        ) -> Under {
            let (emit_tx, events) = mpsc::channel();
            let (ctl_tx, ctl) = mpsc::channel();
            let pending = Arc::new(AtomicUsize::new(0));
            let shared: Arc<TcpShared> =
                Arc::new(IoShared::new(EmitTx::new(emit_tx, pending.clone())));
            let io = ConnIo {
                owner: Owner {
                    session: SessionId(1),
                    life: 0,
                    ctl: ctl_tx,
                },
                conn: ConnId(1),
                peer,
                shared: shared.clone(),
            };
            let backlog = Backlog::new(pending, Arc::new(Quiet));
            let threads = ThreadCounter::default();
            threads
                .spawn_socket("conn-test".to_string(), move |token| {
                    body(io, backlog, token)
                })
                .unwrap();
            Under {
                shared,
                events,
                ctl,
                _threads: threads,
            }
        }

        /// Waits for the Rx chunk `bytes`.
        fn rx(&self, bytes: &[u8]) {
            match self.events.recv_timeout(PATIENCE) {
                Ok(EmitMsg::Chunk(chunk)) => {
                    assert_eq!(chunk.dir, Direction::Rx);
                    assert_eq!(chunk.bytes, bytes);
                }
                Ok(EmitMsg::Event(event)) => panic!("not a chunk: {event:?}"),
                Ok(EmitMsg::Stop) => panic!("not a chunk: Stop"),
                Err(e) => panic!("no chunk: {e}"),
            }
        }

        /// The cause of the thread's ThreadDone, and the events it emitted before it.
        fn done(&self) -> (Option<CloseReason>, Vec<Event>) {
            let (cause, events, _) = self.done_all();
            (cause, events)
        }

        /// The cause of the thread's ThreadDone, and the events and data chunks it emitted
        /// before it (those not taken by `rx`).
        fn done_all(&self) -> (Option<CloseReason>, Vec<Event>, Vec<DataChunk>) {
            let cause = match self.ctl.recv_timeout(PATIENCE) {
                Ok(CtlMsg::ThreadDone { cause, .. }) => cause,
                Ok(_) => panic!("not ThreadDone"),
                Err(e) => panic!("no ThreadDone: {e}"),
            };
            let (mut events, mut chunks) = (Vec::new(), Vec::new());
            for msg in self.events.try_iter() {
                match msg {
                    EmitMsg::Event(event) => events.push(event),
                    EmitMsg::Chunk(chunk) => chunks.push(chunk),
                    EmitMsg::Stop => {}
                }
            }
            (cause, events, chunks)
        }
    }

    /// The peer sends `bytes` as TLS records.
    fn peer_send(conn: &mut rustls::Connection, sock: &mut TcpStream, bytes: &[u8]) {
        conn.writer().write_all(bytes).unwrap();
        peer_flush(conn, sock);
    }

    fn peer_flush(conn: &mut rustls::Connection, sock: &mut TcpStream) {
        while conn.wants_write() {
            conn.write_tls(sock).unwrap();
        }
    }

    /// A connected pair on 127.0.0.1: (ours, the peer's).
    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (theirs, _) = listener.accept().unwrap();
        (ours, theirs)
    }

    /// Long enough for the reader to be back in its blocked read.
    fn settle() {
        std::thread::sleep(Duration::from_millis(100));
    }

    /// A read that returns 0 while the connection is closing ends the reader without a cause:
    /// it is not the peer closing. (Here the peer's FIN after the stop flag stands in for a local
    /// shutdown, which ends a blocked read with 0 on Linux.)
    #[test]
    fn tcp_reader_end_while_closing_is_not_by_peer() {
        let (ours, mut theirs) = pair();
        let peer = ours.peer_addr().unwrap();
        let under = Under::start(peer, move |io, backlog, token| {
            run_reader(ours, io, backlog, token)
        });
        theirs.write_all(b"x").unwrap();
        under.rx(b"x");
        settle();
        under.shared.halt();
        theirs.shutdown(Shutdown::Both).unwrap();
        let (cause, events) = under.done();
        assert_eq!(cause, None);
        assert!(events.is_empty(), "{events:?}");
    }

    /// The same for TLS: such a read is not the peer ending without close_notify (no
    /// `Notice{TlsNoCloseNotify}`, no ByPeer), since the user closed.
    #[test]
    fn tls_reader_end_while_closing_is_no_missing_close_notify() {
        let (ours, theirs) = pair();
        let peer = ours.peer_addr().unwrap();
        let (link, mut peer_conn, mut theirs) = tls_pair(ours.try_clone().unwrap(), theirs);
        let under = Under::start(peer, move |io, backlog, token| {
            run_tls_reader(ours, io, link, backlog, token)
        });
        peer_conn.writer().write_all(b"x").unwrap();
        while peer_conn.wants_write() {
            peer_conn.write_tls(&mut theirs).unwrap();
        }
        under.rx(b"x");
        settle();
        under.shared.halt();
        // TCP ends without close_notify while the connection is closing.
        theirs.shutdown(Shutdown::Both).unwrap();
        let (cause, events) = under.done();
        assert_eq!(cause, None);
        assert!(events.is_empty(), "{events:?}");
    }

    /// For comparison: the same end while open is the peer's, with the Notice (ARCHITECTURE §8.5).
    #[test]
    fn tls_reader_end_while_open_is_a_missing_close_notify() {
        let (ours, theirs) = pair();
        let peer = ours.peer_addr().unwrap();
        let (link, _peer_conn, theirs) = tls_pair(ours.try_clone().unwrap(), theirs);
        let under = Under::start(peer, move |io, backlog, token| {
            run_tls_reader(ours, io, link, backlog, token)
        });
        settle();
        theirs.shutdown(Shutdown::Both).unwrap();
        let (cause, events) = under.done();
        assert_eq!(cause, Some(CloseReason::ByPeer));
        assert!(
            matches!(&events[..], [Event::Notice { error, .. }] if error.code == ErrorCode::TlsNoCloseNotify),
            "{events:?}"
        );
    }

    /// Once closing with close_notify queued, the reader reads off what still comes in, not as Rx,
    /// and goes on until the peer ends (here its close_notify); then it ends without a cause.
    #[test]
    fn tls_reader_reads_off_while_closing_until_the_peer_ends() {
        let (ours, theirs) = pair();
        let peer = ours.peer_addr().unwrap();
        let (link, mut peer_conn, mut theirs) = tls_pair(ours.try_clone().unwrap(), theirs);
        let reader_link = link.clone();
        let under = Under::start(peer, move |io, backlog, token| {
            run_tls_reader(ours, io, reader_link, backlog, token)
        });
        peer_send(&mut peer_conn, &mut theirs, b"x");
        under.rx(b"x");
        settle();
        // Far enough away not to end the reading off here.
        link.send_close_notify(Instant::now() + PATIENCE);
        under.shared.halt();
        peer_send(&mut peer_conn, &mut theirs, b"late");
        settle();
        assert!(
            under.ctl.try_recv().is_err(),
            "the reader ended before the peer did"
        );
        peer_conn.send_close_notify();
        peer_flush(&mut peer_conn, &mut theirs);
        let (cause, events, chunks) = under.done_all();
        assert_eq!(cause, None);
        assert!(events.is_empty(), "{events:?}");
        assert!(chunks.is_empty(), "bytes read off were Rx: {chunks:?}");
    }

    /// A peer that neither ends nor sends any more: the reader stops reading off at the time
    /// it was given, by itself.
    #[test]
    fn tls_reader_stops_reading_off_at_its_time() {
        let (ours, theirs) = pair();
        let peer = ours.peer_addr().unwrap();
        let (link, mut peer_conn, mut theirs) = tls_pair(ours.try_clone().unwrap(), theirs);
        let reader_link = link.clone();
        let under = Under::start(peer, move |io, backlog, token| {
            run_tls_reader(ours, io, reader_link, backlog, token)
        });
        settle();
        link.send_close_notify(Instant::now() + millis(TLS_CLOSE_NOTIFY_WAIT_MS));
        under.shared.halt();
        // Ends the read that was blocked before closing (in the engine the control thread's wake
        // at that time would); the reads that follow have the time as their timeout.
        peer_send(&mut peer_conn, &mut theirs, b"late");
        let (cause, events, chunks) = under.done_all();
        assert_eq!(cause, None);
        assert!(events.is_empty(), "{events:?}");
        assert!(chunks.is_empty(), "bytes read off were Rx: {chunks:?}");
    }

    /// The closing writer sends close_notify, then our FIN, while the socket stays open (the
    /// control thread still holds its handle): the peer reads close_notify and then the end of
    /// the stream.
    #[test]
    fn tls_writer_sends_close_notify_then_fin() {
        let (ours, theirs) = pair();
        let peer = ours.peer_addr().unwrap();
        let _control = ours.try_clone().unwrap();
        let (link, mut peer_conn, mut theirs) = tls_pair(ours.try_clone().unwrap(), theirs);
        let writer_link = link.clone();
        let under = Under::start(peer, move |io, _, token| {
            run_tls_writer(ours, io, writer_link, token)
        });
        link.send_close_notify(Instant::now() + PATIENCE);
        under.shared.halt();
        let (cause, events) = under.done();
        assert_eq!(cause, None);
        assert!(events.is_empty(), "{events:?}");
        // Ends at our FIN; a timeout here is an error.
        theirs.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut wire = Vec::new();
        theirs.read_to_end(&mut wire).unwrap();
        let mut rest = &wire[..];
        while !rest.is_empty() && peer_conn.read_tls(&mut rest).unwrap() > 0 {
            peer_conn.process_new_packets().unwrap();
        }
        let mut buf = [0u8; 16];
        assert!(
            matches!(peer_conn.reader().read(&mut buf), Ok(0)),
            "no close_notify before the end"
        );
    }

    /// Handshakes `ours` (client, verification off) with `theirs` (server, self-signed). Returns
    /// our link and the peer's connection and socket.
    fn tls_pair(
        mut ours: TcpStream,
        mut theirs: TcpStream,
    ) -> (Arc<Link>, rustls::Connection, TcpStream) {
        let server = tls::server_setup_for_tests();
        let peer = theirs.peer_addr().unwrap();
        let server = std::thread::spawn(move || {
            let ready = tls::server_handshake(&server, &mut theirs, peer).unwrap();
            (ready.conn, theirs)
        });
        let client = tls::client_setup_for_tests();
        let to = ours.peer_addr().unwrap();
        let ready = tls::client_handshake(&client, &mut ours, to).unwrap();
        let (peer_conn, theirs) = server.join().unwrap();
        (Arc::new(Link::new(ready.conn)), peer_conn, theirs)
    }
}
