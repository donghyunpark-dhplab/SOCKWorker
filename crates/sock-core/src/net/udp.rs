//! The receive and writer threads of a UDP session.

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::SystemTime;

use crate::limits::{READ_BUF_BYTES, RECV_RETRY_MS};
use crate::types::{CoreError, DataChunk, Direction, Event};

use super::error_map::{io_error, is_interrupted, udp_recv_error};
use super::shared::{CountToken, IoShared, Owner, Unit, millis};

/// Items are (destination, datagram).
pub(crate) type UdpShared = IoShared<(SocketAddr, Arc<[u8]>)>;

pub(crate) struct UdpIo {
    pub owner: Owner,
    pub local: SocketAddr,
    pub shared: Arc<UdpShared>,
}

impl UdpIo {
    fn chunk(&self, dir: Direction, peer: SocketAddr, bytes: &[u8]) -> DataChunk {
        DataChunk {
            session: self.owner.session,
            conn: None,
            peer,
            dir,
            at: SystemTime::now(),
            bytes: bytes.to_vec(),
        }
    }

    fn notice(&self, error: CoreError) -> Event {
        Event::Notice {
            session: Some(self.owner.session),
            error,
        }
    }
}

/// One datagram is one Rx chunk. Errors never end the session (ARCHITECTURE §5.5). UDP is not
/// paused for flow control: the kernel drops what does not fit.
pub(crate) fn run_recv(socket: UdpSocket, io: UdpIo, token: CountToken) {
    let done = io.owner.done_guard(Unit::UdpRecv, token);
    // Larger than any UDP payload, so no datagram is cut.
    let mut buf = vec![0u8; READ_BUF_BYTES];
    while !io.shared.stop.is_set() {
        let received = socket.recv_from(&mut buf);
        // The stop flag first. The closer's empty datagram and CancelIoEx arrive only after it
        // is set.
        if io.shared.stop.is_set() {
            break;
        }
        match received {
            Ok((n, peer)) => io
                .shared
                .gate
                .chunk(io.chunk(Direction::Rx, peer, &buf[..n])),
            Err(e) if is_interrupted(&e) => {}
            Err(e) => {
                let error = udp_recv_error(&format!("receive on {}", io.local), &e);
                io.shared.gate.event(io.notice(error));
                let unreachable = matches!(
                    e.kind(),
                    ErrorKind::ConnectionReset
                        | ErrorKind::HostUnreachable
                        | ErrorKind::NetworkUnreachable
                );
                if !unreachable && io.shared.stop.sleep(millis(RECV_RETRY_MS)) {
                    break;
                }
            }
        }
    }
    drop(socket);
    drop(done);
}

/// One queued item is one datagram and one Tx chunk. A send error is a notice (ARCHITECTURE §5.8).
pub(crate) fn run_writer(socket: UdpSocket, io: UdpIo, token: CountToken) {
    let done = io.owner.done_guard(Unit::UdpWriter, token);
    while let Some((to, data)) = io.shared.queue.pop(&io.shared.stop) {
        let sent = loop {
            match socket.send_to(&data, to) {
                Ok(n) => break Some(n),
                // The stop flag first.
                Err(_) if io.shared.stop.is_set() => break None,
                Err(e) if is_interrupted(&e) => {}
                Err(e) => {
                    let error = io_error(&format!("send to {to}"), &e);
                    io.shared.gate.event(io.notice(error));
                    break None;
                }
            }
        };
        // Off the queue before the Tx chunk goes out: a sink that has seen the chunk must find
        // the datagram no longer counted as unwritten.
        io.shared.queue.written(data.len());
        if let Some(n) = sent {
            io.shared
                .gate
                .chunk(io.chunk(Direction::Tx, to, &data[..n]));
        }
    }
    drop(socket);
    drop(done);
}
