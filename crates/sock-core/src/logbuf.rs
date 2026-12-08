//! Capped log of data chunks (ARCHITECTURE §6.3).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::SystemTime;

use crate::limits::LOG_ENTRY_OVERHEAD;
use crate::types::{CloseReason, ConnId, CoreError, DataChunk, Direction, LinkType};

/// What a connection row records (ARCHITECTURE §6.3). The app turns it into text in the current
/// language.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogEvent {
    /// A client connected, or a server accepted a connection. `local` is this side's address.
    Opened {
        local: SocketAddr,
    },
    Closed(CloseReason),
    /// A client's connect attempt failed (RULES LOG-5). The row has no connection.
    ConnectFailed(CoreError),
}

/// What a captured packet row keeps besides its bytes (ARCHITECTURE §6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketMeta {
    pub link: LinkType,
    pub orig_len: u32,
    /// False when the backend could not tell the direction (Windows SIO_RCVALL, loopback).
    pub dir_known: bool,
    pub csum_offloaded: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub seq: u64,
    pub at: SystemTime,
    pub conn: Option<ConnId>,
    pub peer: SocketAddr,
    pub dir: Direction,
    pub bytes: Vec<u8>,
    /// One-line text of a Ping result or a captured packet (ARCHITECTURE §6.3). None for data
    /// chunks. Counted in the entry's cost.
    pub summary: Option<String>,
    /// Captured packet rows only (ARCHITECTURE §6.3). None for data chunks and ping results.
    pub packet: Option<PacketMeta>,
    /// Connection rows only (ARCHITECTURE §6.3). None for every other row.
    pub event: Option<LogEvent>,
}

pub struct LogBuffer {
    /// Oldest first. Seqs are consecutive.
    entries: VecDeque<LogEntry>,
    cap_bytes: usize,
    used: usize,
    evicted: u64,
    /// Seq of the next pushed entry.
    next_seq: u64,
}

/// Bytes + summary + `LOG_ENTRY_OVERHEAD` (ARCHITECTURE §6.3); a connection row that closed on an
/// error also counts the error's message.
fn entry_cost(e: &LogEntry) -> usize {
    let summary = e.summary.as_ref().map_or(0, String::len);
    let event = match &e.event {
        Some(LogEvent::Closed(CloseReason::Failed(err)) | LogEvent::ConnectFailed(err)) => {
            err.message.len()
        }
        Some(LogEvent::Opened { .. } | LogEvent::Closed(_)) | None => 0,
    };
    e.bytes
        .len()
        .saturating_add(summary)
        .saturating_add(event)
        .saturating_add(LOG_ENTRY_OVERHEAD)
}

impl LogBuffer {
    pub fn new(cap_bytes: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            cap_bytes,
            used: 0,
            evicted: 0,
            next_seq: 1,
        }
    }

    /// Appends; returns the new seq. Evicts the oldest entries while used > cap,
    /// but never the entry just pushed (an entry larger than cap stays alone).
    pub fn push(&mut self, chunk: &DataChunk) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        let entry = LogEntry {
            seq,
            at: chunk.at,
            conn: chunk.conn,
            peer: chunk.peer,
            dir: chunk.dir,
            bytes: chunk.bytes.clone(),
            summary: None,
            packet: None,
            event: None,
        };
        self.add(entry)
    }

    /// For rows the app builds itself (ping results, captured packets). Same eviction and seq rules as `push`.
    #[allow(clippy::too_many_arguments)] // The signature is fixed by ARCHITECTURE §6.3.
    pub fn push_entry(
        &mut self,
        at: SystemTime,
        conn: Option<ConnId>,
        peer: SocketAddr,
        dir: Direction,
        bytes: Vec<u8>,
        summary: Option<String>,
        packet: Option<PacketMeta>,
    ) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.add(LogEntry {
            seq,
            at,
            conn,
            peer,
            dir,
            bytes,
            summary,
            packet,
            event: None,
        })
    }

    /// A connection row: dir Rx (not shown), no bytes, summary and packet None. Same eviction and seq rules as `push`.
    pub fn push_event(
        &mut self,
        at: SystemTime,
        conn: ConnId,
        peer: SocketAddr,
        event: LogEvent,
    ) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.add(LogEntry {
            seq,
            at,
            conn: Some(conn),
            peer,
            dir: Direction::Rx,
            bytes: Vec::new(),
            summary: None,
            packet: None,
            event: Some(event),
        })
    }

    /// A failed connect attempt's row (RULES LOG-5): like `push_event` but with no connection.
    pub fn push_connect_failed(
        &mut self,
        at: SystemTime,
        peer: SocketAddr,
        error: CoreError,
    ) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.add(LogEntry {
            seq,
            at,
            conn: None,
            peer,
            dir: Direction::Rx,
            bytes: Vec::new(),
            summary: None,
            packet: None,
            event: Some(LogEvent::ConnectFailed(error)),
        })
    }

    fn add(&mut self, entry: LogEntry) -> u64 {
        let seq = entry.seq;
        self.used = self.used.saturating_add(entry_cost(&entry));
        self.entries.push_back(entry);
        self.evict();
        seq
    }

    /// Evicts at once if needed. Like `push`, it keeps the newest entry.
    pub fn set_cap(&mut self, cap_bytes: usize) {
        self.cap_bytes = cap_bytes;
        self.evict();
    }

    /// Seq keeps counting; evicted() unchanged.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.used = 0;
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Sum of bytes.len() + summary length + LOG_ENTRY_OVERHEAD (+ the error message of a
    /// connection row closed on an error).
    pub fn used_bytes(&self) -> usize {
        self.used
    }

    pub fn cap_bytes(&self) -> usize {
        self.cap_bytes
    }

    /// Entries evicted by the cap since new().
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    pub fn first_seq(&self) -> Option<u64> {
        self.entries.front().map(|e| e.seq)
    }

    pub fn last_seq(&self) -> Option<u64> {
        self.entries.back().map(|e| e.seq)
    }

    /// O(1).
    pub fn get(&self, seq: u64) -> Option<&LogEntry> {
        let first = self.first_seq()?;
        let idx = usize::try_from(seq.checked_sub(first)?).ok()?;
        self.entries.get(idx)
    }

    pub fn iter(&self) -> impl Iterator<Item = &LogEntry> {
        self.entries.iter()
    }

    fn evict(&mut self) {
        while self.used > self.cap_bytes && self.entries.len() > 1 {
            if let Some(old) = self.entries.pop_front() {
                self.used = self.used.saturating_sub(entry_cost(&old));
                self.evicted += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SessionId;
    use std::time::UNIX_EPOCH;

    fn chunk(len: usize) -> DataChunk {
        DataChunk {
            session: SessionId(1),
            conn: Some(ConnId(7)),
            peer: "127.0.0.1:5000".parse().unwrap(),
            dir: Direction::Rx,
            at: UNIX_EPOCH,
            bytes: vec![0xAB; len],
        }
    }

    fn cap3() -> usize {
        3 * (10 + LOG_ENTRY_OVERHEAD)
    }

    fn filled() -> LogBuffer {
        let mut b = LogBuffer::new(cap3());
        for _ in 0..3 {
            b.push(&chunk(10));
        }
        b
    }

    #[test]
    fn three_entries_fill_cap() {
        let b = filled();
        assert_eq!(b.len(), 3);
        assert_eq!(b.used_bytes(), cap3());
        assert_eq!(b.cap_bytes(), cap3());
        assert_eq!(b.first_seq(), Some(1));
        assert_eq!(b.last_seq(), Some(3));
        assert_eq!(b.evicted(), 0);
        assert!(!b.is_empty());
    }

    #[test]
    fn fourth_entry_evicts_oldest() {
        let mut b = filled();
        assert_eq!(b.push(&chunk(10)), 4);
        assert_eq!(b.len(), 3);
        assert_eq!(b.first_seq(), Some(2));
        assert_eq!(b.last_seq(), Some(4));
        assert_eq!(b.evicted(), 1);
        assert!(b.get(1).is_none());
        assert_eq!(b.get(2).map(|e| e.seq), Some(2));
    }

    #[test]
    fn oversized_entry_stays_alone() {
        let mut b = LogBuffer::new(cap3());
        b.push(&chunk(10));
        b.push(&chunk(10));
        b.push(&chunk(10));
        let seq = b.push(&chunk(1000));
        assert_eq!(b.len(), 1);
        assert_eq!(b.first_seq(), b.last_seq());
        assert_eq!(b.last_seq(), Some(seq));
        assert_eq!(b.used_bytes(), 1000 + LOG_ENTRY_OVERHEAD);
        assert_eq!(b.evicted(), 3);
        // The next push evicts the oversized one.
        b.push(&chunk(10));
        assert_eq!(b.len(), 1);
        assert_eq!(b.first_seq(), Some(5));
    }

    #[test]
    fn push_after_clear_keeps_counting() {
        let mut b = filled();
        b.push(&chunk(10));
        let evicted = b.evicted();
        b.clear();
        assert!(b.is_empty());
        assert_eq!(b.len(), 0);
        assert_eq!(b.used_bytes(), 0);
        assert_eq!(b.first_seq(), None);
        assert_eq!(b.last_seq(), None);
        assert_eq!(b.evicted(), evicted);
        assert_eq!(b.push(&chunk(10)), 5);
        assert_eq!(b.len(), 1);
        assert_eq!(b.first_seq(), Some(5));
    }

    #[test]
    fn set_cap_smaller_evicts_at_once() {
        let mut b = filled();
        b.set_cap(2 * (10 + LOG_ENTRY_OVERHEAD));
        assert_eq!(b.len(), 2);
        assert_eq!(b.first_seq(), Some(2));
        assert_eq!(b.evicted(), 1);
        assert_eq!(b.cap_bytes(), 2 * (10 + LOG_ENTRY_OVERHEAD));
        b.set_cap(0);
        assert_eq!(b.len(), 1);
        assert_eq!(b.last_seq(), Some(3));
        assert_eq!(b.evicted(), 2);
    }

    #[test]
    fn set_cap_larger_keeps_entries() {
        let mut b = filled();
        b.set_cap(10 * cap3());
        assert_eq!(b.len(), 3);
        assert_eq!(b.evicted(), 0);
        b.push(&chunk(10));
        assert_eq!(b.len(), 4);
    }

    #[test]
    fn get_and_iter() {
        let mut b = filled();
        b.push(&chunk(5));
        assert!(b.get(0).is_none());
        assert!(b.get(5).is_none());
        let e = b.get(4).unwrap();
        assert_eq!(e.seq, 4);
        assert_eq!(e.bytes.len(), 5);
        assert_eq!(e.conn, Some(ConnId(7)));
        assert_eq!(e.dir, Direction::Rx);
        assert_eq!(e.at, UNIX_EPOCH);
        let seqs: Vec<u64> = b.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![2, 3, 4]);
        assert!(LogBuffer::new(10).get(1).is_none());
    }

    fn meta() -> PacketMeta {
        PacketMeta {
            link: LinkType::Raw,
            orig_len: 1500,
            dir_known: false,
            csum_offloaded: true,
        }
    }

    fn peer0() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    #[test]
    fn push_entry_keeps_every_field() {
        let mut b = LogBuffer::new(1 << 20);
        b.push(&chunk(1));
        let peer: SocketAddr = "10.0.0.1:80".parse().unwrap();
        let at = UNIX_EPOCH + std::time::Duration::from_secs(5);
        let seq = b.push_entry(
            at,
            None,
            peer,
            Direction::Tx,
            vec![1, 2, 3],
            Some("TCP".to_string()),
            Some(meta()),
        );
        assert_eq!(seq, 2);
        let e = b.get(2).unwrap();
        assert_eq!(e.seq, 2);
        assert_eq!(e.at, at);
        assert_eq!(e.conn, None);
        assert_eq!(e.peer, peer);
        assert_eq!(e.dir, Direction::Tx);
        assert_eq!(e.bytes, vec![1, 2, 3]);
        assert_eq!(e.summary.as_deref(), Some("TCP"));
        assert_eq!(e.packet, Some(meta()));
        // Data chunks keep None in the new fields.
        let first = b.get(1).unwrap();
        assert_eq!(first.summary, None);
        assert_eq!(first.packet, None);
    }

    #[test]
    fn push_entry_counts_summary_in_cost() {
        let mut b = LogBuffer::new(1 << 20);
        let s = Some("abcd".to_string());
        b.push_entry(
            UNIX_EPOCH,
            None,
            peer0(),
            Direction::Rx,
            Vec::new(),
            s,
            None,
        );
        assert_eq!(b.used_bytes(), 4 + LOG_ENTRY_OVERHEAD);
        let m = Some(meta());
        b.push_entry(
            UNIX_EPOCH,
            None,
            peer0(),
            Direction::Rx,
            vec![0; 3],
            None,
            m,
        );
        assert_eq!(b.used_bytes(), 4 + 3 + 2 * LOG_ENTRY_OVERHEAD);
        // `push` is unchanged.
        b.push(&chunk(10));
        assert_eq!(b.used_bytes(), 4 + 3 + 10 + 3 * LOG_ENTRY_OVERHEAD);
    }

    #[test]
    fn push_entry_evicts_and_counts_like_push() {
        let mut b = filled();
        let seq = b.push_entry(
            UNIX_EPOCH,
            None,
            peer0(),
            Direction::Rx,
            vec![0; 10],
            None,
            None,
        );
        assert_eq!(seq, 4);
        assert_eq!(b.len(), 3);
        assert_eq!(b.first_seq(), Some(2));
        assert_eq!(b.evicted(), 1);
        // An oversized entry stays alone, as with `push`.
        let big = b.push_entry(
            UNIX_EPOCH,
            None,
            peer0(),
            Direction::Rx,
            vec![0; 999],
            None,
            None,
        );
        assert_eq!(b.len(), 1);
        assert_eq!(b.last_seq(), Some(big));
        // Seq keeps counting across both kinds of push and clear.
        b.clear();
        assert_eq!(b.push(&chunk(1)), 6);
        let last = b.push_entry(
            UNIX_EPOCH,
            None,
            peer0(),
            Direction::Rx,
            Vec::new(),
            None,
            None,
        );
        assert_eq!(last, 7);
    }

    // ---- connection rows (ARCHITECTURE §6.3) ----

    fn failed(message: &str) -> LogEvent {
        LogEvent::Closed(CloseReason::Failed(crate::types::CoreError {
            code: crate::types::ErrorCode::ConnectionReset,
            message: message.to_string(),
        }))
    }

    #[test]
    fn push_event_keeps_its_fields_and_counts_seq() {
        let mut b = LogBuffer::new(1 << 20);
        b.push(&chunk(1));
        let peer: SocketAddr = "127.0.0.1:50311".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let at = UNIX_EPOCH + std::time::Duration::from_secs(9);
        let opened = LogEvent::Opened { local };
        assert_eq!(b.push_event(at, ConnId(4), peer, opened.clone()), 2);
        let e = b.get(2).unwrap();
        assert_eq!(e.at, at);
        assert_eq!(e.conn, Some(ConnId(4)));
        assert_eq!(e.peer, peer);
        assert_eq!(e.dir, Direction::Rx);
        assert!(e.bytes.is_empty());
        assert_eq!(e.summary, None);
        assert_eq!(e.packet, None);
        assert_eq!(e.event, Some(opened));
        // Other rows keep None.
        assert_eq!(b.get(1).unwrap().event, None);
        b.push_entry(
            UNIX_EPOCH,
            None,
            peer0(),
            Direction::Rx,
            Vec::new(),
            None,
            None,
        );
        assert_eq!(b.get(3).unwrap().event, None);
        // Seq keeps counting across every kind of push and clear.
        b.clear();
        let closed = LogEvent::Closed(CloseReason::ByPeer);
        assert_eq!(b.push_event(at, ConnId(4), peer, closed), 4);
        assert_eq!(b.push(&chunk(1)), 5);
    }

    #[test]
    fn push_connect_failed_has_no_conn_and_counts_the_message() {
        let mut b = LogBuffer::new(1 << 20);
        let peer: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let error = crate::types::CoreError {
            code: crate::types::ErrorCode::ConnectRefused,
            message: "refused".to_string(),
        };
        assert_eq!(b.push_connect_failed(UNIX_EPOCH, peer, error.clone()), 1);
        let e = b.get(1).unwrap();
        assert_eq!((e.conn, e.peer, e.dir), (None, peer, Direction::Rx));
        assert!(e.bytes.is_empty() && e.summary.is_none() && e.packet.is_none());
        assert_eq!(e.event, Some(LogEvent::ConnectFailed(error)));
        assert_eq!(b.used_bytes(), "refused".len() + LOG_ENTRY_OVERHEAD);
    }

    #[test]
    fn push_event_cost_is_the_overhead_plus_a_failure_message() {
        let mut b = LogBuffer::new(1 << 20);
        let local: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        b.push_event(UNIX_EPOCH, ConnId(1), peer0(), LogEvent::Opened { local });
        assert_eq!(b.used_bytes(), LOG_ENTRY_OVERHEAD);
        b.push_event(
            UNIX_EPOCH,
            ConnId(1),
            peer0(),
            LogEvent::Closed(CloseReason::ByUser),
        );
        b.push_event(
            UNIX_EPOCH,
            ConnId(1),
            peer0(),
            LogEvent::Closed(CloseReason::ByPeer),
        );
        assert_eq!(b.used_bytes(), 3 * LOG_ENTRY_OVERHEAD);
        b.push_event(UNIX_EPOCH, ConnId(1), peer0(), failed("reset by peer"));
        assert_eq!(
            b.used_bytes(),
            4 * LOG_ENTRY_OVERHEAD + "reset by peer".len()
        );
        // Eviction gives the same bytes back.
        b.set_cap(0);
        assert_eq!(b.len(), 1);
        assert_eq!(b.used_bytes(), LOG_ENTRY_OVERHEAD + "reset by peer".len());
    }

    #[test]
    fn push_event_evicts_like_push() {
        let mut b = filled();
        let seq = b.push_event(
            UNIX_EPOCH,
            ConnId(7),
            peer0(),
            LogEvent::Closed(CloseReason::ByPeer),
        );
        // The three 10-byte rows filled the cap: the oldest goes.
        assert_eq!(seq, 4);
        assert_eq!(b.len(), 3);
        assert_eq!(b.first_seq(), Some(2));
        assert_eq!(b.evicted(), 1);
        // A failure message larger than the cap stays alone, as with `push`.
        let big = b.push_event(UNIX_EPOCH, ConnId(7), peer0(), failed(&"x".repeat(cap3())));
        assert_eq!(b.len(), 1);
        assert_eq!(b.first_seq(), Some(big));
        assert_eq!(b.evicted(), 4);
    }
}
