use sock_core::logbuf::{LogBuffer, LogEntry};
use sock_core::{ConnId, Direction};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewMode {
    Text,
    Hex,
    Both,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirFilter {
    All,
    Rx,
    Tx,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnFilter {
    All,
    Conn(ConnId),
}

pub struct LogView {
    pub mode: ViewMode,
    pub dir: DirFilter,
    pub conn: ConnFilter,
    /// Rows with seq > paused_at are hidden while paused.
    pub paused_at: Option<u64>,
    pub autoscroll: bool,
    pub selected: Option<u64>,
    /// The seqs of the summary rows ping runs leave (no direction: in neither Rx nor Tx).
    pub summary_seqs: Vec<u64>,
    /// Seqs that pass the filter, ascending. Only `visible[start..]` is live;
    /// the part before `start` holds evicted seqs not yet compacted away.
    visible: Vec<u64>,
    start: usize,
}

impl LogView {
    /// Defaults of a new session (ARCHITECTURE §11.2): Text, all directions, all
    /// connections, not paused, autoscroll on, nothing selected.
    pub(super) fn new() -> Self {
        Self {
            mode: ViewMode::Text,
            dir: DirFilter::All,
            conn: ConnFilter::All,
            paused_at: None,
            autoscroll: true,
            selected: None,
            summary_seqs: Vec::new(),
            visible: Vec::new(),
            start: 0,
        }
    }

    /// Seqs to draw: evicted seqs dropped, filter and pause applied. Ascending.
    pub fn rows(&mut self, log: &LogBuffer) -> &[u64] {
        self.drop_evicted(log);
        let live = &self.visible[self.start..];
        match self.paused_at {
            Some(p) => {
                let end = live.partition_point(|&s| s <= p);
                &live[..end]
            }
            None => live,
        }
    }

    /// Rebuild after the filter changed.
    pub fn refilter(&mut self, log: &LogBuffer) {
        self.visible.clear();
        self.start = 0;
        let (dir, conn) = (self.dir, self.conn);
        self.visible.extend(
            log.iter()
                .filter(|e| passes(dir, conn, &self.summary_seqs, e))
                .map(|e| e.seq),
        );
    }

    /// Notes the entry `seq` that was just pushed to `log`.
    pub(super) fn on_push(&mut self, log: &LogBuffer, seq: u64) {
        if let Some(e) = log.get(seq)
            && passes(self.dir, self.conn, &self.summary_seqs, e)
        {
            self.visible.push(seq);
        }
        // Keeps the list bounded by the log even when `rows` is not called
        // (a tab that is not shown).
        self.drop_evicted(log);
    }

    /// Empties the visible rows (the log was cleared).
    pub(super) fn clear_rows(&mut self) {
        self.visible.clear();
        self.start = 0;
    }

    fn drop_evicted(&mut self, log: &LogBuffer) {
        match log.first_seq() {
            None => self.clear_rows(),
            Some(first) => {
                self.summary_seqs.retain(|&s| s >= first);
                let gone = self.visible[self.start..].partition_point(|&s| s < first);
                self.start += gone;
                // Compacts once the dead prefix is at least half the list, so
                // each seq is moved a bounded number of times on average.
                if self.start > 0 && self.start * 2 >= self.visible.len() {
                    self.visible.drain(..self.start);
                    self.start = 0;
                }
            }
        }
    }
}

fn passes(dir: DirFilter, conn: ConnFilter, summary: &[u64], e: &LogEntry) -> bool {
    // A packet of unknown direction is in neither Rx nor Tx, only in All; nor is a connection row
    // (ARCHITECTURE §12.6).
    let known =
        e.packet.is_none_or(|p| p.dir_known) && e.event.is_none() && !summary.contains(&e.seq);
    let dir_ok = match dir {
        DirFilter::All => true,
        DirFilter::Rx => known && e.dir == Direction::Rx,
        DirFilter::Tx => known && e.dir == Direction::Tx,
    };
    let conn_ok = match conn {
        ConnFilter::All => true,
        ConnFilter::Conn(c) => e.conn == Some(c),
    };
    dir_ok && conn_ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use sock_core::limits::LOG_ENTRY_OVERHEAD;
    use sock_core::{DataChunk, SessionId};
    use std::net::SocketAddr;
    use std::time::SystemTime;

    fn chunk(conn: Option<u64>, dir: Direction, len: usize) -> DataChunk {
        DataChunk {
            session: SessionId(1),
            conn: conn.map(ConnId),
            peer: SocketAddr::from(([127, 0, 0, 1], 5000)),
            dir,
            at: SystemTime::UNIX_EPOCH,
            bytes: vec![0x41; len],
        }
    }

    fn push(view: &mut LogView, log: &mut LogBuffer, c: &DataChunk) -> u64 {
        let seq = log.push(c);
        view.on_push(log, seq);
        seq
    }

    #[test]
    fn new_has_design_defaults() {
        let mut v = LogView::new();
        assert_eq!(v.mode, ViewMode::Text);
        assert_eq!(v.dir, DirFilter::All);
        assert_eq!(v.conn, ConnFilter::All);
        assert_eq!(v.paused_at, None);
        assert!(v.autoscroll);
        assert_eq!(v.selected, None);
        assert!(v.rows(&LogBuffer::new(1024)).is_empty());
    }

    #[test]
    fn rows_lists_pushed_seqs_in_order() {
        let mut log = LogBuffer::new(1 << 20);
        let mut v = LogView::new();
        for _ in 0..3 {
            push(&mut v, &mut log, &chunk(None, Direction::Rx, 4));
        }
        assert_eq!(v.rows(&log), &[1, 2, 3]);
    }

    #[test]
    fn rows_apply_filter_on_push() {
        let mut log = LogBuffer::new(1 << 20);
        let mut v = LogView::new();
        v.dir = DirFilter::Rx;
        v.conn = ConnFilter::Conn(ConnId(7));
        push(&mut v, &mut log, &chunk(Some(7), Direction::Rx, 1)); // 1 passes
        push(&mut v, &mut log, &chunk(Some(7), Direction::Tx, 1)); // 2 wrong dir
        push(&mut v, &mut log, &chunk(Some(8), Direction::Rx, 1)); // 3 wrong conn
        push(&mut v, &mut log, &chunk(None, Direction::Rx, 1)); // 4 no conn
        push(&mut v, &mut log, &chunk(Some(7), Direction::Rx, 1)); // 5 passes
        assert_eq!(v.rows(&log), &[1, 5]);
    }

    #[test]
    fn rows_drop_evicted_seqs() {
        // Room for exactly three 10-byte entries.
        let cap = 3 * (10 + LOG_ENTRY_OVERHEAD);
        let mut log = LogBuffer::new(cap);
        let mut v = LogView::new();
        for _ in 0..3 {
            push(&mut v, &mut log, &chunk(None, Direction::Rx, 10));
        }
        assert_eq!(v.rows(&log), &[1, 2, 3]);
        for _ in 0..2 {
            push(&mut v, &mut log, &chunk(None, Direction::Rx, 10));
        }
        assert_eq!(log.first_seq(), Some(3));
        assert_eq!(v.rows(&log), &[3, 4, 5]);
    }

    #[test]
    fn rows_drop_seqs_evicted_by_set_cap() {
        let mut log = LogBuffer::new(1 << 20);
        let mut v = LogView::new();
        for _ in 0..4 {
            push(&mut v, &mut log, &chunk(None, Direction::Rx, 10));
        }
        log.set_cap(2 * (10 + LOG_ENTRY_OVERHEAD));
        assert_eq!(v.rows(&log), &[3, 4]);
    }

    #[test]
    fn rows_stay_bounded_without_calls_to_rows() {
        let cap = 2 * (10 + LOG_ENTRY_OVERHEAD);
        let mut log = LogBuffer::new(cap);
        let mut v = LogView::new();
        for _ in 0..1000 {
            push(&mut v, &mut log, &chunk(None, Direction::Rx, 10));
        }
        assert!(v.visible.len() <= 4, "len {}", v.visible.len());
        assert_eq!(v.rows(&log), &[999, 1000]);
    }

    #[test]
    fn rows_hide_seqs_after_paused_at() {
        let mut log = LogBuffer::new(1 << 20);
        let mut v = LogView::new();
        for _ in 0..2 {
            push(&mut v, &mut log, &chunk(None, Direction::Rx, 1));
        }
        v.paused_at = Some(2);
        for _ in 0..3 {
            push(&mut v, &mut log, &chunk(None, Direction::Rx, 1));
        }
        assert_eq!(v.rows(&log), &[1, 2]);
        v.paused_at = None;
        assert_eq!(v.rows(&log), &[1, 2, 3, 4, 5]);
    }

    #[test]
    fn rows_empty_when_log_is_empty() {
        let mut log = LogBuffer::new(1 << 20);
        let mut v = LogView::new();
        push(&mut v, &mut log, &chunk(None, Direction::Rx, 1));
        log.clear();
        assert!(v.rows(&log).is_empty());
    }

    #[test]
    fn refilter_rebuilds_from_whole_log() {
        let mut log = LogBuffer::new(1 << 20);
        let mut v = LogView::new();
        push(&mut v, &mut log, &chunk(Some(1), Direction::Rx, 1)); // 1
        push(&mut v, &mut log, &chunk(Some(2), Direction::Tx, 1)); // 2
        push(&mut v, &mut log, &chunk(Some(1), Direction::Tx, 1)); // 3
        push(&mut v, &mut log, &chunk(Some(2), Direction::Rx, 1)); // 4
        assert_eq!(v.rows(&log), &[1, 2, 3, 4]);

        v.dir = DirFilter::Tx;
        v.refilter(&log);
        assert_eq!(v.rows(&log), &[2, 3]);

        v.dir = DirFilter::All;
        v.conn = ConnFilter::Conn(ConnId(2));
        v.refilter(&log);
        assert_eq!(v.rows(&log), &[2, 4]);

        // New entries keep following the new filter.
        push(&mut v, &mut log, &chunk(Some(1), Direction::Rx, 1)); // 5
        push(&mut v, &mut log, &chunk(Some(2), Direction::Rx, 1)); // 6
        assert_eq!(v.rows(&log), &[2, 4, 6]);

        v.conn = ConnFilter::All;
        v.refilter(&log);
        assert_eq!(v.rows(&log), &[1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn refilter_skips_evicted_entries() {
        let cap = 2 * (10 + LOG_ENTRY_OVERHEAD);
        let mut log = LogBuffer::new(cap);
        let mut v = LogView::new();
        for _ in 0..5 {
            push(&mut v, &mut log, &chunk(None, Direction::Rx, 10));
        }
        v.dir = DirFilter::Rx;
        v.refilter(&log);
        assert_eq!(v.rows(&log), &[4, 5]);
    }

    #[test]
    fn clear_rows_empties_list() {
        let mut log = LogBuffer::new(1 << 20);
        let mut v = LogView::new();
        push(&mut v, &mut log, &chunk(None, Direction::Rx, 1));
        v.clear_rows();
        assert!(v.rows(&log).is_empty());
    }

    /// A packet of unknown direction shows only under All; ping rows count as Rx
    /// (ARCHITECTURE §12.6).
    #[test]
    fn unknown_direction_is_only_in_all() {
        use sock_core::LinkType;
        use sock_core::logbuf::PacketMeta;
        let mut log = LogBuffer::new(1 << 20);
        let peer = SocketAddr::from(([127, 0, 0, 1], 0));
        let meta = |dir_known| {
            Some(PacketMeta {
                link: LinkType::Raw,
                orig_len: 20,
                dir_known,
                csum_offloaded: false,
            })
        };
        let t = SystemTime::UNIX_EPOCH;
        let rows = [
            (Direction::Rx, meta(false)), // 1 unknown
            (Direction::Rx, meta(true)),  // 2 Rx
            (Direction::Tx, meta(true)),  // 3 Tx
            (Direction::Rx, None),        // 4 a ping row
        ];
        for (dir, packet) in rows {
            log.push_entry(t, None, peer, dir, vec![0; 20], Some("s".into()), packet);
        }
        let mut v = LogView::new();
        v.refilter(&log);
        assert_eq!(v.rows(&log), &[1, 2, 3, 4]);
        v.dir = DirFilter::Rx;
        v.refilter(&log);
        assert_eq!(v.rows(&log), &[2, 4]);
        v.dir = DirFilter::Tx;
        v.refilter(&log);
        assert_eq!(v.rows(&log), &[3]);
        // The same on push.
        let seq = log.push_entry(t, None, peer, Direction::Tx, vec![1], None, meta(false));
        v.on_push(&log, seq);
        assert_eq!(v.rows(&log), &[3]);
    }

    /// A connection row shows under All only, in neither Rx nor Tx, and with its connection under
    /// the connection filter (ARCHITECTURE §12.6).
    #[test]
    fn connection_rows_are_only_in_all_and_their_conn() {
        use sock_core::CloseReason;
        use sock_core::logbuf::LogEvent;
        let mut log = LogBuffer::new(1 << 20);
        let mut v = LogView::new();
        let peer = SocketAddr::from(([127, 0, 0, 1], 50311));
        let local = SocketAddr::from(([127, 0, 0, 1], 5000));
        let t = SystemTime::UNIX_EPOCH;
        let event = |v: &mut LogView, log: &mut LogBuffer, conn: u64, e: LogEvent| {
            let seq = log.push_event(t, ConnId(conn), peer, e);
            v.on_push(log, seq);
        };
        event(&mut v, &mut log, 7, LogEvent::Opened { local }); // 1
        push(&mut v, &mut log, &chunk(Some(7), Direction::Rx, 1)); // 2
        push(&mut v, &mut log, &chunk(Some(7), Direction::Tx, 1)); // 3
        event(&mut v, &mut log, 8, LogEvent::Opened { local }); // 4
        event(&mut v, &mut log, 7, LogEvent::Closed(CloseReason::ByPeer)); // 5
        assert_eq!(v.rows(&log), &[1, 2, 3, 4, 5]);
        v.dir = DirFilter::Rx;
        v.refilter(&log);
        assert_eq!(v.rows(&log), &[2]);
        v.dir = DirFilter::Tx;
        v.refilter(&log);
        assert_eq!(v.rows(&log), &[3]);
        v.dir = DirFilter::All;
        v.conn = ConnFilter::Conn(ConnId(7));
        v.refilter(&log);
        assert_eq!(v.rows(&log), &[1, 2, 3, 5]);
        // The same on push.
        event(&mut v, &mut log, 7, LogEvent::Closed(CloseReason::ByUser)); // 6
        event(&mut v, &mut log, 8, LogEvent::Closed(CloseReason::ByUser)); // 7
        assert_eq!(v.rows(&log), &[1, 2, 3, 5, 6]);
        v.dir = DirFilter::Rx;
        v.refilter(&log);
        event(&mut v, &mut log, 7, LogEvent::Opened { local }); // 8
        assert_eq!(v.rows(&log), &[2]);
    }
}
