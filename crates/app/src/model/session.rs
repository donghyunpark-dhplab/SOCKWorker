use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::SystemTime;

use sock_core::addr::{parse_ip, parse_socket_addr};
use sock_core::codec::{append_line_ending, parse_hex, parse_text};
use sock_core::limits::{REPEAT_COUNT_MAX, REPEAT_INTERVAL_MS_MAX, REPEAT_INTERVAL_MS_MIN};
use sock_core::logbuf::{LogBuffer, LogEvent};
use sock_core::stats::Counters;
use sock_core::{
    CapturedPacket, CloseReason, Command, ConnId, CoreError, DataChunk, Direction, ErrorCode,
    Event, PingResult, Repeat, SendId, SendOutcome, SendTarget, SessionId, SessionKind,
    SessionState, TlsInfo,
};

use super::rows::{
    CaptureCounts, PacketSummarizer, PingStats, packet_meta, packet_row, ping_peer,
    ping_stats_summary, ping_summary, raw_rx_summary, tls_handshake_summary,
};
use super::{ComposeError, ComposeTarget, Composer, LogView, SendMode, ViewMode};

pub struct Model {
    /// Tab order.
    pub sessions: Vec<SessionModel>,
    pub active: Option<SessionId>,
    /// The app drains these into toasts every frame.
    pub notices: Vec<Notice>,
    log_cap_bytes: usize,
    /// Id of the next opened session (starts at 1).
    next_session: u32,
    /// Id of the next send (starts at 1).
    next_send: u64,
    /// Summary and peer of a captured packet (ARCHITECTURE §12.6); tests swap it out.
    summarize: PacketSummarizer,
}

pub struct Notice {
    pub session: Option<SessionId>,
    pub level: NoticeLevel,
    pub error: CoreError,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeLevel {
    Warning,
    Error,
}

pub struct SessionModel {
    pub id: SessionId,
    pub kind: SessionKind,
    /// Starts at Opening.
    pub state: SessionState,
    pub local: Option<SocketAddr>,
    /// Open connections, in opening order.
    pub conns: Vec<ConnModel>,
    pub log: LogBuffer,
    pub view: LogView,
    pub composer: Composer,
    pub counters: Counters,
    /// A running repeat.
    pub active_send: Option<SendId>,
    /// The last peer that sent to a UDP or raw IP session.
    pub last_rx_peer: Option<SocketAddr>,
    /// Ping sessions (ARCHITECTURE §12.6): replies, loss and round trips so far. Kept on reopen
    /// like the other statistics (ARCHITECTURE §11.2).
    pub ping: PingStats,
    /// Ping sessions: the same numbers since the last open, for the end of the run and its
    /// summary row (ARCHITECTURE §12.6).
    ping_run: PingStats,
    /// Capture sessions: the last `CaptureStats` event.
    pub capture: Option<CaptureCounts>,
    /// A capture on an interface: its name (`InterfaceInfo::name`) as the new-session window
    /// listed it, for the tab. The session kind keeps only the id, a GUID on Windows.
    pub iface_name: Option<String>,
    /// The engine's connection ids in the order they opened in this tab: the number shown is the
    /// place in this list plus one, so each tab counts its connections from #1 and a number is
    /// never used twice (the engine's ids count over every session).
    conn_nums: ConnNumbers,
}

/// The engine's connection ids of a tab in the order they opened (see `SessionModel::conn_no`).
#[derive(Clone, Debug, Default)]
pub struct ConnNumbers(Vec<ConnId>);

impl ConnNumbers {
    /// The number shown for `conn`: its place in the list plus one; an id the tab never saw keeps
    /// the engine's number.
    pub fn no(&self, conn: ConnId) -> ConnId {
        match self.0.iter().position(|c| *c == conn) {
            Some(i) => ConnId(i as u64 + 1),
            None => conn,
        }
    }
}

pub struct ConnModel {
    pub id: ConnId,
    pub peer: SocketAddr,
    pub local: SocketAddr,
    pub opened_at: SystemTime,
    pub counters: Counters,
    /// TLS connections: the `ConnTls` that follows `ConnOpened` (ARCHITECTURE §3.4).
    pub tls: Option<Box<TlsInfo>>,
}

impl SessionModel {
    /// Gives the connection its number in this tab when it opens.
    fn number_conn(&mut self, conn: ConnId) {
        if !self.conn_nums.0.contains(&conn) {
            self.conn_nums.0.push(conn);
        }
    }

    /// The number shown for a connection of this tab: #1 for the first to open. An id this tab
    /// never saw keeps the engine's number.
    pub fn conn_no(&self, conn: ConnId) -> ConnId {
        self.conn_nums.no(conn)
    }

    /// A copy of the numbering, for code that holds the session mutably meanwhile.
    pub fn conn_numbers(&self) -> ConnNumbers {
        self.conn_nums.clone()
    }

    fn new(id: SessionId, kind: SessionKind, log_cap_bytes: usize) -> Self {
        let mut view = LogView::new();
        // An IP header reads as nothing but escapes in text (ARCHITECTURE §12.5).
        if matches!(kind, SessionKind::RawIp(_)) {
            view.mode = ViewMode::Hex;
        }
        Self {
            id,
            kind,
            state: SessionState::Opening,
            local: None,
            conns: Vec::new(),
            log: LogBuffer::new(log_cap_bytes),
            view,
            composer: Composer::new(),
            counters: Counters::default(),
            active_send: None,
            last_rx_peer: None,
            ping: PingStats::default(),
            ping_run: PingStats::default(),
            capture: None,
            iface_name: None,
            conn_nums: ConnNumbers::default(),
        }
    }

    fn is_closed(&self) -> bool {
        matches!(self.state, SessionState::Closed { .. })
    }

    /// A ping session that got as many results as its count since it was opened, while the
    /// engine session is still open (ARCHITECTURE §12.6, §9.2): the app shows it as finished (gray
    /// dot, "Ping finished"). A count of 0 runs until closed and never finishes.
    pub fn ping_finished(&self) -> bool {
        let SessionKind::Ping(c) = &self.kind else {
            return false;
        };
        matches!(self.state, SessionState::Open { .. })
            && c.count > 0
            && self.ping_run.sent >= u64::from(c.count)
    }

    /// One log row per ping result (ARCHITECTURE §12.6): Rx, peer `(from or to):0`, no bytes. The
    /// result that completes the count is followed by one summary row of the run.
    fn add_ping(&mut self, r: &PingResult) {
        self.ping.add(r);
        self.ping_run.add(r);
        let seq = self.log.push_entry(
            r.at,
            None,
            ping_peer(r),
            Direction::Rx,
            Vec::new(),
            Some(ping_summary(r)),
            None,
        );
        self.view.on_push(&self.log, seq);
        let completes = match &self.kind {
            SessionKind::Ping(c) => c.count > 0 && self.ping_run.sent == u64::from(c.count),
            _ => false,
        };
        if completes {
            let seq = self.log.push_entry(
                r.at,
                None,
                SocketAddr::new(r.to, 0),
                Direction::Rx,
                Vec::new(),
                Some(ping_stats_summary(&self.ping_run)),
                None,
            );
            // The summary has no direction: the filters leave it to All (GM-31).
            self.view.summary_seqs.push(seq);
            self.view.on_push(&self.log, seq);
        }
    }

    /// One log row per captured packet (ARCHITECTURE §12.6). Unknown direction: Rx with `dir_known`
    /// false; it is counted as received.
    fn add_packet(&mut self, p: CapturedPacket, summarize: PacketSummarizer) {
        let row = summarize(&p);
        let meta = packet_meta(&p);
        let dir = p.dir.unwrap_or(Direction::Rx);
        self.counters.add(dir, p.data.len());
        let seq = self.log.push_entry(
            p.at,
            None,
            row.peer,
            dir,
            p.data,
            Some(row.summary),
            Some(meta),
        );
        self.view.on_push(&self.log, seq);
    }

    /// One log row when a TCP or TLS connection opens or closes (ARCHITECTURE §12.6). Not counted
    /// in the statistics.
    fn add_event(&mut self, at: SystemTime, conn: ConnId, peer: SocketAddr, event: LogEvent) {
        if !matches!(
            self.kind,
            SessionKind::TcpClient(_)
                | SessionKind::TcpServer(_)
                | SessionKind::TlsClient(_)
                | SessionKind::TlsServer(_)
        ) {
            return;
        }
        let seq = self.log.push_event(at, conn, peer, event);
        self.view.on_push(&self.log, seq);
    }

    /// One log row with the result of a TLS handshake: an existing kind of row (a summary row, as
    /// the end of a ping run is), with the connection, no data and no direction.
    fn add_tls_row(&mut self, conn: ConnId, peer: SocketAddr, summary: String) {
        let seq = self.log.push_entry(
            SystemTime::now(),
            Some(conn),
            peer,
            Direction::Rx,
            Vec::new(),
            Some(summary),
            None,
        );
        self.view.summary_seqs.push(seq);
        self.view.on_push(&self.log, seq);
    }

    /// One log row for a failed connect attempt of a TCP or TLS client (RULES LOG-5). The peer is
    /// the configured address when it is an IP literal, else none. No row for other kinds.
    fn add_connect_failed(&mut self, at: SystemTime, error: CoreError) {
        let cfg = match &self.kind {
            SessionKind::TcpClient(c) => c,
            SessionKind::TlsClient(c) => &c.tcp,
            _ => return,
        };
        // The configuration check fails with ErrorCode::Io and "open session N: ..." (sock-core
        // control.rs `open`); that is no connect attempt, so no row.
        if error.code == ErrorCode::Io && error.message.starts_with("open session ") {
            return;
        }
        // A host name is not resolved here: no peer (the unspecified address, port 0).
        let peer = match parse_ip(&cfg.host) {
            Ok(ip) => SocketAddr::new(ip, cfg.port),
            Err(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        };
        let seq = self.log.push_connect_failed(at, peer, error);
        self.view.on_push(&self.log, seq);
    }

    fn add_chunk(&mut self, chunk: &DataChunk) {
        let seq = match &self.kind {
            // A raw IP receive gets the summary of a captured packet (ARCHITECTURE §12.6).
            SessionKind::RawIp(c) if chunk.dir == Direction::Rx => {
                let local = self.local.map(|l| l.ip()).filter(|ip| !ip.is_unspecified());
                let summary =
                    raw_rx_summary(c.family, c.protocol, chunk.peer.ip(), local, &chunk.bytes);
                self.log.push_entry(
                    chunk.at,
                    chunk.conn,
                    chunk.peer,
                    chunk.dir,
                    chunk.bytes.clone(),
                    Some(summary),
                    None,
                )
            }
            _ => self.log.push(chunk),
        };
        let len = chunk.bytes.len();
        self.counters.add(chunk.dir, len);
        if let Some(id) = chunk.conn
            && let Some(conn) = self.conns.iter_mut().find(|c| c.id == id)
        {
            conn.counters.add(chunk.dir, len);
        }
        self.view.on_push(&self.log, seq);
        if chunk.dir == Direction::Rx
            && matches!(self.kind, SessionKind::Udp(_) | SessionKind::RawIp(_))
        {
            self.last_rx_peer = Some(chunk.peer);
        }
    }
}

impl Model {
    pub fn new(log_cap_bytes: usize) -> Self {
        Self {
            sessions: Vec::new(),
            active: None,
            notices: Vec::new(),
            log_cap_bytes,
            next_session: 1,
            next_send: 1,
            summarize: packet_row,
        }
    }

    /// Lets the model's tests use a summarizer of their own.
    #[cfg(test)]
    pub(crate) fn set_packet_summarizer(&mut self, f: PacketSummarizer) {
        self.summarize = f;
    }

    pub fn apply(&mut self, ev: Event) {
        match ev {
            Event::SessionState { session, state, at } => {
                let Some(s) = self.session_mut(session) else {
                    return;
                };
                let was_opening = s.state == SessionState::Opening;
                let failed = match &state {
                    SessionState::Opening => None,
                    SessionState::Open { local } => {
                        s.local = Some(*local);
                        None
                    }
                    SessionState::Closed { reason } => {
                        s.conns.clear();
                        s.active_send = None;
                        s.composer.target = ComposeTarget::AllConns;
                        match reason {
                            CloseReason::Failed(e) => Some(e.clone()),
                            CloseReason::ByUser | CloseReason::ByPeer => None,
                        }
                    }
                };
                // A client that fails while Opening failed to connect (RULES LOG-5).
                if was_opening && let Some(error) = &failed {
                    s.add_connect_failed(at, error.clone());
                }
                s.state = state;
                if let Some(error) = failed {
                    self.push_notice(Some(session), NoticeLevel::Error, error);
                }
            }
            Event::ConnOpened {
                session,
                conn,
                peer,
                local,
                at,
            } => {
                if let Some(s) = self.session_mut(session) {
                    s.number_conn(conn);
                    s.conns.push(ConnModel {
                        id: conn,
                        peer,
                        local,
                        opened_at: at,
                        counters: Counters::default(),
                        tls: None,
                    });
                    s.add_event(at, conn, peer, LogEvent::Opened { local });
                }
            }
            Event::ConnClosed {
                session,
                conn,
                reason,
                at,
            } => {
                let Some(s) = self.session_mut(session) else {
                    return;
                };
                // The peer is the one its ConnOpened gave; the engine sends every ConnClosed of a
                // session before its Closed, which clears `conns`.
                if let Some(peer) = s.conns.iter().find(|c| c.id == conn).map(|c| c.peer) {
                    s.add_event(at, conn, peer, LogEvent::Closed(reason.clone()));
                }
                s.conns.retain(|c| c.id != conn);
                if s.composer.target == ComposeTarget::Conn(conn) {
                    s.composer.target = ComposeTarget::AllConns;
                }
                // A TCP (or TLS) client's failure is told by the Closed that follows.
                let is_server = matches!(
                    s.kind,
                    SessionKind::TcpServer(_) | SessionKind::TlsServer(_)
                );
                if let CloseReason::Failed(error) = reason
                    && is_server
                {
                    self.push_notice(Some(session), NoticeLevel::Warning, error);
                }
            }
            Event::Data(chunks) => {
                for chunk in &chunks {
                    if let Some(s) = self.session_mut(chunk.session) {
                        s.add_chunk(chunk);
                    }
                }
            }
            Event::SendDone {
                session,
                send,
                outcome,
                ..
            } => {
                let Some(s) = self.session_mut(session) else {
                    return;
                };
                if s.active_send == Some(send) {
                    s.active_send = None;
                }
                match outcome {
                    SendOutcome::Failed(error) => {
                        self.push_notice(Some(session), NoticeLevel::Error, error);
                    }
                    SendOutcome::Completed | SendOutcome::Cancelled => {}
                }
            }
            Event::Notice { session, error } => {
                if let Some(id) = session
                    && self.session(id).is_none()
                {
                    return;
                }
                self.push_notice(session, NoticeLevel::Warning, error);
            }
            Event::ConnTls {
                session,
                conn,
                info,
            } => {
                if let Some(s) = self.session_mut(session)
                    && let Some(c) = s.conns.iter_mut().find(|c| c.id == conn)
                {
                    let (peer, row) = (c.peer, tls_handshake_summary(&info));
                    c.tls = Some(info);
                    s.add_tls_row(conn, peer, row);
                }
            }
            Event::Ping(results) => {
                for r in &results {
                    if let Some(s) = self.session_mut(r.session) {
                        s.add_ping(r);
                    }
                }
            }
            Event::Packets { session, packets } => {
                let summarize = self.summarize;
                if let Some(s) = self.session_mut(session) {
                    for p in packets {
                        s.add_packet(p, summarize);
                    }
                }
            }
            Event::CaptureStats {
                session,
                kernel_dropped,
                app_dropped,
            } => {
                if let Some(s) = self.session_mut(session) {
                    s.capture = Some(CaptureCounts {
                        kernel_dropped,
                        app_dropped,
                    });
                }
            }
        }
    }

    pub fn session(&self, id: SessionId) -> Option<&SessionModel> {
        self.sessions.iter().find(|s| s.id == id)
    }

    pub fn session_mut(&mut self, id: SessionId) -> Option<&mut SessionModel> {
        self.sessions.iter_mut().find(|s| s.id == id)
    }

    pub fn open_session(&mut self, kind: SessionKind) -> Command {
        let id = SessionId(self.next_session);
        self.next_session += 1;
        self.sessions
            .push(SessionModel::new(id, kind.clone(), self.log_cap_bytes));
        self.active = Some(id);
        Command::Open { session: id, kind }
    }

    pub fn reopen(&mut self, id: SessionId) -> Option<Command> {
        let s = self.session_mut(id)?;
        if !s.is_closed() {
            return None;
        }
        s.conns.clear();
        s.local = None;
        s.state = SessionState::Opening;
        // A new ping run: the count starts again (the totals in `ping` stay).
        s.ping_run = PingStats::default();
        Some(Command::Open {
            session: id,
            kind: s.kind.clone(),
        })
    }

    pub fn close_session(&mut self, id: SessionId) -> Option<Command> {
        let s = self.session(id)?;
        if s.is_closed() {
            return None;
        }
        Some(Command::Close { session: id })
    }

    pub fn remove_tab(&mut self, id: SessionId) -> Option<Command> {
        let idx = self.sessions.iter().position(|s| s.id == id)?;
        let removed = self.sessions.remove(idx);
        if self.active == Some(id) {
            // Right neighbour now sits at `idx`; otherwise take the left one.
            let next = self
                .sessions
                .get(idx)
                .or_else(|| idx.checked_sub(1).and_then(|i| self.sessions.get(i)));
            self.active = next.map(|s| s.id);
        }
        if removed.is_closed() {
            None
        } else {
            Some(Command::Close { session: id })
        }
    }

    pub fn build_send(&mut self, id: SessionId) -> Result<Command, ComposeError> {
        let Some(s) = self.sessions.iter_mut().find(|s| s.id == id) else {
            return Err(ComposeError::NotOpen);
        };
        if !matches!(s.state, SessionState::Open { .. }) {
            return Err(ComposeError::NotOpen);
        }
        if matches!(s.kind, SessionKind::Ping(_) | SessionKind::Capture(_)) {
            return Err(ComposeError::NotSendable);
        }
        let c = &s.composer;
        let data = match c.mode {
            SendMode::Text => {
                let mut bytes = parse_text(&c.input).map_err(ComposeError::Codec)?;
                append_line_ending(&mut bytes, c.line_ending);
                bytes
            }
            SendMode::Hex => parse_hex(&c.input).map_err(ComposeError::Codec)?,
        };
        if data.is_empty() {
            return Err(ComposeError::Empty);
        }
        let target = match &s.kind {
            SessionKind::TcpClient(_) | SessionKind::TlsClient(_) => SendTarget::AllConns,
            SessionKind::TcpServer(_) | SessionKind::TlsServer(_) => match c.target {
                ComposeTarget::AllConns => SendTarget::AllConns,
                ComposeTarget::Conn(conn) => SendTarget::Conn(conn),
            },
            SessionKind::Udp(_) => {
                SendTarget::Datagram(parse_socket_addr(&c.udp_remote).map_err(ComposeError::Addr)?)
            }
            SessionKind::RawIp(_) => {
                SendTarget::Host(parse_ip(&c.raw_remote).map_err(ComposeError::Host)?)
            }
            // Turned away above.
            SessionKind::Ping(_) | SessionKind::Capture(_) => {
                return Err(ComposeError::NotSendable);
            }
        };
        let repeat = if c.repeat_on {
            let interval_ok =
                (REPEAT_INTERVAL_MS_MIN..=REPEAT_INTERVAL_MS_MAX).contains(&c.repeat_interval_ms);
            if !interval_ok || c.repeat_count > REPEAT_COUNT_MAX {
                return Err(ComposeError::RepeatRange);
            }
            Some(Repeat {
                interval_ms: c.repeat_interval_ms,
                count: c.repeat_count,
            })
        } else {
            None
        };

        let send = SendId(self.next_send);
        self.next_send += 1;
        s.composer.record_sent();
        if repeat.is_some() {
            s.active_send = Some(send);
        }
        Ok(Command::Send {
            session: id,
            send,
            target,
            data,
            repeat,
        })
    }

    pub fn cancel_send(&mut self, id: SessionId) -> Option<Command> {
        let s = self.session(id)?;
        if s.is_closed() {
            return None;
        }
        let send = s.active_send?;
        Some(Command::CancelSend { session: id, send })
    }

    pub fn disconnect(&mut self, id: SessionId, conn: ConnId) -> Option<Command> {
        let s = self.session(id)?;
        if s.is_closed() {
            return None;
        }
        Some(Command::Disconnect { session: id, conn })
    }

    pub fn set_log_cap(&mut self, cap_bytes: usize) {
        self.log_cap_bytes = cap_bytes;
        for s in &mut self.sessions {
            s.log.set_cap(cap_bytes);
        }
    }

    pub fn clear_log(&mut self, id: SessionId) {
        if let Some(s) = self.session_mut(id) {
            s.log.clear();
            s.view.clear_rows();
            s.view.selected = None;
        }
    }

    /// Up key.
    pub fn history_prev(&mut self, id: SessionId) {
        if let Some(s) = self.session_mut(id) {
            s.composer.history_prev();
        }
    }

    /// Down key.
    pub fn history_next(&mut self, id: SessionId) {
        if let Some(s) = self.session_mut(id) {
            s.composer.history_next();
        }
    }

    fn push_notice(&mut self, session: Option<SessionId>, level: NoticeLevel, error: CoreError) {
        self.notices.push(Notice {
            session,
            level,
            error,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::DEFAULT_UDP_REMOTE;
    use crate::model::{ConnFilter, DirFilter, ViewMode};
    use sock_core::addr::AddrError;
    use sock_core::codec::{CodecError, CodecErrorKind, LineEnding};
    use sock_core::limits::{LOG_ENTRY_OVERHEAD, REPEAT_COUNT_DEFAULT, REPEAT_INTERVAL_MS_DEFAULT};
    use sock_core::{TcpClientConfig, TcpServerConfig, UdpConfig};

    const CAP: usize = 1 << 20;
    const T0: SystemTime = SystemTime::UNIX_EPOCH;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn client_kind() -> SessionKind {
        SessionKind::TcpClient(TcpClientConfig {
            host: "127.0.0.1".to_string(),
            port: 5000,
            connect_timeout_ms: 5000,
            nodelay: false,
            ttl: None,
            local_ip: None,
            local_port: 0,
        })
    }

    fn server_kind() -> SessionKind {
        SessionKind::TcpServer(TcpServerConfig {
            bind: addr(5000),
            max_clients: 100,
            nodelay: false,
            ttl: None,
        })
    }

    fn udp_kind() -> SessionKind {
        SessionKind::Udp(UdpConfig {
            bind: addr(6000),
            broadcast: false,
            ttl: None,
        })
    }

    fn err(code: ErrorCode) -> CoreError {
        CoreError {
            code,
            message: "msg".to_string(),
        }
    }

    fn state_ev(session: SessionId, state: SessionState) -> Event {
        Event::SessionState {
            session,
            state,
            at: T0,
        }
    }

    fn open_ev(session: SessionId) -> Event {
        state_ev(session, SessionState::Open { local: addr(5000) })
    }

    fn closed_ev(session: SessionId, reason: CloseReason) -> Event {
        state_ev(session, SessionState::Closed { reason })
    }

    fn conn_opened(session: SessionId, conn: u64, peer: u16) -> Event {
        Event::ConnOpened {
            session,
            conn: ConnId(conn),
            peer: addr(peer),
            local: addr(5000),
            at: T0,
        }
    }

    fn conn_closed(session: SessionId, conn: u64, reason: CloseReason) -> Event {
        Event::ConnClosed {
            session,
            conn: ConnId(conn),
            reason,
            at: T0,
        }
    }

    fn chunk(
        session: SessionId,
        conn: Option<u64>,
        peer: u16,
        dir: Direction,
        len: usize,
    ) -> DataChunk {
        DataChunk {
            session,
            conn: conn.map(ConnId),
            peer: addr(peer),
            dir,
            at: T0,
            bytes: vec![0x41; len],
        }
    }

    fn data(chunks: Vec<DataChunk>) -> Event {
        Event::Data(chunks)
    }

    fn send_done(session: SessionId, send: u64, outcome: SendOutcome) -> Event {
        Event::SendDone {
            session,
            send: SendId(send),
            times: 1,
            outcome,
        }
    }

    /// A model with one session of `kind` that is already Open.
    fn open_model(kind: SessionKind) -> (Model, SessionId) {
        let mut m = Model::new(CAP);
        let Command::Open { session, .. } = m.open_session(kind) else {
            panic!("open_session must return Open");
        };
        m.apply(open_ev(session));
        (m, session)
    }

    fn s(m: &Model, id: SessionId) -> &SessionModel {
        m.session(id).expect("session exists")
    }

    fn sm(m: &mut Model, id: SessionId) -> &mut SessionModel {
        m.session_mut(id).expect("session exists")
    }

    fn conn_ids(m: &Model, id: SessionId) -> Vec<u64> {
        s(m, id).conns.iter().map(|c| c.id.0).collect()
    }

    fn notice_summary(m: &Model) -> Vec<(Option<SessionId>, NoticeLevel, ErrorCode)> {
        m.notices
            .iter()
            .map(|n| (n.session, n.level, n.error.code))
            .collect()
    }

    fn is_closed(m: &Model, id: SessionId) -> bool {
        matches!(s(m, id).state, SessionState::Closed { .. })
    }

    // ---- new, session, session_mut, open_session ----

    #[test]
    fn new_starts_empty() {
        let m = Model::new(CAP);
        assert!(m.sessions.is_empty());
        assert_eq!(m.active, None);
        assert!(m.notices.is_empty());
    }

    #[test]
    fn open_session_adds_tab_at_end_and_makes_it_active() {
        let mut m = Model::new(1234);
        let c1 = m.open_session(client_kind());
        let c2 = m.open_session(udp_kind());
        assert_eq!(
            c1,
            Command::Open {
                session: SessionId(1),
                kind: client_kind()
            }
        );
        assert_eq!(
            c2,
            Command::Open {
                session: SessionId(2),
                kind: udp_kind()
            }
        );
        let ids: Vec<_> = m.sessions.iter().map(|s| s.id).collect();
        assert_eq!(ids, [SessionId(1), SessionId(2)]);
        assert_eq!(m.active, Some(SessionId(2)));
    }

    #[test]
    fn open_session_uses_design_defaults() {
        let mut m = Model::new(1234);
        m.open_session(server_kind());
        let s = &m.sessions[0];
        assert_eq!(s.kind, server_kind());
        assert_eq!(s.state, SessionState::Opening);
        assert_eq!(s.local, None);
        assert!(s.conns.is_empty());
        assert!(s.log.is_empty());
        assert_eq!(s.log.cap_bytes(), 1234);
        assert_eq!(s.counters, Counters::default());
        assert_eq!(s.active_send, None);
        assert_eq!(s.last_rx_peer, None);

        let v = &s.view;
        assert_eq!(v.mode, ViewMode::Text);
        assert_eq!(v.dir, DirFilter::All);
        assert_eq!(v.conn, ConnFilter::All);
        assert_eq!(v.paused_at, None);
        assert!(v.autoscroll);
        assert_eq!(v.selected, None);

        let c = &s.composer;
        assert_eq!(c.mode, SendMode::Text);
        assert_eq!(c.line_ending, LineEnding::None);
        assert_eq!(c.input, "");
        assert_eq!(c.target, ComposeTarget::AllConns);
        assert_eq!(c.udp_remote, DEFAULT_UDP_REMOTE);
        assert!(!c.repeat_on);
        assert_eq!(c.repeat_interval_ms, REPEAT_INTERVAL_MS_DEFAULT);
        assert_eq!(c.repeat_count, REPEAT_COUNT_DEFAULT);
        assert!(c.history.is_empty());
        assert_eq!(c.history_pos, None);
    }

    #[test]
    fn session_and_session_mut_find_by_id() {
        let mut m = Model::new(CAP);
        m.open_session(client_kind());
        m.open_session(udp_kind());
        assert_eq!(m.session(SessionId(2)).map(|s| s.id), Some(SessionId(2)));
        assert!(m.session(SessionId(3)).is_none());
        m.session_mut(SessionId(1)).expect("exists").composer.input = "x".to_string();
        assert_eq!(s(&m, SessionId(1)).composer.input, "x");
        assert!(m.session_mut(SessionId(9)).is_none());
    }

    // ---- apply: SessionState ----

    #[test]
    fn apply_opening_sets_state() {
        let (mut m, id) = open_model(client_kind());
        m.apply(closed_ev(id, CloseReason::ByUser));
        m.apply(state_ev(id, SessionState::Opening));
        assert_eq!(s(&m, id).state, SessionState::Opening);
        assert!(m.notices.is_empty());
    }

    #[test]
    fn apply_open_sets_state_and_local() {
        let mut m = Model::new(CAP);
        m.open_session(udp_kind());
        let id = SessionId(1);
        m.apply(state_ev(id, SessionState::Open { local: addr(6000) }));
        assert_eq!(s(&m, id).state, SessionState::Open { local: addr(6000) });
        assert_eq!(s(&m, id).local, Some(addr(6000)));
        assert!(m.notices.is_empty());
    }

    #[test]
    fn apply_closed_clears_conns_and_active_send() {
        let (mut m, id) = open_model(server_kind());
        m.apply(conn_opened(id, 1, 40000));
        sm(&mut m, id).active_send = Some(SendId(5));
        m.apply(closed_ev(id, CloseReason::ByUser));
        assert_eq!(
            s(&m, id).state,
            SessionState::Closed {
                reason: CloseReason::ByUser
            }
        );
        assert!(s(&m, id).conns.is_empty());
        assert_eq!(s(&m, id).active_send, None);
        assert!(m.notices.is_empty());
    }

    #[test]
    fn apply_closed_resets_composer_target_keeps_local() {
        let (mut m, id) = open_model(server_kind());
        m.apply(conn_opened(id, 1, 40001));
        sm(&mut m, id).composer.target = ComposeTarget::Conn(ConnId(1));
        m.apply(closed_ev(id, CloseReason::ByPeer));
        assert_eq!(s(&m, id).composer.target, ComposeTarget::AllConns);
        assert_eq!(s(&m, id).local, Some(addr(5000)));
    }

    #[test]
    fn apply_closed_by_peer_adds_no_notice() {
        let (mut m, id) = open_model(client_kind());
        m.apply(closed_ev(id, CloseReason::ByPeer));
        assert!(is_closed(&m, id));
        assert!(m.notices.is_empty());
    }

    #[test]
    fn apply_closed_failed_adds_error_notice() {
        let (mut m, id) = open_model(client_kind());
        m.apply(closed_ev(
            id,
            CloseReason::Failed(err(ErrorCode::ConnectRefused)),
        ));
        assert!(is_closed(&m, id));
        assert_eq!(
            notice_summary(&m),
            [(Some(id), NoticeLevel::Error, ErrorCode::ConnectRefused)]
        );
        assert_eq!(m.notices[0].error.message, "msg");
    }

    // ---- apply: ConnOpened, ConnClosed ----

    /// Each tab numbers its connections from #1 in the order they open, and a number stays with
    /// its connection after it closes (the engine's ids count over every session).
    #[test]
    fn the_tab_numbers_its_connections_from_one() {
        let (mut m, id) = open_model(server_kind());
        m.apply(conn_opened(id, 7, 40001));
        m.apply(conn_opened(id, 9, 40002));
        m.apply(conn_closed(id, 7, CloseReason::ByPeer));
        m.apply(conn_opened(id, 11, 40003));
        let sess = s(&m, id);
        let no = |c: u64| sess.conn_no(ConnId(c)).0;
        assert_eq!((no(7), no(9), no(11)), (1, 2, 3));
        assert_eq!(no(50), 50, "an id the tab never saw keeps its number");
    }

    #[test]
    fn apply_conn_opened_adds_conn_in_order() {
        let (mut m, id) = open_model(server_kind());
        m.apply(conn_opened(id, 7, 40001));
        m.apply(conn_opened(id, 3, 40002));
        assert_eq!(conn_ids(&m, id), [7, 3]);
        let c = &s(&m, id).conns[0];
        assert_eq!(c.peer, addr(40001));
        assert_eq!(c.local, addr(5000));
        assert_eq!(c.opened_at, T0);
        assert_eq!(c.counters, Counters::default());
    }

    #[test]
    fn apply_conn_closed_server_failed_adds_warning() {
        let (mut m, id) = open_model(server_kind());
        m.apply(conn_opened(id, 1, 40001));
        m.apply(conn_closed(
            id,
            1,
            CloseReason::Failed(err(ErrorCode::ConnectionReset)),
        ));
        assert!(s(&m, id).conns.is_empty());
        assert_eq!(
            notice_summary(&m),
            [(Some(id), NoticeLevel::Warning, ErrorCode::ConnectionReset)]
        );
    }

    #[test]
    fn apply_conn_closed_client_failed_adds_no_notice() {
        let (mut m, id) = open_model(client_kind());
        m.apply(conn_opened(id, 1, 5000));
        m.apply(conn_closed(
            id,
            1,
            CloseReason::Failed(err(ErrorCode::ConnectionReset)),
        ));
        assert!(s(&m, id).conns.is_empty());
        assert!(m.notices.is_empty());
    }

    #[test]
    fn apply_conn_closed_keeps_view_conn_filter() {
        let (mut m, id) = open_model(server_kind());
        m.apply(conn_opened(id, 1, 40001));
        sm(&mut m, id).view.conn = ConnFilter::Conn(ConnId(1));
        m.apply(conn_closed(id, 1, CloseReason::ByPeer));
        assert_eq!(s(&m, id).view.conn, ConnFilter::Conn(ConnId(1)));
        assert!(m.notices.is_empty());
    }

    // ---- connection rows (ARCHITECTURE §12.6) ----

    /// Each of the four kinds: one row when a connection opens, one per close reason, at the
    /// event's time and with the connection's peer; the statistics do not count them.
    #[test]
    fn connection_events_add_one_row_each_in_tcp_and_tls() {
        let at = |s: u64| T0 + std::time::Duration::from_secs(s);
        let kinds = [
            client_kind(),
            server_kind(),
            tls_client_kind(),
            tls_server_kind(),
        ];
        for kind in kinds {
            let reasons = [
                CloseReason::ByPeer,
                CloseReason::ByUser,
                CloseReason::Failed(err(ErrorCode::ConnectionReset)),
            ];
            let (mut m, id) = open_model(kind.clone());
            for (i, reason) in reasons.iter().enumerate() {
                let conn = i as u64 + 1;
                let peer = addr(40000 + conn as u16);
                let before = s(&m, id).log.len();
                m.apply(Event::ConnOpened {
                    session: id,
                    conn: ConnId(conn),
                    peer,
                    local: addr(50000),
                    at: at(10 * conn),
                });
                let sess = s(&m, id);
                assert_eq!(sess.log.len(), before + 1, "{kind:?}");
                let e = sess.log.get(sess.log.last_seq().unwrap()).unwrap();
                assert_eq!(e.event, Some(LogEvent::Opened { local: addr(50000) }));
                assert_eq!(
                    (e.at, e.conn, e.peer),
                    (at(10 * conn), Some(ConnId(conn)), peer)
                );
                m.apply(Event::ConnClosed {
                    session: id,
                    conn: ConnId(conn),
                    reason: reason.clone(),
                    at: at(10 * conn + 1),
                });
                let sess = sm(&mut m, id);
                assert_eq!(sess.log.len(), before + 2, "{kind:?} {reason:?}");
                let last = sess.log.last_seq().unwrap();
                let e = sess.log.get(last).unwrap();
                assert_eq!(e.event, Some(LogEvent::Closed(reason.clone())));
                assert_eq!(
                    (e.at, e.conn, e.peer),
                    (at(10 * conn + 1), Some(ConnId(conn)), peer)
                );
                assert!(e.bytes.is_empty());
                // Shown under the default filter.
                assert_eq!(sess.view.rows(&sess.log).last(), Some(&last));
            }
            let sess = s(&m, id);
            assert_eq!(sess.log.len(), 6);
            assert_eq!(sess.counters, Counters::default(), "{kind:?}");
        }
    }

    /// UDP has no connections; a stray ConnClosed of an unknown connection adds nothing.
    #[test]
    fn no_connection_rows_without_a_tcp_connection() {
        let (mut m, id) = open_model(udp_kind());
        m.apply(conn_opened(id, 1, 40001));
        m.apply(conn_closed(id, 1, CloseReason::ByPeer));
        assert!(s(&m, id).log.is_empty());
        let (mut m, id) = open_model(server_kind());
        m.apply(conn_closed(id, 9, CloseReason::ByPeer));
        assert!(s(&m, id).log.is_empty());
    }

    // ---- apply: Data ----

    #[test]
    fn apply_data_logs_counts_and_shows_rows() {
        let (mut m, id) = open_model(server_kind());
        m.apply(conn_opened(id, 1, 40001));
        m.apply(conn_opened(id, 2, 40002));
        m.apply(data(vec![
            chunk(id, Some(1), 40001, Direction::Rx, 5),
            chunk(id, Some(2), 40002, Direction::Tx, 3),
            chunk(id, Some(1), 40001, Direction::Tx, 2),
        ]));
        let sess = sm(&mut m, id);
        // The two connection rows (1, 2), then the three data rows (ARCHITECTURE §12.6).
        assert_eq!(sess.log.len(), 5);
        assert_eq!(
            sess.counters,
            Counters {
                rx_bytes: 5,
                tx_bytes: 5,
                rx_chunks: 1,
                tx_chunks: 2
            }
        );
        assert_eq!(
            sess.conns[0].counters,
            Counters {
                rx_bytes: 5,
                tx_bytes: 2,
                rx_chunks: 1,
                tx_chunks: 1
            }
        );
        assert_eq!(
            sess.conns[1].counters,
            Counters {
                rx_bytes: 0,
                tx_bytes: 3,
                rx_chunks: 0,
                tx_chunks: 1
            }
        );
        assert_eq!(sess.view.rows(&sess.log), &[1, 2, 3, 4, 5]);
        // TCP data does not touch last_rx_peer.
        assert_eq!(sess.last_rx_peer, None);
    }

    #[test]
    fn apply_data_adds_only_rows_that_pass_filter() {
        let (mut m, id) = open_model(server_kind());
        m.apply(conn_opened(id, 1, 40001));
        sm(&mut m, id).view.dir = DirFilter::Rx;
        m.apply(data(vec![
            chunk(id, Some(1), 40001, Direction::Tx, 1),
            chunk(id, Some(1), 40001, Direction::Rx, 1),
        ]));
        let sess = sm(&mut m, id);
        // The connection row (1) was pushed under All, before the filter changed; of the data
        // rows (2 Tx, 3 Rx) only the Rx one is added (ARCHITECTURE §12.6).
        assert_eq!(sess.log.len(), 3);
        assert_eq!(sess.view.rows(&sess.log), &[1, 3]);
    }

    #[test]
    fn apply_data_routes_chunks_by_session() {
        let mut m = Model::new(CAP);
        m.open_session(udp_kind());
        m.open_session(udp_kind());
        let (a, b) = (SessionId(1), SessionId(2));
        m.apply(data(vec![
            chunk(a, None, 7000, Direction::Rx, 1),
            chunk(b, None, 7001, Direction::Rx, 2),
            chunk(SessionId(99), None, 7002, Direction::Rx, 3),
        ]));
        assert_eq!(s(&m, a).log.len(), 1);
        assert_eq!(s(&m, b).log.len(), 1);
        assert_eq!(s(&m, b).counters.rx_bytes, 2);
    }

    // ---- apply: SendDone ----

    #[test]
    fn apply_send_done_completed_clears_matching_active_send() {
        let (mut m, id) = open_model(client_kind());
        sm(&mut m, id).active_send = Some(SendId(4));
        m.apply(send_done(id, 3, SendOutcome::Completed));
        assert_eq!(s(&m, id).active_send, Some(SendId(4)));
        m.apply(send_done(id, 4, SendOutcome::Completed));
        assert_eq!(s(&m, id).active_send, None);
        assert!(m.notices.is_empty());
    }

    #[test]
    fn apply_send_done_cancelled_clears_active_send() {
        let (mut m, id) = open_model(client_kind());
        sm(&mut m, id).active_send = Some(SendId(4));
        m.apply(send_done(id, 4, SendOutcome::Cancelled));
        assert_eq!(s(&m, id).active_send, None);
        assert!(m.notices.is_empty());
    }

    #[test]
    fn apply_send_done_failed_adds_error_notice() {
        let (mut m, id) = open_model(client_kind());
        sm(&mut m, id).active_send = Some(SendId(4));
        m.apply(send_done(
            id,
            4,
            SendOutcome::Failed(err(ErrorCode::DataTooLarge)),
        ));
        assert_eq!(s(&m, id).active_send, None);
        assert_eq!(
            notice_summary(&m),
            [(Some(id), NoticeLevel::Error, ErrorCode::DataTooLarge)]
        );
    }

    // ---- apply: Notice ----

    #[test]
    fn apply_notice_adds_warning() {
        let (mut m, id) = open_model(udp_kind());
        m.apply(Event::Notice {
            session: Some(id),
            error: err(ErrorCode::PeerUnreachable),
        });
        m.apply(Event::Notice {
            session: None,
            error: err(ErrorCode::Io),
        });
        assert_eq!(
            notice_summary(&m),
            [
                (Some(id), NoticeLevel::Warning, ErrorCode::PeerUnreachable),
                (None, NoticeLevel::Warning, ErrorCode::Io)
            ]
        );
    }

    // ---- apply: unknown and removed sessions ----

    fn every_event_for(id: SessionId) -> Vec<Event> {
        vec![
            open_ev(id),
            conn_opened(id, 1, 40001),
            data(vec![chunk(id, Some(1), 40001, Direction::Rx, 4)]),
            conn_closed(id, 1, CloseReason::Failed(err(ErrorCode::ConnectionReset))),
            send_done(id, 1, SendOutcome::Failed(err(ErrorCode::QueueFull))),
            Event::Notice {
                session: Some(id),
                error: err(ErrorCode::Io),
            },
            closed_ev(id, CloseReason::Failed(err(ErrorCode::Io))),
        ]
    }

    #[test]
    fn apply_ignores_events_of_unknown_session() {
        let (mut m, id) = open_model(server_kind());
        for ev in every_event_for(SessionId(42)) {
            m.apply(ev);
        }
        assert!(m.notices.is_empty());
        assert_eq!(m.sessions.len(), 1);
        let sess = s(&m, id);
        assert!(sess.conns.is_empty());
        assert!(sess.log.is_empty());
        assert_eq!(sess.state, SessionState::Open { local: addr(5000) });
    }

    #[test]
    fn apply_ignores_events_of_removed_tab() {
        let mut m = Model::new(CAP);
        m.open_session(server_kind());
        m.open_session(server_kind());
        let (gone, kept) = (SessionId(1), SessionId(2));
        m.apply(open_ev(gone));
        m.apply(open_ev(kept));
        assert_eq!(m.remove_tab(gone), Some(Command::Close { session: gone }));
        for ev in every_event_for(gone) {
            m.apply(ev);
        }
        assert!(m.session(gone).is_none());
        assert_eq!(m.sessions.len(), 1);
        assert!(m.notices.is_empty());
        assert!(s(&m, kept).log.is_empty());
        assert!(s(&m, kept).conns.is_empty());
    }

    // ---- scenes ----

    #[test]
    fn scene_tcp_server_two_conns() {
        let (mut m, id) = open_model(server_kind());
        m.apply(conn_opened(id, 1, 40001));
        m.apply(conn_opened(id, 2, 40002));
        assert_eq!(conn_ids(&m, id), [1, 2]);

        m.apply(data(vec![
            chunk(id, Some(1), 40001, Direction::Rx, 4),
            chunk(id, Some(2), 40002, Direction::Rx, 6),
        ]));
        assert_eq!(s(&m, id).counters.rx_bytes, 10);
        assert_eq!(s(&m, id).conns[1].counters.rx_bytes, 6);

        // The target is conn 1; conn 2 closing leaves it.
        sm(&mut m, id).composer.target = ComposeTarget::Conn(ConnId(1));
        m.apply(conn_closed(id, 2, CloseReason::ByPeer));
        assert_eq!(conn_ids(&m, id), [1]);
        assert_eq!(s(&m, id).composer.target, ComposeTarget::Conn(ConnId(1)));

        // Conn 1 closing turns the target to AllConns.
        m.apply(conn_closed(id, 1, CloseReason::ByPeer));
        assert!(s(&m, id).conns.is_empty());
        assert_eq!(s(&m, id).composer.target, ComposeTarget::AllConns);

        m.apply(closed_ev(id, CloseReason::ByUser));
        assert!(is_closed(&m, id));
        // Two data rows and a row for each of the two opens and two closes (ARCHITECTURE §12.6).
        assert_eq!(s(&m, id).log.len(), 6);
        assert!(m.notices.is_empty());
    }

    #[test]
    fn scene_udp_rx_sets_last_rx_peer() {
        let (mut m, id) = open_model(udp_kind());
        assert_eq!(s(&m, id).last_rx_peer, None);
        m.apply(data(vec![chunk(id, None, 7000, Direction::Rx, 1)]));
        assert_eq!(s(&m, id).last_rx_peer, Some(addr(7000)));
        // Tx does not change it.
        m.apply(data(vec![chunk(id, None, 7001, Direction::Tx, 1)]));
        assert_eq!(s(&m, id).last_rx_peer, Some(addr(7000)));
        m.apply(data(vec![
            chunk(id, None, 7002, Direction::Rx, 1),
            chunk(id, None, 7003, Direction::Rx, 1),
        ]));
        assert_eq!(s(&m, id).last_rx_peer, Some(addr(7003)));
    }

    #[test]
    fn scene_reopen_clears_conns_and_local_keeps_log_and_counters() {
        let (mut m, id) = open_model(server_kind());
        m.apply(conn_opened(id, 1, 40001));
        m.apply(data(vec![chunk(id, Some(1), 40001, Direction::Rx, 3)]));
        assert_eq!(m.reopen(id), None); // still open
        m.apply(closed_ev(id, CloseReason::ByPeer));
        // Put a stale conn back to see that reopen clears it.
        sm(&mut m, id).conns.push(ConnModel {
            id: ConnId(9),
            peer: addr(40009),
            local: addr(5000),
            opened_at: T0,
            counters: Counters::default(),
            tls: None,
        });

        assert_eq!(
            m.reopen(id),
            Some(Command::Open {
                session: id,
                kind: server_kind()
            })
        );
        let sess = sm(&mut m, id);
        assert_eq!(sess.state, SessionState::Opening);
        assert!(sess.conns.is_empty());
        assert_eq!(sess.local, None);
        // The connection row (1) and the data row (2) stay (ARCHITECTURE §12.6).
        assert_eq!(sess.log.len(), 2);
        assert_eq!(sess.counters.rx_bytes, 3);
        assert_eq!(sess.view.rows(&sess.log), &[1, 2]);
    }

    #[test]
    fn reopen_unknown_session_is_none() {
        let mut m = Model::new(CAP);
        assert_eq!(m.reopen(SessionId(1)), None);
    }

    #[test]
    fn reopen_while_opening_is_none() {
        let mut m = Model::new(CAP);
        m.open_session(client_kind());
        assert_eq!(m.reopen(SessionId(1)), None);
        assert_eq!(s(&m, SessionId(1)).state, SessionState::Opening);
    }

    // ---- close_session ----

    #[test]
    fn close_session_only_when_not_closed() {
        let mut m = Model::new(CAP);
        m.open_session(client_kind());
        let id = SessionId(1);
        // Opening
        assert_eq!(m.close_session(id), Some(Command::Close { session: id }));
        m.apply(open_ev(id));
        assert_eq!(m.close_session(id), Some(Command::Close { session: id }));
        // The state changes only when Closed arrives.
        assert_eq!(s(&m, id).state, SessionState::Open { local: addr(5000) });
        m.apply(closed_ev(id, CloseReason::ByUser));
        assert_eq!(m.close_session(id), None);
        assert_eq!(m.close_session(SessionId(7)), None);
    }

    // ---- remove_tab ----

    #[test]
    fn scene_remove_tab_moves_active_right_then_left() {
        let mut m = Model::new(CAP);
        for _ in 0..3 {
            m.open_session(client_kind());
        }
        m.active = Some(SessionId(2));
        m.remove_tab(SessionId(2));
        assert_eq!(m.active, Some(SessionId(3))); // right neighbour
        m.remove_tab(SessionId(3));
        assert_eq!(m.active, Some(SessionId(1))); // no right one: left
        m.remove_tab(SessionId(1));
        assert_eq!(m.active, None);
        assert!(m.sessions.is_empty());
    }

    #[test]
    fn remove_tab_returns_close_only_when_not_closed() {
        let mut m = Model::new(CAP);
        m.open_session(client_kind());
        m.open_session(client_kind());
        m.apply(closed_ev(SessionId(1), CloseReason::ByUser));
        assert_eq!(m.remove_tab(SessionId(1)), None);
        assert_eq!(
            m.remove_tab(SessionId(2)),
            Some(Command::Close {
                session: SessionId(2)
            })
        );
        assert!(m.sessions.is_empty());
        assert_eq!(m.remove_tab(SessionId(2)), None);
    }

    #[test]
    fn remove_tab_of_inactive_tab_keeps_active() {
        let mut m = Model::new(CAP);
        for _ in 0..3 {
            m.open_session(client_kind());
        }
        assert_eq!(m.active, Some(SessionId(3)));
        m.remove_tab(SessionId(1));
        assert_eq!(m.active, Some(SessionId(3)));
    }

    #[test]
    fn session_ids_are_not_reused_after_remove_tab() {
        let mut m = Model::new(CAP);
        m.open_session(client_kind());
        m.remove_tab(SessionId(1));
        let Command::Open { session, .. } = m.open_session(client_kind()) else {
            panic!("open_session must return Open");
        };
        assert_eq!(session, SessionId(2));
    }

    // ---- build_send ----

    fn sent(cmd: Command) -> (SendId, SendTarget, Vec<u8>, Option<Repeat>) {
        match cmd {
            Command::Send {
                send,
                target,
                data,
                repeat,
                ..
            } => (send, target, data, repeat),
            other => panic!("expected Send, got {other:?}"),
        }
    }

    #[test]
    fn build_send_tcp_client_targets_all_conns() {
        let (mut m, id) = open_model(client_kind());
        let c = &mut sm(&mut m, id).composer;
        c.input = "hi".to_string();
        c.line_ending = LineEnding::CrLf;
        let cmd = m.build_send(id).expect("sendable");
        assert_eq!(
            cmd,
            Command::Send {
                session: id,
                send: SendId(1),
                target: SendTarget::AllConns,
                data: b"hi\r\n".to_vec(),
                repeat: None,
            }
        );
    }

    #[test]
    fn build_send_tcp_server_uses_composer_target() {
        let (mut m, id) = open_model(server_kind());
        m.apply(conn_opened(id, 4, 40004));
        sm(&mut m, id).composer.input = "a".to_string();
        let (_, target, _, _) = sent(m.build_send(id).expect("sendable"));
        assert_eq!(target, SendTarget::AllConns);
        sm(&mut m, id).composer.target = ComposeTarget::Conn(ConnId(4));
        let (_, target, _, _) = sent(m.build_send(id).expect("sendable"));
        assert_eq!(target, SendTarget::Conn(ConnId(4)));
    }

    #[test]
    fn build_send_udp_targets_parsed_remote() {
        let (mut m, id) = open_model(udp_kind());
        let c = &mut sm(&mut m, id).composer;
        c.input = "x".to_string();
        c.udp_remote = " [::1]:7000 ".to_string();
        let (_, target, data, _) = sent(m.build_send(id).expect("sendable"));
        assert_eq!(
            target,
            SendTarget::Datagram("[::1]:7000".parse().expect("valid"))
        );
        assert_eq!(data, b"x");
    }

    #[test]
    fn build_send_not_open() {
        let mut m = Model::new(CAP);
        m.open_session(client_kind());
        let id = SessionId(1);
        sm(&mut m, id).composer.input = "a".to_string();
        assert_eq!(m.build_send(id), Err(ComposeError::NotOpen)); // Opening
        m.apply(closed_ev(id, CloseReason::ByUser));
        assert_eq!(m.build_send(id), Err(ComposeError::NotOpen)); // Closed
        assert_eq!(m.build_send(SessionId(5)), Err(ComposeError::NotOpen)); // unknown
        assert!(s(&m, id).composer.history.is_empty());
    }

    #[test]
    fn build_send_empty() {
        let (mut m, id) = open_model(client_kind());
        assert_eq!(m.build_send(id), Err(ComposeError::Empty));
        let c = &mut sm(&mut m, id).composer;
        c.mode = SendMode::Hex;
        c.input = " : - , ".to_string();
        c.line_ending = LineEnding::CrLf; // not added in Hex
        assert_eq!(m.build_send(id), Err(ComposeError::Empty));
        assert!(s(&m, id).composer.history.is_empty());
    }

    #[test]
    fn build_send_line_ending_alone_is_sendable() {
        let (mut m, id) = open_model(client_kind());
        sm(&mut m, id).composer.line_ending = LineEnding::Lf;
        let (_, _, data, _) = sent(m.build_send(id).expect("sendable"));
        assert_eq!(data, b"\n");
        // An empty input is not put in the history.
        assert!(s(&m, id).composer.history.is_empty());
        assert_eq!(s(&m, id).composer.history_pos, None);
    }

    #[test]
    fn build_send_text_unescapes_and_hex_skips_line_ending() {
        let (mut m, id) = open_model(client_kind());
        let c = &mut sm(&mut m, id).composer;
        c.input = r"a\x00".to_string();
        c.line_ending = LineEnding::Cr;
        let (_, _, data, _) = sent(m.build_send(id).expect("sendable"));
        assert_eq!(data, [0x61, 0x00, 0x0D]);

        let c = &mut sm(&mut m, id).composer;
        c.mode = SendMode::Hex;
        c.input = "48 65".to_string();
        let (_, _, data, _) = sent(m.build_send(id).expect("sendable"));
        assert_eq!(data, [0x48, 0x65]);
    }

    #[test]
    fn build_send_codec_error() {
        let (mut m, id) = open_model(client_kind());
        sm(&mut m, id).composer.input = r"\q".to_string();
        assert_eq!(
            m.build_send(id),
            Err(ComposeError::Codec(CodecError {
                kind: CodecErrorKind::BadEscape,
                pos: 0
            }))
        );
        let c = &mut sm(&mut m, id).composer;
        c.mode = SendMode::Hex;
        c.input = "48 6g".to_string();
        assert_eq!(
            m.build_send(id),
            Err(ComposeError::Codec(CodecError {
                kind: CodecErrorKind::BadHexDigit,
                pos: 4
            }))
        );
        assert!(s(&m, id).composer.history.is_empty());
    }

    #[test]
    fn build_send_addr_error() {
        let (mut m, id) = open_model(udp_kind());
        let c = &mut sm(&mut m, id).composer;
        c.input = "x".to_string();
        c.udp_remote = "127.0.0.1".to_string();
        assert_eq!(
            m.build_send(id),
            Err(ComposeError::Addr(AddrError::BadSocketAddr))
        );
        sm(&mut m, id).composer.udp_remote = "  ".to_string();
        assert_eq!(m.build_send(id), Err(ComposeError::Addr(AddrError::Empty)));
    }

    #[test]
    fn build_send_repeat_range() {
        let (mut m, id) = open_model(client_kind());
        let c = &mut sm(&mut m, id).composer;
        c.input = "x".to_string();
        c.repeat_on = true;
        let bad = [
            (REPEAT_INTERVAL_MS_MIN - 1, 0),
            (REPEAT_INTERVAL_MS_MAX + 1, 0),
            (REPEAT_INTERVAL_MS_DEFAULT, REPEAT_COUNT_MAX + 1),
        ];
        for (interval, count) in bad {
            let c = &mut sm(&mut m, id).composer;
            c.repeat_interval_ms = interval;
            c.repeat_count = count;
            assert_eq!(
                m.build_send(id),
                Err(ComposeError::RepeatRange),
                "{interval} {count}"
            );
        }
        assert_eq!(s(&m, id).active_send, None);

        // Out-of-range values do not matter while repeat is off.
        let c = &mut sm(&mut m, id).composer;
        c.repeat_on = false;
        c.repeat_interval_ms = 0;
        let (_, _, _, repeat) = sent(m.build_send(id).expect("sendable"));
        assert_eq!(repeat, None);
    }

    #[test]
    fn build_send_repeat_bounds_are_accepted_and_set_active_send() {
        let (mut m, id) = open_model(client_kind());
        let c = &mut sm(&mut m, id).composer;
        c.input = "x".to_string();
        c.repeat_on = true;
        let good = [
            (REPEAT_INTERVAL_MS_MIN, 0),
            (REPEAT_INTERVAL_MS_MAX, REPEAT_COUNT_MAX),
        ];
        for (interval, count) in good {
            let c = &mut sm(&mut m, id).composer;
            c.repeat_interval_ms = interval;
            c.repeat_count = count;
            let (send, _, _, repeat) = sent(m.build_send(id).expect("sendable"));
            assert_eq!(
                repeat,
                Some(Repeat {
                    interval_ms: interval,
                    count
                })
            );
            assert_eq!(s(&m, id).active_send, Some(send));
        }
    }

    #[test]
    fn build_send_success_updates_history_and_send_ids() {
        let (mut m, id) = open_model(client_kind());
        sm(&mut m, id).composer.input = "one".to_string();
        let (s1, ..) = sent(m.build_send(id).expect("sendable"));
        let (s2, ..) = sent(m.build_send(id).expect("sendable"));
        assert_eq!((s1, s2), (SendId(1), SendId(2)));
        let c = &s(&m, id).composer;
        assert_eq!(c.history, ["one"]); // same as front: not added again
        assert_eq!(c.input, "one"); // input is kept
        assert_eq!(s(&m, id).active_send, None); // not a repeat

        sm(&mut m, id).composer.input = "two".to_string();
        m.history_prev(id);
        assert_eq!(s(&m, id).composer.history_pos, Some(0));
        let (s3, ..) = sent(m.build_send(id).expect("sendable"));
        assert_eq!(s3, SendId(3));
        let c = &s(&m, id).composer;
        assert_eq!(c.history_pos, None);
        assert_eq!(c.history, ["one"]);
    }

    #[test]
    fn build_send_ids_count_across_sessions() {
        let mut m = Model::new(CAP);
        m.open_session(client_kind());
        m.open_session(client_kind());
        for id in [SessionId(1), SessionId(2)] {
            m.apply(open_ev(id));
            sm(&mut m, id).composer.input = "x".to_string();
        }
        let (a, ..) = sent(m.build_send(SessionId(1)).expect("sendable"));
        let (b, ..) = sent(m.build_send(SessionId(2)).expect("sendable"));
        assert_eq!((a, b), (SendId(1), SendId(2)));
    }

    #[test]
    fn build_send_failure_does_not_use_a_send_id() {
        let (mut m, id) = open_model(client_kind());
        assert_eq!(m.build_send(id), Err(ComposeError::Empty));
        sm(&mut m, id).composer.input = "x".to_string();
        let (send, ..) = sent(m.build_send(id).expect("sendable"));
        assert_eq!(send, SendId(1));
    }

    // ---- cancel_send, disconnect ----

    #[test]
    fn cancel_send_only_with_active_send() {
        let (mut m, id) = open_model(client_kind());
        assert_eq!(m.cancel_send(id), None);
        sm(&mut m, id).active_send = Some(SendId(3));
        assert_eq!(
            m.cancel_send(id),
            Some(Command::CancelSend {
                session: id,
                send: SendId(3)
            })
        );
        // Cleared by SendDone, not by cancel_send.
        assert_eq!(s(&m, id).active_send, Some(SendId(3)));
        assert_eq!(m.cancel_send(SessionId(9)), None);
    }

    #[test]
    fn cancel_send_none_when_closed() {
        let (mut m, id) = open_model(client_kind());
        m.apply(closed_ev(id, CloseReason::ByUser));
        sm(&mut m, id).active_send = Some(SendId(3));
        assert_eq!(m.cancel_send(id), None);
    }

    #[test]
    fn disconnect_none_when_missing_or_closed() {
        let (mut m, id) = open_model(server_kind());
        m.apply(conn_opened(id, 2, 40002));
        assert_eq!(
            m.disconnect(id, ConnId(2)),
            Some(Command::Disconnect {
                session: id,
                conn: ConnId(2)
            })
        );
        assert_eq!(m.disconnect(SessionId(9), ConnId(2)), None);
        m.apply(closed_ev(id, CloseReason::ByUser));
        assert_eq!(m.disconnect(id, ConnId(2)), None);
    }

    // ---- set_log_cap, clear_log ----

    #[test]
    fn set_log_cap_applies_to_all_sessions_and_new_ones() {
        let mut m = Model::new(CAP);
        m.open_session(udp_kind());
        m.open_session(udp_kind());
        let entry = 10 + LOG_ENTRY_OVERHEAD;
        for id in [SessionId(1), SessionId(2)] {
            let chunks = (0..4)
                .map(|_| chunk(id, None, 7000, Direction::Rx, 10))
                .collect();
            m.apply(data(chunks));
        }
        m.set_log_cap(2 * entry);
        for id in [SessionId(1), SessionId(2)] {
            let sess = sm(&mut m, id);
            assert_eq!(sess.log.cap_bytes(), 2 * entry);
            assert_eq!(sess.log.len(), 2);
            assert_eq!(sess.view.rows(&sess.log), &[3, 4]);
            // Statistics are not touched by the cap.
            assert_eq!(sess.counters.rx_chunks, 4);
        }
        m.open_session(udp_kind());
        assert_eq!(s(&m, SessionId(3)).log.cap_bytes(), 2 * entry);
    }

    #[test]
    fn clear_log_empties_log_rows_and_selection_but_keeps_counters() {
        let (mut m, id) = open_model(udp_kind());
        m.apply(data(vec![
            chunk(id, None, 7000, Direction::Rx, 3),
            chunk(id, None, 7000, Direction::Tx, 2),
        ]));
        sm(&mut m, id).view.selected = Some(2);
        m.clear_log(id);
        let sess = sm(&mut m, id);
        assert!(sess.log.is_empty());
        assert!(sess.view.rows(&sess.log).is_empty());
        assert_eq!(sess.view.selected, None);
        assert_eq!(sess.counters.rx_bytes, 3);
        assert_eq!(sess.counters.tx_bytes, 2);

        // New data shows up again after the clear.
        m.apply(data(vec![chunk(id, None, 7000, Direction::Rx, 1)]));
        let sess = sm(&mut m, id);
        assert_eq!(sess.view.rows(&sess.log), &[3]);
        m.clear_log(SessionId(9)); // unknown: no panic
    }

    // ---- history_prev, history_next ----

    #[test]
    fn scene_history_up_down_restores_input() {
        let (mut m, id) = open_model(client_kind());
        for text in ["first", "second", "third"] {
            sm(&mut m, id).composer.input = text.to_string();
            m.build_send(id).expect("sendable");
        }
        assert_eq!(s(&m, id).composer.history, ["third", "second", "first"]);
        sm(&mut m, id).composer.input = "draft".to_string();

        let state = |m: &Model| {
            let c = &s(m, id).composer;
            (c.history_pos, c.input.clone())
        };
        m.history_prev(id);
        assert_eq!(state(&m), (Some(0), "third".to_string()));
        m.history_prev(id);
        assert_eq!(state(&m), (Some(1), "second".to_string()));
        m.history_prev(id);
        assert_eq!(state(&m), (Some(2), "first".to_string()));
        m.history_prev(id); // stops at the oldest
        assert_eq!(state(&m), (Some(2), "first".to_string()));
        m.history_next(id);
        assert_eq!(state(&m), (Some(1), "second".to_string()));
        m.history_next(id);
        assert_eq!(state(&m), (Some(0), "third".to_string()));
        m.history_next(id); // back to the saved input
        assert_eq!(state(&m), (None, "draft".to_string()));
        m.history_next(id); // nothing more
        assert_eq!(state(&m), (None, "draft".to_string()));
    }

    #[test]
    fn history_keys_do_nothing_without_history() {
        let (mut m, id) = open_model(client_kind());
        sm(&mut m, id).composer.input = "draft".to_string();
        m.history_prev(id);
        m.history_next(id);
        let c = &s(&m, id).composer;
        assert_eq!((c.history_pos, c.input.as_str()), (None, "draft"));
        m.history_prev(SessionId(9)); // unknown: no panic
        m.history_next(SessionId(9));
    }

    // ---- log rows through the model ----

    #[test]
    fn scene_rows_after_eviction_pause_and_refilter() {
        let mut m = Model::new(3 * (10 + LOG_ENTRY_OVERHEAD));
        m.open_session(server_kind());
        let id = SessionId(1);
        m.apply(open_ev(id));
        // The two connection rows are 1 and 2; the data rows start at 3 (ARCHITECTURE §12.6).
        m.apply(conn_opened(id, 1, 40001));
        m.apply(conn_opened(id, 2, 40002));
        m.apply(data(vec![
            chunk(id, Some(1), 40001, Direction::Rx, 10), // 3
            chunk(id, Some(2), 40002, Direction::Tx, 10), // 4
            chunk(id, Some(1), 40001, Direction::Tx, 10), // 5
            chunk(id, Some(2), 40002, Direction::Rx, 10), // 6
            chunk(id, Some(1), 40001, Direction::Rx, 10), // 7
        ]));
        // The cap keeps three data entries: 5, 6, 7.
        let sess = sm(&mut m, id);
        assert_eq!(sess.log.first_seq(), Some(5));
        assert_eq!(sess.view.rows(&sess.log), &[5, 6, 7]);

        // Pause at 7; new rows stay hidden, evicted ones still go.
        sess.view.paused_at = Some(7);
        m.apply(data(vec![
            chunk(id, Some(2), 40002, Direction::Tx, 10), // 8
            chunk(id, Some(1), 40001, Direction::Rx, 10), // 9
        ]));
        let sess = sm(&mut m, id);
        assert_eq!(sess.view.rows(&sess.log), &[7]);
        sess.view.paused_at = None;
        assert_eq!(sess.view.rows(&sess.log), &[7, 8, 9]);

        // Change the filter and rebuild.
        sess.view.dir = DirFilter::Rx;
        sess.view.refilter(&sess.log);
        assert_eq!(sess.view.rows(&sess.log), &[7, 9]);
        sess.view.dir = DirFilter::All;
        sess.view.conn = ConnFilter::Conn(ConnId(2));
        sess.view.refilter(&sess.log);
        assert_eq!(sess.view.rows(&sess.log), &[8]);

        // Later data follows the new filter.
        m.apply(data(vec![
            chunk(id, Some(2), 40002, Direction::Rx, 10), // 10
            chunk(id, Some(1), 40001, Direction::Rx, 10), // 11
        ]));
        let sess = sm(&mut m, id);
        assert_eq!(sess.log.first_seq(), Some(9));
        assert_eq!(sess.view.rows(&sess.log), &[10]);
    }

    // ---- extended kinds (ARCHITECTURE §3.2) ----

    use crate::model::rows::PacketRow;
    use sock_core::{
        CaptureConfig, CaptureFilter, CaptureSource, IpFamily, LinkType, PingConfig, PingOutcome,
        RawIpConfig, TlsClientConfig, TlsServerConfig, TlsServerIdentity, TlsVerify, TlsVersions,
    };

    fn tls_client_kind() -> SessionKind {
        let SessionKind::TcpClient(tcp) = client_kind() else {
            unreachable!()
        };
        SessionKind::TlsClient(TlsClientConfig {
            tcp,
            server_name: None,
            verify: TlsVerify::System,
            versions: TlsVersions::Any,
            alpn: Vec::new(),
            identity: None,
        })
    }

    fn tls_server_kind() -> SessionKind {
        let SessionKind::TcpServer(tcp) = server_kind() else {
            unreachable!()
        };
        SessionKind::TlsServer(TlsServerConfig {
            tcp,
            identity: TlsServerIdentity::SelfSigned,
            client_auth: sock_core::TlsClientAuth::None,
            versions: TlsVersions::Any,
            alpn: Vec::new(),
        })
    }

    fn ping_kind() -> SessionKind {
        SessionKind::Ping(PingConfig {
            host: "127.0.0.1".into(),
            family: None,
            interval_ms: 1000,
            count: 5,
            timeout_ms: 2000,
            payload_len: 32,
            ttl: None,
            dont_fragment: false,
        })
    }

    fn raw_kind() -> SessionKind {
        SessionKind::RawIp(RawIpConfig {
            family: IpFamily::V4,
            protocol: 1,
            local: None,
            header_included: false,
            allow_foreign_source: false,
        })
    }

    fn capture_kind() -> SessionKind {
        SessionKind::Capture(CaptureConfig {
            source: CaptureSource::LoopbackV4,
            filter: CaptureFilter::default(),
            promiscuous: false,
            snaplen: 262144,
        })
    }

    fn tls_info(version: &str) -> Box<TlsInfo> {
        Box::new(TlsInfo {
            version: version.into(),
            cipher: "TLS13_AES_256_GCM_SHA384".into(),
            kx_group: None,
            alpn: None,
            sni: None,
            peer_chain: Vec::new(),
            verified: true,
            own_self_signed: None,
        })
    }

    fn ping_result(session: SessionId, seq: u16, outcome: PingOutcome) -> PingResult {
        PingResult {
            session,
            seq,
            at: T0,
            to: "127.0.0.1".parse().unwrap(),
            from: None,
            outcome,
            rtt_us: Some(210),
            ttl: Some(128),
            bytes: 32,
        }
    }

    fn fake_row(p: &CapturedPacket) -> PacketRow {
        PacketRow {
            summary: format!("fake {} bytes", p.data.len()),
            peer: addr(5000),
        }
    }

    fn packet(dir: Option<Direction>, len: usize) -> CapturedPacket {
        CapturedPacket {
            at: T0,
            dir,
            iface: "loopback".into(),
            link: LinkType::Raw,
            data: vec![0x45; len],
            orig_len: len as u32 + 100,
            csum_offloaded: false,
        }
    }

    #[test]
    fn conn_tls_goes_to_its_connection() {
        let (mut m, id) = open_model(tls_client_kind());
        m.apply(conn_opened(id, 1, 443));
        m.apply(Event::ConnTls {
            session: id,
            conn: ConnId(1),
            info: tls_info("TLSv1.3"),
        });
        // An unknown connection or session is ignored.
        m.apply(Event::ConnTls {
            session: id,
            conn: ConnId(2),
            info: tls_info("TLSv1.2"),
        });
        m.apply(Event::ConnTls {
            session: SessionId(99),
            conn: ConnId(1),
            info: tls_info("TLSv1.2"),
        });
        let c = &s(&m, id).conns[0];
        assert_eq!(c.tls.as_ref().map(|i| i.version.as_str()), Some("TLSv1.3"));
        // One row says what the handshake gave: a summary row of that connection, no data, no
        // direction; an unknown connection adds none.
        let sess = s(&m, id);
        let rows: Vec<_> = sess.log.iter().filter(|e| e.event.is_none()).collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].conn, Some(ConnId(1)));
        assert!(rows[0].bytes.is_empty());
        assert!(
            rows[0]
                .summary
                .as_deref()
                .is_some_and(|t| t.contains("TLSv1.3"))
        );
        assert_eq!(sess.view.summary_seqs, [rows[0].seq]);
    }

    #[test]
    fn tls_server_conn_failure_warns_like_tcp_server() {
        let (mut m, id) = open_model(tls_server_kind());
        m.apply(conn_closed(
            id,
            4,
            CloseReason::Failed(err(ErrorCode::TlsHandshake)),
        ));
        assert_eq!(
            notice_summary(&m),
            vec![(Some(id), NoticeLevel::Warning, ErrorCode::TlsHandshake)]
        );
        let (mut m, id) = open_model(tls_client_kind());
        m.apply(conn_closed(
            id,
            4,
            CloseReason::Failed(err(ErrorCode::TlsHandshake)),
        ));
        assert!(m.notices.is_empty());
    }

    #[test]
    fn ping_results_become_rx_rows_with_a_summary() {
        let (mut m, id) = open_model(ping_kind());
        let mut reply = ping_result(id, 3, PingOutcome::Reply);
        reply.from = Some("127.0.0.1".parse().unwrap());
        m.apply(Event::Ping(vec![
            reply,
            ping_result(id, 4, PingOutcome::Timeout),
            ping_result(SessionId(99), 5, PingOutcome::Timeout),
        ]));
        let sess = sm(&mut m, id);
        assert_eq!(sess.log.len(), 2);
        let e = sess.log.get(1).unwrap();
        assert_eq!(e.dir, Direction::Rx);
        assert_eq!(e.peer, "127.0.0.1:0".parse().unwrap());
        assert!(e.bytes.is_empty());
        assert_eq!(e.packet, None);
        assert_eq!(
            e.summary.as_deref(),
            Some("reply from 127.0.0.1 seq=3 time=0.21 ms ttl=128")
        );
        assert_eq!(
            sess.log.get(2).unwrap().summary.as_deref(),
            Some("timeout seq=4")
        );
        assert_eq!(sess.view.rows(&sess.log), &[1, 2]);
        assert_eq!((sess.ping.sent, sess.ping.replies), (2, 1));
        // Bytes counters stay for data; the ping numbers are in `ping`.
        assert_eq!(sess.counters, Counters::default());
    }

    #[test]
    fn packets_become_rows_with_meta_and_count_as_traffic() {
        let (mut m, id) = open_model(capture_kind());
        m.set_packet_summarizer(fake_row);
        m.apply(Event::Packets {
            session: id,
            packets: vec![
                packet(Some(Direction::Tx), 40),
                packet(None, 60),
                packet(Some(Direction::Rx), 20),
            ],
        });
        let sess = sm(&mut m, id);
        assert_eq!(sess.log.len(), 3);
        let e = sess.log.get(2).unwrap();
        assert_eq!(e.dir, Direction::Rx);
        assert_eq!(e.bytes.len(), 60);
        assert_eq!(e.peer, addr(5000));
        assert_eq!(e.summary.as_deref(), Some("fake 60 bytes"));
        let meta = e.packet.unwrap();
        assert!(!meta.dir_known);
        assert_eq!((meta.link, meta.orig_len), (LinkType::Raw, 160));
        assert!(sess.log.get(1).unwrap().packet.unwrap().dir_known);
        assert_eq!(sess.counters.tx_bytes, 40);
        assert_eq!(sess.counters.rx_bytes, 80);
        // The direction filter leaves out the packet of unknown direction.
        sess.view.dir = DirFilter::Rx;
        sess.view.refilter(&sess.log);
        assert_eq!(sess.view.rows(&sess.log), &[3]);
    }

    #[test]
    fn capture_stats_are_kept() {
        let (mut m, id) = open_model(capture_kind());
        assert_eq!(s(&m, id).capture, None);
        m.apply(Event::CaptureStats {
            session: id,
            kernel_dropped: Some(3),
            app_dropped: 7,
        });
        assert_eq!(
            s(&m, id).capture,
            Some(CaptureCounts {
                kernel_dropped: Some(3),
                app_dropped: 7
            })
        );
    }

    #[test]
    fn build_send_tls_follows_tcp() {
        let (mut m, id) = open_model(tls_client_kind());
        sm(&mut m, id).composer.input = "a".into();
        let (_, target, _, _) = sent(m.build_send(id).unwrap());
        assert_eq!(target, SendTarget::AllConns);
        let (mut m, id) = open_model(tls_server_kind());
        sm(&mut m, id).composer.input = "a".into();
        sm(&mut m, id).composer.target = ComposeTarget::Conn(ConnId(5));
        let (_, target, _, _) = sent(m.build_send(id).unwrap());
        assert_eq!(target, SendTarget::Conn(ConnId(5)));
    }

    #[test]
    fn build_send_raw_targets_the_host() {
        let (mut m, id) = open_model(raw_kind());
        sm(&mut m, id).composer.input = "45".into();
        sm(&mut m, id).composer.mode = SendMode::Hex;
        let (_, target, data, _) = sent(m.build_send(id).unwrap());
        assert_eq!(target, SendTarget::Host("127.0.0.1".parse().unwrap()));
        assert_eq!(data, vec![0x45]);
        sm(&mut m, id).composer.raw_remote = "[::1]".into();
        let (_, target, _, _) = sent(m.build_send(id).unwrap());
        assert_eq!(target, SendTarget::Host("::1".parse().unwrap()));
        sm(&mut m, id).composer.raw_remote = "127.0.0.1:80".into();
        assert!(matches!(m.build_send(id), Err(ComposeError::Host(_))));
        sm(&mut m, id).composer.raw_remote = " ".into();
        assert_eq!(m.build_send(id), Err(ComposeError::Host(AddrError::Empty)));
    }

    #[test]
    fn raw_rx_sets_last_rx_peer() {
        let (mut m, id) = open_model(raw_kind());
        m.apply(data(vec![chunk(id, None, 0, Direction::Rx, 20)]));
        assert_eq!(s(&m, id).last_rx_peer, Some(addr(0)));
    }

    #[test]
    fn ping_and_capture_send_nothing() {
        for kind in [ping_kind(), capture_kind()] {
            let (mut m, id) = open_model(kind);
            sm(&mut m, id).composer.input = "a".into();
            assert_eq!(m.build_send(id), Err(ComposeError::NotSendable));
        }
        // NotOpen comes first.
        let mut m = Model::new(CAP);
        let Command::Open { session, .. } = m.open_session(ping_kind()) else {
            panic!()
        };
        assert_eq!(m.build_send(session), Err(ComposeError::NotOpen));
    }

    // ---- ping runs and raw IP rows (ARCHITECTURE §12.6) ----

    /// `n` reply results of seq 1.. for `id`.
    fn replies(id: SessionId, first: u16, n: u16) -> Event {
        Event::Ping(
            (first..first + n)
                .map(|seq| {
                    let mut r = ping_result(id, seq, PingOutcome::Reply);
                    r.from = Some(r.to);
                    r
                })
                .collect(),
        )
    }

    /// Both language texts of the run summary with round trips of 0.21 ms (the fake results).
    fn run_summary(sent: &str, received: &str, loss: &str) -> [String; 2] {
        let fill = |list: &[(&str, &'static str)]| {
            let v = list
                .iter()
                .find(|(k, _)| *k == "log.ping_stats_rtt")
                .map(|(_, v)| *v)
                .unwrap();
            [
                ("sent", sent),
                ("received", received),
                ("loss", loss),
                ("min", "0.21"),
                ("avg", "0.21"),
                ("max", "0.21"),
            ]
            .iter()
            .fold(v.to_owned(), |s, (k, x)| s.replace(&format!("{{{k}}}"), x))
        };
        [fill(crate::i18n::log::KO), fill(crate::i18n::log::EN)]
    }

    /// The run's summary row has no direction: in All only, not in Rx or Tx; result rows stay Rx
    /// (GM-31).
    #[test]
    fn the_ping_summary_row_is_in_neither_rx_nor_tx() {
        use crate::model::DirFilter;
        let (mut m, id) = open_model(ping_kind()); // count 5
        m.apply(replies(id, 1, 5));
        let sess = sm(&mut m, id);
        assert_eq!(sess.view.summary_seqs, [6]);
        assert_eq!(sess.view.rows(&sess.log), &[1, 2, 3, 4, 5, 6]);
        for (dir, want) in [
            (DirFilter::Rx, vec![1, 2, 3, 4, 5]),
            (DirFilter::Tx, vec![]),
            (DirFilter::All, vec![1, 2, 3, 4, 5, 6]),
        ] {
            sess.view.dir = dir;
            sess.view.refilter(&sess.log);
            assert_eq!(sess.view.rows(&sess.log), want.as_slice(), "{dir:?}");
        }
        assert_eq!(sess.log.get(1).unwrap().dir, Direction::Rx);
    }

    /// Results = count (the engine session still open) is "finished", with one summary row at the
    /// end of the log (ARCHITECTURE §12.6).
    #[test]
    fn a_ping_run_finishes_at_its_count_with_one_summary_row() {
        let (mut m, id) = open_model(ping_kind()); // count 5
        m.apply(replies(id, 1, 4));
        assert!(!s(&m, id).ping_finished());
        assert_eq!(s(&m, id).log.len(), 4);

        m.apply(replies(id, 5, 1));
        let sess = sm(&mut m, id);
        assert!(sess.ping_finished());
        assert!(matches!(sess.state, SessionState::Open { .. }));
        assert_eq!(sess.log.len(), 6, "five results and the summary");
        let last = sess.log.get(6).unwrap();
        let text = last.summary.clone().unwrap();
        assert!(
            run_summary("5", "5", "0").contains(&text),
            "{text} vs {:?}",
            run_summary("5", "5", "0")
        );
        assert_eq!(last.peer, "127.0.0.1:0".parse().unwrap());
        assert!(last.bytes.is_empty());
        assert_eq!(sess.view.rows(&sess.log).last(), Some(&6), "shown");

        // A late result adds no second summary.
        m.apply(replies(id, 6, 1));
        assert_eq!(s(&m, id).log.len(), 7);
        assert!(s(&m, id).ping_finished());

        // Closed is closed, not finished.
        m.apply(closed_ev(id, CloseReason::ByUser));
        assert!(!s(&m, id).ping_finished());

        // Reopen: a new run with its own count and summary; the totals stay (ARCHITECTURE §11.2).
        m.reopen(id).unwrap();
        m.apply(open_ev(id));
        assert!(!s(&m, id).ping_finished());
        assert_eq!(s(&m, id).ping.sent, 6);
        m.apply(replies(id, 1, 5));
        assert!(s(&m, id).ping_finished());
        let sess = s(&m, id);
        let text = sess
            .log
            .get(sess.log.last_seq().unwrap())
            .unwrap()
            .summary
            .clone();
        assert!(run_summary("5", "5", "0").contains(&text.unwrap()));
        assert_eq!(sess.ping.sent, 11);
    }

    #[test]
    fn a_ping_without_count_and_other_kinds_never_finish() {
        let SessionKind::Ping(mut c) = ping_kind() else {
            unreachable!()
        };
        c.count = 0;
        let (mut m, id) = open_model(SessionKind::Ping(c));
        m.apply(replies(id, 1, 20));
        assert!(!s(&m, id).ping_finished());
        assert_eq!(s(&m, id).log.len(), 20, "no summary row");
        let (m, id) = open_model(server_kind());
        assert!(!s(&m, id).ping_finished());
        // Still opening: not finished.
        let mut m = Model::new(CAP);
        let Command::Open { session, .. } = m.open_session(ping_kind()) else {
            panic!()
        };
        assert!(!s(&m, session).ping_finished());
    }

    #[test]
    fn raw_ip_shows_hex_first_and_summarizes_receives() {
        let (mut m, id) = open_model(raw_kind());
        assert_eq!(s(&m, id).view.mode, ViewMode::Hex);
        assert_eq!(
            open_model(udp_kind()).0.sessions[0].view.mode,
            ViewMode::Text
        );
        // An ICMP echo reply with its IPv4 header, and a sent one.
        let mut icmp = vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x03];
        let c = sock_core::checksum::internet_checksum(&icmp);
        icmp[2..4].copy_from_slice(&c.to_be_bytes());
        let mut ip = vec![
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 127, 0, 0, 1,
            127, 0, 0, 1,
        ];
        let csum = sock_core::checksum::ipv4_header_checksum(&ip);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());
        ip.extend_from_slice(&icmp);
        let mut rx = chunk(id, None, 0, Direction::Rx, 0);
        rx.bytes = ip.clone();
        let mut tx = chunk(id, None, 0, Direction::Tx, 0);
        tx.bytes = icmp;
        m.apply(data(vec![rx, tx]));
        let sess = s(&m, id);
        let e = sess.log.get(1).unwrap();
        assert_eq!(
            e.summary.as_deref(),
            Some("ICMP 127.0.0.1 → 127.0.0.1 echo reply id=1 seq=3")
        );
        assert_eq!(e.bytes, ip);
        assert_eq!(sess.log.get(2).unwrap().summary, None, "only receives");
        assert_eq!(sess.counters.rx_bytes, 28);
        assert_eq!(sess.last_rx_peer, Some(addr(0)));
    }

    fn refused() -> CloseReason {
        CloseReason::Failed(err(ErrorCode::ConnectRefused))
    }

    /// RULES LOG-5: a TCP or TLS client that fails while Opening gets one connect-failed row (no
    /// connection, the configured peer, the error); one that fails after it was Open does not.
    #[test]
    fn a_failed_connect_adds_one_row_for_tcp_and_tls_clients() {
        for kind in [client_kind(), tls_client_kind()] {
            let mut m = Model::new(CAP);
            let Command::Open { session: id, .. } = m.open_session(kind.clone()) else {
                panic!("open_session must return Open");
            };
            m.apply(closed_ev(id, refused()));
            let sess = sm(&mut m, id);
            assert_eq!(sess.log.len(), 1, "{kind:?}");
            let e = sess.log.get(1).unwrap();
            assert_eq!(
                e.event,
                Some(LogEvent::ConnectFailed(err(ErrorCode::ConnectRefused)))
            );
            assert_eq!((e.conn, e.peer, e.at), (None, addr(5000), T0));
            assert_eq!(
                sess.view.rows(&sess.log),
                &[1],
                "shown under the default filter"
            );
            // The toast and the state are as before.
            assert!(matches!(sess.state, SessionState::Closed { .. }));
            assert_eq!(m.notices.len(), 1);
            // Reopening and failing again: a second row.
            m.reopen(id).unwrap();
            m.apply(closed_ev(id, refused()));
            assert_eq!(s(&m, id).log.len(), 2);
            // Open, then a failure: no connect-failed row.
            m.reopen(id).unwrap();
            m.apply(open_ev(id));
            m.apply(closed_ev(id, refused()));
            assert_eq!(s(&m, id).log.len(), 2, "{kind:?}");
        }
    }

    #[test]
    fn a_failed_open_of_other_kinds_adds_no_connect_failed_row() {
        for kind in [udp_kind(), server_kind(), tls_server_kind()] {
            let mut m = Model::new(CAP);
            let Command::Open { session: id, .. } = m.open_session(kind.clone()) else {
                panic!("open_session must return Open");
            };
            m.apply(closed_ev(id, refused()));
            assert_eq!(s(&m, id).log.len(), 0, "{kind:?}");
        }
        // A client closed by the user while Opening is no failure either.
        let mut m = Model::new(CAP);
        let Command::Open { session: id, .. } = m.open_session(client_kind()) else {
            panic!("open_session must return Open");
        };
        m.apply(closed_ev(id, CloseReason::ByUser));
        assert_eq!(s(&m, id).log.len(), 0);
    }

    /// The configuration check fails before any connect attempt: no row. A host name target has
    /// no peer on its row (the unspecified address, port 0).
    #[test]
    fn a_config_check_failure_adds_no_row_and_a_host_name_has_no_peer() {
        let mut m = Model::new(CAP);
        let Command::Open { session: id, .. } = m.open_session(client_kind()) else {
            panic!("open_session must return Open");
        };
        let checked = CloseReason::Failed(CoreError {
            code: ErrorCode::Io,
            message: "open session 1: connect timeout 0 ms is outside 1..=2".to_string(),
        });
        m.apply(closed_ev(id, checked));
        assert_eq!(s(&m, id).log.len(), 0);

        let SessionKind::TcpClient(mut cfg) = client_kind() else {
            unreachable!()
        };
        cfg.host = "example.invalid".to_string();
        let Command::Open { session: id, .. } = m.open_session(SessionKind::TcpClient(cfg)) else {
            panic!("open_session must return Open");
        };
        m.apply(closed_ev(id, refused()));
        let e = s(&m, id).log.get(1).unwrap();
        assert!(matches!(e.event, Some(LogEvent::ConnectFailed(_))));
        assert_eq!(e.peer, SocketAddr::from(([0, 0, 0, 0], 0)));
    }
}
