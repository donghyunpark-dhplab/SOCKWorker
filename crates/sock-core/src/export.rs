//! Log export to text (ARCHITECTURE §7.1).

use std::fmt::Write as _;
use std::time::SystemTime;

use crate::codec::{to_hex, to_text_escaped};
use crate::logbuf::{LogEntry, LogEvent};
use crate::types::Direction;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Text,
    Hex,
}

/// A sentence for the content column, kept on one line: tabs and line breaks become spaces.
fn one_line(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], " ")
}

/// First line `# {header}`, then one tab-separated line per entry. Lines end with LF.
///
/// A connection row (ARCHITECTURE §7.1) is `{time}\t-\t{peer}\t{#conn}\t0\t{fmt_event(event)}`. A
/// row without bytes that has a summary (a ping result) puts the summary in the content column, in
/// Text and Hex alike. Rows with bytes are written from their bytes.
pub fn export_log<'a>(
    entries: impl Iterator<Item = &'a LogEntry>,
    format: ExportFormat,
    header: &str,
    fmt_time: &dyn Fn(SystemTime) -> String,
    fmt_event: &dyn Fn(&LogEvent) -> String,
) -> String {
    let mut out = format!("# {header}\n");
    for e in entries {
        let dir = match (&e.event, e.dir) {
            (Some(_), _) => "-",
            (None, Direction::Rx) => "RX",
            (None, Direction::Tx) => "TX",
        };
        let conn = match e.conn {
            Some(c) => format!("#{}", c.0),
            None => "-".to_string(),
        };
        // No peer: a row without a connection whose address is unspecified with port 0 (a failed
        // connect to a host name, ARCHITECTURE §12.6).
        let peer = if e.conn.is_none() && e.peer.ip().is_unspecified() && e.peer.port() == 0 {
            "-".to_string()
        } else {
            e.peer.to_string()
        };
        let content = match (&e.event, &e.summary, format) {
            (Some(event), _, _) => one_line(&fmt_event(event)),
            (None, Some(summary), _) if e.bytes.is_empty() => one_line(summary),
            (None, _, ExportFormat::Text) => to_text_escaped(&e.bytes),
            (None, _, ExportFormat::Hex) => to_hex(&e.bytes),
        };
        // Writing to a String never fails.
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}",
            fmt_time(e.at),
            dir,
            peer,
            conn,
            e.bytes.len(),
            content
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ConnId;
    use std::time::UNIX_EPOCH;

    fn entry(conn: Option<ConnId>, dir: Direction, bytes: &[u8]) -> LogEntry {
        LogEntry {
            seq: 1,
            at: UNIX_EPOCH,
            conn,
            peer: "127.0.0.1:5000".parse().unwrap(),
            dir,
            bytes: bytes.to_vec(),
            summary: None,
            packet: None,
            event: None,
        }
    }

    fn fmt_t(_: SystemTime) -> String {
        "T".to_string()
    }

    /// The test's own sentences; the app passes the dictionary's.
    fn fmt_e(e: &LogEvent) -> String {
        match e {
            LogEvent::Opened { local } => format!("open {local}"),
            LogEvent::Closed(_) => "closed".to_string(),
            LogEvent::ConnectFailed(_) => "connect failed".to_string(),
        }
    }

    #[test]
    fn export_no_entries_header_only() {
        let out = export_log(
            std::iter::empty(),
            ExportFormat::Text,
            "SockWorker log",
            &fmt_t,
            &fmt_e,
        );
        assert_eq!(out, "# SockWorker log\n");
    }

    #[test]
    fn export_text_entry() {
        let e = entry(Some(ConnId(3)), Direction::Rx, &[0x68, 0x69, 0x0D, 0x0A]);
        let out = export_log([&e].into_iter(), ExportFormat::Text, "H", &fmt_t, &fmt_e);
        assert_eq!(out, "# H\nT\tRX\t127.0.0.1:5000\t#3\t4\thi\\r\\n\n");
    }

    #[test]
    fn export_hex_entry() {
        let e = entry(Some(ConnId(3)), Direction::Rx, &[0x68, 0x69, 0x0D, 0x0A]);
        let out = export_log([&e].into_iter(), ExportFormat::Hex, "H", &fmt_t, &fmt_e);
        assert_eq!(out, "# H\nT\tRX\t127.0.0.1:5000\t#3\t4\t68 69 0D 0A\n");
    }

    #[test]
    fn export_no_conn_tx() {
        let e = entry(None, Direction::Tx, b"a");
        let out = export_log([&e].into_iter(), ExportFormat::Text, "H", &fmt_t, &fmt_e);
        let second = out.split_inclusive('\n').nth(1).unwrap();
        let cols: Vec<&str> = second.trim_end_matches('\n').split('\t').collect();
        assert_eq!(cols[1], "TX");
        assert_eq!(cols[3], "-");
        assert_eq!(second, "T\tTX\t127.0.0.1:5000\t-\t1\ta\n");
        assert!(out.ends_with('\n'));
    }

    #[test]
    fn export_multiple_entries_in_order() {
        let a = entry(None, Direction::Rx, b"a");
        let b = entry(None, Direction::Tx, b"b");
        let out = export_log(
            [&a, &b].into_iter(),
            ExportFormat::Text,
            "H",
            &fmt_t,
            &fmt_e,
        );
        assert_eq!(out.lines().count(), 3);
        assert!(out.lines().nth(1).unwrap().ends_with("\ta"));
        assert!(out.lines().nth(2).unwrap().ends_with("\tb"));
    }

    // ---- connection rows and summaries (ARCHITECTURE §7.1) ----

    fn event_entry(event: LogEvent) -> LogEntry {
        let mut e = entry(Some(ConnId(3)), Direction::Rx, &[]);
        e.peer = "127.0.0.1:50311".parse().unwrap();
        e.event = Some(event);
        e
    }

    #[test]
    fn export_connection_rows() {
        use crate::types::CloseReason;
        let opened = event_entry(LogEvent::Opened {
            local: "127.0.0.1:5000".parse().unwrap(),
        });
        let closed = event_entry(LogEvent::Closed(CloseReason::ByPeer));
        for format in [ExportFormat::Text, ExportFormat::Hex] {
            let out = export_log([&opened, &closed].into_iter(), format, "H", &fmt_t, &fmt_e);
            assert_eq!(
                out,
                "# H\n\
                 T\t-\t127.0.0.1:50311\t#3\t0\topen 127.0.0.1:5000\n\
                 T\t-\t127.0.0.1:50311\t#3\t0\tclosed\n"
            );
        }
        // A sentence stays on its line.
        let out = export_log(
            [&closed].into_iter(),
            ExportFormat::Text,
            "H",
            &fmt_t,
            &|_| "a\tb\nc".to_string(),
        );
        assert_eq!(out, "# H\nT\t-\t127.0.0.1:50311\t#3\t0\ta b c\n");
    }

    #[test]
    fn export_connect_failed_row_has_no_conn() {
        let mut failed = event_entry(LogEvent::ConnectFailed(crate::types::CoreError {
            code: crate::types::ErrorCode::ConnectRefused,
            message: "m".to_string(),
        }));
        failed.conn = None;
        for format in [ExportFormat::Text, ExportFormat::Hex] {
            let out = export_log([&failed].into_iter(), format, "H", &fmt_t, &fmt_e);
            assert_eq!(out, "# H\nT\t-\t127.0.0.1:50311\t-\t0\tconnect failed\n");
        }
        // A host name target has no address: the peer column is "-", not "0.0.0.0:0".
        failed.peer = "0.0.0.0:0".parse().unwrap();
        let out = export_log(
            [&failed].into_iter(),
            ExportFormat::Text,
            "H",
            &fmt_t,
            &fmt_e,
        );
        assert_eq!(out, "# H\nT\t-\t-\t-\t0\tconnect failed\n");
    }
    #[test]
    fn export_ping_row_content_is_its_summary() {
        let mut ping = entry(None, Direction::Rx, &[]);
        ping.peer = "127.0.0.1:0".parse().unwrap();
        ping.summary = Some("timeout seq=4".to_string());
        for format in [ExportFormat::Text, ExportFormat::Hex] {
            let out = export_log([&ping].into_iter(), format, "H", &fmt_t, &fmt_e);
            assert_eq!(out, "# H\nT\tRX\t127.0.0.1:0\t-\t0\ttimeout seq=4\n");
        }
    }

    #[test]
    fn export_rows_with_bytes_are_as_before() {
        // A packet row with a summary: written from its bytes, as before.
        let mut pkt = entry(None, Direction::Tx, &[0x45, 0x00]);
        pkt.summary = Some("IPv4".to_string());
        let text = export_log([&pkt].into_iter(), ExportFormat::Text, "H", &fmt_t, &fmt_e);
        let escaped = to_text_escaped(&[0x45, 0x00]);
        assert_eq!(
            text,
            format!("# H\nT\tTX\t127.0.0.1:5000\t-\t2\t{escaped}\n")
        );
        let hex = export_log([&pkt].into_iter(), ExportFormat::Hex, "H", &fmt_t, &fmt_e);
        assert_eq!(hex, "# H\nT\tTX\t127.0.0.1:5000\t-\t2\t45 00\n");
        // An empty data chunk (no summary) keeps an empty content column.
        let empty = entry(Some(ConnId(1)), Direction::Rx, &[]);
        let out = export_log([&empty].into_iter(), ExportFormat::Hex, "H", &fmt_t, &fmt_e);
        assert_eq!(out, "# H\nT\tRX\t127.0.0.1:5000\t#1\t0\t\n");
    }
}
