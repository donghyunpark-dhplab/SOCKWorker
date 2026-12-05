//! I/O errors to `CoreError` (ARCHITECTURE §3.5). Messages are English and say what was being done,
//! e.g. `connect 127.0.0.1:5000: <OS text> (os error 10061)`.

use std::io;

use crate::types::{CoreError, ErrorCode};

/// The table of ARCHITECTURE §3.5 for an I/O error kind outside of connecting: there `TimedOut`
/// means the peer stopped answering (retransmission failed), so it is PeerUnreachable.
pub(crate) fn code_of(kind: io::ErrorKind) -> ErrorCode {
    use io::ErrorKind as K;
    match kind {
        K::ConnectionRefused => ErrorCode::ConnectRefused,
        K::TimedOut => ErrorCode::PeerUnreachable,
        K::AddrInUse => ErrorCode::AddrInUse,
        K::AddrNotAvailable => ErrorCode::AddrNotAvailable,
        K::PermissionDenied => ErrorCode::PermissionDenied,
        K::ConnectionReset => ErrorCode::ConnectionReset,
        K::ConnectionAborted => ErrorCode::ConnectionAborted,
        K::HostUnreachable | K::NetworkUnreachable => ErrorCode::PeerUnreachable,
        _ => ErrorCode::Io,
    }
}

/// `context` says what was being done, e.g. "read from 127.0.0.1:5000". The io::Error text
/// carries the OS message and `(os error N)`.
pub(crate) fn io_error(context: &str, error: &io::Error) -> CoreError {
    io_error_as(code_of(error.kind()), context, error)
}

/// A connect error: there `TimedOut` is ConnectTimeout.
pub(crate) fn connect_error(context: &str, error: &io::Error) -> CoreError {
    let code = match error.kind() {
        io::ErrorKind::TimedOut => ErrorCode::ConnectTimeout,
        kind => code_of(kind),
    };
    io_error_as(code, context, error)
}

/// Like `io_error` with a fixed code.
pub(crate) fn io_error_as(code: ErrorCode, context: &str, error: &io::Error) -> CoreError {
    CoreError {
        code,
        message: format!("{context}: {error}"),
    }
}

/// UDP receive (ARCHITECTURE §5.8): Windows reports an ICMP port unreachable for an earlier
/// datagram as `ConnectionReset` on the next receive.
pub(crate) fn udp_recv_error(context: &str, error: &io::Error) -> CoreError {
    let code = match error.kind() {
        io::ErrorKind::ConnectionReset => ErrorCode::PeerUnreachable,
        kind => code_of(kind),
    };
    io_error_as(code, context, error)
}

/// An error found by the engine itself, not by the OS.
pub(crate) fn core_error(code: ErrorCode, message: String) -> CoreError {
    CoreError { code, message }
}

/// The call was interrupted rather than failed. `CancelIoEx` (Windows) ends a blocked socket call
/// with os error 10004 (WSAEINTR), which std reports as an uncategorized error, not
/// `Interrupted`.
pub(crate) fn is_interrupted(error: &io::Error) -> bool {
    /// WSAEINTR
    const WINDOWS_INTERRUPTED: i32 = 10004;
    error.kind() == io::ErrorKind::Interrupted
        || (cfg!(windows) && error.raw_os_error() == Some(WINDOWS_INTERRUPTED))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_follow_the_table() {
        use io::ErrorKind as K;
        let cases = [
            (K::ConnectionRefused, ErrorCode::ConnectRefused),
            (K::TimedOut, ErrorCode::PeerUnreachable),
            (K::AddrInUse, ErrorCode::AddrInUse),
            (K::AddrNotAvailable, ErrorCode::AddrNotAvailable),
            (K::PermissionDenied, ErrorCode::PermissionDenied),
            (K::ConnectionReset, ErrorCode::ConnectionReset),
            (K::ConnectionAborted, ErrorCode::ConnectionAborted),
            (K::HostUnreachable, ErrorCode::PeerUnreachable),
            (K::NetworkUnreachable, ErrorCode::PeerUnreachable),
            (K::BrokenPipe, ErrorCode::Io),
            (K::InvalidInput, ErrorCode::Io),
            (K::Other, ErrorCode::Io),
        ];
        for (kind, code) in cases {
            assert_eq!(code_of(kind), code, "{kind:?}");
            assert_eq!(io_error("x", &io::Error::from(kind)).code, code, "{kind:?}");
        }
    }

    #[test]
    fn timed_out_depends_on_connecting() {
        let timed_out = io::Error::from(io::ErrorKind::TimedOut);
        assert_eq!(
            connect_error("x", &timed_out).code,
            ErrorCode::ConnectTimeout
        );
        assert_eq!(io_error("x", &timed_out).code, ErrorCode::PeerUnreachable);
        let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
        assert_eq!(connect_error("x", &refused).code, ErrorCode::ConnectRefused);
    }

    #[test]
    fn udp_receive_reset_is_peer_unreachable() {
        let reset = io::Error::from(io::ErrorKind::ConnectionReset);
        assert_eq!(udp_recv_error("x", &reset).code, ErrorCode::PeerUnreachable);
        let other = io::Error::from(io::ErrorKind::Other);
        assert_eq!(udp_recv_error("x", &other).code, ErrorCode::Io);
    }

    #[test]
    fn interrupted_includes_wsaeintr_on_windows() {
        assert!(is_interrupted(&io::Error::from(io::ErrorKind::Interrupted)));
        assert!(!is_interrupted(&io::Error::from(io::ErrorKind::Other)));
        assert_eq!(
            is_interrupted(&io::Error::from_raw_os_error(10004)),
            cfg!(windows)
        );
    }

    #[cfg(windows)]
    #[test]
    fn message_has_context_os_text_and_code() {
        let error = connect_error(
            "connect 127.0.0.1:5000",
            &io::Error::from_raw_os_error(10061),
        );
        assert_eq!(error.code, ErrorCode::ConnectRefused);
        assert!(
            error.message.starts_with("connect 127.0.0.1:5000: "),
            "{}",
            error.message
        );
        assert!(
            error.message.ends_with("(os error 10061)"),
            "{}",
            error.message
        );
        assert!(error.message.len() > "connect 127.0.0.1:5000: (os error 10061)".len());
    }
}
