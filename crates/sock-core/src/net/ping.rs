//! ICMP ping sessions (ARCHITECTURE §9.2).
//!
//! One thread per session resolves the host, opens the OS's ping socket (ARCHITECTURE §9.1) and
//! sends one echo request per interval, emitting one `Event::Ping` per answer. Like the TCP
//! client's connect thread it is neither counted nor waited for: Close seals its gate, sets its
//! stop flag and wakes its socket, and Closed follows at once. The thread ends when its echo
//! returns (at most the timeout). After `count` answers the thread ends and the session stays Open
//! until it is closed.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::limits::{
    PING_INTERVAL_MS_BROADCAST_MIN, PING_INTERVAL_MS_MIN, PING_PAYLOAD_MAX_V4, PING_PAYLOAD_MAX_V6,
    PING_TIMEOUT_MS_MAX,
};
use crate::types::{
    CoreError, ErrorCode, Event, IpFamily, PingConfig, PingOutcome, PingResult, SessionId,
    SessionState,
};

use super::control::next_tick;
use super::error_map::{core_error, io_error, io_error_as};
use super::ffi::{EchoOutcome, PingSocket};
use super::shared::{CtlMsg, EmitTx, IoShared, Owner, lock, millis, spawn_detached};

/// What the control thread shares with the ping thread of one session.
pub(crate) struct PingLink {
    /// The stop flag and the event gate. Its send queue is not used: a ping session takes no
    /// Sends.
    io: IoShared<()>,
    /// Set just before the thread emits Open.
    opened: AtomicBool,
    /// The socket once the thread has opened it, for `close` to wake.
    socket: Mutex<Option<Arc<PingSocket>>>,
}

impl PingLink {
    pub(crate) fn new(emit: EmitTx) -> PingLink {
        PingLink {
            io: IoShared::new(emit),
            opened: AtomicBool::new(false),
            socket: Mutex::new(None),
        }
    }

    pub(crate) fn is_open(&self) -> bool {
        self.opened.load(Ordering::SeqCst)
    }

    /// Close: the gate first (nothing of the thread follows Closed), then the stop flag, then the
    /// socket's wake. Cheap: Windows only marks the socket, Linux shuts it down for reading.
    pub(crate) fn close(&self) {
        self.io.gate.seal();
        self.io.halt();
        if let Some(socket) = lock(&self.socket).as_ref() {
            socket.wake();
        }
    }

    /// Keeps the socket for `close`. False when the session is already closing. The socket is
    /// stored before the stop flag is read and `close` sets the flag before it looks at the
    /// socket, so either the thread sees the flag or `close` wakes the socket.
    fn keep(&self, socket: Arc<PingSocket>) -> bool {
        *lock(&self.socket) = Some(socket);
        !self.io.stop.is_set()
    }
}

pub(crate) struct PingJob {
    pub owner: Owner,
    pub cfg: PingConfig,
    pub link: Arc<PingLink>,
}

pub(crate) fn spawn(job: PingJob) -> io::Result<()> {
    spawn_detached(format!("sock-ping-{}", job.owner.session.0), move || {
        run(job)
    })
}

/// Range checks of Open (ARCHITECTURE §4, §9.2). The TTL range is checked with the other kinds'.
pub(crate) fn check_config(cfg: &PingConfig) -> Result<(), String> {
    if cfg.interval_ms < PING_INTERVAL_MS_MIN {
        return Err(format!(
            "ping interval {} ms is below {PING_INTERVAL_MS_MIN}",
            cfg.interval_ms
        ));
    }
    if !(1..=PING_TIMEOUT_MS_MAX).contains(&cfg.timeout_ms) {
        return Err(format!(
            "ping timeout {} ms is outside 1..={PING_TIMEOUT_MS_MAX}",
            cfg.timeout_ms
        ));
    }
    // The host may resolve to either family; IPv4 is checked again once it is known.
    let v4 = match cfg.family {
        Some(family) => family == IpFamily::V4,
        None => cfg.host.parse::<Ipv4Addr>().is_ok(),
    };
    let max = if v4 {
        PING_PAYLOAD_MAX_V4
    } else {
        PING_PAYLOAD_MAX_V6
    };
    if cfg.payload_len > max {
        return Err(format!(
            "ping data of {} bytes is over the limit of {max}",
            cfg.payload_len
        ));
    }
    Ok(())
}

fn run(job: PingJob) {
    let PingJob { owner, cfg, link } = job;
    match start(&owner, &cfg, &link) {
        // Like a failed connect: Opening → Closed(Failed). The control thread drops it when the
        // session was closed or reopened meanwhile.
        Err(error) => {
            owner.send(CtlMsg::ConnectFailed {
                session: owner.session,
                life: owner.life,
                error,
            });
        }
        Ok(None) => {}
        Ok(Some(started)) => ping_loop(owner.session, &cfg, &link, &started),
    }
    // Done with the socket: it closes now unless an echo of this thread still holds it.
    lock(&link.socket).take();
}

/// A session whose socket is open and whose Open has been emitted.
struct Started {
    to: IpAddr,
    socket: Arc<PingSocket>,
    interval: Duration,
    payload: Vec<u8>,
}

/// Resolves, checks, opens, then emits Open (and the Notice of a raised interval). None when
/// the session was closed meanwhile.
fn start(owner: &Owner, cfg: &PingConfig, link: &PingLink) -> Result<Option<Started>, CoreError> {
    let to = resolve(&cfg.host, cfg.family)?;
    let family = family_of(to);
    let max = match family {
        IpFamily::V4 => PING_PAYLOAD_MAX_V4,
        IpFamily::V6 => PING_PAYLOAD_MAX_V6,
    };
    if cfg.payload_len > max {
        let message = format!(
            "ping {to}: data of {} bytes is over the limit of {max} for {}",
            cfg.payload_len,
            family_name(family)
        );
        return Err(core_error(ErrorCode::Io, message));
    }
    let socket = PingSocket::open(family)
        .map_err(|e| io_error(&format!("open an ICMP socket for {to}"), &e))?;
    let socket = Arc::new(socket);
    if !link.keep(socket.clone()) {
        return Ok(None);
    }
    // Open before Open is emitted: a Send the app makes once it has seen Open must find the
    // session open (seen: NotConnected instead of BadTarget when this thread was preempted
    // between the event and the flag).
    link.opened.store(true, Ordering::SeqCst);
    let session = owner.session;
    link.io.gate.event(Event::SessionState {
        session,
        state: SessionState::Open {
            local: SocketAddr::new(unspecified(family), 0),
        },
        at: SystemTime::now(),
    });
    let mut interval = millis(cfg.interval_ms);
    if is_broadcast_or_multicast(to) && cfg.interval_ms < PING_INTERVAL_MS_BROADCAST_MIN {
        interval = millis(PING_INTERVAL_MS_BROADCAST_MIN);
        let message = format!(
            "ping {to}: interval raised to {PING_INTERVAL_MS_BROADCAST_MIN} ms for broadcast/multicast"
        );
        link.io.gate.event(Event::Notice {
            session: Some(session),
            error: core_error(ErrorCode::Io, message),
        });
    }
    Ok(Some(Started {
        to,
        socket,
        interval,
        payload: payload(cfg.payload_len),
    }))
}

/// Echo after echo: the first at once, then at start + k × interval (the repeat schedule of
/// ARCHITECTURE §5.1). Ends at the stop flag, or after `count` answers.
fn ping_loop(session: SessionId, cfg: &PingConfig, link: &PingLink, started: &Started) {
    let timeout = millis(cfg.timeout_ms);
    let mut seq: u16 = 1;
    let mut answered: u32 = 0;
    let mut next = Instant::now();
    while !link.io.stop.is_set() {
        let at = SystemTime::now();
        let sent_at = Instant::now();
        let answer = started.socket.echo(
            started.to,
            seq,
            &started.payload,
            cfg.ttl,
            cfg.dont_fragment,
            timeout,
        );
        let rtt = sent_at.elapsed();
        // A woken echo (Interrupted) ends here too.
        if link.io.stop.is_set() {
            break;
        }
        let sent = Sent {
            session,
            seq,
            at,
            to: started.to,
            bytes: cfg.payload_len,
        };
        link.io
            .gate
            .event(Event::Ping(vec![sent.result(answer, rtt)]));
        // Saturates: an endless ping (count 0) may outlive u32.
        answered = answered.saturating_add(1);
        if cfg.count != 0 && answered >= cfg.count {
            break;
        }
        seq = seq.wrapping_add(1);
        let now = Instant::now();
        next = next_tick(next, started.interval, now);
        if link.io.stop.sleep(next.saturating_duration_since(now)) {
            break;
        }
    }
}

/// One echo request as sent.
struct Sent {
    session: SessionId,
    seq: u16,
    /// When it was sent.
    at: SystemTime,
    to: IpAddr,
    bytes: u16,
}

impl Sent {
    fn result(&self, answer: io::Result<EchoOutcome>, rtt: Duration) -> PingResult {
        let (outcome, from, rtt_us, ttl) = match answer {
            Ok(EchoOutcome::Reply { from, ttl }) => {
                let rtt_us = u32::try_from(rtt.as_micros()).unwrap_or(u32::MAX);
                (PingOutcome::Reply, Some(from), Some(rtt_us), ttl)
            }
            Ok(EchoOutcome::Timeout) => (PingOutcome::Timeout, None, None, None),
            Ok(EchoOutcome::Unreachable { from, text }) => {
                (PingOutcome::Unreachable(text), from, None, None)
            }
            Ok(EchoOutcome::TtlExpired { from }) => {
                (PingOutcome::TtlExpired, Some(from), None, None)
            }
            Err(e) => {
                let error = io_error(&format!("ping {}", self.to), &e);
                (PingOutcome::Error(error), None, None, None)
            }
        };
        PingResult {
            session: self.session,
            seq: self.seq,
            at: self.at,
            to: self.to,
            from,
            outcome,
            rtt_us,
            ttl,
            bytes: self.bytes,
        }
    }
}

/// The first address of the host, of `family` when given (ARCHITECTURE §9.2).
fn resolve(host: &str, family: Option<IpFamily>) -> Result<IpAddr, CoreError> {
    let addrs = (host, 0)
        .to_socket_addrs()
        .map_err(|e| io_error_as(ErrorCode::ResolveFailed, &format!("resolve {host}"), &e))?;
    pick(addrs.map(|a| a.ip()), family).ok_or_else(|| {
        let what = family.map_or("", family_name);
        let message = if what.is_empty() {
            format!("resolve {host}: no address found")
        } else {
            format!("resolve {host}: no {what} address")
        };
        core_error(ErrorCode::ResolveFailed, message)
    })
}

fn pick(mut addrs: impl Iterator<Item = IpAddr>, family: Option<IpFamily>) -> Option<IpAddr> {
    addrs.find(|ip| family.is_none_or(|f| family_of(*ip) == f))
}

fn family_of(ip: IpAddr) -> IpFamily {
    match ip {
        IpAddr::V4(_) => IpFamily::V4,
        IpAddr::V6(_) => IpFamily::V6,
    }
}

fn family_name(family: IpFamily) -> &'static str {
    match family {
        IpFamily::V4 => "IPv4",
        IpFamily::V6 => "IPv6",
    }
}

fn unspecified(family: IpFamily) -> IpAddr {
    match family {
        IpFamily::V4 => Ipv4Addr::UNSPECIFIED.into(),
        IpFamily::V6 => Ipv6Addr::UNSPECIFIED.into(),
    }
}

/// 255.255.255.255 and multicast only: a subnet's broadcast address cannot be told from the
/// interface list.
fn is_broadcast_or_multicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_broadcast() || ip.is_multicast(),
        IpAddr::V6(ip) => ip.is_multicast(),
    }
}

/// The echo data: "abcdefghijklmnopqrstuvw" repeated, as Windows' ping sends.
fn payload(len: u16) -> Vec<u8> {
    (0..usize::from(len))
        .map(|i| b'a' + (i % 23) as u8)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> PingConfig {
        PingConfig {
            host: "127.0.0.1".to_string(),
            family: None,
            interval_ms: 1000,
            count: 1,
            timeout_ms: 2000,
            payload_len: 32,
            ttl: None,
            dont_fragment: false,
        }
    }

    #[test]
    fn config_ranges() {
        assert_eq!(check_config(&cfg()), Ok(()));
        let with = |f: fn(&mut PingConfig)| {
            let mut c = cfg();
            f(&mut c);
            check_config(&c)
        };
        assert!(with(|c| c.interval_ms = PING_INTERVAL_MS_MIN - 1).is_err());
        assert!(with(|c| c.interval_ms = PING_INTERVAL_MS_MIN).is_ok());
        assert!(with(|c| c.timeout_ms = 0).is_err());
        assert!(with(|c| c.timeout_ms = PING_TIMEOUT_MS_MAX).is_ok());
        assert!(with(|c| c.timeout_ms = PING_TIMEOUT_MS_MAX + 1).is_err());
        // An IPv4 literal or family: the IPv4 limit. Otherwise the IPv6 one (checked again
        // after resolving).
        assert!(with(|c| c.payload_len = PING_PAYLOAD_MAX_V4 + 1).is_err());
        assert!(
            with(|c| {
                c.host = "::1".to_string();
                c.payload_len = PING_PAYLOAD_MAX_V6;
            })
            .is_ok()
        );
        assert!(
            with(|c| {
                c.host = "localhost".to_string();
                c.family = Some(IpFamily::V4);
                c.payload_len = PING_PAYLOAD_MAX_V4 + 1;
            })
            .is_err()
        );
        assert!(
            with(|c| {
                c.host = "::1".to_string();
                c.payload_len = PING_PAYLOAD_MAX_V6 + 1;
            })
            .is_err()
        );
    }

    #[test]
    fn picks_the_first_address_of_the_family() {
        let v4: IpAddr = "127.0.0.1".parse().unwrap();
        let v6: IpAddr = "::1".parse().unwrap();
        let both = || [v6, v4].into_iter();
        assert_eq!(pick(both(), None), Some(v6));
        assert_eq!(pick(both(), Some(IpFamily::V4)), Some(v4));
        assert_eq!(pick(both(), Some(IpFamily::V6)), Some(v6));
        assert_eq!(pick([v4].into_iter(), Some(IpFamily::V6)), None);
        let error = resolve("127.0.0.1", Some(IpFamily::V6)).unwrap_err();
        assert_eq!(error.code, ErrorCode::ResolveFailed);
        assert_eq!(error.message, "resolve 127.0.0.1: no IPv6 address");
    }

    #[test]
    fn broadcast_and_multicast_are_recognized() {
        let yes = ["255.255.255.255", "224.0.0.1", "239.1.2.3", "ff02::1"];
        let no = ["127.0.0.1", "192.168.1.255", "::1", "fe80::1"];
        for ip in yes {
            assert!(is_broadcast_or_multicast(ip.parse().unwrap()), "{ip}");
        }
        for ip in no {
            assert!(!is_broadcast_or_multicast(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn payload_repeats_the_alphabet_of_windows_ping() {
        assert_eq!(payload(0), b"");
        assert_eq!(payload(25), b"abcdefghijklmnopqrstuvwab");
    }

    #[test]
    fn answers_become_results() {
        let to: IpAddr = "192.0.2.7".parse().unwrap();
        let router: IpAddr = "192.0.2.1".parse().unwrap();
        let sent = Sent {
            session: SessionId(4),
            seq: 9,
            at: SystemTime::UNIX_EPOCH,
            to,
            bytes: 32,
        };
        let rtt = Duration::from_micros(1234);
        let reply = sent.result(
            Ok(EchoOutcome::Reply {
                from: to,
                ttl: Some(57),
            }),
            rtt,
        );
        assert_eq!(
            reply,
            PingResult {
                session: SessionId(4),
                seq: 9,
                at: SystemTime::UNIX_EPOCH,
                to,
                from: Some(to),
                outcome: PingOutcome::Reply,
                rtt_us: Some(1234),
                ttl: Some(57),
                bytes: 32,
            }
        );
        let expired = sent.result(Ok(EchoOutcome::TtlExpired { from: router }), rtt);
        assert_eq!(
            (expired.outcome, expired.from, expired.rtt_us),
            (PingOutcome::TtlExpired, Some(router), None)
        );
        let timeout = sent.result(Ok(EchoOutcome::Timeout), rtt);
        assert_eq!(
            (timeout.outcome, timeout.from),
            (PingOutcome::Timeout, None)
        );
        let unreachable = sent.result(
            Ok(EchoOutcome::Unreachable {
                from: Some(router),
                text: "Destination host unreachable".to_string(),
            }),
            rtt,
        );
        assert_eq!(
            unreachable.outcome,
            PingOutcome::Unreachable("Destination host unreachable".to_string())
        );
        assert_eq!(unreachable.from, Some(router));
        let failed = sent.result(Err(io::Error::from(io::ErrorKind::InvalidInput)), rtt);
        match failed.outcome {
            PingOutcome::Error(e) => {
                assert_eq!(e.code, ErrorCode::Io);
                assert!(e.message.starts_with("ping 192.0.2.7: "), "{}", e.message);
            }
            other => panic!("{other:?}"),
        }
    }
}
