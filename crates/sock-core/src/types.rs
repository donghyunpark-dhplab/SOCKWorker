//! Contract between the engine and the app (ARCHITECTURE §3).

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::SystemTime;

/// Allocated by the app (model). Unique for the app's lifetime; a closed session may be reopened with the same id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub u32);

/// Allocated by the engine. Unique for the engine's lifetime (never reused, also across sessions).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnId(pub u64);

/// Allocated by the app (model). Unique for the app's lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SendId(pub u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionKind {
    TcpClient(TcpClientConfig),
    TcpServer(TcpServerConfig),
    Udp(UdpConfig),
    /// ARCHITECTURE §8.
    TlsClient(TlsClientConfig),
    /// ARCHITECTURE §8.
    TlsServer(TlsServerConfig),
    /// ARCHITECTURE §9.2. Needs no privileges on Windows or Linux.
    Ping(PingConfig),
    /// ARCHITECTURE §9.3, §10. Windows: administrator. Linux: CAP_NET_RAW.
    RawIp(RawIpConfig),
    /// ARCHITECTURE §9.4, §9.5, §10. Windows: administrator. Linux: CAP_NET_RAW.
    Capture(CaptureConfig),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpClientConfig {
    /// IP literal or host name. Resolved on a session thread, never on the caller's thread.
    pub host: String,
    pub port: u16,
    pub connect_timeout_ms: u32,
    pub nodelay: bool,
    pub ttl: Option<u32>,
    /// Local (source) address bound before connecting. None: the unspecified address of each
    /// target address's family. Some: only target addresses of the same family are tried
    /// (ARCHITECTURE §5.7).
    pub local_ip: Option<IpAddr>,
    /// Local (source) port bound before connecting. 0: the OS picks one. With `local_ip` None
    /// and `local_port` 0 nothing is bound before connecting (as before).
    pub local_port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpServerConfig {
    pub bind: SocketAddr,
    pub max_clients: u32,
    pub nodelay: bool,
    pub ttl: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpConfig {
    pub bind: SocketAddr,
    pub broadcast: bool,
    pub ttl: Option<u32>,
}

// ---------------------------------------------------------------------------------------------
// Extended kinds (ARCHITECTURE §3.2)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsClientConfig {
    pub tcp: TcpClientConfig,
    /// SNI and the name the certificate is checked against. None: `tcp.host`.
    pub server_name: Option<String>,
    pub verify: TlsVerify,
    pub versions: TlsVersions,
    /// ALPN protocol names, in preference order. Empty: no ALPN.
    pub alpn: Vec<String>,
    /// Client certificate for mutual TLS.
    pub identity: Option<TlsIdentity>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsServerConfig {
    pub tcp: TcpServerConfig,
    pub identity: TlsServerIdentity,
    pub client_auth: TlsClientAuth,
    pub versions: TlsVersions,
    pub alpn: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsVerify {
    /// The operating system's trust store (rustls-platform-verifier).
    System,
    /// Only the certificates in this PEM file are trusted.
    TrustFile(PathBuf),
    /// The certificate is not checked; the handshake signature still is.
    Off,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsVersions {
    Any,
    Tls12Only,
    Tls13Only,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsIdentity {
    pub cert_pem: PathBuf,
    pub key_pem: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsServerIdentity {
    Files(TlsIdentity),
    /// Generated at Open for `localhost` and the bind address. Its fingerprint is in the TlsInfo
    /// of every connection.
    SelfSigned,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsClientAuth {
    None,
    /// A client certificate is checked against this CA PEM file when the client sends one.
    Optional(PathBuf),
    /// A client certificate signed by this CA PEM file is required.
    Required(PathBuf),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpFamily {
    V4,
    V6,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PingConfig {
    /// IP literal or host name. Resolved on the session thread.
    pub host: String,
    /// None: the first resolved address.
    pub family: Option<IpFamily>,
    pub interval_ms: u32,
    /// 0 = until the session is closed.
    pub count: u32,
    pub timeout_ms: u32,
    pub payload_len: u16,
    pub ttl: Option<u8>,
    /// IPv4 only.
    pub dont_fragment: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawIpConfig {
    pub family: IpFamily,
    /// IP protocol number: the receive filter and the protocol of sent packets.
    pub protocol: u8,
    /// Bind address. None: the unspecified address of `family`.
    pub local: Option<IpAddr>,
    /// The data of each Send starts with the IP header (IPv4 IP_HDRINCL; IPv6 only on Linux).
    pub header_included: bool,
    /// Off unless the user confirmed the warning (ARCHITECTURE §9.3). When false, a
    /// packet whose source address is not one of this computer's addresses fails with BadTarget.
    pub allow_foreign_source: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureConfig {
    pub source: CaptureSource,
    /// Applied by the engine before packets are emitted.
    pub filter: CaptureFilter,
    pub promiscuous: bool,
    /// Bytes kept of each packet; the rest is cut (`CapturedPacket::orig_len` keeps the length).
    pub snaplen: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureSource {
    /// `InterfaceInfo::id`.
    Interface { id: String },
    /// 127.0.0.1 traffic. IPv6 loopback is not supported on Windows (ARCHITECTURE §9.4).
    LoopbackV4,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaptureFilter {
    pub protocol: Option<u8>,
    /// Matches the source or the destination address.
    pub host: Option<IpAddr>,
    /// Matches the TCP or UDP source or destination port.
    pub port: Option<u16>,
}

/// One network interface, from `sock_core::interfaces()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceInfo {
    /// Stable for the interface's lifetime; used in `CaptureSource::Interface`.
    pub id: String,
    /// Human-readable name (Windows FriendlyName, Linux interface name).
    pub name: String,
    pub addrs: Vec<IpAddr>,
    pub is_loopback: bool,
    pub is_up: bool,
}

/// From `sock_core::capabilities()`. Decided anew at every call (Linux opens test sockets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capabilities {
    /// Windows: the process token is elevated. Linux: false.
    pub elevated: bool,
    pub ping: Availability,
    pub raw: Availability,
    pub nic_capture: Availability,
    pub loopback_capture: Availability,
    /// Which capture backend `nic_capture` uses when it is available.
    pub nic_capture_backend: Option<CaptureBackend>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Availability {
    Available,
    /// Works with a limitation the app must show.
    Limited(Limitation),
    Unavailable(Reason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limitation {
    /// Windows SIO_RCVALL on a network interface: incoming packets may be missing (firewall).
    OutgoingOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureBackend {
    /// Windows Packet Monitor API.
    Pktmon,
    /// Windows SIO_RCVALL.
    Rcvall,
    /// Linux AF_PACKET.
    AfPacket,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    NotElevated,
    NoCapNetRaw,
    PingGroupRange,
    AppImage,
    Namespace,
    /// Blocked by AppArmor, SELinux, seccomp or a container.
    Sandbox,
    NotSupportedByOs,
    /// Anything else: the OS error text.
    Os(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Open {
        session: SessionId,
        kind: SessionKind,
    },
    Close {
        session: SessionId,
    },
    Send {
        session: SessionId,
        send: SendId,
        target: SendTarget,
        data: Vec<u8>,
        repeat: Option<Repeat>,
    },
    CancelSend {
        session: SessionId,
        send: SendId,
    },
    Disconnect {
        session: SessionId,
        conn: ConnId,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendTarget {
    Conn(ConnId),
    AllConns,
    Datagram(SocketAddr),
    /// RawIp sessions: the destination address (ARCHITECTURE §9.3).
    Host(IpAddr),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Repeat {
    pub interval_ms: u32,
    /// 0 = until cancelled.
    pub count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Rx,
    Tx,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataChunk {
    pub session: SessionId,
    /// None for UDP.
    pub conn: Option<ConnId>,
    pub peer: SocketAddr,
    pub dir: Direction,
    pub at: SystemTime,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionState {
    Opening,
    Open { local: SocketAddr },
    Closed { reason: CloseReason },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseReason {
    ByUser,
    ByPeer,
    Failed(CoreError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendOutcome {
    Completed,
    Cancelled,
    Failed(CoreError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    SessionState {
        session: SessionId,
        state: SessionState,
        at: SystemTime,
    },
    ConnOpened {
        session: SessionId,
        conn: ConnId,
        peer: SocketAddr,
        local: SocketAddr,
        at: SystemTime,
    },
    ConnClosed {
        session: SessionId,
        conn: ConnId,
        reason: CloseReason,
        at: SystemTime,
    },
    Data(Vec<DataChunk>),
    SendDone {
        session: SessionId,
        send: SendId,
        times: u32,
        outcome: SendOutcome,
    },
    /// A problem that does not end the session.
    Notice {
        session: Option<SessionId>,
        error: CoreError,
    },
    /// Right after the ConnOpened of a TLS connection (its handshake finished before ConnOpened).
    ConnTls {
        session: SessionId,
        conn: ConnId,
        info: Box<TlsInfo>,
    },
    Ping(Vec<PingResult>),
    Packets {
        session: SessionId,
        packets: Vec<CapturedPacket>,
    },
    CaptureStats {
        session: SessionId,
        /// Packets the OS dropped, when the backend reports it.
        kernel_dropped: Option<u64>,
        /// Packets the engine dropped because its queue was full.
        app_dropped: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsInfo {
    /// e.g. "TLSv1.3"
    pub version: String,
    /// e.g. "TLS13_AES_256_GCM_SHA384"
    pub cipher: String,
    pub kx_group: Option<String>,
    pub alpn: Option<String>,
    /// Client: the name sent. Server: the name received.
    pub sni: Option<String>,
    /// Peer certificates, end entity first. Empty when the peer sent none.
    pub peer_chain: Vec<CertSummary>,
    /// False when the certificate was not checked (TlsVerify::Off, or a server without client auth).
    pub verified: bool,
    /// Server with TlsServerIdentity::SelfSigned: the generated certificate. Otherwise None.
    pub own_self_signed: Option<CertSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertSummary {
    pub subject: String,
    pub issuer: String,
    /// RFC 3339, UTC.
    pub not_before: String,
    pub not_after: String,
    pub sans: Vec<String>,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PingResult {
    pub session: SessionId,
    pub seq: u16,
    pub at: SystemTime,
    pub to: IpAddr,
    /// The address that answered (the target for a reply, a router for TTL expired).
    pub from: Option<IpAddr>,
    pub outcome: PingOutcome,
    /// Measured by the engine (Instant). None unless outcome is Reply.
    pub rtt_us: Option<u32>,
    /// TTL or hop limit of the reply, when the OS reports it.
    pub ttl: Option<u8>,
    /// Payload bytes sent.
    pub bytes: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PingOutcome {
    Reply,
    Timeout,
    /// The OS text for the unreachable code.
    Unreachable(String),
    TtlExpired,
    Error(CoreError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkType {
    /// Starts with the IPv4 or IPv6 header (pcap LINKTYPE_RAW 101).
    Raw,
    /// Starts with the Ethernet header (pcap LINKTYPE_ETHERNET 1).
    Ethernet,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedPacket {
    pub at: SystemTime,
    /// None when the backend cannot tell (Windows SIO_RCVALL).
    pub dir: Option<Direction>,
    /// `InterfaceInfo::name`, or "loopback".
    pub iface: String,
    pub link: LinkType,
    /// At most `CaptureConfig::snaplen` bytes.
    pub data: Vec<u8>,
    /// Length on the wire (may exceed the MTU with offload).
    pub orig_len: u32,
    /// The checksum is not filled in yet (Linux TP_STATUS_CSUMNOTREADY, Windows outgoing offload).
    pub csum_offloaded: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreError {
    pub code: ErrorCode,
    /// English, for the details line and the diagnostic log. Includes the OS text and code when there is one.
    pub message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    ResolveFailed,
    ConnectRefused,
    ConnectTimeout,
    AddrInUse,
    AddrNotAvailable,
    PermissionDenied,
    ConnectionReset,
    ConnectionAborted,
    PeerUnreachable,
    NotConnected,
    NoSuchConn,
    QueueFull,
    DataTooLarge,
    MaxClients,
    SessionExists,
    SessionNotFound,
    BadTarget,
    Io,
    /// TLS handshake failed for a reason other than the certificate (ARCHITECTURE §8.5).
    TlsHandshake,
    /// Certificate verification failed; the message carries the rustls CertificateError.
    TlsCertificate,
    /// The peer closed TCP without sending close_notify (a Notice before ConnClosed ByPeer).
    TlsNoCloseNotify,
    /// A certificate or key PEM file could not be read or parsed.
    BadCertFile,
    /// The operation needs administrator rights (Windows) or CAP_NET_RAW (Linux).
    NeedsElevation,
    /// The OS or its version does not support the operation.
    Unsupported,
}

impl ErrorCode {
    /// Dictionary key of the user-facing text, e.g. "error.addr_in_use".
    pub fn key(self) -> &'static str {
        match self {
            ErrorCode::ResolveFailed => "error.resolve_failed",
            ErrorCode::ConnectRefused => "error.connect_refused",
            ErrorCode::ConnectTimeout => "error.connect_timeout",
            ErrorCode::AddrInUse => "error.addr_in_use",
            ErrorCode::AddrNotAvailable => "error.addr_not_available",
            ErrorCode::PermissionDenied => "error.permission_denied",
            ErrorCode::ConnectionReset => "error.connection_reset",
            ErrorCode::ConnectionAborted => "error.connection_aborted",
            ErrorCode::PeerUnreachable => "error.peer_unreachable",
            ErrorCode::NotConnected => "error.not_connected",
            ErrorCode::NoSuchConn => "error.no_such_conn",
            ErrorCode::QueueFull => "error.queue_full",
            ErrorCode::DataTooLarge => "error.data_too_large",
            ErrorCode::MaxClients => "error.max_clients",
            ErrorCode::SessionExists => "error.session_exists",
            ErrorCode::SessionNotFound => "error.session_not_found",
            ErrorCode::BadTarget => "error.bad_target",
            ErrorCode::Io => "error.io",
            ErrorCode::TlsHandshake => "error.tls_handshake",
            ErrorCode::TlsCertificate => "error.tls_certificate",
            ErrorCode::TlsNoCloseNotify => "error.tls_no_close_notify",
            ErrorCode::BadCertFile => "error.bad_cert_file",
            ErrorCode::NeedsElevation => "error.needs_elevation",
            ErrorCode::Unsupported => "error.unsupported",
        }
    }
}

/// Receives the engine's events. Called from the engine's single emitter thread (one exception:
/// when `Engine::new` cannot start that thread it emits one `Notice` from the caller's thread).
/// `emit` must return quickly. It may still be called after `Engine::shutdown` has returned
/// (events that were already on their way). It must not call `shutdown` or drop the engine.
pub trait EventSink: Send + Sync + 'static {
    fn emit(&self, event: Event);
    /// Bytes of `Data` the receiver has not taken in yet. While this is above
    /// `SINK_BACKLOG_MAX_BYTES` the engine stops reading from TCP connections (TCP flow control
    /// then slows the peer). The default 0 means "never behind".
    fn backlog_bytes(&self) -> usize {
        0
    }
}
