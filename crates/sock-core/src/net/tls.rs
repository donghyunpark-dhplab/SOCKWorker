//! TLS client and server on top of the TCP sessions (ARCHITECTURE §8).
//!
//! - Setup: verification, versions, ALPN and certificates, turned into rustls configurations. The
//!   crypto provider is aws-lc-rs.
//! - The blocking handshake on the client's connect thread or a server connection's handshake
//!   thread, with the socket timeouts set to `TLS_HANDSHAKE_TIMEOUT_MS` meanwhile.
//! - `TlsInfo`, what `Event::ConnTls` tells about the negotiated session.
//! - `Link`: after the handshake, the connection shared by the reader and writer threads
//!   (ARCHITECTURE §8.1). Its lock is held only for rustls's own work, never for socket I/O.

use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls::{
    ClientConfig, ClientConnection, Connection, DigitallySignedStruct, ProtocolVersion,
    RootCertStore, ServerConfig, ServerConnection, SignatureScheme, SupportedProtocolVersion,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use x509_cert::der::Decode;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;

use crate::limits::TLS_HANDSHAKE_TIMEOUT_MS;
use crate::types::{
    CertSummary, CoreError, ErrorCode, TcpClientConfig, TcpServerConfig, TlsClientAuth,
    TlsClientConfig, TlsIdentity, TlsInfo, TlsServerConfig, TlsServerIdentity, TlsVerify,
    TlsVersions,
};

use super::error_map::{core_error, io_error_as};
use super::shared::{lock, millis};

/// The TLS part of a client session's configuration, for its connect thread.
pub(crate) struct ClientParams {
    /// SNI and the name the certificate is checked against (`server_name`, else the host).
    pub server_name: String,
    pub verify: TlsVerify,
    pub versions: TlsVersions,
    pub alpn: Vec<String>,
    pub identity: Option<TlsIdentity>,
}

impl ClientParams {
    /// Splits a TLS client's configuration into its TCP part and its TLS part.
    pub(crate) fn split(cfg: TlsClientConfig) -> (TcpClientConfig, ClientParams) {
        let server_name = cfg.server_name.unwrap_or_else(|| cfg.tcp.host.clone());
        let params = ClientParams {
            server_name,
            verify: cfg.verify,
            versions: cfg.versions,
            alpn: cfg.alpn,
            identity: cfg.identity,
        };
        (cfg.tcp, params)
    }
}

/// A client's rustls configuration, made on its connect thread before connecting.
pub(crate) struct ClientSetup {
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
    /// False with `TlsVerify::Off`.
    verifies: bool,
}

impl ClientSetup {
    /// Reads the files the configuration names. A file that cannot be used is BadCertFile.
    pub(crate) fn new(params: &ClientParams) -> Result<ClientSetup, CoreError> {
        let provider = provider();
        let name = ServerName::try_from(params.server_name.clone()).map_err(|e| {
            core_error(
                ErrorCode::Io,
                format!("TLS server name {:?}: {e}", params.server_name),
            )
        })?;
        let builder = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&versions(params.versions))
            .map_err(|e| core_error(ErrorCode::Io, format!("TLS client setup: {e}")))?;
        let builder = match &params.verify {
            TlsVerify::System => {
                // ARCHITECTURE §8.2: the OS may go online to check the certificate (revocation,
                // intermediates, root updates).
                let verifier = rustls_platform_verifier::Verifier::new(provider.clone())
                    .map_err(|e| core_error(ErrorCode::Io, format!("TLS system verifier: {e}")))?;
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(verifier))
            }
            TlsVerify::TrustFile(path) => builder.with_root_certificates(trust_store(path)?),
            TlsVerify::Off => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertificateCheck(provider.clone()))),
        };
        let mut config = match &params.identity {
            None => builder.with_no_client_auth(),
            Some(identity) => {
                let (certs, key) = read_identity(identity)?;
                builder
                    .with_client_auth_cert(certs, key)
                    .map_err(|e| bad_file("use client certificate", &identity.cert_pem, &e))?
            }
        };
        config.alpn_protocols = alpn(&params.alpn);
        Ok(ClientSetup {
            config: Arc::new(config),
            name,
            verifies: !matches!(params.verify, TlsVerify::Off),
        })
    }
}

/// A server session's rustls configuration, made at Open.
pub(crate) struct ServerSetup {
    config: Arc<ServerConfig>,
    /// A client certificate is checked (Optional, Required).
    checks_clients: bool,
    /// TlsServerIdentity::SelfSigned: the certificate made at Open.
    own: Option<CertSummary>,
}

impl ServerSetup {
    /// Reads the files the configuration names, or makes the self-signed certificate. A file that
    /// cannot be used is BadCertFile.
    pub(crate) fn new(cfg: &TlsServerConfig) -> Result<ServerSetup, CoreError> {
        let provider = provider();
        let builder = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&versions(cfg.versions))
            .map_err(|e| core_error(ErrorCode::Io, format!("TLS server setup: {e}")))?;
        let verifier: Arc<dyn ClientCertVerifier> = match &cfg.client_auth {
            TlsClientAuth::None => WebPkiClientVerifier::no_client_auth(),
            TlsClientAuth::Optional(path) => {
                WebPkiClientVerifier::builder_with_provider(Arc::new(trust_store(path)?), provider)
                    .allow_unauthenticated()
                    .build()
                    .map_err(|e| bad_file("use client CA certificates", path, &e))?
            }
            TlsClientAuth::Required(path) => {
                WebPkiClientVerifier::builder_with_provider(Arc::new(trust_store(path)?), provider)
                    .build()
                    .map_err(|e| bad_file("use client CA certificates", path, &e))?
            }
        };
        let builder = builder.with_client_cert_verifier(verifier);
        let (certs, key, own, file) = match &cfg.identity {
            TlsServerIdentity::Files(identity) => {
                let (certs, key) = read_identity(identity)?;
                (certs, key, None, Some(identity.cert_pem.as_path()))
            }
            TlsServerIdentity::SelfSigned => {
                let (certs, key, own) = self_signed(&cfg.tcp)?;
                (certs, key, Some(own), None)
            }
        };
        let mut config = builder
            .with_single_cert(certs, key)
            .map_err(|e| match file {
                Some(path) => bad_file("use server certificate", path, &e),
                None => core_error(
                    ErrorCode::Io,
                    format!("TLS server setup: self-signed certificate: {e}"),
                ),
            })?;
        config.alpn_protocols = alpn(&cfg.alpn);
        Ok(ServerSetup {
            config: Arc::new(config),
            checks_clients: !matches!(cfg.client_auth, TlsClientAuth::None),
            own,
        })
    }
}

/// A finished handshake: the connection, and what `Event::ConnTls` tells about it.
pub(crate) struct Ready {
    pub conn: Connection,
    pub info: TlsInfo,
}

/// The client handshake on the connect thread (ARCHITECTURE §8.1).
pub(crate) fn client_handshake(
    setup: &ClientSetup,
    stream: &mut TcpStream,
    peer: SocketAddr,
) -> Result<Ready, CoreError> {
    let context = format!("TLS handshake with {peer}");
    let conn = ClientConnection::new(setup.config.clone(), setup.name.clone())
        .map_err(|e| tls_error(&context, &e))?;
    let mut conn = Connection::Client(conn);
    handshake(&mut conn, stream, &context)?;
    // rustls sends SNI for a DNS name only, not for an IP address.
    let sni = match &setup.name {
        ServerName::DnsName(name) => Some(name.as_ref().to_string()),
        _ => None,
    };
    let info = info(&conn, sni, setup.verifies, None);
    Ok(Ready { conn, info })
}

/// The server handshake on the connection's handshake thread (ARCHITECTURE §8.1).
pub(crate) fn server_handshake(
    setup: &ServerSetup,
    stream: &mut TcpStream,
    peer: SocketAddr,
) -> Result<Ready, CoreError> {
    let context = format!("TLS handshake with {peer}");
    let conn = ServerConnection::new(setup.config.clone()).map_err(|e| tls_error(&context, &e))?;
    let mut conn = Connection::Server(conn);
    handshake(&mut conn, stream, &context)?;
    let sni = match &conn {
        Connection::Server(server) => server.server_name().map(str::to_string),
        Connection::Client(_) => None,
    };
    let info = info(&conn, sni, setup.checks_clients, setup.own.clone());
    Ok(Ready { conn, info })
}

/// Runs the handshake with the socket timeouts at what is left of `TLS_HANDSHAKE_TIMEOUT_MS`,
/// then puts the timeouts back as they were.
fn handshake(
    conn: &mut Connection,
    stream: &mut TcpStream,
    context: &str,
) -> Result<(), CoreError> {
    let timeout_error =
        |e: &io::Error| io_error_as(ErrorCode::Io, &format!("{context}: socket timeouts"), e);
    let read_timeout = stream.read_timeout().map_err(|e| timeout_error(&e))?;
    let write_timeout = stream.write_timeout().map_err(|e| timeout_error(&e))?;
    let result = drive(conn, stream, context);
    let restored = stream
        .set_read_timeout(read_timeout)
        .and_then(|()| stream.set_write_timeout(write_timeout));
    // A failed handshake is reported as such; the socket is dropped then anyway.
    result?;
    restored.map_err(|e| timeout_error(&e))
}

fn drive(conn: &mut Connection, stream: &mut TcpStream, context: &str) -> Result<(), CoreError> {
    let deadline = Instant::now() + millis(TLS_HANDSHAKE_TIMEOUT_MS);
    let timed_out = || {
        core_error(
            ErrorCode::TlsHandshake,
            format!("{context}: not finished within {TLS_HANDSHAKE_TIMEOUT_MS} ms"),
        )
    };
    let io_failed = |e: &io::Error| {
        if matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ) {
            timed_out()
        } else {
            io_error_as(ErrorCode::TlsHandshake, context, e)
        }
    };
    loop {
        while conn.wants_write() {
            let left = time_left(deadline).ok_or_else(timed_out)?;
            stream.set_write_timeout(Some(left)).map_err(|e| {
                io_error_as(ErrorCode::Io, &format!("{context}: socket timeouts"), &e)
            })?;
            conn.write_tls(stream).map_err(|e| io_failed(&e))?;
        }
        if !conn.is_handshaking() {
            return Ok(());
        }
        let left = time_left(deadline).ok_or_else(timed_out)?;
        stream
            .set_read_timeout(Some(left))
            .map_err(|e| io_error_as(ErrorCode::Io, &format!("{context}: socket timeouts"), &e))?;
        match conn.read_tls(stream) {
            Ok(0) => {
                let message = format!("{context}: the peer closed the connection");
                return Err(core_error(ErrorCode::TlsHandshake, message));
            }
            Ok(_) => {}
            // A signal (Linux EINTR). A CancelIoEx wake (os error 10004) is not this kind and
            // ends the handshake; the handshake thread then sees its stop flag.
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_failed(&e)),
        }
        if let Err(e) = conn.process_new_packets() {
            // rustls has queued the alert that tells the peer why. Sending it is a courtesy: the
            // handshake has failed either way, and that error is what is reported.
            let _ = conn.write_tls(stream);
            return Err(tls_error(context, &e));
        }
    }
}

/// What is left until `deadline`; None once it has come.
pub(crate) fn time_left(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
}

/// ARCHITECTURE §8.5: a failed certificate check is TlsCertificate with the rustls text, any other
/// handshake failure TlsHandshake.
/// A certificate alert from the peer is TlsCertificate too.
fn tls_error(context: &str, error: &rustls::Error) -> CoreError {
    let code = match error {
        rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented => {
            ErrorCode::TlsCertificate
        }
        e if is_certificate_alert(e) => ErrorCode::TlsCertificate,
        _ => ErrorCode::TlsHandshake,
    };
    core_error(code, format!("{context}: {error}"))
}

/// The peer rejected a certificate (ours, or its own check failed), in the handshake or after it
/// (TLS 1.3: the server checks the client's certificate after the client's handshake ended).
fn is_certificate_alert(error: &rustls::Error) -> bool {
    use rustls::AlertDescription as A;
    matches!(
        error,
        rustls::Error::AlertReceived(
            A::CertificateRequired
                | A::BadCertificate
                | A::UnsupportedCertificate
                | A::CertificateRevoked
                | A::CertificateExpired
                | A::CertificateUnknown
                | A::UnknownCA
        )
    )
}

/// A TLS failure after the handshake (ARCHITECTURE §8.5): Io, except a certificate alert from the
/// peer, which is TlsCertificate.
pub(crate) struct Broken {
    pub code: ErrorCode,
    pub message: String,
    /// The plaintext of the good records that came before the failure (in the same socket
    /// read): the reader emits it as Rx before the connection fails.
    pub plaintext: Vec<u8>,
}

impl From<rustls::Error> for Broken {
    fn from(error: rustls::Error) -> Broken {
        let code = if is_certificate_alert(&error) {
            ErrorCode::TlsCertificate
        } else {
            ErrorCode::Io
        };
        Broken {
            code,
            message: error.to_string(),
            plaintext: Vec::new(),
        }
    }
}

impl From<io::Error> for Broken {
    fn from(error: io::Error) -> Broken {
        Broken {
            code: ErrorCode::Io,
            message: error.to_string(),
            plaintext: Vec::new(),
        }
    }
}

// ----- after the handshake -----

/// The connection shared by a connection's reader and writer threads (ARCHITECTURE §8.1). The
/// reader feeds what it read from its own socket handle; the writer is the only one that writes
/// to the socket. The lock is never held during socket I/O.
pub(crate) struct Link {
    state: Mutex<LinkState>,
}

struct LinkState {
    conn: Connection,
    /// close_notify is queued (`send_close_notify`), with the time until which the reader reads
    /// off what still comes in (ARCHITECTURE §8.4). From then on `seal` takes nothing more, so no
    /// application data follows close_notify. rustls itself would still encrypt it.
    closing: Option<Instant>,
}

/// How the peer's side of the stream stands after the bytes fed so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    Open,
    /// The peer sent close_notify.
    CloseNotify,
    /// TCP ended without close_notify.
    NoCloseNotify,
}

/// What the reader got out of the bytes it fed.
pub(crate) struct Received {
    pub plaintext: Vec<u8>,
    /// rustls has something to send (an alert, a KeyUpdate answer): wake the writer.
    pub wants_write: bool,
    pub end: End,
}

impl Link {
    pub(crate) fn new(mut conn: Connection) -> Link {
        // Both directions are drained right after each step, so rustls need not hold back.
        conn.set_buffer_limit(None);
        Link {
            state: Mutex::new(LinkState {
                conn,
                closing: None,
            }),
        }
    }

    /// Feeds bytes read from the socket (none: only what is already buffered, e.g. data that came
    /// with the handshake's last flight). Err: the peer broke the TLS protocol; the plaintext of
    /// the records before the broken one comes with it.
    pub(crate) fn receive(&self, mut data: &[u8]) -> Result<Received, Broken> {
        let mut state = lock(&self.state);
        let conn = &mut state.conn;
        let mut plaintext = Vec::new();
        loop {
            if !data.is_empty() {
                // rustls takes at most one record's worth per call.
                match conn.read_tls(&mut data) {
                    // After close_notify nothing more is taken.
                    Ok(0) => data = &[],
                    Ok(_) => {}
                    Err(e) => return Err(broken(conn, plaintext, e.into())),
                }
            }
            if let Err(e) = conn.process_new_packets() {
                return Err(broken(conn, plaintext, e.into()));
            }
            let end = drain(conn, &mut plaintext);
            if end != End::Open || data.is_empty() {
                return Ok(Received {
                    plaintext,
                    wants_write: conn.wants_write(),
                    end,
                });
            }
        }
    }

    /// The socket read returned 0: TCP has ended. Anything but a close_notify received before is
    /// an end without close_notify.
    pub(crate) fn end_of_stream(&self) -> Result<Received, Broken> {
        let mut state = lock(&self.state);
        let conn = &mut state.conn;
        let mut nothing: &[u8] = &[];
        if let Err(e) = conn.read_tls(&mut nothing) {
            return Err(broken(conn, Vec::new(), e.into()));
        }
        if let Err(e) = conn.process_new_packets() {
            return Err(broken(conn, Vec::new(), e.into()));
        }
        let mut plaintext = Vec::new();
        let end = match drain(conn, &mut plaintext) {
            End::CloseNotify => End::CloseNotify,
            End::Open | End::NoCloseNotify => End::NoCloseNotify,
        };
        Ok(Received {
            plaintext,
            wants_write: false,
            end,
        })
    }

    /// Encrypts `plain`. Returns how many plaintext bytes were taken and the TLS bytes to write;
    /// None once close_notify is queued: nothing is taken then.
    pub(crate) fn seal(&self, plain: &[u8]) -> io::Result<Option<(usize, Vec<u8>)>> {
        let mut state = lock(&self.state);
        if state.closing.is_some() {
            return Ok(None);
        }
        let conn = &mut state.conn;
        let taken = conn.writer().write(plain)?;
        let mut sealed = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut sealed)?;
        }
        Ok(Some((taken, sealed)))
    }

    /// TLS bytes waiting to be written (session tickets, alerts, KeyUpdate, close_notify).
    pub(crate) fn pending(&self) -> Vec<u8> {
        let mut state = lock(&self.state);
        let conn = &mut state.conn;
        let mut out = Vec::new();
        while conn.wants_write() {
            // Writing into a Vec does not fail.
            if conn.write_tls(&mut out).is_err() {
                break;
            }
        }
        out
    }

    /// Queues close_notify; the writer sends it with its last flush, then shuts the socket down
    /// for sending (ARCHITECTURE §8.4). From here on `seal` takes nothing, under the same lock, so
    /// no application data follows it. `read_off_until`: until then the reader reads off what the
    /// peer still sends, until the peer ends.
    pub(crate) fn send_close_notify(&self, read_off_until: Instant) {
        let mut state = lock(&self.state);
        state.closing.get_or_insert(read_off_until);
        state.conn.send_close_notify();
    }

    /// Some once close_notify is queued: until when the reader reads off what still comes in.
    pub(crate) fn closing_until(&self) -> Option<Instant> {
        lock(&self.state).closing
    }
}

/// A failure, with the plaintext taken so far and what rustls still holds of the records before
/// the bad one (rustls keeps that plaintext readable after an error).
fn broken(conn: &mut Connection, mut plaintext: Vec<u8>, mut error: Broken) -> Broken {
    drain(conn, &mut plaintext);
    error.plaintext = plaintext;
    error
}

/// Takes the plaintext rustls holds.
fn drain(conn: &mut Connection, out: &mut Vec<u8>) -> End {
    let mut buf = [0u8; 4096];
    loop {
        match io::Read::read(&mut conn.reader(), &mut buf) {
            Ok(0) => return End::CloseNotify,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return End::Open,
            // UnexpectedEof: TCP ended without close_notify.
            Err(_) => return End::NoCloseNotify,
        }
    }
}

// ----- setup pieces -----

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn versions(versions: TlsVersions) -> Vec<&'static SupportedProtocolVersion> {
    match versions {
        TlsVersions::Any => vec![&rustls::version::TLS13, &rustls::version::TLS12],
        TlsVersions::Tls12Only => vec![&rustls::version::TLS12],
        TlsVersions::Tls13Only => vec![&rustls::version::TLS13],
    }
}

fn alpn(names: &[String]) -> Vec<Vec<u8>> {
    names.iter().map(|name| name.as_bytes().to_vec()).collect()
}

fn bad_file(what: &str, path: &Path, error: &dyn std::fmt::Display) -> CoreError {
    core_error(
        ErrorCode::BadCertFile,
        format!("{what} {}: {error}", path.display()),
    )
}

/// Every certificate of a PEM file; none is an error.
fn read_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, CoreError> {
    let certs = CertificateDer::pem_file_iter(path)
        .and_then(|iter| iter.collect::<Result<Vec<_>, _>>())
        .map_err(|e| bad_file("read certificates from", path, &e))?;
    if certs.is_empty() {
        return Err(bad_file(
            "read certificates from",
            path,
            &"no certificate in the file",
        ));
    }
    Ok(certs)
}

fn read_identity(
    identity: &TlsIdentity,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), CoreError> {
    let certs = read_certs(&identity.cert_pem)?;
    let key = PrivateKeyDer::from_pem_file(&identity.key_pem)
        .map_err(|e| bad_file("read private key from", &identity.key_pem, &e))?;
    Ok((certs, key))
}

fn trust_store(path: &Path) -> Result<RootCertStore, CoreError> {
    let mut roots = RootCertStore::empty();
    for cert in read_certs(path)? {
        roots
            .add(cert)
            .map_err(|e| bad_file("use trusted certificate from", path, &e))?;
    }
    Ok(roots)
}

/// TlsServerIdentity::SelfSigned (ARCHITECTURE §8.3): for `localhost` and the bind address; an
/// unspecified bind address is replaced by the loopback address of its family.
fn self_signed(
    tcp: &TcpServerConfig,
) -> Result<
    (
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
        CertSummary,
    ),
    CoreError,
> {
    let failed = |e: rcgen::Error| {
        core_error(
            ErrorCode::Io,
            format!("make a self-signed certificate: {e}"),
        )
    };
    let ip = match tcp.bind.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let mut params =
        CertificateParams::new(vec!["localhost".to_string(), ip.to_string()]).map_err(failed)?;
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "SockWorker self-signed");
    params.distinguished_name = name;
    set_validity(&mut params, SystemTime::now());
    let key = KeyPair::generate().map_err(failed)?;
    let cert = params.self_signed(&key).map_err(failed)?;
    let der = cert.der().clone();
    let own = cert_summary(&der);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    Ok((vec![der], key, own))
}

/// How long before the start a self-signed certificate is valid (ARCHITECTURE §8.3): clocks that
/// are a little behind still accept it.
const SELF_SIGNED_EARLY: u64 = 60 * 60;
/// How long after the start a self-signed certificate is valid (ARCHITECTURE §8.3).
const SELF_SIGNED_DAYS: u64 = 365;
const SECS_PER_DAY: u64 = 24 * 60 * 60;
/// 3000-01-01T00:00:00Z: a later clock counts as this, so the dates stay in rcgen's range.
const LATEST_START: u64 = 32_503_680_000;

/// ARCHITECTURE §8.3: valid from an hour before `now` to 365 days after it (rcgen's default is
/// 1975..4096). A clock before 1970 counts as 1970, one after 3000 as 3000.
fn set_validity(params: &mut CertificateParams, now: SystemTime) {
    let secs = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        .min(LATEST_START);
    // Only what rcgen gives: its date at midnight UTC plus the time of day as a std Duration.
    let utc = |secs: u64| {
        let (y, m, d) = ymd_of_days(secs / SECS_PER_DAY);
        rcgen::date_time_ymd(y, m, d) + Duration::from_secs(secs % SECS_PER_DAY)
    };
    params.not_before = utc(secs.saturating_sub(SELF_SIGNED_EARLY));
    params.not_after = utc(secs + SELF_SIGNED_DAYS * SECS_PER_DAY);
}

/// The proleptic Gregorian date of a day count since 1970-01-01 (H. Hinnant's `civil_from_days`).
fn ymd_of_days(days: u64) -> (i32, u8, u8) {
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    // A u64 day count from a SystemTime stays far inside i32 years; day 1..=31, month 1..=12.
    (year as i32, month as u8, day as u8)
}

/// TlsVerify::Off (ARCHITECTURE §8.2): the certificate is not checked, the handshake signature is.
#[derive(Debug)]
struct NoCertificateCheck(Arc<CryptoProvider>);

impl ServerCertVerifier for NoCertificateCheck {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

// ----- TlsInfo -----

/// `verifies`: the peer's certificate was checked (client: not TlsVerify::Off; server: client
/// auth Optional or Required). It counts only when the peer sent a certificate.
fn info(
    conn: &Connection,
    sni: Option<String>,
    verifies: bool,
    own: Option<CertSummary>,
) -> TlsInfo {
    let peer_chain: Vec<CertSummary> = conn
        .peer_certificates()
        .map(|certs| certs.iter().map(cert_summary).collect())
        .unwrap_or_default();
    TlsInfo {
        version: conn
            .protocol_version()
            .map_or_else(|| "unknown".to_string(), version_name),
        cipher: conn
            .negotiated_cipher_suite()
            .map_or_else(|| "unknown".to_string(), |s| format!("{:?}", s.suite())),
        kx_group: conn
            .negotiated_key_exchange_group()
            .map(|group| format!("{:?}", group.name())),
        alpn: conn
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned()),
        sni,
        verified: verifies && !peer_chain.is_empty(),
        peer_chain,
        own_self_signed: own,
    }
}

fn version_name(version: ProtocolVersion) -> String {
    match version {
        ProtocolVersion::TLSv1_2 => "TLSv1.2".to_string(),
        ProtocolVersion::TLSv1_3 => "TLSv1.3".to_string(),
        other => format!("{other:?}"),
    }
}

/// Subject, issuer, validity (RFC 3339, UTC) and SANs read with x509-cert; SHA-256 of the DER
/// from the crypto provider.
pub(crate) fn cert_summary(der: &CertificateDer<'_>) -> CertSummary {
    let sha256 = sha256(der.as_ref());
    match x509_cert::Certificate::from_der(der.as_ref()) {
        Ok(cert) => {
            let tbs = cert.tbs_certificate();
            CertSummary {
                subject: tbs.subject().to_string(),
                issuer: tbs.issuer().to_string(),
                not_before: tbs.validity().not_before.to_string(),
                not_after: tbs.validity().not_after.to_string(),
                sans: match tbs.get_extension::<SubjectAltName>() {
                    Ok(Some((_, san))) => san.0.iter().map(general_name).collect(),
                    Ok(None) => Vec::new(),
                    Err(e) => vec![format!("(unreadable subjectAltName: {e})")],
                },
                sha256,
            }
        }
        Err(e) => CertSummary {
            subject: format!("(unreadable certificate: {e})"),
            issuer: String::new(),
            not_before: String::new(),
            not_after: String::new(),
            sans: Vec::new(),
            sha256,
        },
    }
}

/// DNS names and IP addresses as they are; other kinds with a prefix.
fn general_name(name: &GeneralName) -> String {
    match name {
        GeneralName::DnsName(dns) => dns.to_string(),
        GeneralName::IpAddress(octets) => {
            let bytes = octets.as_bytes();
            if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
                Ipv4Addr::from(v4).to_string()
            } else if let Ok(v6) = <[u8; 16]>::try_from(bytes) {
                Ipv6Addr::from(v6).to_string()
            } else {
                format!("IP:{bytes:02x?}")
            }
        }
        GeneralName::Rfc822Name(email) => format!("email:{email}"),
        GeneralName::UniformResourceIdentifier(uri) => format!("URI:{uri}"),
        GeneralName::DirectoryName(dn) => format!("DirName:{dn}"),
        other => format!("{other:?}"),
    }
}

/// SHA-256 with the crypto provider's digest (ARCHITECTURE §8.5).
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let digest = provider
        .cipher_suites
        .iter()
        .filter_map(|suite| suite.tls13())
        .map(|suite| suite.common.hash_provider)
        .find(|hash| hash.algorithm() == rustls::crypto::hash::HashAlgorithm::SHA256)
        .map(|hash| hash.hash(data));
    // Invariant: aws-lc-rs's default provider has TLS13_AES_128_GCM_SHA256, whose hash is
    // SHA-256 with a 32-byte output.
    let digest = digest.expect("the aws-lc-rs provider has a SHA-256 suite");
    <[u8; 32]>::try_from(digest.as_ref()).expect("SHA-256 output is 32 bytes")
}

/// For the engine's unit tests: a SelfSigned server on 127.0.0.1 without client auth.
#[cfg(test)]
pub(crate) fn server_setup_for_tests() -> ServerSetup {
    let cfg = TlsServerConfig {
        tcp: TcpServerConfig {
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            max_clients: 1,
            nodelay: false,
            ttl: None,
        },
        identity: TlsServerIdentity::SelfSigned,
        client_auth: TlsClientAuth::None,
        versions: TlsVersions::Any,
        alpn: Vec::new(),
    };
    ServerSetup::new(&cfg).expect("a self-signed server setup")
}

/// For the engine's unit tests: a client for `localhost` that does not check the certificate.
#[cfg(test)]
pub(crate) fn client_setup_for_tests() -> ClientSetup {
    let params = ClientParams {
        server_name: "localhost".to_string(),
        verify: TlsVerify::Off,
        versions: TlsVersions::Any,
        alpn: Vec::new(),
        identity: None,
    };
    ClientSetup::new(&params).expect("a client setup")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client and a server connection whose handshake was done in memory.
    fn handshaken() -> (Connection, Connection) {
        let server = server_setup_for_tests();
        let client = client_setup_for_tests();
        let mut c = Connection::Client(
            ClientConnection::new(client.config.clone(), client.name.clone()).unwrap(),
        );
        let mut s = Connection::Server(ServerConnection::new(server.config.clone()).unwrap());
        while c.is_handshaking() || s.is_handshaking() || c.wants_write() || s.wants_write() {
            let to_server = wire_of(&mut c);
            feed(&mut s, &to_server);
            let to_client = wire_of(&mut s);
            feed(&mut c, &to_client);
        }
        (c, s)
    }

    /// What `conn` has to send.
    fn wire_of(conn: &mut Connection) -> Vec<u8> {
        let mut wire = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut wire).unwrap();
        }
        wire
    }

    /// Feeds `wire` (nothing more is taken after close_notify).
    fn feed(conn: &mut Connection, mut wire: &[u8]) {
        while !wire.is_empty() {
            let n = conn.read_tls(&mut wire).unwrap();
            conn.process_new_packets().unwrap();
            if n == 0 {
                break;
            }
        }
    }

    /// close_notify queued by the control thread between the writer's stop check
    /// and its `seal` (a Close while sending). No application data may follow close_notify: the
    /// writer takes nothing more, and what leaves the link is close_notify alone.
    #[test]
    fn nothing_is_sealed_after_close_notify() {
        let (client, mut server) = handshaken();
        let link = Link::new(client);
        let (taken, before) = link.seal(b"early").unwrap().expect("sealed while open");
        assert_eq!(taken, 5);
        link.send_close_notify(Instant::now());
        // None (closing) is "nothing taken, nothing to write".
        let (taken, after) = link.seal(b"late").unwrap().unwrap_or_default();
        assert_eq!(taken, 0, "plaintext was taken after close_notify");
        let mut wire = before;
        wire.extend_from_slice(&after);
        wire.extend_from_slice(&link.pending());
        feed(&mut server, &wire);
        let mut plaintext = Vec::new();
        assert_eq!(drain(&mut server, &mut plaintext), End::CloseNotify);
        assert_eq!(plaintext, b"early");
    }

    /// The plaintext of good records read together with a broken one comes with
    /// the error, so the reader emits it before the connection fails.
    #[test]
    fn plaintext_before_a_broken_record_comes_with_the_error() {
        let (client, mut server) = handshaken();
        let link = Link::new(client);
        server.writer().write_all(b"hello").unwrap();
        server.writer().write_all(b"world").unwrap();
        let mut wire = wire_of(&mut server);
        // The last byte is in the authentication tag of "world".
        let last = wire.len() - 1;
        wire[last] ^= 0x01;
        match link.receive(&wire) {
            Err(broken) => {
                assert_eq!(broken.code, ErrorCode::Io);
                assert_eq!(broken.plaintext, b"hello");
            }
            Ok(received) => panic!("the broken record passed: {:?}", received.plaintext),
        }
        // Errors are sticky; nothing more comes out.
        assert!(
            link.receive(&[])
                .is_err_and(|broken| broken.plaintext.is_empty())
        );
    }

    #[test]
    fn sha256_of_abc() {
        // FIPS 180-2, appendix B.1.
        let expected = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(sha256(b"abc"), expected);
    }

    #[test]
    fn versions_follow_the_setting() {
        let names = |v| -> Vec<ProtocolVersion> { versions(v).iter().map(|v| v.version).collect() };
        assert_eq!(
            names(TlsVersions::Any),
            [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2]
        );
        assert_eq!(names(TlsVersions::Tls12Only), [ProtocolVersion::TLSv1_2]);
        assert_eq!(names(TlsVersions::Tls13Only), [ProtocolVersion::TLSv1_3]);
        assert_eq!(version_name(ProtocolVersion::TLSv1_3), "TLSv1.3");
        assert_eq!(version_name(ProtocolVersion::TLSv1_2), "TLSv1.2");
    }

    fn server_cfg(bind: &str) -> TlsServerConfig {
        TlsServerConfig {
            tcp: TcpServerConfig {
                bind: bind.parse().unwrap(),
                max_clients: 1,
                nodelay: false,
                ttl: None,
            },
            identity: TlsServerIdentity::SelfSigned,
            client_auth: TlsClientAuth::None,
            versions: TlsVersions::Any,
            alpn: Vec::new(),
        }
    }

    /// ARCHITECTURE §8.3: `localhost` and the bind address; loopback for an unspecified one.
    #[test]
    fn self_signed_names_localhost_and_the_bind_address() {
        for (bind, ip) in [
            ("127.0.0.1:0", "127.0.0.1"),
            ("[::1]:0", "::1"),
            ("0.0.0.0:0", "127.0.0.1"),
            ("[::]:0", "::1"),
        ] {
            let (certs, _, own) = self_signed(&server_cfg(bind).tcp).unwrap();
            assert_eq!(own.sans, ["localhost", ip], "{bind}");
            assert_eq!(own.subject, "CN=SockWorker self-signed");
            assert_eq!(own.issuer, own.subject);
            assert_eq!(own.sha256, sha256(certs[0].as_ref()));
            // RFC 3339, UTC.
            assert_eq!(own.not_before.len(), "1975-01-01T00:00:00Z".len());
            assert!(own.not_before.ends_with('Z'), "{}", own.not_before);
            let setup = ServerSetup::new(&server_cfg(bind)).unwrap();
            // Made anew at every Open.
            assert!(
                setup
                    .own
                    .is_some_and(|made| made.sans == own.sans && made.sha256 != own.sha256)
            );
            assert!(!setup.checks_clients);
        }
    }

    /// RFC 3339 UTC text of a time, as `cert_summary` shows the validity (sorts like the time).
    fn rfc3339(t: SystemTime) -> String {
        let secs = t.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
        let (y, m, d) = ymd_of_days(secs / SECS_PER_DAY);
        let s = secs % SECS_PER_DAY;
        format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
            s / 3600,
            s / 60 % 60,
            s % 60
        )
    }

    #[test]
    fn ymd_of_days_matches_known_dates() {
        assert_eq!(ymd_of_days(0), (1970, 1, 1));
        assert_eq!(ymd_of_days(59), (1970, 3, 1));
        assert_eq!(ymd_of_days(11_016), (2000, 2, 29));
        assert_eq!(ymd_of_days(19_782), (2024, 2, 29));
        assert_eq!(ymd_of_days(20_818), (2026, 12, 31));
        assert_eq!(ymd_of_days(20_819), (2027, 1, 1));
        assert_eq!(ymd_of_days(LATEST_START / SECS_PER_DAY), (3000, 1, 1));
    }

    /// ARCHITECTURE §8.3: the self-signed certificate is valid now, from an hour before the start
    /// to 365 days after it, never longer than a year and an hour.
    #[test]
    fn self_signed_validity_is_an_hour_before_to_a_year_after() {
        let before = SystemTime::now();
        let (_, _, own) = self_signed(&server_cfg("127.0.0.1:0").tcp).unwrap();
        let after = SystemTime::now();
        let hour = Duration::from_secs(SELF_SIGNED_EARLY);
        let year = Duration::from_secs(SELF_SIGNED_DAYS * SECS_PER_DAY);
        let (nb, na) = (own.not_before.as_str(), own.not_after.as_str());
        // Whole seconds: the bounds are cut the same way.
        assert!(
            rfc3339(before - hour).as_str() <= nb && nb <= rfc3339(after - hour).as_str(),
            "{nb}"
        );
        assert!(
            rfc3339(before + year).as_str() <= na && na <= rfc3339(after + year).as_str(),
            "{na}"
        );
        let now = rfc3339(SystemTime::now());
        assert!(
            nb < now.as_str() && now.as_str() < na,
            "{nb} .. {now} .. {na}"
        );
        // A clock before 1970 or far ahead still makes a certificate.
        for t in [
            SystemTime::UNIX_EPOCH,
            SystemTime::UNIX_EPOCH + Duration::from_secs(LATEST_START * 2),
        ] {
            let mut p = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            set_validity(&mut p, t);
            assert!(p.self_signed(&KeyPair::generate().unwrap()).is_ok());
        }
    }

    #[test]
    fn missing_files_are_bad_cert_files() {
        let missing = std::path::PathBuf::from("this-file-does-not-exist.pem");
        let mut cfg = server_cfg("127.0.0.1:0");
        cfg.identity = TlsServerIdentity::Files(TlsIdentity {
            cert_pem: missing.clone(),
            key_pem: missing.clone(),
        });
        let error = ServerSetup::new(&cfg).err().unwrap();
        assert_eq!(error.code, ErrorCode::BadCertFile);
        assert!(
            error.message.contains("this-file-does-not-exist.pem"),
            "{}",
            error.message
        );

        let mut cfg = server_cfg("127.0.0.1:0");
        cfg.client_auth = TlsClientAuth::Required(missing.clone());
        assert_eq!(
            ServerSetup::new(&cfg).err().unwrap().code,
            ErrorCode::BadCertFile
        );

        let params = ClientParams {
            server_name: "localhost".to_string(),
            verify: TlsVerify::TrustFile(missing),
            versions: TlsVersions::Any,
            alpn: Vec::new(),
            identity: None,
        };
        assert_eq!(
            ClientSetup::new(&params).err().unwrap().code,
            ErrorCode::BadCertFile
        );
    }

    #[test]
    fn a_bad_server_name_is_refused() {
        let params = ClientParams {
            server_name: "not a name".to_string(),
            verify: TlsVerify::Off,
            versions: TlsVersions::Any,
            alpn: Vec::new(),
            identity: None,
        };
        assert_eq!(ClientSetup::new(&params).err().unwrap().code, ErrorCode::Io);
    }

    #[test]
    fn errors_are_sorted_by_cause() {
        let cert = rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer);
        let error = tls_error("TLS handshake with 127.0.0.1:1", &cert);
        assert_eq!(error.code, ErrorCode::TlsCertificate);
        assert!(
            error.message.ends_with(&cert.to_string()),
            "{}",
            error.message
        );
        assert_eq!(
            tls_error("x", &rustls::Error::NoCertificatesPresented).code,
            ErrorCode::TlsCertificate
        );
        assert_eq!(
            tls_error("x", &rustls::Error::HandshakeNotComplete).code,
            ErrorCode::TlsHandshake
        );
        // Alerts: the certificate ones are TlsCertificate, in the handshake and after it.
        use rustls::AlertDescription as A;
        for alert in [
            A::CertificateRequired,
            A::BadCertificate,
            A::UnknownCA,
            A::CertificateExpired,
        ] {
            let error = rustls::Error::AlertReceived(alert);
            assert_eq!(
                tls_error("x", &error).code,
                ErrorCode::TlsCertificate,
                "{alert:?}"
            );
            assert_eq!(
                Broken::from(error).code,
                ErrorCode::TlsCertificate,
                "{alert:?}"
            );
        }
        let other = rustls::Error::AlertReceived(A::NoApplicationProtocol);
        assert_eq!(tls_error("x", &other).code, ErrorCode::TlsHandshake);
        assert_eq!(Broken::from(other).code, ErrorCode::Io);
    }
}
