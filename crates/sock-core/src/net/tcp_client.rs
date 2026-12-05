//! The connect thread of a TCP client session: resolves and connects, then hands the stream to
//! the control thread. It is not counted and never waited for (ARCHITECTURE §5.1). A TLS client
//! also does its handshake here (ARCHITECTURE §8.1).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::types::{CoreError, ErrorCode};

use super::error_map::{connect_error, core_error, io_error_as};
use super::ffi;
use super::shared::{CtlMsg, Owner, spawn_detached};
use super::tls;

pub(crate) struct ConnectJob {
    pub owner: Owner,
    pub host: String,
    pub port: u16,
    pub timeout: Duration,
    /// The local (source) address to connect from (ARCHITECTURE §5.7).
    pub local_ip: Option<IpAddr>,
    /// The local (source) port; 0: the OS picks one. With `local_ip` None too, nothing is bound.
    pub local_port: u16,
    /// TLS client: the handshake follows the connect. None for TCP.
    pub tls: Option<tls::ClientParams>,
}

pub(crate) fn spawn(job: ConnectJob) -> io::Result<()> {
    spawn_detached(format!("sock-connect-{}", job.owner.session.0), move || {
        run(job)
    })
}

fn run(job: ConnectJob) {
    let msg = match open(&job) {
        Ok((stream, peer, tls)) => CtlMsg::Connected {
            session: job.owner.session,
            life: job.owner.life,
            stream,
            peer,
            tls,
        },
        Err(error) => CtlMsg::ConnectFailed {
            session: job.owner.session,
            life: job.owner.life,
            error,
        },
    };
    // When the engine has shut down meanwhile, the stream is dropped with the message. When the
    // session was closed or reopened meanwhile, the control thread drops it.
    job.owner.send(msg);
}

type Opened = (TcpStream, SocketAddr, Option<Box<tls::Ready>>);

/// Connects, and for TLS does the handshake (ARCHITECTURE §8.1: blocking, with the socket timeouts
/// at `TLS_HANDSHAKE_TIMEOUT_MS`). A handshake failure is Closed(Failed) like a connect failure.
fn open(job: &ConnectJob) -> Result<Opened, CoreError> {
    // The certificate files are read first: a bad one fails before anything is connected.
    let setup = job.tls.as_ref().map(tls::ClientSetup::new).transpose()?;
    let (mut stream, peer) = connect(job)?;
    let ready = match setup {
        None => None,
        Some(setup) => Some(Box::new(tls::client_handshake(&setup, &mut stream, peer)?)),
    };
    Ok((stream, peer, ready))
}

/// How to connect to one resolved address (ARCHITECTURE §5.7).
#[derive(Debug, PartialEq, Eq)]
enum Route {
    /// No local address or port: std's connect, nothing bound first.
    Plain,
    /// Bind this local address and port first (`ffi::connect_from`).
    From(SocketAddr),
    /// `local_ip` (this) is of the other family than the address: skip the address.
    Skip(IpAddr),
}

fn route(local_ip: Option<IpAddr>, local_port: u16, remote: SocketAddr) -> Route {
    let ip = match local_ip {
        None if local_port == 0 => return Route::Plain,
        None if remote.is_ipv4() => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        None => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        Some(ip) if ip.is_ipv4() == remote.is_ipv4() => ip,
        Some(ip) => return Route::Skip(ip),
    };
    Route::From(SocketAddr::new(ip, local_port))
}

fn family(ip: IpAddr) -> &'static str {
    if ip.is_ipv4() { "IPv4" } else { "IPv6" }
}

/// Tries every resolved address in turn and returns the last error. With a local address,
/// addresses of the other family are skipped; when that leaves none, AddrNotAvailable.
fn connect(job: &ConnectJob) -> Result<(TcpStream, SocketAddr), CoreError> {
    let target = host_port(&job.host, job.port);
    let addrs = (job.host.as_str(), job.port)
        .to_socket_addrs()
        .map_err(|e| io_error_as(ErrorCode::ResolveFailed, &format!("resolve {target}"), &e))?;
    let mut last = core_error(
        ErrorCode::ResolveFailed,
        format!("resolve {target}: no address found"),
    );
    let mut tried = false;
    for addr in addrs {
        let result = match route(job.local_ip, job.local_port, addr) {
            Route::Plain => TcpStream::connect_timeout(&addr, job.timeout)
                .map_err(|e| connect_error(&format!("connect {addr}"), &e)),
            Route::From(local) => ffi::connect_from(local, addr, job.timeout)
                .map_err(|e| connect_error(&format!("connect {addr} from {local}"), &e)),
            Route::Skip(ip) => {
                // Only while no address has been tried: else that one's error is the last.
                if !tried {
                    let local = SocketAddr::new(ip, job.local_port);
                    let family = family(ip);
                    last = core_error(
                        ErrorCode::AddrNotAvailable,
                        format!(
                            "connect {target} from {local}: the local address is {family}, and {} has no {family} address",
                            job.host
                        ),
                    );
                }
                continue;
            }
        };
        tried = true;
        match result {
            Ok(stream) => return Ok((stream, addr)),
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// `host:port`, with brackets around an IPv6 literal.
fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_port_brackets_ipv6() {
        assert_eq!(host_port("127.0.0.1", 5000), "127.0.0.1:5000");
        assert_eq!(host_port("::1", 5000), "[::1]:5000");
    }

    #[test]
    fn route_follows_the_local_address_and_port() {
        let v4: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let v6: SocketAddr = "[::1]:5000".parse().unwrap();
        let ip4: IpAddr = "127.0.0.1".parse().unwrap();
        let ip6: IpAddr = "::1".parse().unwrap();
        // Neither given: nothing bound, as before.
        assert_eq!(route(None, 0, v4), Route::Plain);
        assert_eq!(route(None, 0, v6), Route::Plain);
        // A port only: the unspecified address of the target's family.
        assert_eq!(
            route(None, 4000, v4),
            Route::From("0.0.0.0:4000".parse().unwrap())
        );
        assert_eq!(
            route(None, 4000, v6),
            Route::From("[::]:4000".parse().unwrap())
        );
        // An address: its family only, with the port or 0.
        assert_eq!(
            route(Some(ip4), 0, v4),
            Route::From("127.0.0.1:0".parse().unwrap())
        );
        assert_eq!(
            route(Some(ip6), 4000, v6),
            Route::From("[::1]:4000".parse().unwrap())
        );
        assert_eq!(route(Some(ip6), 4000, v4), Route::Skip(ip6));
        assert_eq!(route(Some(ip4), 0, v6), Route::Skip(ip4));
    }
}
