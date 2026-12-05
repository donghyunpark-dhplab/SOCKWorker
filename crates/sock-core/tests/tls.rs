//! TLS sessions over loopback (ARCHITECTURE §15.3). No administrator rights are needed. The
//! certificates are made with rcgen inside the tests (`common::Pki`). Every harness ends with the
//! order checker, which includes "ConnTls is its connection's next event after ConnOpened".

/// Not the perf suite: see `common::strict`.
const PERF: bool = false;

mod common;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::time::Instant;

use common::*;
use sock_core::limits::{SINK_BACKLOG_MAX_BYTES, TLS_HANDSHAKE_TIMEOUT_MS};
use sock_core::{
    CloseReason, ConnId, Direction, ErrorCode, Event, SendTarget, SessionId, SessionKind,
    TlsClientAuth, TlsClientConfig, TlsIdentity, TlsInfo, TlsServerConfig, TlsServerIdentity,
    TlsVerify, TlsVersions,
};

/// A TLS server and a TLS client of one engine, connected.
struct Pair {
    server: SessionId,
    client: SessionId,
    server_conn: ConnId,
    client_conn: ConnId,
    server_info: TlsInfo,
    client_info: TlsInfo,
}

/// Opens the server (session 1), then the client (session 2) to its port.
fn pair(
    h: &mut Harness,
    server: TlsServerConfig,
    client: impl FnOnce(u16) -> TlsClientConfig,
) -> Pair {
    let s = h.open(1, SessionKind::TlsServer(server));
    let port = h.wait_open(s).port();
    let c = h.open(2, SessionKind::TlsClient(client(port)));
    let (client_conn, client_info) = h.wait_tls(c, 1).remove(0);
    let (server_conn, server_info) = h.wait_tls(s, 1).remove(0);
    Pair {
        server: s,
        client: c,
        server_conn,
        client_conn,
        server_info,
        client_info,
    }
}

/// A server with the PKI's server certificate, and a client that trusts the PKI's CA.
fn trusted(pki: &Pki, host: &str) -> (TlsServerConfig, impl FnOnce(u16) -> TlsClientConfig) {
    let mut server = tls_server_cfg(host);
    server.identity = TlsServerIdentity::Files(pki.server.clone());
    let ca = pki.ca.clone();
    let host = host.to_string();
    let client = move |port| {
        let mut cfg = tls_client_cfg(&host, port);
        cfg.verify = TlsVerify::TrustFile(ca);
        cfg
    };
    (server, client)
}

fn close_both(h: &mut Harness, p: &Pair) {
    h.close(p.client);
    h.close(p.server);
    assert_eq!(h.wait_closed(p.client), CloseReason::ByUser);
    assert_eq!(h.wait_closed(p.server), CloseReason::ByUser);
}

fn closed_reason(h: &Harness, session: SessionId) -> (ErrorCode, String) {
    match h.wait_closed(session) {
        CloseReason::Failed(error) => (error.code, error.message),
        other => panic!("{session:?}: {other:?}"),
    }
}

// ----- versions, verification, TlsInfo -----

/// TLS 1.2 and 1.3, IPv4 and IPv6, with TrustFile; data both ways; what ConnTls tells.
#[test]
fn tls12_and_tls13_exchange_data() {
    let pki = Pki::new("versions");
    for host in HOSTS {
        for (versions, name, suite) in [
            (TlsVersions::Tls12Only, "TLSv1.2", "TLS_ECDHE_"),
            (TlsVersions::Tls13Only, "TLSv1.3", "TLS13_"),
        ] {
            let mut h = Harness::start();
            let (mut server, client) = trusted(&pki, host);
            server.versions = versions;
            let p = pair(&mut h, server, |port| {
                let mut cfg = client(port);
                cfg.versions = versions;
                cfg
            });
            for info in [&p.server_info, &p.client_info] {
                assert_eq!(info.version, name, "{host}");
                assert!(info.cipher.starts_with(suite), "{host}: {}", info.cipher);
                assert!(info.kx_group.is_some(), "{host}");
                assert_eq!(info.alpn, None);
                assert_eq!(info.own_self_signed, None);
            }
            // The client checked the server's certificate; the server asked for none.
            assert!(p.client_info.verified);
            assert_eq!(p.client_info.peer_chain.len(), 1);
            assert!(!p.server_info.verified);
            assert!(p.server_info.peer_chain.is_empty());

            h.send(p.client, SendTarget::Conn(p.client_conn), b"hello", None);
            h.send(p.server, SendTarget::AllConns, b"world", None);
            h.wait_bytes(p.server, Some(p.server_conn), Direction::Rx, b"hello");
            h.wait_bytes(p.client, Some(p.client_conn), Direction::Rx, b"world");
            h.wait_bytes(p.client, Some(p.client_conn), Direction::Tx, b"hello");
            close_both(&mut h, &p);
            let events = h.finish();
            assert_eq!(
                lifecycle(&events, p.client),
                [
                    "Opening",
                    "ConnOpened",
                    "Open",
                    "SendDone",
                    "ConnClosed(ByUser)",
                    "Closed(ByUser)"
                ],
                "{host} {name}"
            );
        }
    }
}

/// The server certificate as the client sees it: subject, issuer, validity, SANs, SHA-256.
#[test]
fn tls_info_describes_the_peer_certificate() {
    let pki = Pki::new("info");
    let mut h = Harness::start();
    let (server, client) = trusted(&pki, "127.0.0.1");
    let p = pair(&mut h, server, client);
    let cert = &p.client_info.peer_chain[0];
    assert_eq!(cert.subject, "CN=SockWorker test server");
    assert_eq!(cert.issuer, "CN=SockWorker test CA");
    assert_eq!(cert.sans, ["localhost", "127.0.0.1", "::1"]);
    assert_eq!(cert.sha256, sha256(&pki.server_der));
    for time in [&cert.not_before, &cert.not_after] {
        // RFC 3339, UTC: 2026-12-04T10:20:30Z
        assert_eq!(time.len(), 20, "{time}");
        assert!(time.ends_with('Z') && time.as_bytes()[10] == b'T', "{time}");
    }
    assert!(cert.not_before < cert.not_after);
    // No SNI for an IP address.
    assert_eq!(p.client_info.sni, None);
    assert_eq!(p.server_info.sni, None);
    close_both(&mut h, &p);
    h.finish();
}

/// SelfSigned server with verification off: the client sees the generated certificate, whose
/// summary the server reports as its own.
#[test]
fn verification_off_accepts_a_self_signed_server() {
    for host in HOSTS {
        let mut h = Harness::start();
        let p = pair(&mut h, tls_server_cfg(host), |port| {
            tls_client_cfg(host, port)
        });
        let own = p.server_info.own_self_signed.clone().unwrap();
        assert_eq!(own.sans, ["localhost", host]);
        assert_eq!(p.client_info.peer_chain, [own]);
        assert!(
            !p.client_info.verified,
            "Off does not check the certificate"
        );
        close_both(&mut h, &p);
        h.finish();
    }
}

/// TrustFile with a CA that did not sign the server: TlsCertificate with the rustls text, and no
/// ConnOpened on either side. The server only gets a Notice, TlsCertificate too: the client's
/// alert is a certificate alert (ARCHITECTURE §8.5).
#[test]
fn an_untrusted_certificate_fails_with_tls_certificate() {
    let pki = Pki::new("untrusted");
    let mut h = Harness::start();
    let (server, _) = trusted(&pki, "127.0.0.1");
    let s = h.open(1, SessionKind::TlsServer(server));
    let port = h.wait_open(s).port();
    let mut cfg = tls_client_cfg("127.0.0.1", port);
    cfg.verify = TlsVerify::TrustFile(pki.other_ca.clone());
    let c = h.open(2, SessionKind::TlsClient(cfg));
    let (code, message) = closed_reason(&h, c);
    assert_eq!(code, ErrorCode::TlsCertificate);
    assert!(message.contains("invalid peer certificate"), "{message}");
    h.wait_notice(s, ErrorCode::TlsCertificate);
    h.close(s);
    h.wait_closed(s);
    let events = h.finish();
    assert_eq!(
        lifecycle(&events, c),
        ["Opening", "Closed(Failed(TlsCertificate))"]
    );
    assert_eq!(
        lifecycle(&events, s),
        [
            "Opening",
            "Open",
            "Notice(TlsCertificate)",
            "Closed(ByUser)"
        ]
    );
}

/// TlsVerify::System against a self-signed server fails with TlsCertificate. On Windows the OS
/// check may go online and keep a cache in the user profile (ARCHITECTURE §15.3), so there it is
/// run by hand: `cargo test -p sock-core --test tls -- --ignored system_verification`.
#[test]
#[cfg_attr(
    windows,
    ignore = "Windows: the OS certificate check may go online (ARCHITECTURE §15.3); run by hand"
)]
fn system_verification_rejects_a_self_signed_server() {
    let mut h = Harness::start();
    let s = h.open(1, SessionKind::TlsServer(tls_server_cfg("127.0.0.1")));
    let port = h.wait_open(s).port();
    let mut cfg = tls_client_cfg("127.0.0.1", port);
    cfg.server_name = Some("localhost".to_string());
    cfg.verify = TlsVerify::System;
    let c = h.open(2, SessionKind::TlsClient(cfg));
    let (code, message) = closed_reason(&h, c);
    assert_eq!(code, ErrorCode::TlsCertificate, "{message}");
    h.close(s);
    h.wait_closed(s);
    h.finish();
}

// ----- client certificates -----

fn with_client_auth(pki: &Pki, auth: TlsClientAuth, versions: TlsVersions) -> TlsServerConfig {
    let mut server = tls_server_cfg("127.0.0.1");
    server.identity = TlsServerIdentity::Files(pki.server.clone());
    server.client_auth = auth;
    server.versions = versions;
    server
}

fn with_identity(pki: &Pki, port: u16, identity: Option<TlsIdentity>) -> TlsClientConfig {
    let mut cfg = tls_client_cfg("127.0.0.1", port);
    cfg.verify = TlsVerify::TrustFile(pki.ca.clone());
    cfg.identity = identity;
    cfg
}

#[test]
fn mutual_tls_required() {
    let pki = Pki::new("mtls-required");
    // With a client certificate: both sides verified.
    let mut h = Harness::start();
    let server = with_client_auth(
        &pki,
        TlsClientAuth::Required(pki.ca.clone()),
        TlsVersions::Any,
    );
    let p = pair(&mut h, server, |port| {
        with_identity(&pki, port, Some(pki.client.clone()))
    });
    assert!(p.server_info.verified);
    assert_eq!(
        p.server_info.peer_chain[0].subject,
        "CN=SockWorker test client"
    );
    assert_eq!(p.server_info.peer_chain[0].sans, ["client.test"]);
    assert!(p.client_info.verified);
    close_both(&mut h, &p);
    h.finish();

    // Without one: the server's Notice is TlsCertificate and it has no ConnOpened. The client gets
    // the server's certificate_required alert, which is TlsCertificate as well (ARCHITECTURE §8.5):
    // in TLS 1.2 during its handshake; in TLS 1.3 after it, since its handshake ends before the
    // server's check, so the open connection closes with it.
    for (versions, client_life) in [
        (
            TlsVersions::Tls12Only,
            &["Opening", "Closed(Failed(TlsCertificate))"][..],
        ),
        (
            TlsVersions::Tls13Only,
            &[
                "Opening",
                "ConnOpened",
                "Open",
                "ConnClosed(Failed(TlsCertificate))",
                "Closed(Failed(TlsCertificate))",
            ][..],
        ),
    ] {
        let mut h = Harness::start();
        let server = with_client_auth(&pki, TlsClientAuth::Required(pki.ca.clone()), versions);
        let s = h.open(1, SessionKind::TlsServer(server));
        let port = h.wait_open(s).port();
        let c = h.open(2, SessionKind::TlsClient(with_identity(&pki, port, None)));
        let message = h.wait_notice(s, ErrorCode::TlsCertificate);
        assert!(
            message.starts_with("TLS handshake with 127.0.0.1:"),
            "{message}"
        );
        let (code, message) = closed_reason(&h, c);
        assert_eq!(code, ErrorCode::TlsCertificate, "{versions:?}: {message}");
        assert!(message.contains("CertificateRequired"), "{message}");
        h.close(s);
        h.wait_closed(s);
        let events = h.finish();
        assert_eq!(lifecycle(&events, c), client_life, "{versions:?}");
        assert_eq!(
            lifecycle(&events, s),
            [
                "Opening",
                "Open",
                "Notice(TlsCertificate)",
                "Closed(ByUser)"
            ],
            "{versions:?}"
        );
    }
}

#[test]
fn mutual_tls_optional() {
    let pki = Pki::new("mtls-optional");
    for identity in [None, Some(pki.client.clone())] {
        let mut h = Harness::start();
        let server = with_client_auth(
            &pki,
            TlsClientAuth::Optional(pki.ca.clone()),
            TlsVersions::Any,
        );
        let sent = identity.is_some();
        let p = pair(&mut h, server, |port| with_identity(&pki, port, identity));
        assert_eq!(p.server_info.verified, sent);
        assert_eq!(p.server_info.peer_chain.len(), usize::from(sent));
        close_both(&mut h, &p);
        h.finish();
    }
}

// ----- ALPN, SNI -----

#[test]
fn alpn_is_negotiated_and_a_mismatch_fails() {
    let mut h = Harness::start();
    let mut server = tls_server_cfg("127.0.0.1");
    server.alpn = vec!["http/1.1".to_string()];
    let p = pair(&mut h, server, |port| {
        let mut cfg = tls_client_cfg("127.0.0.1", port);
        cfg.alpn = vec!["h2".to_string(), "http/1.1".to_string()];
        cfg
    });
    assert_eq!(p.client_info.alpn.as_deref(), Some("http/1.1"));
    assert_eq!(p.server_info.alpn.as_deref(), Some("http/1.1"));

    // No common protocol: the server refuses the handshake.
    let mut cfg = tls_client_cfg("127.0.0.1", h.wait_open(p.server).port());
    cfg.alpn = vec!["h2".to_string()];
    let c = h.open(3, SessionKind::TlsClient(cfg));
    assert_eq!(closed_reason(&h, c).0, ErrorCode::TlsHandshake);
    h.wait_notice(p.server, ErrorCode::TlsHandshake);
    close_both(&mut h, &p);
    h.finish();
}

#[test]
fn sni_is_sent_for_a_name_and_not_for_an_address() {
    let pki = Pki::new("sni");
    let mut h = Harness::start();
    let (server, client) = trusted(&pki, "127.0.0.1");
    let p = pair(&mut h, server, |port| {
        let mut cfg = client(port);
        cfg.server_name = Some("localhost".to_string());
        cfg
    });
    assert_eq!(p.client_info.sni.as_deref(), Some("localhost"));
    assert_eq!(p.server_info.sni.as_deref(), Some("localhost"));
    assert!(p.client_info.verified, "checked against the name localhost");
    // An IP address as the name: no SNI (tls_info_describes_the_peer_certificate).
    close_both(&mut h, &p);
    h.finish();
}

// ----- closing -----

/// Engine client Close: the peer gets close_notify. Engine server Disconnect: likewise.
#[test]
fn close_and_disconnect_send_close_notify() {
    let pki = Pki::new("close-notify-out");
    let listener = TcpListener::bind(addr("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut h = Harness::start();
    let mut cfg = tls_client_cfg("127.0.0.1", port);
    cfg.verify = TlsVerify::TrustFile(pki.ca.clone());
    let c = h.open(1, SessionKind::TlsClient(cfg));
    let mut peer = peer_server(&listener, &pki);
    h.wait_tls(c, 1);
    h.close(c);
    let (_, end) = peer_read_to_end(&mut peer, patience());
    assert!(
        end.is_ok(),
        "the client's Close sent no close_notify: {end:?}"
    );
    assert_eq!(h.wait_closed(c), CloseReason::ByUser);

    let (server, _) = trusted(&pki, "127.0.0.1");
    let s = h.open(2, SessionKind::TlsServer(server));
    let local = h.wait_open(s);
    let mut peer = peer_client(local, &pki);
    let (conn, _) = h.wait_tls(s, 1).remove(0);
    h.disconnect(s, conn);
    let (_, end) = peer_read_to_end(&mut peer, patience());
    assert!(
        end.is_ok(),
        "the server's Disconnect sent no close_notify: {end:?}"
    );
    assert_eq!(h.wait_conn_closed(s, conn), CloseReason::ByUser);
    h.close(s);
    h.wait_closed(s);
    let events = h.finish();
    assert!(notices(&events, c, ErrorCode::TlsNoCloseNotify).is_empty());
}

/// The engine closes while bytes it has not read sit in its receive buffer (its reader is
/// held back by a sink that is behind, ARCHITECTURE §5.5). The peer reads only after Closed and
/// still gets close_notify: the engine reads off what is left (no Rx) before it closes the socket,
/// so no reset makes the peer lose it (Windows resets a connection that is shut down or closed with
/// unread bytes, and the peer then drops what it has not read yet).
#[test]
fn close_with_unread_bytes_still_delivers_close_notify() {
    let pki = Pki::new("close-unread");
    let listener = TcpListener::bind(addr("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut h = Harness::start();
    let mut cfg = tls_client_cfg("127.0.0.1", port);
    cfg.verify = TlsVerify::TrustFile(pki.ca.clone());
    let c = h.open(1, SessionKind::TlsClient(cfg));
    let mut peer = peer_server(&listener, &pki);
    h.wait_tls(c, 1);
    // The engine reads until the sink is behind by more than the limit, then stops reading.
    h.sink.fall_behind();
    let fill = SINK_BACKLOG_MAX_BYTES + 1;
    peer.write_all(&vec![b'x'; fill]).unwrap();
    peer.flush().unwrap();
    wait_until("the engine to stop reading", patience(), || {
        h.sink.rx_seen() >= fill
    });
    // These stay in the engine's receive buffer.
    peer.write_all(b"never read").unwrap();
    peer.flush().unwrap();
    h.close(c);
    assert_eq!(h.wait_closed(c), CloseReason::ByUser);
    let (_, end) = peer_read_to_end(&mut peer, patience());
    assert!(end.is_ok(), "the peer lost the close_notify: {end:?}");
    h.sink.catch_up();
    let events = h.finish();
    assert_eq!(count_bytes(&events, c, None, Direction::Rx), fill);
}

/// The peer sends close_notify: ConnClosed(ByPeer) without a TlsNoCloseNotify Notice, and the
/// engine answers with its own close_notify.
#[test]
fn close_notify_from_the_peer_is_a_clean_close() {
    let pki = Pki::new("close-notify-in");
    let listener = TcpListener::bind(addr("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut h = Harness::start();
    let mut cfg = tls_client_cfg("127.0.0.1", port);
    cfg.verify = TlsVerify::TrustFile(pki.ca.clone());
    let c = h.open(1, SessionKind::TlsClient(cfg));
    let mut peer = peer_server(&listener, &pki);
    h.wait_tls(c, 1);
    peer.write_all(b"bye").unwrap();
    peer.conn.send_close_notify();
    peer.flush().unwrap();
    assert_eq!(h.wait_closed(c), CloseReason::ByPeer);
    let (_, end) = peer_read_to_end(&mut peer, patience());
    assert!(end.is_ok(), "no close_notify in answer: {end:?}");
    let events = h.finish();
    assert_eq!(bytes_of(&events, c, None, Direction::Rx), b"bye");
    assert_eq!(
        lifecycle(&events, c),
        [
            "Opening",
            "ConnOpened",
            "Open",
            "ConnClosed(ByPeer)",
            "Closed(ByPeer)"
        ]
    );
}

/// TCP ends without close_notify: Notice{TlsNoCloseNotify} right before ConnClosed(ByPeer).
#[test]
fn tcp_end_without_close_notify_is_a_notice() {
    let pki = Pki::new("no-close-notify");
    let listener = TcpListener::bind(addr("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut h = Harness::start();
    let mut cfg = tls_client_cfg("127.0.0.1", port);
    cfg.verify = TlsVerify::TrustFile(pki.ca.clone());
    let c = h.open(1, SessionKind::TlsClient(cfg));
    let peer = peer_server(&listener, &pki);
    h.wait_tls(c, 1);
    peer.sock.shutdown(Shutdown::Both).unwrap();
    assert_eq!(h.wait_closed(c), CloseReason::ByPeer);
    drop(peer);
    let events = h.finish();
    assert_eq!(
        lifecycle(&events, c),
        [
            "Opening",
            "ConnOpened",
            "Open",
            "Notice(TlsNoCloseNotify)",
            "ConnClosed(ByPeer)",
            "Closed(ByPeer)"
        ]
    );
}

/// A good record and a broken one in the same socket read. The good record's plaintext is
/// Rx before the connection closes as Failed(Io) (ARCHITECTURE §8.5: a TLS error after the
/// handshake).
#[test]
fn data_before_a_broken_record_is_received() {
    let pki = Pki::new("broken-record");
    let listener = TcpListener::bind(addr("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut h = Harness::start();
    let mut cfg = tls_client_cfg("127.0.0.1", port);
    cfg.verify = TlsVerify::TrustFile(pki.ca.clone());
    let c = h.open(1, SessionKind::TlsClient(cfg));
    let mut peer = peer_server(&listener, &pki);
    h.wait_tls(c, 1);
    // Two records; the last byte (the tag of "world") is broken. One write: one engine read.
    peer.conn.writer().write_all(b"hello").unwrap();
    peer.conn.writer().write_all(b"world").unwrap();
    let mut wire = Vec::new();
    while peer.conn.wants_write() {
        peer.conn.write_tls(&mut wire).unwrap();
    }
    let last = wire.len() - 1;
    wire[last] ^= 0x01;
    peer.sock.write_all(&wire).unwrap();
    let (code, _) = closed_reason(&h, c);
    assert_eq!(code, ErrorCode::Io);
    let events = h.finish();
    assert_eq!(bytes_of(&events, c, None, Direction::Rx), b"hello");
    assert_eq!(
        lifecycle(&events, c),
        [
            "Opening",
            "ConnOpened",
            "Open",
            "ConnClosed(Failed(Io))",
            "Closed(Failed(Io))"
        ]
    );
}

// ----- throughput: both ways at once (no lock-up between reader and writer) -----

fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i % 251) as u8 ^ seed.wrapping_mul(37))
        .collect()
}

#[test]
fn large_transfers_both_ways_at_once() {
    const PIECE: usize = 1 << 20;
    const ROUNDS: usize = 2;
    // Four pieces fill a connection's send queue (SEND_QUEUE_BYTES) exactly.
    const PER_ROUND: usize = 4;
    let pki = Pki::new("bulk");
    let mut h = Harness::start();
    let (server, client) = trusted(&pki, "127.0.0.1");
    let p = pair(&mut h, server, client);
    let mut to_server = Vec::new();
    let mut to_client = Vec::new();
    for round in 0..ROUNDS {
        for k in 0..PER_ROUND {
            let seed = (round * PER_ROUND + k) as u8;
            let up = pattern(seed, PIECE);
            let down = pattern(seed.wrapping_add(128), PIECE);
            h.send(p.client, SendTarget::Conn(p.client_conn), &up, None);
            h.send(p.server, SendTarget::Conn(p.server_conn), &down, None);
            to_server.extend_from_slice(&up);
            to_client.extend_from_slice(&down);
        }
        let want = (round + 1) * PER_ROUND * PIECE;
        h.wait("both directions", patience(), |events| {
            let up = count_bytes(events, p.server, Some(p.server_conn), Direction::Rx);
            let down = count_bytes(events, p.client, Some(p.client_conn), Direction::Rx);
            (up == want && down == want).then_some(())
        });
    }
    close_both(&mut h, &p);
    let events = h.finish();
    assert!(bytes_of(&events, p.server, None, Direction::Rx) == to_server);
    assert!(bytes_of(&events, p.client, None, Direction::Rx) == to_client);
    assert!(bytes_of(&events, p.client, None, Direction::Tx) == to_server);
    assert!(bytes_of(&events, p.server, None, Direction::Tx) == to_client);
}

// ----- the server's handshake threads (ARCHITECTURE §8.1) -----

/// A peer that never sends a ClientHello neither holds up other clients' handshakes nor the
/// server's Close: the Close wakes its handshake thread instead of waiting for
/// TLS_HANDSHAKE_TIMEOUT_MS. It has no ConnOpened.
#[test]
fn a_silent_peer_holds_up_neither_others_nor_the_close() {
    let mut h = Harness::start();
    let s = h.open(1, SessionKind::TlsServer(tls_server_cfg("127.0.0.1")));
    let local = h.wait_open(s);
    let mut silent = TcpStream::connect(local).unwrap();
    let c = h.open(
        2,
        SessionKind::TlsClient(tls_client_cfg("127.0.0.1", local.port())),
    );
    h.wait_tls(c, 1);
    h.wait_tls(s, 1);
    let asked = Instant::now();
    h.close(s);
    assert_eq!(h.wait_closed(s), CloseReason::ByUser);
    let took = asked.elapsed();
    assert!(
        took < ms(TLS_HANDSHAKE_TIMEOUT_MS),
        "the Close waited for the handshake: {took:?}"
    );
    expect_closed(&mut silent, patience());
    h.close(c);
    h.wait_closed(c);
    let events = h.finish();
    assert_eq!(
        lifecycle(&events, s),
        [
            "Opening",
            "Open",
            "ConnOpened",
            "ConnClosed(ByUser)",
            "Closed(ByUser)"
        ]
    );
}

/// Connections in their handshake count toward max_clients.
#[test]
fn handshaking_connections_count_toward_max_clients() {
    let mut h = Harness::start();
    let mut cfg = tls_server_cfg("127.0.0.1");
    cfg.tcp.max_clients = 1;
    let s = h.open(1, SessionKind::TlsServer(cfg));
    let local = h.wait_open(s);
    let _silent = TcpStream::connect(local).unwrap();
    let c = h.open(
        2,
        SessionKind::TlsClient(tls_client_cfg("127.0.0.1", local.port())),
    );
    h.wait_notice(s, ErrorCode::MaxClients);
    assert_eq!(closed_reason(&h, c).0, ErrorCode::TlsHandshake);
    h.close(s);
    h.wait_closed(s);
    let events = h.finish();
    assert_eq!(
        lifecycle(&events, s),
        ["Opening", "Open", "Notice(MaxClients)", "Closed(ByUser)"]
    );
}

/// Bytes that are not TLS: a Notice, no ConnOpened, and the server goes on.
#[test]
fn a_failed_server_handshake_is_only_a_notice() {
    let mut h = Harness::start();
    let s = h.open(1, SessionKind::TlsServer(tls_server_cfg("127.0.0.1")));
    let local = h.wait_open(s);
    let mut plain = TcpStream::connect(local).unwrap();
    plain.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
    let message = h.wait_notice(s, ErrorCode::TlsHandshake);
    assert!(
        message.starts_with("TLS handshake with 127.0.0.1:"),
        "{message}"
    );
    // The server answered with an alert and closed.
    let mut rest = Vec::new();
    plain.set_read_timeout(Some(patience())).unwrap();
    let _ = plain.read_to_end(&mut rest);
    let c = h.open(
        2,
        SessionKind::TlsClient(tls_client_cfg("127.0.0.1", local.port())),
    );
    h.wait_tls(c, 1);
    // The server's side too (its Handshaken handled, ConnTls out): under load it can come after
    // the client's ConnTls, and a Close before it would close a connection still in its handshake,
    // which has no ConnOpened.
    h.wait_tls(s, 1);
    h.close(c);
    h.close(s);
    h.wait_closed(c);
    h.wait_closed(s);
    let events = h.finish();
    assert_eq!(
        lifecycle(&events, s),
        [
            "Opening",
            "Open",
            "Notice(TlsHandshake)",
            "ConnOpened",
            "ConnClosed(ByUser)",
            "Closed(ByUser)"
        ]
    );
}

// ----- Open checks -----

/// Unreadable files are BadCertFile; the range checks of ARCHITECTURE §8.2 are Io.
#[test]
fn bad_files_and_settings_fail_the_open() {
    let missing = std::path::PathBuf::from("no-such-file.pem");
    let mut h = Harness::start();
    let mut server = tls_server_cfg("127.0.0.1");
    server.identity = TlsServerIdentity::Files(TlsIdentity {
        cert_pem: missing.clone(),
        key_pem: missing.clone(),
    });
    let s = h.open(1, SessionKind::TlsServer(server));
    let (code, message) = closed_reason(&h, s);
    assert_eq!(code, ErrorCode::BadCertFile);
    assert!(message.contains("no-such-file.pem"), "{message}");

    let port = closed_tcp_port("127.0.0.1");
    let mut client = tls_client_cfg("127.0.0.1", port);
    client.verify = TlsVerify::TrustFile(missing);
    let c = h.open(2, SessionKind::TlsClient(client));
    assert_eq!(closed_reason(&h, c).0, ErrorCode::BadCertFile);

    let mut client = tls_client_cfg("127.0.0.1", port);
    client.alpn = vec![String::new()];
    let c2 = h.open(3, SessionKind::TlsClient(client));
    assert_eq!(closed_reason(&h, c2).0, ErrorCode::Io);

    let mut client = tls_client_cfg("127.0.0.1", port);
    client.server_name = Some(String::new());
    let c3 = h.open(4, SessionKind::TlsClient(client));
    assert_eq!(closed_reason(&h, c3).0, ErrorCode::Io);

    let mut server = tls_server_cfg("127.0.0.1");
    server.alpn = vec!["x".repeat(256)];
    let s2 = h.open(5, SessionKind::TlsServer(server));
    assert_eq!(closed_reason(&h, s2).0, ErrorCode::Io);
    let events = h.finish();
    assert_eq!(
        lifecycle(&events, s),
        ["Opening", "Closed(Failed(BadCertFile))"]
    );
}

// ----- order -----

/// ConnTls is the connection's next event after ConnOpened, and a client's Open follows it.
#[test]
fn conn_tls_follows_conn_opened() {
    let mut h = Harness::start();
    let p = pair(&mut h, tls_server_cfg("::1"), |port| {
        tls_client_cfg("::1", port)
    });
    close_both(&mut h, &p);
    let events = h.finish();
    for (session, conn) in [(p.client, p.client_conn), (p.server, p.server_conn)] {
        let of_conn: Vec<&Event> = events
            .iter()
            .map(|s| &s.event)
            .filter(|e| match e {
                Event::ConnOpened { conn: c, .. }
                | Event::ConnTls { conn: c, .. }
                | Event::ConnClosed { conn: c, .. } => *c == conn,
                Event::SessionState { session: id, .. } => *id == session,
                _ => false,
            })
            .collect();
        let opened = of_conn
            .iter()
            .position(|e| matches!(e, Event::ConnOpened { .. }))
            .unwrap();
        assert!(
            matches!(of_conn[opened + 1], Event::ConnTls { .. }),
            "{session:?}: {:?}",
            of_conn
        );
    }
}
