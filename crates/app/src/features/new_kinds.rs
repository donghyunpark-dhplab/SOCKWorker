//! The extended kinds in the new-session window (ARCHITECTURE §12.3): TLS client and server,
//! ping, raw IP and capture. Their fields, checks and stored values, the capability notes
//! (ARCHITECTURE §10.1), and the TLS details of a connection (ARCHITECTURE §12.4).
//!
//! Screen (ARCHITECTURE §12.3): the kinds share the window's kind grid and form grid
//! (`sessions.rs`); a kind that is not fully available here starts its form with a band that says
//! why (and offers "restart as administrator" or the setcap command); notes sit under the fields.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use eframe::egui::{self, RichText, TextWrapMode};
use sock_core::addr::{parse_ip, validate_host};
use sock_core::limits::{
    CAPTURE_SNAPLEN, CAPTURE_SNAPLEN_MIN, PING_COUNT_MAX, PING_INTERVAL_MS_BROADCAST_MIN,
    PING_INTERVAL_MS_MAX, PING_INTERVAL_MS_MIN, PING_PAYLOAD_MAX_V4, PING_PAYLOAD_MAX_V6,
    PING_TIMEOUT_MS_MAX, PING_TIMEOUT_MS_MIN,
};
use sock_core::{
    Availability, CaptureBackend, CaptureConfig, CaptureFilter, CaptureSource, CertSummary, ConnId,
    InterfaceInfo, IpFamily, Limitation, PingConfig, RawIpConfig, Reason, SessionId, SessionKind,
    TlsClientAuth, TlsClientConfig, TlsIdentity, TlsInfo, TlsServerConfig, TlsServerIdentity,
    TlsVerify, TlsVersions,
};
use worker_ui::fold::Fold;
use worker_ui::icons::ICON_SMALL;
use worker_ui::value;
use worker_ui::widgets::{
    Choice, FactsGrid, NoticeKind, icon_only_button, notice_band, primary_button,
};

use super::Action;
use super::send::Texts;
use super::sessions::{
    Field, FieldError, FormCtx, KindChoice, NewSessionForm, NewSessionLayout, TextRow, bind_rows,
    normalize_host, parse_ranged, parse_ttl,
};
use super::status::count_key;
use crate::infra::icons::Icon;
use crate::infra::settings::{Settings, TlsClientAuthSetting, TlsVerifySetting};

/// Interfaces and capabilities, read when the new-session window opens (never every frame,
/// ARCHITECTURE §10.1). Empty (no notes, 127.0.0.1 only) when not read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SessionEnv {
    pub caps: Option<sock_core::Capabilities>,
    pub interfaces: Vec<InterfaceInfo>,
    /// The running program, for the Linux setcap command.
    pub exe: Option<PathBuf>,
}

impl SessionEnv {
    /// `sock_core::capabilities()` (Linux opens test sockets), `interfaces()` and the exe path.
    pub fn read() -> SessionEnv {
        SessionEnv {
            caps: Some(sock_core::capabilities()),
            interfaces: sock_core::interfaces(),
            exe: std::env::current_exe().ok(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyChoice {
    System,
    File,
    /// Never stored; shown with a warning.
    Off,
}

/// The fields of the extended kinds, as typed.
#[derive(Clone, Debug, PartialEq)]
pub struct ExtForm {
    pub tls_host: String,
    pub tls_port: String,
    pub tls_sni: String,
    pub tls_verify: VerifyChoice,
    pub tls_trust_file: String,
    pub tls_versions: TlsVersions,
    pub tls_alpn: String,
    pub tls_cert: String,
    pub tls_key: String,
    pub tls_bind: String,
    pub tls_server_port: String,
    pub tls_self_signed: bool,
    pub tls_server_cert: String,
    pub tls_server_key: String,
    pub tls_auth: TlsClientAuthSetting,
    pub tls_ca: String,
    pub tls_server_versions: TlsVersions,
    pub tls_server_alpn: String,
    pub ping_host: String,
    pub ping_family: Option<IpFamily>,
    pub ping_interval: String,
    pub ping_count: String,
    pub ping_timeout: String,
    pub ping_size: String,
    pub ping_ttl: String,
    pub ping_df: bool,
    pub raw_family: IpFamily,
    pub raw_protocol: String,
    pub raw_local: String,
    pub raw_header: bool,
    /// On only after the warning was confirmed in this window; never stored (ARCHITECTURE §9.3).
    pub raw_foreign: bool,
    /// The warning is shown and waits for an answer.
    pub raw_foreign_asking: bool,
    /// None: 127.0.0.1. Some: `InterfaceInfo::id`.
    pub cap_iface: Option<String>,
    pub cap_protocol: String,
    pub cap_host: String,
    pub cap_port: String,
    pub cap_promisc: bool,
    pub cap_snaplen: String,
}

pub struct TlsClientParts {
    pub server_name: Option<String>,
    pub verify: TlsVerify,
    pub versions: TlsVersions,
    pub alpn: Vec<String>,
    pub identity: Option<TlsIdentity>,
}

pub struct TlsServerParts {
    pub identity: TlsServerIdentity,
    pub client_auth: TlsClientAuth,
    pub versions: TlsVersions,
    pub alpn: Vec<String>,
}

/// ALPN names from "h2, http/1.1": trimmed, empty items dropped; each at most 255 bytes.
pub fn parse_alpn(s: &str) -> Result<Vec<String>, FieldError> {
    let names: Vec<String> = s
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_owned)
        .collect();
    if names.iter().any(|n| n.len() > 255) {
        return Err(FieldError::BadAlpn);
    }
    Ok(names)
}

/// A path field: empty is an error.
fn path_of(s: &str) -> Result<PathBuf, FieldError> {
    let s = s.trim();
    if s.is_empty() {
        Err(FieldError::Empty)
    } else {
        Ok(PathBuf::from(s))
    }
}

fn opt_text(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

fn family_of(ip: IpAddr) -> IpFamily {
    match ip {
        IpAddr::V4(_) => IpFamily::V4,
        IpAddr::V6(_) => IpFamily::V6,
    }
}

/// A broadcast or multicast ping target gets the longer minimum interval (ARCHITECTURE §9.2).
fn is_group_target(host: &str) -> bool {
    match parse_ip(host) {
        Ok(IpAddr::V4(v4)) => v4.is_multicast() || v4 == Ipv4Addr::BROADCAST,
        Ok(IpAddr::V6(v6)) => v6.is_multicast(),
        Err(_) => false,
    }
}

impl ExtForm {
    pub fn from_settings(s: &Settings) -> Self {
        let empty_if_zero = |v: u16| if v == 0 { String::new() } else { v.to_string() };
        ExtForm {
            tls_host: s.tls_client_host.clone(),
            tls_port: s.tls_client_port.to_string(),
            tls_sni: s.tls_sni.clone(),
            tls_verify: match s.tls_verify {
                TlsVerifySetting::System => VerifyChoice::System,
                TlsVerifySetting::File => VerifyChoice::File,
            },
            tls_trust_file: s.tls_trust_file.clone(),
            tls_versions: s.tls_client_versions,
            tls_alpn: s.tls_client_alpn.clone(),
            tls_cert: s.tls_client_cert.clone(),
            tls_key: s.tls_client_key.clone(),
            tls_bind: s.tls_server_bind.clone(),
            tls_server_port: s.tls_server_port.to_string(),
            tls_self_signed: s.tls_server_self_signed,
            tls_server_cert: s.tls_server_cert.clone(),
            tls_server_key: s.tls_server_key.clone(),
            tls_auth: s.tls_client_auth,
            tls_ca: s.tls_client_ca.clone(),
            tls_server_versions: s.tls_server_versions,
            tls_server_alpn: s.tls_server_alpn.clone(),
            ping_host: s.ping_host.clone(),
            ping_family: s.ping_family,
            ping_interval: s.ping_interval_ms.to_string(),
            ping_count: s.ping_count.to_string(),
            ping_timeout: s.ping_timeout_ms.to_string(),
            ping_size: s.ping_payload.to_string(),
            ping_ttl: s.ping_ttl.clone(),
            ping_df: s.ping_df,
            raw_family: s.raw_family,
            raw_protocol: s.raw_protocol.to_string(),
            raw_local: s.raw_local.clone(),
            raw_header: s.raw_header_included,
            raw_foreign: false,
            raw_foreign_asking: false,
            cap_iface: opt_text(&s.capture_iface),
            cap_protocol: s.capture_protocol.clone(),
            cap_host: s.capture_host.clone(),
            cap_port: empty_if_zero(s.capture_port.trim().parse().unwrap_or(0)),
            cap_promisc: s.capture_promiscuous,
            cap_snaplen: s.capture_snaplen.to_string(),
        }
    }

    /// A remembered interface that is not in the capture list (gone, down, or a loopback
    /// interface, ARCHITECTURE §12.3) falls back to 127.0.0.1.
    pub fn check_interface(&mut self, env: &SessionEnv) {
        if let Some(id) = &self.cap_iface
            && !capture_sources(&env.interfaces).iter().any(|s| &s.id == id)
        {
            self.cap_iface = None;
        }
    }

    /// The TLS client fields (the TCP part is checked by the caller).
    pub fn tls_client_parts(
        &self,
        errors: &mut Vec<(Field, FieldError)>,
    ) -> Option<TlsClientParts> {
        let before = errors.len();
        let server_name = match opt_text(&self.tls_sni) {
            None => None,
            Some(name) => match validate_host(&name) {
                Ok(()) => Some(normalize_host(&name)),
                Err(e) => {
                    errors.push((Field::Sni, e.into()));
                    None
                }
            },
        };
        let verify = match self.tls_verify {
            VerifyChoice::System => Some(TlsVerify::System),
            VerifyChoice::Off => Some(TlsVerify::Off),
            VerifyChoice::File => match path_of(&self.tls_trust_file) {
                Ok(p) => Some(TlsVerify::TrustFile(p)),
                Err(e) => {
                    errors.push((Field::TrustFile, e));
                    None
                }
            },
        };
        let alpn = parse_alpn(&self.tls_alpn).map_err(|e| errors.push((Field::Alpn, e)));
        // Both empty: no client certificate. One of them empty: that one is missing.
        let identity = match (opt_text(&self.tls_cert), opt_text(&self.tls_key)) {
            (None, None) => Some(None),
            (Some(c), Some(k)) => Some(Some(TlsIdentity {
                cert_pem: c.into(),
                key_pem: k.into(),
            })),
            (None, Some(_)) => {
                errors.push((Field::CertFile, FieldError::Empty));
                None
            }
            (Some(_), None) => {
                errors.push((Field::KeyFile, FieldError::Empty));
                None
            }
        };
        if errors.len() != before {
            return None;
        }
        Some(TlsClientParts {
            server_name,
            verify: verify?,
            versions: self.tls_versions,
            alpn: alpn.ok()?,
            identity: identity?,
        })
    }

    /// The TLS server fields (the TCP part is checked by the caller).
    pub fn tls_server_parts(
        &self,
        errors: &mut Vec<(Field, FieldError)>,
    ) -> Option<TlsServerParts> {
        let before = errors.len();
        let identity = if self.tls_self_signed {
            Some(TlsServerIdentity::SelfSigned)
        } else {
            let cert =
                path_of(&self.tls_server_cert).map_err(|e| errors.push((Field::CertFile, e)));
            let key = path_of(&self.tls_server_key).map_err(|e| errors.push((Field::KeyFile, e)));
            match (cert, key) {
                (Ok(cert_pem), Ok(key_pem)) => {
                    Some(TlsServerIdentity::Files(TlsIdentity { cert_pem, key_pem }))
                }
                _ => None,
            }
        };
        let client_auth = match self.tls_auth {
            TlsClientAuthSetting::None => Some(TlsClientAuth::None),
            TlsClientAuthSetting::Optional | TlsClientAuthSetting::Required => {
                match path_of(&self.tls_ca) {
                    Ok(p) if self.tls_auth == TlsClientAuthSetting::Optional => {
                        Some(TlsClientAuth::Optional(p))
                    }
                    Ok(p) => Some(TlsClientAuth::Required(p)),
                    Err(e) => {
                        errors.push((Field::CaFile, e));
                        None
                    }
                }
            }
        };
        let alpn = parse_alpn(&self.tls_server_alpn).map_err(|e| errors.push((Field::Alpn, e)));
        if errors.len() != before {
            return None;
        }
        Some(TlsServerParts {
            identity: identity?,
            client_auth: client_auth?,
            versions: self.tls_server_versions,
            alpn: alpn.ok()?,
        })
    }

    /// The family a ping size is checked against: the chosen one, else the host literal's.
    fn ping_size_max(&self) -> u16 {
        let family = self
            .ping_family
            .or_else(|| parse_ip(&self.ping_host).ok().map(family_of));
        match family {
            Some(IpFamily::V6) => PING_PAYLOAD_MAX_V6,
            _ => PING_PAYLOAD_MAX_V4,
        }
    }

    pub fn build_ping(&self, errors: &mut Vec<(Field, FieldError)>) -> Option<SessionKind> {
        let before = errors.len();
        let mut check = |field: Field, r: Result<u32, FieldError>| match r {
            Ok(v) => Some(v),
            Err(e) => {
                errors.push((field, e));
                None
            }
        };
        let host_ok = match validate_host(&self.ping_host) {
            Ok(()) => true,
            Err(e) => {
                check(Field::Host, Err(e.into()));
                false
            }
        };
        let interval_min = if is_group_target(&self.ping_host) {
            PING_INTERVAL_MS_BROADCAST_MIN
        } else {
            PING_INTERVAL_MS_MIN
        };
        let interval = check(
            Field::Interval,
            parse_ranged(&self.ping_interval, interval_min, PING_INTERVAL_MS_MAX),
        );
        let count = check(
            Field::Count,
            parse_ranged(&self.ping_count, 0, PING_COUNT_MAX),
        );
        let timeout = check(
            Field::Timeout,
            parse_ranged(&self.ping_timeout, PING_TIMEOUT_MS_MIN, PING_TIMEOUT_MS_MAX),
        );
        let size = check(
            Field::Size,
            parse_ranged(&self.ping_size, 0, u32::from(self.ping_size_max())),
        );
        let ttl = match parse_ttl(&self.ping_ttl) {
            Ok(t) => t.and_then(|t| u8::try_from(t).ok()),
            Err(e) => {
                errors.push((Field::Ttl, e));
                None
            }
        };
        if errors.len() != before || !host_ok {
            return None;
        }
        Some(SessionKind::Ping(PingConfig {
            host: normalize_host(&self.ping_host),
            family: self.ping_family,
            interval_ms: interval?,
            count: count?,
            timeout_ms: timeout?,
            payload_len: u16::try_from(size?).ok()?,
            ttl,
            dont_fragment: self.ping_df,
        }))
    }

    pub fn build_raw(&self, errors: &mut Vec<(Field, FieldError)>) -> Option<SessionKind> {
        let before = errors.len();
        let protocol = parse_ranged(&self.raw_protocol, 0, 255)
            .map_err(|e| errors.push((Field::Protocol, e)))
            .ok()
            .and_then(|p| u8::try_from(p).ok());
        let local = match opt_text(&self.raw_local) {
            None => Some(None),
            Some(text) => match parse_ip(&text) {
                Ok(ip) if family_of(ip) == self.raw_family => Some(Some(ip)),
                Ok(_) => {
                    errors.push((Field::LocalIp, FieldError::RawFamily));
                    None
                }
                Err(e) => {
                    errors.push((Field::LocalIp, e.into()));
                    None
                }
            },
        };
        if cfg!(windows) && self.raw_header && self.raw_family == IpFamily::V6 {
            errors.push((Field::HeaderIncluded, FieldError::NoV6HeaderOnWindows));
        }
        if errors.len() != before {
            return None;
        }
        Some(SessionKind::RawIp(RawIpConfig {
            family: self.raw_family,
            protocol: protocol?,
            local: local?,
            header_included: self.raw_header,
            // Only a packet with its own header can carry another source address.
            allow_foreign_source: self.raw_header && self.raw_foreign,
        }))
    }

    pub fn build_capture(&self, errors: &mut Vec<(Field, FieldError)>) -> Option<SessionKind> {
        let before = errors.len();
        let protocol = match opt_text(&self.cap_protocol) {
            None => Some(None),
            Some(t) => parse_ranged(&t, 0, 255)
                .map_err(|e| errors.push((Field::CaptureProtocol, e)))
                .ok()
                .and_then(|p| u8::try_from(p).ok())
                .map(Some),
        };
        let host = match opt_text(&self.cap_host) {
            None => Some(None),
            Some(t) => parse_ip(&t)
                .map_err(|e| errors.push((Field::CaptureHost, e.into())))
                .ok()
                .map(Some),
        };
        let port = match opt_text(&self.cap_port) {
            None => Some(None),
            Some(t) => parse_ranged(&t, 1, 65535)
                .map_err(|e| errors.push((Field::CapturePort, e)))
                .ok()
                .and_then(|p| u16::try_from(p).ok())
                .map(Some),
        };
        let snaplen = parse_ranged(&self.cap_snaplen, CAPTURE_SNAPLEN_MIN, CAPTURE_SNAPLEN)
            .map_err(|e| errors.push((Field::Snaplen, e)))
            .ok();
        if errors.len() != before {
            return None;
        }
        let source = match &self.cap_iface {
            None => CaptureSource::LoopbackV4,
            Some(id) => CaptureSource::Interface { id: id.clone() },
        };
        let promiscuous = self.cap_promisc && self.cap_iface.is_some();
        Some(SessionKind::Capture(CaptureConfig {
            source,
            filter: CaptureFilter {
                protocol: protocol?,
                host: host?,
                port: port?,
            },
            promiscuous,
            snaplen: snaplen?,
        }))
    }
}

// ---------------------------------------------------------------------------------------------
// Remembering (like the TCP client, ARCHITECTURE §14.2)
// ---------------------------------------------------------------------------------------------

fn path_text(p: &std::path::Path) -> String {
    p.display().to_string()
}

pub fn remember_tls_client(s: &mut Settings, c: &TlsClientConfig) {
    s.tls_sni = c.server_name.clone().unwrap_or_default();
    match &c.verify {
        TlsVerify::System => s.tls_verify = TlsVerifySetting::System,
        TlsVerify::TrustFile(p) => {
            s.tls_verify = TlsVerifySetting::File;
            s.tls_trust_file = path_text(p);
        }
        // Off is not stored: the next window starts from the stored choice.
        TlsVerify::Off => {}
    }
    s.tls_client_versions = c.versions;
    s.tls_client_alpn = c.alpn.join(", ");
    match &c.identity {
        Some(id) => {
            s.tls_client_cert = path_text(&id.cert_pem);
            s.tls_client_key = path_text(&id.key_pem);
        }
        None => {
            s.tls_client_cert.clear();
            s.tls_client_key.clear();
        }
    }
}

pub fn remember_tls_server(s: &mut Settings, c: &TlsServerConfig) {
    match &c.identity {
        TlsServerIdentity::SelfSigned => s.tls_server_self_signed = true,
        TlsServerIdentity::Files(id) => {
            s.tls_server_self_signed = false;
            s.tls_server_cert = path_text(&id.cert_pem);
            s.tls_server_key = path_text(&id.key_pem);
        }
    }
    match &c.client_auth {
        TlsClientAuth::None => s.tls_client_auth = TlsClientAuthSetting::None,
        TlsClientAuth::Optional(p) => {
            s.tls_client_auth = TlsClientAuthSetting::Optional;
            s.tls_client_ca = path_text(p);
        }
        TlsClientAuth::Required(p) => {
            s.tls_client_auth = TlsClientAuthSetting::Required;
            s.tls_client_ca = path_text(p);
        }
    }
    s.tls_server_versions = c.versions;
    s.tls_server_alpn = c.alpn.join(", ");
}

pub fn remember_ping(s: &mut Settings, c: &PingConfig) {
    s.ping_host = c.host.clone();
    s.ping_family = c.family;
    s.ping_interval_ms = c.interval_ms;
    s.ping_count = c.count;
    s.ping_timeout_ms = c.timeout_ms;
    s.ping_payload = c.payload_len;
    s.ping_ttl = c.ttl.map(|t| t.to_string()).unwrap_or_default();
    s.ping_df = c.dont_fragment;
}

/// `allow_foreign_source` is never stored (asked at every open, ARCHITECTURE §9.3).
pub fn remember_raw(s: &mut Settings, c: &RawIpConfig) {
    s.raw_family = c.family;
    s.raw_protocol = c.protocol;
    s.raw_local = c.local.map(|ip| ip.to_string()).unwrap_or_default();
    s.raw_header_included = c.header_included;
}

pub fn remember_capture(s: &mut Settings, c: &CaptureConfig) {
    s.capture_iface = match &c.source {
        CaptureSource::LoopbackV4 => String::new(),
        CaptureSource::Interface { id } => id.clone(),
    };
    s.capture_protocol = c.filter.protocol.map(|p| p.to_string()).unwrap_or_default();
    s.capture_host = c.filter.host.map(|h| h.to_string()).unwrap_or_default();
    s.capture_port = c.filter.port.map(|p| p.to_string()).unwrap_or_default();
    s.capture_promiscuous = c.promiscuous;
    s.capture_snaplen = c.snaplen;
}

// ---------------------------------------------------------------------------------------------
// Capabilities (ARCHITECTURE §10.1)
// ---------------------------------------------------------------------------------------------

pub fn is_extended(kind: KindChoice) -> bool {
    matches!(
        kind,
        KindChoice::TlsClient
            | KindChoice::TlsServer
            | KindChoice::Ping
            | KindChoice::RawIp
            | KindChoice::Capture
    )
}

/// What the chosen kind can do here; None for kinds that need nothing (or when not read).
pub fn availability<'a>(
    kind: KindChoice,
    cap_iface: Option<&str>,
    env: &'a SessionEnv,
) -> Option<&'a Availability> {
    let caps = env.caps.as_ref()?;
    match kind {
        KindChoice::Ping => Some(&caps.ping),
        KindChoice::RawIp => Some(&caps.raw),
        KindChoice::Capture if cap_iface.is_none() => Some(&caps.loopback_capture),
        KindChoice::Capture => Some(&caps.nic_capture),
        _ => None,
    }
}

/// The text of a reason in the current language: its dictionary key, with the OS's words for `Os`.
pub(super) fn reason_text(tx: Texts, r: &Reason) -> String {
    match r {
        Reason::NotElevated => tx.t("session.reason_not_elevated").to_owned(),
        Reason::NoCapNetRaw => tx.t("session.reason_no_cap_net_raw").to_owned(),
        Reason::PingGroupRange => tx.t("session.reason_ping_group_range").to_owned(),
        Reason::AppImage => tx.t("session.reason_appimage").to_owned(),
        Reason::Namespace => tx.t("session.reason_namespace").to_owned(),
        Reason::Sandbox => tx.t("session.reason_sandbox").to_owned(),
        Reason::NotSupportedByOs => tx.t("session.reason_not_supported").to_owned(),
        Reason::Os(text) => tx.tf("session.reason_os", &[("error", text)]),
    }
}

/// The note of an availability that is not plain Available.
pub(super) fn availability_text(tx: Texts, a: &Availability) -> Option<String> {
    match a {
        Availability::Available => None,
        Availability::Limited(Limitation::OutgoingOnly) => {
            Some(tx.t("session.cap_outgoing_only").to_owned())
        }
        Availability::Unavailable(r) => Some(reason_text(tx, r)),
    }
}

/// `sudo setcap cap_net_raw=ep '<exe>'` with the path quoted for a POSIX shell.
pub fn setcap_command(exe: &std::path::Path) -> String {
    let path = exe.display().to_string().replace('\'', "'\\''");
    format!("sudo setcap cap_net_raw=ep '{path}'")
}

/// The setcap command with its copy button, or the AppImage note, under a Linux rights band.
fn linux_rights_help(
    ui: &mut egui::Ui,
    tx: Texts,
    reason: &Reason,
    env: &SessionEnv,
    actions: &mut Vec<Action>,
) {
    let weak = |ui: &mut egui::Ui, key: &str| {
        ui.add(egui::Label::new(RichText::new(tx.t(key)).small().weak()).wrap());
    };
    match reason {
        Reason::NoCapNetRaw => {
            if let Some(exe) = &env.exe {
                let cmd = setcap_command(exe);
                ui.horizontal_wrapped(|ui| {
                    ui.add(egui::Label::new(RichText::new(&cmd).monospace()).wrap());
                    if icon_only_button(ui, Icon::Copy, ICON_SMALL, tx.t("session.setcap_copy"))
                        .clicked()
                    {
                        actions.push(Action::Copy(cmd.clone()));
                    }
                });
            }
            weak(ui, "session.setcap_hint");
        }
        Reason::AppImage => weak(ui, "session.appimage_hint"),
        _ => {}
    }
}

// ---------------------------------------------------------------------------------------------
// Drawing (ARCHITECTURE §12.3)
// ---------------------------------------------------------------------------------------------

/// The TLS client fields that "advanced" holds (ARCHITECTURE §12.3); an error in one opens it.
pub(super) const TLS_CLIENT_ADVANCED: [Field; 5] = [
    Field::Sni,
    Field::Alpn,
    Field::CertFile,
    Field::KeyFile,
    Field::ConnectTimeout,
];

/// A TLS client value under "advanced" is filled in (kept in Settings), so the header starts open.
pub(super) fn tls_client_advanced_set(e: &ExtForm) -> bool {
    [&e.tls_sni, &e.tls_alpn, &e.tls_cert, &e.tls_key]
        .iter()
        .any(|s| !s.trim().is_empty())
}

/// The tooltip of the warning mark on a kind's cell (ARCHITECTURE §12.3): "needs administrator
/// rights" (Linux: CAP_NET_RAW) for a kind that needs them, the reason or limit for anything else
/// that is not fully available. None when the kind is available, or the capabilities were not read.
pub(super) fn kind_mark(
    tx: Texts,
    kind: KindChoice,
    cap_iface: Option<&str>,
    env: &SessionEnv,
) -> Option<String> {
    match availability(kind, cap_iface, env)? {
        Availability::Available => None,
        Availability::Unavailable(Reason::NotElevated) => {
            Some(tx.t("session.kind_needs_admin").to_owned())
        }
        Availability::Unavailable(Reason::NoCapNetRaw) => {
            Some(tx.t("session.kind_needs_cap").to_owned())
        }
        other => availability_text(tx, other),
    }
}

/// Why the chosen kind cannot be opened here (ARCHITECTURE §12.3: raw IP or capture without the
/// rights; any kind the capabilities rule out); None when it can.
pub(super) fn open_block(tx: Texts, form: &NewSessionForm) -> Option<String> {
    match availability(form.kind, form.ext.cap_iface.as_deref(), &form.env)? {
        Availability::Unavailable(r) => Some(reason_text(tx, r)),
        Availability::Available | Availability::Limited(_) => None,
    }
}

/// The fields of the chosen extended kind: its availability band first, then its rows, then its
/// notes. Returns whether "restart as administrator" was clicked.
pub(super) fn fields_ui(
    ui: &mut egui::Ui,
    fc: &mut FormCtx<'_>,
    form: &mut NewSessionForm,
    actions: &mut Vec<Action>,
) -> bool {
    let restart = availability_band(ui, fc.tx, form, actions, fc.layout);
    match form.kind {
        KindChoice::TlsClient => tls_client_rows(ui, fc, form),
        KindChoice::TlsServer => tls_server_rows(ui, fc, form),
        KindChoice::Ping => ping_rows(ui, fc, form),
        KindChoice::RawIp => raw_rows(ui, fc, form),
        KindChoice::Capture => capture_rows(ui, fc, form),
        KindChoice::Client | KindChoice::Server | KindChoice::Udp => {}
    }
    hints_ui(ui, fc.tx, form);
    restart
}

/// The band at the top of a kind that is not fully available here (ARCHITECTURE §12.3): the reason;
/// on Windows without administrator rights the primary "restart as administrator" and the weak
/// "open sessions and logs are closed"; on Linux the setcap command or the AppImage note.
fn availability_band(
    ui: &mut egui::Ui,
    tx: Texts,
    form: &NewSessionForm,
    actions: &mut Vec<Action>,
    layout: &mut NewSessionLayout,
) -> bool {
    let Some(a) = availability(form.kind, form.ext.cap_iface.as_deref(), &form.env) else {
        return false;
    };
    let Some(text) = availability_text(tx, a) else {
        return false;
    };
    let elevated = form.env.caps.as_ref().is_some_and(|c| c.elevated);
    let mut restart = None;
    let band = notice_band(ui, NoticeKind::Warning, &text, |ui| {
        let Availability::Unavailable(reason) = a else {
            return;
        };
        if cfg!(windows) && !elevated && *reason == Reason::NotElevated {
            ui.add_space(4.0);
            let r = primary_button(ui, None, tx.t("session.restart_admin"))
                .on_hover_text(tx.t("session.restart_admin_tip"));
            ui.add(
                egui::Label::new(
                    RichText::new(tx.t("session.restart_admin_note"))
                        .small()
                        .weak(),
                )
                .wrap(),
            );
            restart = Some(r);
        }
        if cfg!(target_os = "linux") {
            linux_rights_help(ui, tx, reason, &form.env, actions);
        }
    });
    layout.controls.push(("notice", band.response.rect));
    ui.add_space(6.0);
    match restart {
        Some(r) => {
            layout.controls.push(("restart", r.rect));
            r.clicked()
        }
        None => false,
    }
}

fn version_choices(tx: Texts) -> [Choice<'static, TlsVersions>; 3] {
    [
        Choice::new(TlsVersions::Any, tx.t("session.tls_any")),
        Choice::new(TlsVersions::Tls12Only, tx.t("session.tls_12")),
        Choice::new(TlsVersions::Tls13Only, tx.t("session.tls_13")),
    ]
}

/// TLS client (ARCHITECTURE §12.3): host, port and the certificate check here; the rest under
/// "advanced" (`tls_client_advanced`). Check "off" is the risky choice, its warning right under it.
fn tls_client_rows(ui: &mut egui::Ui, fc: &mut FormCtx<'_>, form: &mut NewSessionForm) {
    let tx = fc.tx;
    let e = &mut form.ext;
    fc.text(
        ui,
        TextRow::new("session.host", Field::Host),
        &mut e.tls_host,
    );
    fc.text(
        ui,
        TextRow::new("session.port", Field::Port),
        &mut e.tls_port,
    );
    fc.choice(
        ui,
        "session.tls_verify",
        Some("session.tip_verify"),
        &mut e.tls_verify,
        &[
            Choice::new(VerifyChoice::System, tx.t("session.tls_verify_system")),
            Choice::new(VerifyChoice::File, tx.t("session.tls_verify_file")),
            Choice::new(VerifyChoice::Off, tx.t("session.tls_verify_off")).danger(),
        ],
    );
    match e.tls_verify {
        VerifyChoice::Off => {
            fc.warn(ui, tx.t("session.tls_verify_off_warn"));
        }
        VerifyChoice::File => {
            fc.text(
                ui,
                TextRow::new("session.tls_trust_file", Field::TrustFile),
                &mut e.tls_trust_file,
            );
        }
        VerifyChoice::System => {}
    }
}

/// The TLS client part of "advanced" (ARCHITECTURE §12.3): SNI, versions, ALPN, the client
/// certificate, the connect timeout and TCP_NODELAY.
pub(super) fn tls_client_advanced(
    ui: &mut egui::Ui,
    fc: &mut FormCtx<'_>,
    form: &mut NewSessionForm,
) {
    let tx = fc.tx;
    let e = &mut form.ext;
    fc.text(
        ui,
        TextRow::new("session.tls_sni", Field::Sni)
            .tip("session.tip_sni")
            .placeholder("session.tls_sni_auto"),
        &mut e.tls_sni,
    );
    fc.choice(
        ui,
        "session.tls_versions",
        None,
        &mut e.tls_versions,
        &version_choices(tx),
    );
    fc.text(
        ui,
        TextRow::new("session.tls_alpn", Field::Alpn)
            .tip("session.tip_alpn")
            .placeholder("session.tls_alpn_hint"),
        &mut e.tls_alpn,
    );
    fc.text(
        ui,
        TextRow::new("session.tls_client_cert", Field::CertFile)
            .placeholder("session.tls_cert_none"),
        &mut e.tls_cert,
    );
    fc.text(
        ui,
        TextRow::new("session.tls_client_key", Field::KeyFile).placeholder("session.tls_cert_none"),
        &mut e.tls_key,
    );
    fc.text(
        ui,
        TextRow::new("session.connect_timeout", Field::ConnectTimeout).unit("session.ms"),
        &mut form.connect_timeout_ms,
    );
    fc.check(
        ui,
        "session.nodelay",
        Some("session.tip_nodelay"),
        &mut form.nodelay,
    );
}

fn tls_server_rows(ui: &mut egui::Ui, fc: &mut FormCtx<'_>, form: &mut NewSessionForm) {
    let tx = fc.tx;
    bind_rows(ui, fc, &mut form.ext.tls_bind);
    fc.text(
        ui,
        TextRow::new("session.port", Field::Port),
        &mut form.ext.tls_server_port,
    );
    fc.text(
        ui,
        TextRow::new("session.max_clients", Field::MaxClients),
        &mut form.max_clients,
    );
    fc.check(
        ui,
        "session.nodelay",
        Some("session.tip_nodelay"),
        &mut form.nodelay,
    );
    let e = &mut form.ext;
    fc.choice(
        ui,
        "session.tls_identity",
        None,
        &mut e.tls_self_signed,
        &[
            Choice::new(true, tx.t("session.tls_self_signed")),
            Choice::new(false, tx.t("session.tls_files")),
        ],
    );
    if !e.tls_self_signed {
        fc.text(
            ui,
            TextRow::new("session.tls_cert", Field::CertFile),
            &mut e.tls_server_cert,
        );
        fc.text(
            ui,
            TextRow::new("session.tls_key", Field::KeyFile),
            &mut e.tls_server_key,
        );
    }
    fc.choice(
        ui,
        "session.tls_client_auth",
        None,
        &mut e.tls_auth,
        &[
            Choice::new(TlsClientAuthSetting::None, tx.t("session.tls_auth_none")),
            Choice::new(
                TlsClientAuthSetting::Optional,
                tx.t("session.tls_auth_optional"),
            ),
            Choice::new(
                TlsClientAuthSetting::Required,
                tx.t("session.tls_auth_required"),
            ),
        ],
    );
    if e.tls_auth != TlsClientAuthSetting::None {
        fc.text(
            ui,
            TextRow::new("session.tls_ca", Field::CaFile),
            &mut e.tls_ca,
        );
    }
    fc.choice(
        ui,
        "session.tls_versions",
        None,
        &mut e.tls_server_versions,
        &version_choices(tx),
    );
    fc.text(
        ui,
        TextRow::new("session.tls_alpn", Field::Alpn)
            .tip("session.tip_alpn")
            .placeholder("session.tls_alpn_hint"),
        &mut e.tls_server_alpn,
    );
}

fn ping_rows(ui: &mut egui::Ui, fc: &mut FormCtx<'_>, form: &mut NewSessionForm) {
    let tx = fc.tx;
    let e = &mut form.ext;
    fc.text(
        ui,
        TextRow::new("session.host", Field::Host),
        &mut e.ping_host,
    );
    fc.choice(
        ui,
        "session.family",
        Some("session.tip_family"),
        &mut e.ping_family,
        &[
            Choice::new(None, tx.t("session.family_auto")),
            Choice::new(Some(IpFamily::V4), tx.t("session.family_v4")),
            Choice::new(Some(IpFamily::V6), tx.t("session.family_v6")),
        ],
    );
    fc.text(
        ui,
        TextRow::new("session.ping_interval", Field::Interval).unit("session.ms"),
        &mut e.ping_interval,
    );
    fc.text(
        ui,
        TextRow::new("session.ping_count", Field::Count).hint("session.ping_count_hint"),
        &mut e.ping_count,
    );
    fc.text(
        ui,
        TextRow::new("session.ping_timeout", Field::Timeout).unit("session.ms"),
        &mut e.ping_timeout,
    );
    fc.text(
        ui,
        TextRow::new("session.ping_size", Field::Size).unit("session.bytes"),
        &mut e.ping_size,
    );
    fc.text(
        ui,
        TextRow::new("session.ttl", Field::Ttl)
            .tip("session.tip_ttl")
            .placeholder("session.os_default"),
        &mut e.ping_ttl,
    );
    fc.check(
        ui,
        "session.ping_df",
        Some("session.tip_df"),
        &mut e.ping_df,
    );
}

fn raw_rows(ui: &mut egui::Ui, fc: &mut FormCtx<'_>, form: &mut NewSessionForm) {
    let tx = fc.tx;
    let e = &mut form.ext;
    fc.choice(
        ui,
        "session.family",
        Some("session.tip_family"),
        &mut e.raw_family,
        &[
            Choice::new(IpFamily::V4, tx.t("session.family_v4")),
            Choice::new(IpFamily::V6, tx.t("session.family_v6")),
        ],
    );
    fc.text(
        ui,
        TextRow::new("session.raw_protocol", Field::Protocol)
            .tip("session.tip_protocol")
            .hint("session.raw_protocol_hint"),
        &mut e.raw_protocol,
    );
    fc.text(
        ui,
        TextRow::new("session.local_ip", Field::LocalIp).placeholder("session.local_auto"),
        &mut e.raw_local,
    );
    fc.check(ui, "session.raw_header", None, &mut e.raw_header);
    fc.error_of(ui, Field::HeaderIncluded);
    if e.raw_header {
        let mut on = e.raw_foreign || e.raw_foreign_asking;
        if fc.check(ui, "session.raw_foreign", None, &mut on).changed() {
            // Turning it on only asks; the warning's "allow" turns it on (ARCHITECTURE §9.3).
            if on {
                e.raw_foreign_asking = true;
            } else {
                e.raw_foreign = false;
                e.raw_foreign_asking = false;
            }
        }
        if e.raw_foreign_asking {
            // Right under the checkbox that asked, kept in view while it waits.
            fc.below(ui, |ui| foreign_confirm(ui, tx, e));
        } else if e.raw_foreign {
            fc.warn(ui, tx.t("session.raw_foreign_on"));
        }
    } else {
        e.raw_foreign = false;
        e.raw_foreign_asking = false;
    }
}

/// The name of the interface a capture session is on, from the list the new-session window
/// showed; None for other sessions, 127.0.0.1, or an id no longer listed.
pub fn interface_name(env: &SessionEnv, kind: &SessionKind) -> Option<String> {
    let SessionKind::Capture(CaptureConfig {
        source: CaptureSource::Interface { id },
        ..
    }) = kind
    else {
        return None;
    };
    env.interfaces
        .iter()
        .find(|i| &i.id == id)
        .map(|i| i.name.clone())
}

/// An interface of the capture list (ARCHITECTURE §12.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureSourceItem {
    pub id: String,
    pub name: String,
    /// Its addresses without the loopback ones, as the OS listed them.
    pub addrs: Vec<IpAddr>,
}

impl CaptureSourceItem {
    /// The address the list shows: the first IPv4 one, else the first one.
    pub fn first(&self) -> Option<IpAddr> {
        self.addrs
            .iter()
            .copied()
            .find(IpAddr::is_ipv4)
            .or_else(|| self.addrs.first().copied())
    }
}

/// The interfaces the capture list offers after "127.0.0.1 (loopback)" (ARCHITECTURE §12.3): those
/// that are up, without the OS's loopback interfaces (Windows Loopback Pseudo-Interface; 127.0.0.1
/// is its own entry) and without loopback addresses (::1 cannot be captured, ARCHITECTURE §9.4).
pub fn capture_sources(interfaces: &[InterfaceInfo]) -> Vec<CaptureSourceItem> {
    interfaces
        .iter()
        .filter(|i| i.is_up && !i.is_loopback)
        // Only loopback addresses: a loopback interface the OS did not mark as one.
        .filter(|i| i.addrs.is_empty() || i.addrs.iter().any(|a| !a.is_loopback()))
        .map(|i| CaptureSourceItem {
            id: i.id.clone(),
            name: i.name.clone(),
            addrs: i
                .addrs
                .iter()
                .copied()
                .filter(|a| !a.is_loopback())
                .collect(),
        })
        .collect()
}

/// One line of the capture list: "Name — first IPv4 (+n more)"; the name alone without an
/// address (ARCHITECTURE §12.3).
pub(super) fn source_label(tx: Texts, s: &CaptureSourceItem) -> String {
    let Some(first) = s.first() else {
        return s.name.clone();
    };
    match s.addrs.len() - 1 {
        0 => format!("{} — {first}", s.name),
        more => {
            let n = more as u64;
            let more = tx.tf(
                &count_key("session.capture_iface_more", n),
                &[("count", &n.to_string())],
            );
            format!("{} — {first} {more}", s.name)
        }
    }
}

/// Every address of a capture list line, for its tooltip.
pub(super) fn source_tooltip(tx: Texts, s: &CaptureSourceItem) -> String {
    if s.addrs.is_empty() {
        return tx.t("session.capture_iface_no_addr").to_owned();
    }
    let addrs: Vec<String> = s.addrs.iter().map(IpAddr::to_string).collect();
    addrs.join(", ")
}

fn capture_rows(ui: &mut egui::Ui, fc: &mut FormCtx<'_>, form: &mut NewSessionForm) {
    let tx = fc.tx;
    let sources = capture_sources(&form.env.interfaces);
    let e = &mut form.ext;
    let (selected, selected_tip) = match &e.cap_iface {
        None => (tx.t("session.capture_loopback").to_owned(), None),
        Some(id) => match sources.iter().find(|s| &s.id == id) {
            Some(s) => (source_label(tx, s), Some(source_tooltip(tx, s))),
            None => (id.clone(), None),
        },
    };
    let combo = fc.custom(ui, "session.capture_source", |ui| {
        // The list is as wide as the input column and stays inside the window.
        let w = ui.available_width();
        let r = egui::ComboBox::from_id_salt("sockworker_new_session_capture_source")
            .selected_text(selected)
            .width(w)
            .truncate()
            .show_ui(ui, |ui| {
                worker_ui::widgets::menu_items(ui);
                ui.set_max_width(w);
                ui.style_mut().wrap_mode = Some(TextWrapMode::Truncate);
                ui.selectable_value(&mut e.cap_iface, None, tx.t("session.capture_loopback"));
                for s in &sources {
                    ui.selectable_value(&mut e.cap_iface, Some(s.id.clone()), source_label(tx, s))
                        .on_hover_text(source_tooltip(tx, s));
                }
            });
        let rect = r.response.rect;
        if let Some(tip) = selected_tip {
            r.response.on_hover_text(tip);
        }
        rect
    });
    fc.layout.controls.push(("capture_source", combo));
    fc.text(
        ui,
        TextRow::new("session.capture_protocol", Field::CaptureProtocol)
            .tip("session.tip_protocol")
            .placeholder("session.capture_any")
            .hint("session.raw_protocol_hint"),
        &mut e.cap_protocol,
    );
    fc.text(
        ui,
        TextRow::new("session.capture_host", Field::CaptureHost).placeholder("session.capture_any"),
        &mut e.cap_host,
    );
    fc.text(
        ui,
        TextRow::new("session.capture_port", Field::CapturePort).placeholder("session.capture_any"),
        &mut e.cap_port,
    );
    fc.text(
        ui,
        TextRow::new("session.snaplen", Field::Snaplen)
            .tip("session.tip_snaplen")
            .unit("session.bytes"),
        &mut e.cap_snaplen,
    );
    let on_interface = e.cap_iface.is_some();
    fc.below(ui, |ui| {
        ui.add_enabled_ui(on_interface, |ui| {
            worker_ui::widgets::checkbox(ui, &mut e.cap_promisc, tx.t("session.promiscuous"))
                .on_hover_text(tx.t("session.tip_promiscuous"))
                .on_disabled_hover_text(tx.t("session.promiscuous_loopback"));
        });
    });
}

/// The notes of raw IP and capture under their fields (ARCHITECTURE §12.3): on Windows the firewall
/// prompt (always shown), then "good to know on Windows" (closed at first) with the Windows limits
/// and the checksum note; elsewhere the checksum note alone.
fn hints_ui(ui: &mut egui::Ui, tx: Texts, form: &NewSessionForm) {
    let weak = |ui: &mut egui::Ui, key: &str| {
        ui.add(egui::Label::new(RichText::new(tx.t(key)).small().weak()).wrap());
    };
    let mut windows = Vec::new();
    let mut plain = Vec::new();
    match form.kind {
        KindChoice::RawIp => {
            if cfg!(windows) {
                windows.extend(["session.raw_windows_hint", "session.raw_checksum_hint"]);
            } else {
                plain.push("session.raw_checksum_hint");
            }
        }
        KindChoice::Capture => {
            let pktmon = form
                .env
                .caps
                .as_ref()
                .is_some_and(|c| c.nic_capture_backend == Some(CaptureBackend::Pktmon));
            if cfg!(windows) {
                windows.push("session.capture_windows_hint");
            }
            if pktmon && form.ext.cap_iface.is_some() {
                windows.push("session.capture_pktmon_hint");
            }
        }
        _ => return,
    }
    ui.add_space(6.0);
    if cfg!(windows) {
        weak(ui, "session.raw_firewall_hint");
    }
    for key in plain {
        weak(ui, key);
    }
    if !windows.is_empty() {
        Fold::new(tx.t("session.windows_notes"))
            .id_salt(("sockworker_new_session_windows_notes", form.kind as u8))
            .default_open(false)
            .show(ui, |ui| {
                for key in windows {
                    weak(ui, key);
                }
            });
    }
}

/// Other source addresses only after this warning; asked again at every open (ARCHITECTURE §9.3).
fn foreign_confirm(ui: &mut egui::Ui, tx: Texts, e: &mut ExtForm) {
    egui::Frame::group(ui.style())
        .stroke(egui::Stroke::new(1.0, ui.visuals().warn_fg_color))
        .show(ui, |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(tx.t("session.raw_foreign_warn"))
                        .color(ui.visuals().warn_fg_color),
                )
                .wrap(),
            );
            ui.horizontal(|ui| {
                if worker_ui::widgets::button(ui, tx.t("session.raw_foreign_allow")).clicked() {
                    e.raw_foreign = true;
                    e.raw_foreign_asking = false;
                }
                if worker_ui::widgets::button(ui, tx.t("session.raw_foreign_cancel")).clicked() {
                    e.raw_foreign = false;
                    e.raw_foreign_asking = false;
                }
            });
        })
        .response
        .scroll_to_me(Some(egui::Align::BOTTOM));
}

// ---------------------------------------------------------------------------------------------
// TLS details of a connection (ARCHITECTURE §12.4)
// ---------------------------------------------------------------------------------------------

/// "AB:CD:..." (upper case, colon separated).
pub fn fingerprint(sha256: &[u8; 32]) -> String {
    sha256
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// The one-line head of a connection's TLS details: "TLSv1.3 · TLS13_AES_256_GCM_SHA384 · h2".
pub fn tls_headline(info: &TlsInfo) -> String {
    let mut parts = vec![info.version.clone(), info.cipher.clone()];
    if let Some(alpn) = &info.alpn {
        parts.push(alpn.clone());
    }
    parts.join(" · ")
}

/// The value of a TLS detail the connection does not have (no ALPN, no SNI): the empty-value
/// mark, an en dash, as in the log (ARCHITECTURE §12.5).
const NO_VALUE: &str = "–";
/// A certificate date for the grid: the "T" of the ISO text becomes a space and the "Z" goes (the name of
/// the row says UTC).
pub(super) fn utc_shown(iso: &str) -> String {
    iso.trim_end_matches('Z').replacen('T', " ", 1)
}

/// The name of the fingerprint row (the same in every language).
const SHA256_NAME: &str = "SHA-256";
/// The names of the TLS details (ARCHITECTURE §12.4), besides `SHA256_NAME`: the name column is
/// as wide as the widest of them, so every value starts on one line.
const TLS_DETAIL_NAMES: [&str; 8] = [
    "session.tls_kx",
    "session.tls_alpn",
    "session.tls_alpn_offered",
    "session.tls_sni",
    "session.cert_subject",
    "session.cert_issuer",
    "session.cert_valid",
    "session.cert_sans",
];

/// The read-only grid of the TLS details in the width `ui` has (`worker_ui::widgets::FactsGrid`):
/// names in the normal colour, values strong, a long value wrapping in the value column
/// (ARCHITECTURE §12.12).
fn tls_facts(ui: &egui::Ui, tx: Texts) -> FactsGrid {
    let mut names: Vec<&str> = TLS_DETAIL_NAMES.iter().map(|k| tx.t(k)).collect();
    names.push(SHA256_NAME);
    let name_w = FactsGrid::name_width_for(ui, &names);
    let value_w = (ui.available_width() - name_w - ui.spacing().item_spacing.x)
        .max(0.0)
        .floor();
    FactsGrid::new(name_w, value_w)
}

/// How many characters of the SHA-256 (with its colons) show before "…": eight bytes.
const FINGERPRINT_SHOWN: usize = 23;

/// A row whose value is an identifier or a date: one line, cut with "…" when the column is too
/// narrow, the whole value in a tooltip (FRM-7, U-31).
fn unbroken_row(ui: &mut egui::Ui, grid: &FactsGrid, name: &str, text: &str) {
    grid.row(ui, name, |ui| {
        value::unbroken_value(ui, RichText::new(text).strong());
    });
}

/// The pieces of a list value (SAN names, the RDNs of a DN) split after each ", ": every piece but
/// the last keeps its comma.
fn comma_pieces(text: &str) -> Vec<String> {
    let parts: Vec<&str> = text.split(", ").collect();
    let last = parts.len() - 1;
    parts
        .iter()
        .enumerate()
        .map(|(i, p)| {
            if i < last {
                format!("{p},")
            } else {
                (*p).to_owned()
            }
        })
        .collect()
}

/// A row whose value is a list of pieces (SAN names, the RDNs of a DN): lines break only between
/// pieces, never inside one; a piece wider than the column alone is cut with "…" and shows whole in
/// a tooltip (FRM-7, U-31).
fn pieces_row(ui: &mut egui::Ui, grid: &FactsGrid, name: &str, text: &str) {
    let pieces = comma_pieces(text);
    grid.row(ui, name, |ui| {
        let width = ui.available_width();
        let measure = |ui: &egui::Ui, s: &str| {
            egui::WidgetText::from(RichText::new(s).strong())
                .into_galley(
                    ui,
                    Some(TextWrapMode::Extend),
                    f32::INFINITY,
                    egui::TextStyle::Body,
                )
                .size()
                .x
        };
        let gap = measure(ui, " ");
        // Greedy lines of whole pieces.
        let mut lines: Vec<Vec<&String>> = vec![Vec::new()];
        let mut used = 0.0_f32;
        for p in &pieces {
            let w = measure(ui, p);
            let cur = lines.last_mut().expect("a line");
            if !cur.is_empty() && used + gap + w > width - 1.0 {
                lines.push(vec![p]);
                used = w;
            } else {
                used += if cur.is_empty() { 0.0 } else { gap } + w;
                cur.push(p);
            }
        }
        for line in lines {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for p in line {
                    value::unbroken_value(ui, RichText::new(p.as_str()).strong());
                }
            });
        }
    });
}

/// A certificate: its title as a subheading, then its rows in the grid.
fn cert_rows(
    ui: &mut egui::Ui,
    tx: Texts,
    grid: &FactsGrid,
    title: &str,
    c: &CertSummary,
    actions: &mut Vec<Action>,
) {
    grid.heading(ui, title);
    pieces_row(ui, grid, tx.t("session.cert_subject"), &c.subject);
    pieces_row(ui, grid, tx.t("session.cert_issuer"), &c.issuer);
    // The start and the end on two lines: the line breaks only between the two dates, never inside
    // one (U-31); a date wider than the column is cut with "…" and shown whole in a tooltip.
    grid.row(ui, tx.t("session.cert_valid"), |ui| {
        ui.vertical(|ui| {
            value::unbroken_value(
                ui,
                RichText::new(format!("{} ~", utc_shown(&c.not_before))).strong(),
            );
            value::unbroken_value(ui, RichText::new(utc_shown(&c.not_after)).strong());
        });
    });
    if !c.sans.is_empty() {
        pieces_row(ui, grid, tx.t("session.cert_sans"), &c.sans.join(", "));
    }
    // The SHA-256 in the monospace size: its first characters and a copy button, the whole value
    // in a tooltip (FRM-7, U-31; ARCHITECTURE §12.4).
    let fp = fingerprint(&c.sha256);
    grid.row(ui, SHA256_NAME, |ui| {
        let f = value::fingerprint(
            ui,
            RichText::new(fp.as_str()).monospace(),
            FINGERPRINT_SHOWN,
            tx.t("session.cert_copy"),
        );
        // The form of the text the button copies, under the whole value (which the value shows
        // when it is cut) and under the button's name; egui stacks tooltips of one widget.
        let tip = tx.t("session.cert_copy_tip");
        f.value.on_hover_text(tip);
        f.copy.clone().on_hover_text(tip);
        if f.copy.clicked() {
            actions.push(Action::Copy(fp.clone()));
        }
    });
}

/// The ALPN row of the TLS details. A client session: the negotiated protocol, otherwise why there
/// is none ("not offered" when its list is empty, "not selected" when the server chose none). A
/// server session: the protocol, or the empty-value mark.
fn alpn_shown(tx: Texts, kind: &SessionKind, info: &TlsInfo) -> String {
    match (&info.alpn, kind) {
        (Some(alpn), _) => alpn.clone(),
        (None, SessionKind::TlsClient(c)) if c.alpn.is_empty() => {
            tx.t("session.tls_alpn_not_offered").to_owned()
        }
        (None, SessionKind::TlsClient(_)) => tx.t("session.tls_alpn_not_selected").to_owned(),
        (None, _) => NO_VALUE.to_owned(),
    }
}

/// A fold under a connection (`worker_ui::fold::Fold`): version, cipher, ALPN, SNI, the
/// certificates with their expiry and SHA-256, in one read-only grid (ARCHITECTURE §12.4). Above
/// it: the orange warning only for a TLS client that does not check the certificate; a TLS server
/// whose client sent no certificate (client authentication not asked for, or optional) gets a weak
/// note instead.
pub(super) fn tls_details(
    ui: &mut egui::Ui,
    tx: Texts,
    kind: &SessionKind,
    id: (SessionId, ConnId),
    info: &TlsInfo,
    actions: &mut Vec<Action>,
) {
    match kind {
        SessionKind::TlsClient(_) if !info.verified => {
            let warn = ui.visuals().warn_fg_color;
            ui.label(
                RichText::new(tx.t("session.tls_not_verified"))
                    .color(warn)
                    .small(),
            );
        }
        SessionKind::TlsServer(_) if info.peer_chain.is_empty() => {
            ui.label(RichText::new(tx.t("log.tls_no_client_cert")).weak().small());
        }
        _ => {}
    }
    Fold::new(RichText::new(tls_headline(info)).small())
        .id_salt(("sockworker_tls_details", id.0.0, id.1.0))
        .default_open(false)
        .show(ui, |ui| {
            let grid = tls_facts(ui, tx);
            let row = |ui: &mut egui::Ui, key: &str, value: &str| {
                unbroken_row(ui, &grid, tx.t(key), value);
            };
            if let Some(kx) = &info.kx_group {
                row(ui, "session.tls_kx", kx);
            }
            let alpn = alpn_shown(tx, kind, info);
            if let SessionKind::TlsClient(c) = kind
                && !c.alpn.is_empty()
            {
                row(ui, "session.tls_alpn_offered", &c.alpn.join(", "));
            }
            // The negotiated protocol is in the line above the grid (not repeated); the grid says why
            // there is none.
            if info.alpn.is_none() {
                if alpn == NO_VALUE {
                    row(ui, "session.tls_alpn", &alpn);
                } else {
                    // "Not selected by the server" is a sentence, not an identifier: it wraps in
                    // the value column instead of being cut (GM-45).
                    grid.row(ui, tx.t("session.tls_alpn"), |ui| {
                        ui.add(egui::Label::new(RichText::new(&alpn).strong()).wrap());
                    });
                }
            }
            row(
                ui,
                "session.tls_sni",
                info.sni.as_deref().unwrap_or(NO_VALUE),
            );
            for (i, c) in info.peer_chain.iter().enumerate() {
                let title = if i == 0 {
                    tx.t("session.cert_peer").to_owned()
                } else {
                    tx.tf("session.cert_chain", &[("n", &(i + 1).to_string())])
                };
                cert_rows(ui, tx, &grid, &title, c, actions);
            }
            if info.peer_chain.is_empty() {
                ui.label(RichText::new(tx.t("session.cert_none")).weak());
            }
            if let Some(own) = &info.own_self_signed {
                cert_rows(ui, tx, &grid, tx.t("session.cert_own"), own, actions);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::sessions::KindChoice;
    use sock_core::{Capabilities, TlsClientAuth};

    fn form(kind: KindChoice) -> NewSessionForm {
        NewSessionForm::from_settings(&Settings::default(), kind)
    }

    fn errors_of(f: &NewSessionForm) -> Vec<(Field, FieldError)> {
        f.build().err().unwrap_or_default()
    }

    #[test]
    fn default_forms_build_each_extended_kind() {
        match form(KindChoice::TlsClient).build() {
            Ok(SessionKind::TlsClient(c)) => {
                assert_eq!((c.tcp.host.as_str(), c.tcp.port), ("127.0.0.1", 8443));
                assert_eq!(c.verify, TlsVerify::System);
                assert_eq!((c.server_name, c.identity), (None, None));
                assert!(c.alpn.is_empty());
            }
            other => panic!("{other:?}"),
        }
        match form(KindChoice::TlsServer).build() {
            Ok(SessionKind::TlsServer(c)) => {
                assert_eq!(c.identity, TlsServerIdentity::SelfSigned);
                assert_eq!(c.client_auth, TlsClientAuth::None);
                assert_eq!(c.tcp.bind, "127.0.0.1:8443".parse().unwrap());
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            form(KindChoice::Ping).build(),
            Ok(SessionKind::Ping(PingConfig {
                host: "127.0.0.1".into(),
                family: None,
                interval_ms: 1000,
                count: 5,
                timeout_ms: 2000,
                payload_len: 32,
                ttl: None,
                dont_fragment: false,
            }))
        );
        assert_eq!(
            form(KindChoice::RawIp).build(),
            Ok(SessionKind::RawIp(RawIpConfig {
                family: IpFamily::V4,
                protocol: 1,
                local: None,
                header_included: false,
                allow_foreign_source: false,
            }))
        );
        assert_eq!(
            form(KindChoice::Capture).build(),
            Ok(SessionKind::Capture(CaptureConfig {
                source: CaptureSource::LoopbackV4,
                filter: CaptureFilter::default(),
                promiscuous: false,
                snaplen: CAPTURE_SNAPLEN,
            }))
        );
    }

    #[test]
    fn tls_client_fields_are_checked() {
        let mut f = form(KindChoice::TlsClient);
        f.ext.tls_sni = "bad name".into();
        f.ext.tls_verify = VerifyChoice::File;
        f.ext.tls_alpn = format!("h2, {}", "x".repeat(256));
        f.ext.tls_cert = "c.pem".into();
        assert_eq!(
            errors_of(&f),
            vec![
                (Field::Sni, FieldError::BadHost),
                (Field::TrustFile, FieldError::Empty),
                (Field::Alpn, FieldError::BadAlpn),
                (Field::KeyFile, FieldError::Empty),
            ]
        );
        f.ext.tls_sni = " [::1] ".into();
        f.ext.tls_trust_file = " ca.pem ".into();
        f.ext.tls_alpn = " h2 ,, http/1.1 ".into();
        f.ext.tls_key = "k.pem".into();
        f.ext.tls_versions = TlsVersions::Tls13Only;
        match f.build() {
            Ok(SessionKind::TlsClient(c)) => {
                assert_eq!(c.server_name.as_deref(), Some("::1"));
                assert_eq!(c.verify, TlsVerify::TrustFile("ca.pem".into()));
                assert_eq!(c.alpn, ["h2", "http/1.1"]);
                assert_eq!(c.versions, TlsVersions::Tls13Only);
                assert_eq!(
                    c.identity,
                    Some(TlsIdentity {
                        cert_pem: "c.pem".into(),
                        key_pem: "k.pem".into()
                    })
                );
            }
            other => panic!("{other:?}"),
        }
        // The TCP part is the client's, with the TLS host.
        f.ext.tls_host = "my host".into();
        f.ttl = "0".into();
        assert_eq!(
            errors_of(&f),
            vec![
                (Field::Host, FieldError::BadHost),
                (Field::Ttl, FieldError::Range { min: 1, max: 255 }),
            ]
        );
        f.ext.tls_verify = VerifyChoice::Off;
        f.ext.tls_host = "example.com".into();
        f.ttl.clear();
        assert!(matches!(
            f.build(),
            Ok(SessionKind::TlsClient(TlsClientConfig {
                verify: TlsVerify::Off,
                ..
            }))
        ));
    }

    #[test]
    fn tls_server_fields_are_checked() {
        let mut f = form(KindChoice::TlsServer);
        f.ext.tls_self_signed = false;
        f.ext.tls_auth = TlsClientAuthSetting::Required;
        f.ext.tls_bind = "localhost".into();
        assert_eq!(
            errors_of(&f),
            vec![
                (Field::Bind, FieldError::BadIp),
                (Field::CertFile, FieldError::Empty),
                (Field::KeyFile, FieldError::Empty),
                (Field::CaFile, FieldError::Empty),
            ]
        );
        f.ext.tls_bind = "::1".into();
        f.ext.tls_server_cert = "s.pem".into();
        f.ext.tls_server_key = "s.key".into();
        f.ext.tls_ca = "ca.pem".into();
        f.ext.tls_server_alpn = "h2".into();
        match f.build() {
            Ok(SessionKind::TlsServer(c)) => {
                assert_eq!(
                    c.identity,
                    TlsServerIdentity::Files(TlsIdentity {
                        cert_pem: "s.pem".into(),
                        key_pem: "s.key".into()
                    })
                );
                assert_eq!(c.client_auth, TlsClientAuth::Required("ca.pem".into()));
                assert_eq!(c.alpn, ["h2"]);
            }
            other => panic!("{other:?}"),
        }
        f.ext.tls_auth = TlsClientAuthSetting::Optional;
        assert!(matches!(
            f.build(),
            Ok(SessionKind::TlsServer(TlsServerConfig {
                client_auth: TlsClientAuth::Optional(_),
                ..
            }))
        ));
    }

    /// The ranges of ARCHITECTURE §4.
    #[test]
    fn ping_ranges_follow_limits() {
        let mut f = form(KindChoice::Ping);
        f.ext.ping_interval = "9".into();
        f.ext.ping_count = "1000001".into();
        f.ext.ping_timeout = "99".into();
        f.ext.ping_size = "65501".into();
        f.ext.ping_ttl = "256".into();
        let range = |min, max| FieldError::Range { min, max };
        assert_eq!(
            errors_of(&f),
            vec![
                (
                    Field::Interval,
                    range(PING_INTERVAL_MS_MIN, PING_INTERVAL_MS_MAX)
                ),
                (Field::Count, range(0, PING_COUNT_MAX)),
                (
                    Field::Timeout,
                    range(PING_TIMEOUT_MS_MIN, PING_TIMEOUT_MS_MAX)
                ),
                (Field::Size, range(0, 65500)),
                (Field::Ttl, range(1, 255)),
            ]
        );
        // IPv6 allows a bigger payload; a broadcast or multicast target a longer interval.
        f.ext.ping_family = Some(IpFamily::V6);
        f.ext.ping_interval = "10".into();
        f.ext.ping_count = "0".into();
        f.ext.ping_timeout = "10000".into();
        f.ext.ping_size = "65527".into();
        f.ext.ping_ttl = "255".into();
        f.ext.ping_host = "::1".into();
        match f.build() {
            Ok(SessionKind::Ping(c)) => {
                assert_eq!((c.interval_ms, c.count, c.payload_len), (10, 0, 65527));
                assert_eq!((c.ttl, c.family), (Some(255), Some(IpFamily::V6)));
            }
            other => panic!("{other:?}"),
        }
        f.ext.ping_family = None;
        f.ext.ping_host = "[ff02::1]".into();
        assert_eq!(
            errors_of(&f),
            vec![(
                Field::Interval,
                range(PING_INTERVAL_MS_BROADCAST_MIN, PING_INTERVAL_MS_MAX)
            )]
        );
        f.ext.ping_host = "255.255.255.255".into();
        f.ext.ping_interval = "1000".into();
        assert_eq!(errors_of(&f), vec![(Field::Size, range(0, 65500))]);
        f.ext.ping_host = "bad host".into();
        f.ext.ping_size = "0".into();
        assert_eq!(errors_of(&f), vec![(Field::Host, FieldError::BadHost)]);
    }

    #[test]
    fn raw_fields_are_checked_and_foreign_source_needs_the_header() {
        let mut f = form(KindChoice::RawIp);
        f.ext.raw_protocol = "256".into();
        f.ext.raw_local = "::1".into();
        assert_eq!(
            errors_of(&f),
            vec![
                (Field::Protocol, FieldError::Range { min: 0, max: 255 }),
                (Field::LocalIp, FieldError::RawFamily),
            ]
        );
        f.ext.raw_protocol = "17".into();
        f.ext.raw_local = "127.0.0.1".into();
        f.ext.raw_foreign = true;
        match f.build() {
            Ok(SessionKind::RawIp(c)) => {
                assert_eq!(c.local, Some("127.0.0.1".parse().unwrap()));
                assert!(!c.allow_foreign_source, "no header, no other source");
            }
            other => panic!("{other:?}"),
        }
        f.ext.raw_header = true;
        assert!(matches!(
            f.build(),
            Ok(SessionKind::RawIp(RawIpConfig {
                allow_foreign_source: true,
                header_included: true,
                ..
            }))
        ));
        f.ext.raw_family = IpFamily::V6;
        f.ext.raw_local = "::1".into();
        let r = f.build();
        if cfg!(windows) {
            assert_eq!(
                r,
                Err(vec![(
                    Field::HeaderIncluded,
                    FieldError::NoV6HeaderOnWindows
                )])
            );
        } else {
            assert!(r.is_ok());
        }
    }

    #[test]
    fn capture_filter_and_source() {
        let mut f = form(KindChoice::Capture);
        f.ext.cap_protocol = "300".into();
        f.ext.cap_host = "host".into();
        f.ext.cap_port = "0".into();
        f.ext.cap_snaplen = "67".into();
        assert_eq!(
            errors_of(&f),
            vec![
                (
                    Field::CaptureProtocol,
                    FieldError::Range { min: 0, max: 255 }
                ),
                (Field::CaptureHost, FieldError::BadIp),
                (Field::CapturePort, FieldError::Range { min: 1, max: 65535 }),
                (
                    Field::Snaplen,
                    FieldError::Range {
                        min: CAPTURE_SNAPLEN_MIN,
                        max: CAPTURE_SNAPLEN
                    }
                ),
            ]
        );
        f.ext.cap_protocol = "6".into();
        f.ext.cap_host = "127.0.0.1".into();
        f.ext.cap_port = "5000".into();
        f.ext.cap_snaplen = "68".into();
        f.ext.cap_promisc = true;
        match f.build() {
            Ok(SessionKind::Capture(c)) => {
                assert_eq!(c.filter.protocol, Some(6));
                assert_eq!(c.filter.port, Some(5000));
                assert!(!c.promiscuous, "127.0.0.1 has no promiscuous mode");
                assert_eq!(c.snaplen, 68);
            }
            other => panic!("{other:?}"),
        }
        // An interface from the list; one that is gone falls back to 127.0.0.1.
        let env = SessionEnv {
            caps: None,
            interfaces: vec![InterfaceInfo {
                id: "eth0".into(),
                name: "Ethernet".into(),
                addrs: vec!["192.0.2.5".parse().unwrap()],
                is_loopback: false,
                is_up: true,
            }],
            exe: None,
        };
        f.ext.cap_iface = Some("eth0".into());
        f.set_env(env.clone());
        assert_eq!(f.ext.cap_iface.as_deref(), Some("eth0"));
        assert!(matches!(
            f.build(),
            Ok(SessionKind::Capture(CaptureConfig {
                promiscuous: true,
                source: CaptureSource::Interface { .. },
                ..
            }))
        ));
        // "name — first IPv4" (ARCHITECTURE §12.3).
        assert_eq!(
            source_label(
                Texts::Table(crate::i18n::session::EN),
                &capture_sources(&env.interfaces)[0]
            ),
            "Ethernet — 192.0.2.5"
        );
        f.ext.cap_iface = Some("wlan9".into());
        f.set_env(env);
        assert_eq!(f.ext.cap_iface, None);
    }

    #[test]
    fn remember_and_read_back_every_extended_kind() {
        let mut f = form(KindChoice::TlsClient);
        f.ext.tls_sni = "example.com".into();
        f.ext.tls_verify = VerifyChoice::File;
        f.ext.tls_trust_file = "ca.pem".into();
        f.ext.tls_alpn = "h2,http/1.1".into();
        f.ext.tls_cert = "c.pem".into();
        f.ext.tls_key = "k.pem".into();
        f.ext.tls_server_cert = "s.pem".into();
        f.ext.tls_server_key = "s.key".into();
        f.ext.tls_self_signed = false;
        f.ext.tls_auth = TlsClientAuthSetting::Optional;
        f.ext.tls_ca = "clients.pem".into();
        f.ext.ping_ttl = "64".into();
        f.ext.ping_family = Some(IpFamily::V4);
        f.ext.raw_header = true;
        f.ext.raw_foreign = true;
        f.ext.raw_protocol = "253".into();
        f.ext.cap_protocol = "17".into();
        f.ext.cap_port = "53".into();
        let mut s = Settings::default();
        let mut opened = Vec::new();
        for kind in [
            KindChoice::TlsClient,
            KindChoice::TlsServer,
            KindChoice::Ping,
            KindChoice::RawIp,
            KindChoice::Capture,
        ] {
            f.kind = kind;
            let k = f.build().unwrap();
            super::super::sessions::remember(&mut s, &k);
            opened.push(k);
        }
        for k in opened {
            let kind = match &k {
                SessionKind::TlsClient(_) => KindChoice::TlsClient,
                SessionKind::TlsServer(_) => KindChoice::TlsServer,
                SessionKind::Ping(_) => KindChoice::Ping,
                SessionKind::RawIp(_) => KindChoice::RawIp,
                _ => KindChoice::Capture,
            };
            let back = NewSessionForm::from_settings(&s, kind).build().unwrap();
            match (&k, &back) {
                // The other source address is asked again (ARCHITECTURE §9.3).
                (SessionKind::RawIp(a), SessionKind::RawIp(b)) => {
                    assert!(a.allow_foreign_source && !b.allow_foreign_source);
                    assert_eq!(
                        (a.protocol, a.header_included),
                        (b.protocol, b.header_included)
                    );
                }
                _ => assert_eq!(k, back),
            }
        }
        // Verification off is not stored.
        let mut f = form(KindChoice::TlsClient);
        f.ext.tls_verify = VerifyChoice::Off;
        let mut s = Settings::default();
        super::super::sessions::remember(&mut s, &f.build().unwrap());
        assert_eq!(s.tls_verify, TlsVerifySetting::System);
    }

    #[test]
    fn availability_follows_the_kind_and_source() {
        let caps = Capabilities {
            elevated: false,
            ping: Availability::Available,
            raw: Availability::Unavailable(Reason::NotElevated),
            nic_capture: Availability::Limited(Limitation::OutgoingOnly),
            loopback_capture: Availability::Unavailable(Reason::Os("boom".into())),
            nic_capture_backend: Some(CaptureBackend::Rcvall),
        };
        let env = SessionEnv {
            caps: Some(caps),
            ..SessionEnv::default()
        };
        let tx = Texts::Table(crate::i18n::session::EN);
        assert_eq!(availability(KindChoice::TlsClient, None, &env), None);
        let text = |k, i| availability(k, i, &env).and_then(|a| availability_text(tx, a));
        assert_eq!(text(KindChoice::Ping, None), None);
        assert!(text(KindChoice::RawIp, None).is_some());
        assert!(text(KindChoice::Capture, None).unwrap().contains("boom"));
        assert_eq!(
            text(KindChoice::Capture, Some("eth0")).as_deref(),
            Some(tx.t("session.cap_outgoing_only"))
        );
        assert_eq!(
            availability(KindChoice::Ping, None, &SessionEnv::default()),
            None
        );
        // Every reason has a text in both languages.
        for table in [crate::i18n::session::KO, crate::i18n::session::EN] {
            for r in [
                Reason::NotElevated,
                Reason::NoCapNetRaw,
                Reason::PingGroupRange,
                Reason::AppImage,
                Reason::Namespace,
                Reason::Sandbox,
                Reason::NotSupportedByOs,
                Reason::Os("x".into()),
            ] {
                let t = reason_text(Texts::Table(table), &r);
                assert!(!t.is_empty() && !t.contains('{'), "{t}");
            }
        }
    }

    #[test]
    fn setcap_command_quotes_the_path() {
        assert_eq!(
            setcap_command(std::path::Path::new("/usr/bin/sockworker")),
            "sudo setcap cap_net_raw=ep '/usr/bin/sockworker'"
        );
        assert_eq!(
            setcap_command(std::path::Path::new("/home/a'b/sw")), // check-public: allow (made-up path of the setcap quoting test)
            "sudo setcap cap_net_raw=ep '/home/a'\\''b/sw'" // check-public: allow (same made-up path, quoted)
        );
    }

    /// The ALPN row of a client says why there is no protocol; a server keeps the mark.
    #[test]
    fn the_alpn_row_says_why_a_client_has_none() {
        let tx = Texts::Table(crate::i18n::session::EN);
        let info = |alpn: Option<&str>| TlsInfo {
            version: "TLSv1.3".into(),
            cipher: "TLS13_AES_128_GCM_SHA256".into(),
            kx_group: None,
            alpn: alpn.map(str::to_owned),
            sni: None,
            peer_chain: Vec::new(),
            verified: true,
            own_self_signed: None,
        };
        let Ok(SessionKind::TlsClient(mut c)) = form(KindChoice::TlsClient).build() else {
            panic!("a TLS client")
        };
        assert!(c.alpn.is_empty());
        let offered_none = SessionKind::TlsClient(c.clone());
        c.alpn = vec!["h2".into()];
        let offered = SessionKind::TlsClient(c);
        assert_eq!(alpn_shown(tx, &offered, &info(Some("h2"))), "h2");
        assert_eq!(alpn_shown(tx, &offered_none, &info(None)), "Not offered");
        assert_eq!(
            alpn_shown(tx, &offered, &info(None)),
            "Not selected by the server"
        );
        let Ok(server) = form(KindChoice::TlsServer).build() else {
            panic!("a TLS server")
        };
        assert_eq!(alpn_shown(tx, &server, &info(None)), NO_VALUE);
    }

    #[test]
    fn comma_pieces_keep_their_commas() {
        assert_eq!(comma_pieces("CN=a"), ["CN=a"]);
        assert_eq!(
            comma_pieces("CN=a, O=Example Ltd, C=KR"),
            ["CN=a,", "O=Example Ltd,", "C=KR"]
        );
    }

    /// In a narrow column the lines break only between SAN names and RDNs, never inside one; a
    /// piece wider than the column alone is cut with "…" (FRM-7, U-31).
    #[test]
    fn san_names_and_rdns_are_not_broken_inside() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        crate::infra::theme::apply(&ctx, crate::infra::settings::ThemeSetting::Light);
        let dn = "CN=SockWorker Test, O=Example Ltd, OU=Network Tools, C=KR";
        let sans = format!("localhost, host.example.com, {}", "x".repeat(80));
        for width in [300.0, 220.0, 170.0] {
            let out = worker_ui::test_support::run_frame(&ctx, |ui| {
                ui.set_width(width);
                let grid = FactsGrid::new(40.0, width - 48.0);
                pieces_row(ui, &grid, "DN", dn);
                pieces_row(ui, &grid, "SAN", &sans);
            });
            let mut galleys = Vec::new();
            for c in &out.shapes {
                if let egui::Shape::Text(t) = &c.shape {
                    galleys.push(t.galley.clone());
                }
            }
            for rdn in comma_pieces(dn) {
                let g = galleys
                    .iter()
                    .find(|g| g.text() == rdn)
                    .unwrap_or_else(|| panic!("{width}: {rdn} whole in one label"));
                assert_eq!(g.rows.len(), 1, "{width}: {rdn} on one line");
            }
            for name in ["localhost,", "host.example.com,"] {
                assert!(
                    galleys.iter().any(|g| g.text() == name && !g.elided),
                    "{width}: {name}"
                );
            }
            let long = galleys
                .iter()
                .find(|g| g.text().starts_with("xxxx"))
                .expect("the long name");
            assert!(
                long.elided && long.rows.len() == 1,
                "{width}: cut on one line"
            );
            // Narrower columns need more lines: the rows of pieces differ in height.
            let tops: std::collections::BTreeSet<i32> = out
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Text(t) if t.galley.text().starts_with("CN=") => {
                        Some(t.pos.y as i32)
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(tops.len(), 1);
        }
    }

    #[test]
    fn certificate_dates_show_without_t_and_z() {
        let day = format!("{}-{:02}-{:02}", 2026, 12, 4);
        assert_eq!(
            utc_shown(&format!("{day}T01:02:03Z")),
            format!("{day} 01:02:03")
        );
    }

    #[test]
    fn alpn_and_fingerprint_texts() {
        assert_eq!(parse_alpn(""), Ok(vec![]));
        assert_eq!(parse_alpn(" , "), Ok(vec![]));
        assert_eq!(parse_alpn("h2"), Ok(vec!["h2".to_owned()]));
        assert_eq!(parse_alpn(&"a".repeat(255)).map(|v| v.len()), Ok(1));
        let mut sha = [0u8; 32];
        sha[0] = 0xAB;
        sha[31] = 0x01;
        let fp = fingerprint(&sha);
        assert!(fp.starts_with("AB:00:") && fp.ends_with(":01"), "{fp}");
        assert_eq!(fp.len(), 32 * 3 - 1);
        let info = TlsInfo {
            version: "TLSv1.3".into(),
            cipher: "TLS13_AES_128_GCM_SHA256".into(),
            kx_group: Some("X25519MLKEM768".into()),
            alpn: Some("h2".into()),
            sni: None,
            peer_chain: Vec::new(),
            verified: false,
            own_self_signed: None,
        };
        assert_eq!(
            tls_headline(&info),
            "TLSv1.3 · TLS13_AES_128_GCM_SHA256 · h2"
        );
    }

    /// The foreign-source checkbox only asks; "allow" in the warning turns it on.
    #[test]
    fn foreign_source_waits_for_the_warning() {
        let mut e = form(KindChoice::RawIp).ext;
        assert!(!e.raw_foreign && !e.raw_foreign_asking);
        e.raw_header = true;
        e.raw_foreign_asking = true;
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let tx = Texts::Table(crate::i18n::session::EN);
        worker_ui::test_support::run_frame(&ctx, |ui| foreign_confirm(ui, tx, &mut e));
        assert!(
            e.raw_foreign_asking && !e.raw_foreign,
            "nothing clicked yet"
        );
    }

    /// On Windows the raw IP and capture hints tell about the firewall prompt; other kinds and
    /// other systems do not (ARCHITECTURE §12.3).
    #[test]
    fn raw_and_capture_hints_tell_about_the_firewall_on_windows() {
        fn texts(out: &egui::FullOutput) -> Vec<String> {
            fn walk(shape: &egui::Shape, out: &mut Vec<String>) {
                match shape {
                    egui::Shape::Text(t) => out.push(t.galley.text().to_owned()),
                    egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, out)),
                    _ => {}
                }
            }
            let mut v = Vec::new();
            for c in &out.shapes {
                walk(&c.shape, &mut v);
            }
            v
        }
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let tx = Texts::Table(crate::i18n::session::EN);
        let firewall = tx.t("session.raw_firewall_hint");
        assert!(firewall.starts_with("Windows Firewall may ask about SockWorker."));
        for (kind, shown) in [
            (KindChoice::RawIp, cfg!(windows)),
            (KindChoice::Capture, cfg!(windows)),
            (KindChoice::Ping, false),
        ] {
            let f = form(kind);
            let out = worker_ui::test_support::run_frame(&ctx, |ui| hints_ui(ui, tx, &f));
            assert_eq!(texts(&out).iter().any(|t| t == firewall), shown, "{kind:?}");
        }
    }

    fn iface(id: &str, addrs: &[&str], is_loopback: bool, is_up: bool) -> InterfaceInfo {
        InterfaceInfo {
            id: id.into(),
            name: id.into(),
            addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
            is_loopback,
            is_up,
        }
    }

    /// The capture list has one loopback entry ("127.0.0.1 (loopback)", drawn apart), never the
    /// OS's loopback interface nor ::1; a line is "name — first IPv4 (+n more)" with every address
    /// in its tooltip (ARCHITECTURE §12.3).
    #[test]
    fn the_capture_list_leaves_out_loopback_and_shows_one_address() {
        let list = [
            iface(
                "Loopback Pseudo-Interface 1",
                &["::1", "127.0.0.1"],
                true,
                true,
            ),
            iface(
                "Wi-Fi",
                &["fe80::1", "192.168.0.5", "2001:db8::5", "10.0.0.5"],
                false,
                true,
            ),
            iface("Ethernet", &["192.0.2.9"], false, false),
            iface("vEthernet", &["fe80::2"], false, true),
            iface("lo-unmarked", &["::1"], false, true),
            iface("Tunnel", &[], false, true),
            iface("Bridge", &["::1", "192.0.2.1"], false, true),
        ];
        let sources = capture_sources(&list);
        let names: Vec<&str> = sources.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["Wi-Fi", "vEthernet", "Tunnel", "Bridge"]);
        for s in &sources {
            assert!(s.addrs.iter().all(|a| !a.is_loopback()), "{s:?}");
        }
        let en = Texts::Table(crate::i18n::session::EN);
        let ko = Texts::Table(crate::i18n::session::KO);
        let labels: Vec<String> = sources.iter().map(|s| source_label(en, s)).collect();
        assert_eq!(
            labels,
            [
                "Wi-Fi — 192.168.0.5 (+3 more)",
                "vEthernet — fe80::2",
                "Tunnel",
                "Bridge — 192.0.2.1",
            ]
        );
        assert_eq!(
            source_label(ko, &sources[0]),
            "Wi-Fi — 192.168.0.5 (외 3개)"
        );
        let two = capture_sources(&[iface("eth1", &["192.0.2.7", "fe80::7"], false, true)]);
        assert_eq!(source_label(en, &two[0]), "eth1 — 192.0.2.7 (+1 more)");
        assert_eq!(
            source_tooltip(en, &sources[0]),
            "fe80::1, 192.168.0.5, 2001:db8::5, 10.0.0.5"
        );
        assert_eq!(source_tooltip(en, &sources[2]), "no address");
        // A remembered loopback interface falls back to 127.0.0.1.
        let mut f = form(KindChoice::Capture);
        f.ext.cap_iface = Some("Loopback Pseudo-Interface 1".into());
        f.set_env(SessionEnv {
            caps: None,
            interfaces: list.to_vec(),
            exe: None,
        });
        assert_eq!(f.ext.cap_iface, None);
    }

    /// On Windows the raw IP and capture limits sit under "Good to know on Windows", closed at
    /// first, while the firewall note stays in view; elsewhere the checksum note is shown as it is
    /// (ARCHITECTURE §12.3).
    #[test]
    fn windows_notes_start_closed() {
        fn texts(out: &egui::FullOutput) -> Vec<String> {
            fn walk(shape: &egui::Shape, out: &mut Vec<String>) {
                match shape {
                    egui::Shape::Text(t) => out.push(t.galley.text().to_owned()),
                    egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, out)),
                    _ => {}
                }
            }
            let mut v = Vec::new();
            for c in &out.shapes {
                walk(&c.shape, &mut v);
            }
            v
        }
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let tx = Texts::Table(crate::i18n::session::EN);
        for kind in [KindChoice::RawIp, KindChoice::Capture] {
            let f = form(kind);
            let shown = texts(&worker_ui::test_support::run_frame(&ctx, |ui| {
                hints_ui(ui, tx, &f)
            }));
            let has = |k: &str| shown.iter().any(|t| t == tx.t(k));
            assert_eq!(has("session.windows_notes"), cfg!(windows), "{kind:?}");
            assert_eq!(has("session.raw_firewall_hint"), cfg!(windows), "{kind:?}");
            assert!(!has("session.raw_windows_hint"));
            assert!(!has("session.capture_windows_hint"));
            assert_eq!(
                has("session.raw_checksum_hint"),
                kind == KindChoice::RawIp && !cfg!(windows),
                "{kind:?}"
            );
        }
    }
}
