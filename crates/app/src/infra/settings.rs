//! Settings file and data folder (ARCHITECTURE §14).
//!
//! `settings.ini` is `key=value` lines, the first one `schemaVersion=1`. Keys are the field names of
//! [`Settings`]. Unknown keys are ignored; a wrong value leaves that field at its default and logs a
//! warning; values with a range (ARCHITECTURE §4) are clamped into it.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use sock_core::limits::{
    CAPTURE_SNAPLEN, CAPTURE_SNAPLEN_MIN, CONNECT_TIMEOUT_MS_DEFAULT, CONNECT_TIMEOUT_MS_MAX,
    CONNECT_TIMEOUT_MS_MIN, LOG_CAP_MB_DEFAULT, LOG_CAP_MB_MAX, LOG_CAP_MB_MIN,
    MAX_CLIENTS_DEFAULT, MAX_CLIENTS_MAX, MAX_CLIENTS_MIN, PING_COUNT_DEFAULT, PING_COUNT_MAX,
    PING_INTERVAL_MS_DEFAULT, PING_INTERVAL_MS_MAX, PING_INTERVAL_MS_MIN, PING_PAYLOAD_DEFAULT,
    PING_PAYLOAD_MAX_V6, PING_TIMEOUT_MS_DEFAULT, PING_TIMEOUT_MS_MAX, PING_TIMEOUT_MS_MIN,
};
use sock_core::{IpFamily, TlsVersions};

use super::diaglog;
use crate::consts::{
    DEFAULT_CLIENT_HOST, DEFAULT_CLIENT_PORT, DEFAULT_PING_HOST, DEFAULT_RAW_PROTOCOL,
    DEFAULT_RAW_REMOTE, DEFAULT_SERVER_BIND, DEFAULT_SERVER_PORT, DEFAULT_TLS_BIND,
    DEFAULT_TLS_HOST, DEFAULT_TLS_PORT, DEFAULT_UDP_BIND, DEFAULT_UDP_PORT, DEFAULT_UDP_REMOTE,
    WINDOW_DEFAULT_H, WINDOW_DEFAULT_W, WINDOW_MIN_H, WINDOW_MIN_W,
};

/// Application id; the name of the data folder.
const APP_ID: &str = "com.dhplab.sockworker";
const FILE_NAME: &str = "settings.ini";
const SCHEMA_VERSION: u32 = 1;
/// Largest window side taken from the file (logical pixels), so a damaged value cannot ask for a huge window.
const WINDOW_MAX: f32 = 16384.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LangSetting {
    System,
    Ko,
    En,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeSetting {
    System,
    Dark,
    Light,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    pub lang: LangSetting,
    pub theme: ThemeSetting,
    pub log_cap_mb: u32,
    pub window_w: f32,
    pub window_h: f32,
    pub client_host: String,
    pub client_port: u16,
    pub server_bind: String,
    pub server_port: u16,
    pub udp_bind: String,
    pub udp_port: u16,
    pub udp_remote: String,
    pub udp_broadcast: bool,
    pub nodelay: bool,
    pub connect_timeout_ms: u32,
    pub max_clients: u32,
    /// TCP client local address as typed; empty = automatic.
    pub client_local_ip: String,
    /// TCP client local port; 0 = automatic.
    pub client_local_port: u16,
    // Extended kinds (ARCHITECTURE §14.2). Paths and lists are kept as typed; the new-session
    // window checks them. TLS clients and servers share `connect_timeout_ms`, `nodelay`,
    // `max_clients` and the client's local address with TCP.
    pub tls_client_host: String,
    pub tls_client_port: u16,
    /// Empty: the host is the server name.
    pub tls_sni: String,
    /// `TlsVerify::Off` is never stored (it is chosen again each time, with its warning).
    pub tls_verify: TlsVerifySetting,
    pub tls_trust_file: String,
    pub tls_client_versions: TlsVersions,
    /// Comma separated.
    pub tls_client_alpn: String,
    pub tls_client_cert: String,
    pub tls_client_key: String,
    pub tls_server_bind: String,
    pub tls_server_port: u16,
    pub tls_server_self_signed: bool,
    pub tls_server_cert: String,
    pub tls_server_key: String,
    pub tls_client_auth: TlsClientAuthSetting,
    pub tls_client_ca: String,
    pub tls_server_versions: TlsVersions,
    pub tls_server_alpn: String,
    pub ping_host: String,
    /// None: automatic (the first resolved address).
    pub ping_family: Option<IpFamily>,
    pub ping_interval_ms: u32,
    pub ping_count: u32,
    pub ping_timeout_ms: u32,
    pub ping_payload: u16,
    /// Empty: the OS default.
    pub ping_ttl: String,
    pub ping_df: bool,
    pub raw_family: IpFamily,
    pub raw_protocol: u8,
    /// Empty: the unspecified address.
    pub raw_local: String,
    pub raw_header_included: bool,
    /// Destination of the send bar.
    pub raw_remote: String,
    /// `InterfaceInfo::id`, or empty for 127.0.0.1.
    pub capture_iface: String,
    /// Empty: any.
    pub capture_protocol: String,
    pub capture_host: String,
    pub capture_port: String,
    pub capture_promiscuous: bool,
    pub capture_snaplen: u32,
    /// Folder of the last saved log or pcap; empty = `data_dir()/exports` (ARCHITECTURE §7.3).
    pub export_dir: String,
}

/// The stored choice of `TlsVerify` (ARCHITECTURE §14.2): Off is not stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsVerifySetting {
    System,
    File,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsClientAuthSetting {
    None,
    Optional,
    Required,
}

impl Default for Settings {
    /// The defaults of ARCHITECTURE §4. udp_broadcast and nodelay are false.
    fn default() -> Self {
        Settings {
            lang: LangSetting::System,
            theme: ThemeSetting::System,
            log_cap_mb: LOG_CAP_MB_DEFAULT,
            window_w: WINDOW_DEFAULT_W,
            window_h: WINDOW_DEFAULT_H,
            client_host: DEFAULT_CLIENT_HOST.to_string(),
            client_port: DEFAULT_CLIENT_PORT,
            server_bind: DEFAULT_SERVER_BIND.to_string(),
            server_port: DEFAULT_SERVER_PORT,
            udp_bind: DEFAULT_UDP_BIND.to_string(),
            udp_port: DEFAULT_UDP_PORT,
            udp_remote: DEFAULT_UDP_REMOTE.to_string(),
            udp_broadcast: false,
            nodelay: false,
            connect_timeout_ms: CONNECT_TIMEOUT_MS_DEFAULT,
            max_clients: MAX_CLIENTS_DEFAULT,
            client_local_ip: String::new(),
            client_local_port: 0,
            tls_client_host: DEFAULT_TLS_HOST.to_string(),
            tls_client_port: DEFAULT_TLS_PORT,
            tls_sni: String::new(),
            tls_verify: TlsVerifySetting::System,
            tls_trust_file: String::new(),
            tls_client_versions: TlsVersions::Any,
            tls_client_alpn: String::new(),
            tls_client_cert: String::new(),
            tls_client_key: String::new(),
            tls_server_bind: DEFAULT_TLS_BIND.to_string(),
            tls_server_port: DEFAULT_TLS_PORT,
            tls_server_self_signed: true,
            tls_server_cert: String::new(),
            tls_server_key: String::new(),
            tls_client_auth: TlsClientAuthSetting::None,
            tls_client_ca: String::new(),
            tls_server_versions: TlsVersions::Any,
            tls_server_alpn: String::new(),
            ping_host: DEFAULT_PING_HOST.to_string(),
            ping_family: None,
            ping_interval_ms: PING_INTERVAL_MS_DEFAULT,
            ping_count: PING_COUNT_DEFAULT,
            ping_timeout_ms: PING_TIMEOUT_MS_DEFAULT,
            ping_payload: PING_PAYLOAD_DEFAULT,
            ping_ttl: String::new(),
            ping_df: false,
            raw_family: IpFamily::V4,
            raw_protocol: DEFAULT_RAW_PROTOCOL,
            raw_local: String::new(),
            raw_header_included: false,
            raw_remote: DEFAULT_RAW_REMOTE.to_string(),
            capture_iface: String::new(),
            capture_protocol: String::new(),
            capture_host: String::new(),
            capture_port: String::new(),
            capture_promiscuous: false,
            capture_snaplen: CAPTURE_SNAPLEN,
            export_dir: String::new(),
        }
    }
}

// ───────────────────────────── data folder ─────────────────────────────

/// `<base>/com.dhplab.sockworker`, with the temp folder as the base when there is none.
fn data_dir_in(base: Option<PathBuf>) -> PathBuf {
    base.unwrap_or_else(std::env::temp_dir).join(APP_ID)
}

/// `$XDG_DATA_HOME` (absolute paths only), else `$HOME/.local/share`. Empty values count as unset.
#[cfg_attr(windows, allow(dead_code))]
fn xdg_data_base(xdg_data_home: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let non_empty = |v: Option<OsString>| v.filter(|s| !s.is_empty()).map(PathBuf::from);
    if let Some(p) = non_empty(xdg_data_home).filter(|p| p.is_absolute()) {
        return Some(p);
    }
    non_empty(home).map(|h| h.join(".local").join("share"))
}

#[cfg(windows)]
fn platform_base() -> Option<PathBuf> {
    std::env::var_os("APPDATA")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

#[cfg(not(windows))]
fn platform_base() -> Option<PathBuf> {
    xdg_data_base(std::env::var_os("XDG_DATA_HOME"), std::env::var_os("HOME"))
}

/// Windows `%APPDATA%\com.dhplab.sockworker`, Linux `$XDG_DATA_HOME/com.dhplab.sockworker`
/// (or `~/.local/share/...`), else under the temp folder. The folder is not created here.
pub fn data_dir() -> PathBuf {
    data_dir_in(platform_base())
}

// ───────────────────────────── file format ─────────────────────────────

fn lang_name(v: LangSetting) -> &'static str {
    match v {
        LangSetting::System => "system",
        LangSetting::Ko => "ko",
        LangSetting::En => "en",
    }
}

fn theme_name(v: ThemeSetting) -> &'static str {
    match v {
        ThemeSetting::System => "system",
        ThemeSetting::Dark => "dark",
        ThemeSetting::Light => "light",
    }
}

fn parse_lang(v: &str) -> Option<LangSetting> {
    [LangSetting::System, LangSetting::Ko, LangSetting::En]
        .into_iter()
        .find(|x| lang_name(*x) == v)
}

fn parse_theme(v: &str) -> Option<ThemeSetting> {
    [
        ThemeSetting::System,
        ThemeSetting::Dark,
        ThemeSetting::Light,
    ]
    .into_iter()
    .find(|x| theme_name(*x) == v)
}

fn verify_name(v: TlsVerifySetting) -> &'static str {
    match v {
        TlsVerifySetting::System => "system",
        TlsVerifySetting::File => "file",
    }
}

fn parse_verify(v: &str) -> Option<TlsVerifySetting> {
    [TlsVerifySetting::System, TlsVerifySetting::File]
        .into_iter()
        .find(|x| verify_name(*x) == v)
}

fn versions_name(v: TlsVersions) -> &'static str {
    match v {
        TlsVersions::Any => "any",
        TlsVersions::Tls12Only => "tls12",
        TlsVersions::Tls13Only => "tls13",
    }
}

fn parse_versions(v: &str) -> Option<TlsVersions> {
    [
        TlsVersions::Any,
        TlsVersions::Tls12Only,
        TlsVersions::Tls13Only,
    ]
    .into_iter()
    .find(|x| versions_name(*x) == v)
}

fn auth_name(v: TlsClientAuthSetting) -> &'static str {
    match v {
        TlsClientAuthSetting::None => "none",
        TlsClientAuthSetting::Optional => "optional",
        TlsClientAuthSetting::Required => "required",
    }
}

fn parse_auth(v: &str) -> Option<TlsClientAuthSetting> {
    [
        TlsClientAuthSetting::None,
        TlsClientAuthSetting::Optional,
        TlsClientAuthSetting::Required,
    ]
    .into_iter()
    .find(|x| auth_name(*x) == v)
}

fn family_name(v: Option<IpFamily>) -> &'static str {
    match v {
        None => "auto",
        Some(IpFamily::V4) => "v4",
        Some(IpFamily::V6) => "v6",
    }
}

fn parse_family(v: &str) -> Option<Option<IpFamily>> {
    [None, Some(IpFamily::V4), Some(IpFamily::V6)]
        .into_iter()
        .find(|x| family_name(*x) == v)
}

fn parse_bool(v: &str) -> Option<bool> {
    match v {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Plain decimal digits only (no sign, no spaces).
fn parse_uint<T: std::str::FromStr>(v: &str) -> Option<T> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

fn parse_size(v: &str) -> Option<f32> {
    let x: f32 = v.parse().ok()?;
    x.is_finite().then_some(x)
}

/// A string value is written on one line; line breaks cannot be stored.
fn one_line(v: &str) -> String {
    v.chars().filter(|c| !matches!(c, '\r' | '\n')).collect()
}

/// The text of `settings.ini` for `s`.
pub(crate) fn to_text(s: &Settings) -> String {
    let mut out = String::new();
    let mut line = |k: &str, v: String| {
        out.push_str(k);
        out.push('=');
        out.push_str(&v);
        out.push('\n');
    };
    line("schemaVersion", SCHEMA_VERSION.to_string());
    line("lang", lang_name(s.lang).to_string());
    line("theme", theme_name(s.theme).to_string());
    line("log_cap_mb", s.log_cap_mb.to_string());
    line("window_w", s.window_w.to_string());
    line("window_h", s.window_h.to_string());
    line("client_host", one_line(&s.client_host));
    line("client_port", s.client_port.to_string());
    line("server_bind", one_line(&s.server_bind));
    line("server_port", s.server_port.to_string());
    line("udp_bind", one_line(&s.udp_bind));
    line("udp_port", s.udp_port.to_string());
    line("udp_remote", one_line(&s.udp_remote));
    line("udp_broadcast", s.udp_broadcast.to_string());
    line("nodelay", s.nodelay.to_string());
    line("connect_timeout_ms", s.connect_timeout_ms.to_string());
    line("max_clients", s.max_clients.to_string());
    line("client_local_ip", one_line(&s.client_local_ip));
    line("client_local_port", s.client_local_port.to_string());
    line("tls_client_host", one_line(&s.tls_client_host));
    line("tls_client_port", s.tls_client_port.to_string());
    line("tls_sni", one_line(&s.tls_sni));
    line("tls_verify", verify_name(s.tls_verify).to_string());
    line("tls_trust_file", one_line(&s.tls_trust_file));
    line(
        "tls_client_versions",
        versions_name(s.tls_client_versions).to_string(),
    );
    line("tls_client_alpn", one_line(&s.tls_client_alpn));
    line("tls_client_cert", one_line(&s.tls_client_cert));
    line("tls_client_key", one_line(&s.tls_client_key));
    line("tls_server_bind", one_line(&s.tls_server_bind));
    line("tls_server_port", s.tls_server_port.to_string());
    line(
        "tls_server_self_signed",
        s.tls_server_self_signed.to_string(),
    );
    line("tls_server_cert", one_line(&s.tls_server_cert));
    line("tls_server_key", one_line(&s.tls_server_key));
    line("tls_client_auth", auth_name(s.tls_client_auth).to_string());
    line("tls_client_ca", one_line(&s.tls_client_ca));
    line(
        "tls_server_versions",
        versions_name(s.tls_server_versions).to_string(),
    );
    line("tls_server_alpn", one_line(&s.tls_server_alpn));
    line("ping_host", one_line(&s.ping_host));
    line("ping_family", family_name(s.ping_family).to_string());
    line("ping_interval_ms", s.ping_interval_ms.to_string());
    line("ping_count", s.ping_count.to_string());
    line("ping_timeout_ms", s.ping_timeout_ms.to_string());
    line("ping_payload", s.ping_payload.to_string());
    line("ping_ttl", one_line(&s.ping_ttl));
    line("ping_df", s.ping_df.to_string());
    line("raw_family", family_name(Some(s.raw_family)).to_string());
    line("raw_protocol", s.raw_protocol.to_string());
    line("raw_local", one_line(&s.raw_local));
    line("raw_header_included", s.raw_header_included.to_string());
    line("raw_remote", one_line(&s.raw_remote));
    line("capture_iface", one_line(&s.capture_iface));
    line("capture_protocol", one_line(&s.capture_protocol));
    line("capture_host", one_line(&s.capture_host));
    line("capture_port", one_line(&s.capture_port));
    line("capture_promiscuous", s.capture_promiscuous.to_string());
    line("capture_snaplen", s.capture_snaplen.to_string());
    line("export_dir", one_line(&s.export_dir));
    out
}

/// Settings from the text of a file, plus a warning for each thing that was wrong.
pub(crate) fn from_text(text: &str) -> (Settings, Vec<String>) {
    let mut s = Settings::default();
    let mut warnings = Vec::new();
    let mut seen_version = false;
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let raw = if i == 0 {
            raw.trim_start_matches('\u{feff}')
        } else {
            raw
        };
        if raw.trim().is_empty() || raw.starts_with('#') || raw.starts_with(';') {
            continue;
        }
        let Some((key, value)) = raw.split_once('=') else {
            warnings.push(format!("line {n}: no '=' ({raw:?}), ignored"));
            continue;
        };
        let key = key.trim();
        let mut bad = |what: &str| {
            warnings.push(format!(
                "line {n}: {key}={value:?} is not {what}, using the default"
            ))
        };
        match key {
            "schemaVersion" => {
                seen_version = true;
                if parse_uint::<u32>(value.trim()) != Some(SCHEMA_VERSION) {
                    warnings.push(format!("line {n}: schemaVersion={value:?}, expected {SCHEMA_VERSION}; reading it anyway"));
                }
            }
            "lang" => match parse_lang(value.trim()) {
                Some(v) => s.lang = v,
                None => bad("system, ko or en"),
            },
            "theme" => match parse_theme(value.trim()) {
                Some(v) => s.theme = v,
                None => bad("system, dark or light"),
            },
            "log_cap_mb" => match parse_uint::<u32>(value.trim()) {
                Some(v) => s.log_cap_mb = v.clamp(LOG_CAP_MB_MIN, LOG_CAP_MB_MAX),
                None => bad("a number"),
            },
            "window_w" => match parse_size(value.trim()) {
                Some(v) => s.window_w = v.clamp(WINDOW_MIN_W, WINDOW_MAX),
                None => bad("a number"),
            },
            "window_h" => match parse_size(value.trim()) {
                Some(v) => s.window_h = v.clamp(WINDOW_MIN_H, WINDOW_MAX),
                None => bad("a number"),
            },
            "client_host" => s.client_host = value.to_string(),
            "client_port" => match parse_uint::<u16>(value.trim()) {
                Some(v) => s.client_port = v,
                None => bad("a port"),
            },
            "server_bind" => s.server_bind = value.to_string(),
            "server_port" => match parse_uint::<u16>(value.trim()) {
                Some(v) => s.server_port = v,
                None => bad("a port"),
            },
            "udp_bind" => s.udp_bind = value.to_string(),
            "udp_port" => match parse_uint::<u16>(value.trim()) {
                Some(v) => s.udp_port = v,
                None => bad("a port"),
            },
            "udp_remote" => s.udp_remote = value.to_string(),
            "udp_broadcast" => match parse_bool(value.trim()) {
                Some(v) => s.udp_broadcast = v,
                None => bad("true or false"),
            },
            "nodelay" => match parse_bool(value.trim()) {
                Some(v) => s.nodelay = v,
                None => bad("true or false"),
            },
            "connect_timeout_ms" => match parse_uint::<u32>(value.trim()) {
                Some(v) => {
                    s.connect_timeout_ms = v.clamp(CONNECT_TIMEOUT_MS_MIN, CONNECT_TIMEOUT_MS_MAX)
                }
                None => bad("a number"),
            },
            "max_clients" => match parse_uint::<u32>(value.trim()) {
                Some(v) => s.max_clients = v.clamp(MAX_CLIENTS_MIN, MAX_CLIENTS_MAX),
                None => bad("a number"),
            },
            "client_local_ip" => s.client_local_ip = value.to_string(),
            "client_local_port" => match parse_uint::<u16>(value.trim()) {
                Some(v) => s.client_local_port = v,
                None => bad("a port"),
            },
            "tls_client_host" => s.tls_client_host = value.to_string(),
            "tls_client_port" => match parse_uint::<u16>(value.trim()) {
                Some(v) => s.tls_client_port = v,
                None => bad("a port"),
            },
            "tls_sni" => s.tls_sni = value.to_string(),
            "tls_verify" => match parse_verify(value.trim()) {
                Some(v) => s.tls_verify = v,
                None => bad("system or file"),
            },
            "tls_trust_file" => s.tls_trust_file = value.to_string(),
            "tls_client_versions" => match parse_versions(value.trim()) {
                Some(v) => s.tls_client_versions = v,
                None => bad("any, tls12 or tls13"),
            },
            "tls_client_alpn" => s.tls_client_alpn = value.to_string(),
            "tls_client_cert" => s.tls_client_cert = value.to_string(),
            "tls_client_key" => s.tls_client_key = value.to_string(),
            "tls_server_bind" => s.tls_server_bind = value.to_string(),
            "tls_server_port" => match parse_uint::<u16>(value.trim()) {
                Some(v) => s.tls_server_port = v,
                None => bad("a port"),
            },
            "tls_server_self_signed" => match parse_bool(value.trim()) {
                Some(v) => s.tls_server_self_signed = v,
                None => bad("true or false"),
            },
            "tls_server_cert" => s.tls_server_cert = value.to_string(),
            "tls_server_key" => s.tls_server_key = value.to_string(),
            "tls_client_auth" => match parse_auth(value.trim()) {
                Some(v) => s.tls_client_auth = v,
                None => bad("none, optional or required"),
            },
            "tls_client_ca" => s.tls_client_ca = value.to_string(),
            "tls_server_versions" => match parse_versions(value.trim()) {
                Some(v) => s.tls_server_versions = v,
                None => bad("any, tls12 or tls13"),
            },
            "tls_server_alpn" => s.tls_server_alpn = value.to_string(),
            "ping_host" => s.ping_host = value.to_string(),
            "ping_family" => match parse_family(value.trim()) {
                Some(v) => s.ping_family = v,
                None => bad("auto, v4 or v6"),
            },
            "ping_interval_ms" => match parse_uint::<u32>(value.trim()) {
                Some(v) => s.ping_interval_ms = v.clamp(PING_INTERVAL_MS_MIN, PING_INTERVAL_MS_MAX),
                None => bad("a number"),
            },
            "ping_count" => match parse_uint::<u32>(value.trim()) {
                Some(v) => s.ping_count = v.min(PING_COUNT_MAX),
                None => bad("a number"),
            },
            "ping_timeout_ms" => match parse_uint::<u32>(value.trim()) {
                Some(v) => s.ping_timeout_ms = v.clamp(PING_TIMEOUT_MS_MIN, PING_TIMEOUT_MS_MAX),
                None => bad("a number"),
            },
            "ping_payload" => match parse_uint::<u32>(value.trim()) {
                Some(v) => {
                    s.ping_payload =
                        u16::try_from(v.min(u32::from(PING_PAYLOAD_MAX_V6))).unwrap_or(0)
                }
                None => bad("a number"),
            },
            "ping_ttl" => s.ping_ttl = value.to_string(),
            "ping_df" => match parse_bool(value.trim()) {
                Some(v) => s.ping_df = v,
                None => bad("true or false"),
            },
            "raw_family" => match parse_family(value.trim()) {
                Some(Some(v)) => s.raw_family = v,
                _ => bad("v4 or v6"),
            },
            "raw_protocol" => match parse_uint::<u8>(value.trim()) {
                Some(v) => s.raw_protocol = v,
                None => bad("a number from 0 to 255"),
            },
            "raw_local" => s.raw_local = value.to_string(),
            "raw_header_included" => match parse_bool(value.trim()) {
                Some(v) => s.raw_header_included = v,
                None => bad("true or false"),
            },
            "raw_remote" => s.raw_remote = value.to_string(),
            "capture_iface" => s.capture_iface = value.to_string(),
            "capture_protocol" => s.capture_protocol = value.to_string(),
            "capture_host" => s.capture_host = value.to_string(),
            "capture_port" => s.capture_port = value.to_string(),
            "capture_promiscuous" => match parse_bool(value.trim()) {
                Some(v) => s.capture_promiscuous = v,
                None => bad("true or false"),
            },
            "capture_snaplen" => match parse_uint::<u32>(value.trim()) {
                Some(v) => s.capture_snaplen = v.clamp(CAPTURE_SNAPLEN_MIN, CAPTURE_SNAPLEN),
                None => bad("a number"),
            },
            "export_dir" => s.export_dir = value.to_string(),
            _ => {}
        }
    }
    if !seen_version && !text.trim().is_empty() {
        warnings.push("no schemaVersion line".to_string());
    }
    (s, warnings)
}

// ───────────────────────────── load and save ─────────────────────────────

fn file_path() -> PathBuf {
    data_dir().join(FILE_NAME)
}

/// Reads `path`. A missing file (first run) gives the defaults without a warning.
pub(crate) fn load_from(path: &Path) -> Settings {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Settings::default(),
        Err(e) => {
            diaglog::warn(&format!(
                "settings: cannot read {}: {e}; using defaults",
                path.display()
            ));
            return Settings::default();
        }
    };
    let text = match String::from_utf8(bytes) {
        Ok(t) => t,
        Err(_) => {
            diaglog::warn(&format!(
                "settings: {} is not valid UTF-8; using defaults",
                path.display()
            ));
            return Settings::default();
        }
    };
    let (s, warnings) = from_text(&text);
    for w in warnings {
        diaglog::warn(&format!("settings: {}: {w}", path.display()));
    }
    s
}

/// Writes `path` through a temporary file in the same folder and a rename.
pub(crate) fn save_to(path: &Path, s: &Settings) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("ini.tmp");
    let result = (|| {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(to_text(s).as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Broken file or field → default for that field + warning in diag log.
pub fn load() -> Settings {
    load_from(&file_path())
}

/// Write temp file then rename.
pub fn save(s: &Settings) -> io::Result<()> {
    save_to(&file_path(), s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("sockworker-settings-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn custom() -> Settings {
        Settings {
            lang: LangSetting::Ko,
            theme: ThemeSetting::Dark,
            log_cap_mb: 64,
            window_w: 1234.5,
            window_h: 800.0,
            client_host: "example.com".into(),
            client_port: 8080,
            server_bind: "0.0.0.0".into(),
            server_port: 9000,
            udp_bind: "::1".into(),
            udp_port: 7000,
            udp_remote: "192.0.2.1:7001".into(),
            udp_broadcast: true,
            nodelay: true,
            connect_timeout_ms: 1500,
            max_clients: 7,
            client_local_ip: "::1".into(),
            client_local_port: 40000,
            tls_client_host: "example.com".into(),
            tls_client_port: 443,
            tls_sni: "www.example.com".into(),
            tls_verify: TlsVerifySetting::File,
            tls_trust_file: "C:\\certs\\ca.pem".into(),
            tls_client_versions: TlsVersions::Tls13Only,
            tls_client_alpn: "h2, http/1.1".into(),
            tls_client_cert: "client.pem".into(),
            tls_client_key: "client-key.pem".into(),
            tls_server_bind: "::1".into(),
            tls_server_port: 9443,
            tls_server_self_signed: false,
            tls_server_cert: "server.pem".into(),
            tls_server_key: "server-key.pem".into(),
            tls_client_auth: TlsClientAuthSetting::Required,
            tls_client_ca: "clients-ca.pem".into(),
            tls_server_versions: TlsVersions::Tls12Only,
            tls_server_alpn: "h2".into(),
            ping_host: "::1".into(),
            ping_family: Some(IpFamily::V6),
            ping_interval_ms: 250,
            ping_count: 0,
            ping_timeout_ms: 500,
            ping_payload: 1400,
            ping_ttl: "64".into(),
            ping_df: true,
            raw_family: IpFamily::V6,
            raw_protocol: 58,
            raw_local: "::1".into(),
            raw_header_included: true,
            raw_remote: "::1".into(),
            capture_iface: "{4D36E972-E325-11CE-BFC1-08002BE10318}".into(),
            capture_protocol: "6".into(),
            capture_host: "127.0.0.1".into(),
            capture_port: "5000".into(),
            capture_promiscuous: true,
            capture_snaplen: 1500,
            export_dir: "C:\\Users\\me\\Documents\\로그 저장".into(),
        }
    }

    /// The last values of the extended kinds (ARCHITECTURE §14.2); ranges from limits.rs (§4).
    #[test]
    fn extended_kind_lines() {
        let d = Settings::default();
        assert_eq!(d.tls_verify, TlsVerifySetting::System);
        assert!(d.tls_server_self_signed);
        assert_eq!(
            (
                d.ping_interval_ms,
                d.ping_count,
                d.ping_timeout_ms,
                d.ping_payload
            ),
            (1000, 5, 2000, 32)
        );
        assert_eq!((d.raw_family, d.raw_protocol), (IpFamily::V4, 1));
        assert_eq!(d.capture_snaplen, CAPTURE_SNAPLEN);
        let text = to_text(&custom());
        for line in [
            "tls_verify=file",
            "tls_client_versions=tls13",
            "tls_server_versions=tls12",
            "tls_client_auth=required",
            "ping_family=v6",
            "raw_family=v6",
            "capture_snaplen=1500",
        ] {
            assert!(text.contains(&format!("\n{line}\n")), "{line}: {text}");
        }
        let (s, w) = from_text(
            "schemaVersion=1\nping_interval_ms=1\nping_count=99999999\nping_timeout_ms=1\nping_payload=70000\ncapture_snaplen=1\n",
        );
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(s.ping_interval_ms, PING_INTERVAL_MS_MIN);
        assert_eq!(s.ping_count, PING_COUNT_MAX);
        assert_eq!(s.ping_timeout_ms, PING_TIMEOUT_MS_MIN);
        assert_eq!(s.ping_payload, PING_PAYLOAD_MAX_V6);
        assert_eq!(s.capture_snaplen, CAPTURE_SNAPLEN_MIN);
        let (s, w) = from_text(
            "schemaVersion=1\ntls_verify=off\nraw_family=auto\nraw_protocol=256\nping_family=v5\ntls_client_auth=maybe\n",
        );
        assert_eq!(w.len(), 5, "{w:?}");
        assert_eq!(
            s.tls_verify,
            TlsVerifySetting::System,
            "Off is never read back"
        );
        assert_eq!((s.raw_family, s.raw_protocol), (IpFamily::V4, 1));
    }

    #[test]
    fn defaults_follow_design() {
        let d = Settings::default();
        assert_eq!(
            (d.lang, d.theme),
            (LangSetting::System, ThemeSetting::System)
        );
        assert_eq!(
            (d.log_cap_mb, d.connect_timeout_ms, d.max_clients),
            (16, 5000, 100)
        );
        assert_eq!((d.window_w, d.window_h), (1100.0, 720.0));
        assert_eq!((d.client_host.as_str(), d.client_port), ("127.0.0.1", 5000));
        assert_eq!((d.server_bind.as_str(), d.server_port), ("127.0.0.1", 5000));
        assert_eq!((d.udp_bind.as_str(), d.udp_port), ("127.0.0.1", 6000));
        assert_eq!(d.udp_remote, "127.0.0.1:6001");
        assert!(!d.udp_broadcast && !d.nodelay);
        assert_eq!((d.client_local_ip.as_str(), d.client_local_port), ("", 0));
    }

    /// The TCP client's local address and port are stored as `client_local_ip=` and
    /// `client_local_port=` lines; empty and 0 mean automatic (ARCHITECTURE §14.2).
    #[test]
    fn client_local_address_and_port_lines() {
        let text = to_text(&Settings::default());
        assert!(text.contains("\nclient_local_ip=\n"), "{text}");
        assert!(text.contains("\nclient_local_port=0\n"), "{text}");
        let text = to_text(&custom());
        assert!(text.contains("\nclient_local_ip=::1\n"), "{text}");
        assert!(text.contains("\nclient_local_port=40000\n"), "{text}");

        let (s, w) =
            from_text("schemaVersion=1\nclient_local_ip=127.0.0.1\nclient_local_port=65535\n");
        assert_eq!(
            (s.client_local_ip.as_str(), s.client_local_port),
            ("127.0.0.1", 65535)
        );
        assert!(w.is_empty(), "{w:?}");
        // The written defaults read back without a warning.
        let (s, w) = from_text("schemaVersion=1\nclient_local_ip=\nclient_local_port=0\n");
        assert_eq!((s.client_local_ip.as_str(), s.client_local_port), ("", 0));
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn wrong_client_local_port_falls_back_alone() {
        for bad in ["70000", "x", "-1", "", " 1 2"] {
            let text = format!(
                "schemaVersion=1\nclient_local_ip=::1\nclient_local_port={bad}\nclient_port=81\n"
            );
            let (s, w) = from_text(&text);
            assert_eq!(s.client_local_port, 0, "{bad:?}");
            assert_eq!(
                s.client_local_ip, "::1",
                "{bad:?}: the other fields still load"
            );
            assert_eq!(s.client_port, 81, "{bad:?}");
            assert_eq!(w.len(), 1, "{bad:?}: {w:?}");
        }
        // The address is a string kept as typed (the new-session window checks it).
        let (s, w) = from_text("schemaVersion=1\nclient_local_ip=abc\n");
        assert_eq!(s.client_local_ip, "abc");
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn text_round_trip() {
        for s in [Settings::default(), custom()] {
            let (back, warnings) = from_text(&to_text(&s));
            assert_eq!(back, s);
            assert!(warnings.is_empty(), "{warnings:?}");
        }
    }

    /// The last save folder (ARCHITECTURE §7.3); empty (the default) means the exports folder.
    #[test]
    fn export_dir_line() {
        assert_eq!(Settings::default().export_dir, "");
        assert!(to_text(&Settings::default()).contains("\nexport_dir=\n"));
        let (s, w) = from_text("schemaVersion=1\nexport_dir=/home/me/logs dir\n");
        assert_eq!(s.export_dir, "/home/me/logs dir");
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn first_line_is_the_schema_version_and_enums_are_lowercase() {
        let text = to_text(&custom());
        assert_eq!(text.lines().next(), Some("schemaVersion=1"));
        assert!(text.contains("\nlang=ko\n") && text.contains("\ntheme=dark\n"));
        assert!(text.contains("\nudp_broadcast=true\n") && text.contains("\nwindow_w=1234.5\n"));
        assert!(text.ends_with('\n'));
    }

    #[test]
    fn unknown_keys_and_comments_are_ignored() {
        let (s, w) = from_text("schemaVersion=1\n# c\n\n; c\nfuture_key=1\nclient_port=81\n");
        assert_eq!(s.client_port, 81);
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn wrong_values_fall_back_per_field() {
        let text = "schemaVersion=1\nlang=fr\ntheme=Dark\nclient_port=70000\nserver_port=-1\nudp_port=\nnodelay=yes\nlog_cap_mb=abc\nwindow_w=nan\nmax_clients=5\nbroken line\n";
        let (s, w) = from_text(text);
        let d = Settings::default();
        assert_eq!(s.lang, d.lang);
        assert_eq!(s.theme, d.theme);
        assert_eq!(s.client_port, d.client_port);
        assert_eq!(s.server_port, d.server_port);
        assert_eq!(s.udp_port, d.udp_port);
        assert_eq!(s.nodelay, d.nodelay);
        assert_eq!(s.log_cap_mb, d.log_cap_mb);
        assert_eq!(s.window_w, d.window_w);
        assert_eq!(s.max_clients, 5, "good fields still load");
        assert_eq!(w.len(), 9, "{w:?}");
    }

    #[test]
    fn ranges_are_clamped() {
        let text = "schemaVersion=1\nlog_cap_mb=0\nconnect_timeout_ms=99999999\nmax_clients=0\nwindow_w=10\nwindow_h=99999999\n";
        let (s, w) = from_text(text);
        assert_eq!(s.log_cap_mb, LOG_CAP_MB_MIN);
        assert_eq!(s.connect_timeout_ms, CONNECT_TIMEOUT_MS_MAX);
        assert_eq!(s.max_clients, MAX_CLIENTS_MIN);
        assert_eq!(s.window_w, WINDOW_MIN_W);
        assert_eq!(s.window_h, WINDOW_MAX);
        assert!(w.is_empty());
        let (s, _) =
            from_text("schemaVersion=1\nlog_cap_mb=5000\nconnect_timeout_ms=1\nmax_clients=5000\n");
        assert_eq!(
            (s.log_cap_mb, s.connect_timeout_ms, s.max_clients),
            (LOG_CAP_MB_MAX, CONNECT_TIMEOUT_MS_MIN, MAX_CLIENTS_MAX)
        );
    }

    #[test]
    fn missing_or_foreign_schema_version_is_reported_but_read() {
        let (s, w) = from_text("client_port=81\n");
        assert_eq!(s.client_port, 81);
        assert_eq!(w.len(), 1);
        let (s, w) = from_text("schemaVersion=2\nclient_port=82\n");
        assert_eq!(s.client_port, 82);
        assert_eq!(w.len(), 1);
        assert_eq!(from_text("").1.len(), 0);
    }

    #[test]
    fn crlf_bom_and_spaces_are_tolerated() {
        let (s, w) =
            from_text("\u{feff}schemaVersion=1\r\nclient_host=my host \r\n lang = ko \r\n");
        assert_eq!(s.client_host, "my host ", "strings are kept as they are");
        assert_eq!(s.lang, LangSetting::Ko);
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn strings_stay_on_one_line() {
        let s = Settings {
            client_host: "a\r\nb=c".into(),
            ..Settings::default()
        };
        let (back, _) = from_text(&to_text(&s));
        assert_eq!(back.client_host, "ab=c");
        let (back, _) = from_text("schemaVersion=1\nudp_remote=a=b\n");
        assert_eq!(back.udp_remote, "a=b");
    }

    #[test]
    fn file_save_and_load() {
        let dir = temp_dir("file");
        let path = dir.join("nested").join(FILE_NAME);
        assert_eq!(
            load_from(&path),
            Settings::default(),
            "missing file → defaults"
        );
        save_to(&path, &custom()).unwrap();
        assert_eq!(load_from(&path), custom());
        assert!(
            !path.with_extension("ini.tmp").exists(),
            "temp file is renamed away"
        );
        let mut second = custom();
        second.theme = ThemeSetting::Light;
        save_to(&path, &second).unwrap();
        assert_eq!(load_from(&path), second, "overwrites");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn broken_files_give_defaults() {
        let dir = temp_dir("broken");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(FILE_NAME);
        fs::write(&path, [0xff, 0xfe, 0x00, 0x80]).unwrap();
        assert_eq!(load_from(&path), Settings::default());
        // A directory where the file should be cannot be read.
        let as_dir = dir.join("is-a-dir");
        fs::create_dir_all(&as_dir).unwrap();
        assert_eq!(load_from(&as_dir), Settings::default());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn data_dir_layout() {
        assert_eq!(
            data_dir_in(Some(PathBuf::from("base"))),
            Path::new("base").join("com.dhplab.sockworker")
        );
        assert_eq!(
            data_dir_in(None),
            std::env::temp_dir().join("com.dhplab.sockworker")
        );
        assert!(data_dir().ends_with("com.dhplab.sockworker"));
    }

    #[test]
    fn xdg_rules() {
        let abs = if cfg!(windows) { "C:\\xdg" } else { "/xdg" };
        let home = if cfg!(windows) { "C:\\home" } else { "/home/u" }; // check-public: allow (made-up home folder of a test)
        let os = |s: &str| Some(OsString::from(s));
        assert_eq!(xdg_data_base(os(abs), os(home)), Some(PathBuf::from(abs)));
        assert_eq!(
            xdg_data_base(os("relative"), os(home)),
            Some(Path::new(home).join(".local").join("share"))
        );
        assert_eq!(
            xdg_data_base(os(""), os(home)),
            Some(Path::new(home).join(".local").join("share"))
        );
        assert_eq!(xdg_data_base(None, None), None);
        assert_eq!(xdg_data_base(None, os("")), None);
    }
}
