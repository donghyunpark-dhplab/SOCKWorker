//! Toolbar, session tabs, the empty screen and the new-session window (ARCHITECTURE §12.2, §12.3).
//! The connection list is in `panel.rs`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use eframe::egui::{
    self, Align, Color32, Layout, Rect, RichText, Sense, TextStyle, TextWrapMode, WidgetText, vec2,
};
use sock_core::addr::{AddrError, parse_ip, parse_port, validate_host};
use sock_core::limits::{
    CONNECT_TIMEOUT_MS_MAX, CONNECT_TIMEOUT_MS_MIN, MAX_CLIENTS_MAX, MAX_CLIENTS_MIN, TTL_MAX,
    TTL_MIN,
};
use sock_core::{
    CaptureSource, CloseReason, IpFamily, SessionId, SessionKind, SessionState, TcpClientConfig,
    TcpServerConfig, TlsClientConfig, TlsServerConfig, UdpConfig,
};

use super::Action;
use super::new_kinds::{self, ExtForm, SessionEnv};
use super::send::Texts;
use super::status::count_key;
use crate::consts::{ICON_BUTTON, ICON_BUTTON_SMALL, ICON_EMPTY, ICON_INLINE, ICON_INLINE_SMALL};
use crate::infra::i18n::t;
use crate::infra::icons::{Icon, icon_label, icon_text};
use crate::infra::settings::Settings;
use crate::infra::theme::{self, CORNER_RADIUS};
use crate::infra::widgets::{
    Choice, FormGrid, StateColor, icon_only_button, primary_button, segmented, segmented_grid,
    state_color, text_input, text_width,
};
use crate::model::{Model, SessionModel};

// ---------------------------------------------------------------------------------------------
// Names, kinds and the state dot
// ---------------------------------------------------------------------------------------------

/// `host:port`, with an IPv6 host in brackets so the port stays readable.
fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The address part of a tab name (ARCHITECTURE §12.2): the local address of a server, UDP and raw
/// IP session (raw IP without one: the unspecified address of its family), the peer of a client,
/// the target of ping, the interface of a capture (its id; see `session_tab_name_in`).
fn tab_address(kind: &SessionKind) -> String {
    match kind {
        SessionKind::TcpServer(c) => c.bind.to_string(),
        SessionKind::TcpClient(c) => host_port(&c.host, c.port),
        SessionKind::Udp(c) => c.bind.to_string(),
        SessionKind::TlsServer(c) => c.tcp.bind.to_string(),
        SessionKind::TlsClient(c) => host_port(&c.tcp.host, c.tcp.port),
        SessionKind::Ping(c) => c.host.clone(),
        SessionKind::RawIp(c) => {
            let any: IpAddr = match c.family {
                IpFamily::V4 => Ipv4Addr::UNSPECIFIED.into(),
                IpFamily::V6 => Ipv6Addr::UNSPECIFIED.into(),
            };
            c.local.unwrap_or(any).to_string()
        }
        SessionKind::Capture(c) => match &c.source {
            CaptureSource::LoopbackV4 => Ipv4Addr::LOCALHOST.to_string(),
            CaptureSource::Interface { id } => id.clone(),
        },
    }
}

/// Tab name (ARCHITECTURE §12.2): always `{kind} {address}`, e.g. "TCP server 127.0.0.1:5000",
/// "TCP client 127.0.0.1:5000", "Ping 127.0.0.1". No arrow. The kind word is `tab.kind_*`.
pub(super) fn tab_name_in(tx: Texts, kind: &SessionKind) -> String {
    format!("{} {}", tx.t(kind_key(kind)), tab_address(kind))
}

/// The name on a session's tab, in the app's language. The log and pcap files and the log header
/// use it too (ARCHITECTURE §12.2, §7.3).
pub fn session_tab_name(s: &SessionModel) -> String {
    session_tab_name_in(Texts::Current, s)
}

/// `tab_name_in`, except that a capture on an interface shows the interface's name kept in the
/// model ("Capture Wi-Fi") instead of its id, a GUID on Windows.
pub(super) fn session_tab_name_in(tx: Texts, s: &SessionModel) -> String {
    match (&s.kind, &s.iface_name) {
        (SessionKind::Capture(c), Some(name))
            if matches!(c.source, CaptureSource::Interface { .. }) =>
        {
            format!("{} {name}", tx.t(kind_key(&s.kind)))
        }
        _ => tab_name_in(tx, &s.kind),
    }
}

/// The 22 icons of the subset font only (ARCHITECTURE §13.4): TLS shares the TCP icons (the tab
/// name says "TLS"), ping repeats, raw IP sends packets, capture filters.
pub fn kind_icon(kind: &SessionKind) -> Icon {
    match kind {
        SessionKind::TcpServer(_) | SessionKind::TlsServer(_) => Icon::Server,
        SessionKind::TcpClient(_) | SessionKind::TlsClient(_) => Icon::Monitor,
        SessionKind::Udp(_) => Icon::Radio,
        SessionKind::Ping(_) => Icon::Repeat,
        SessionKind::RawIp(_) => Icon::Send,
        SessionKind::Capture(_) => Icon::Funnel,
    }
}

/// The kind word of a tab name (`tab.kind_*`, ARCHITECTURE §12.2).
pub fn kind_key(kind: &SessionKind) -> &'static str {
    match kind {
        SessionKind::TcpServer(_) => "tab.kind_server",
        SessionKind::TcpClient(_) => "tab.kind_client",
        SessionKind::Udp(_) => "tab.kind_udp",
        SessionKind::TlsServer(_) => "tab.kind_tls_server",
        SessionKind::TlsClient(_) => "tab.kind_tls_client",
        SessionKind::Ping(_) => "tab.kind_ping",
        SessionKind::RawIp(_) => "tab.kind_raw_ip",
        SessionKind::Capture(_) => "tab.kind_capture",
    }
}

/// The state dot of a tab and of the status bar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dot {
    Open,
    Opening,
    Closed,
    Failed,
}

impl Dot {
    pub fn of(state: &SessionState) -> Dot {
        match state {
            SessionState::Opening => Dot::Opening,
            SessionState::Open { .. } => Dot::Open,
            SessionState::Closed {
                reason: CloseReason::ByUser | CloseReason::ByPeer,
            } => Dot::Closed,
            SessionState::Closed {
                reason: CloseReason::Failed(_),
            } => Dot::Failed,
        }
    }

    /// Green open, yellow opening, gray closed, red failed (ARCHITECTURE §12.2).
    pub fn color(self) -> Color32 {
        state_color(match self {
            Dot::Open => StateColor::Green,
            Dot::Opening => StateColor::Yellow,
            Dot::Closed => StateColor::Gray,
            Dot::Failed => StateColor::Red,
        })
    }
}

/// Side of the square a state dot is painted in.
const DOT_SIDE: f32 = ICON_INLINE_SMALL * 0.75;

/// A filled circle (the dot is painted, not an icon; ARCHITECTURE §13.4).
pub fn paint_dot(ui: &mut egui::Ui, dot: Dot) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(DOT_SIDE, DOT_SIDE), Sense::hover());
    ui.painter()
        .circle_filled(rect.center(), DOT_SIDE * 0.4, dot.color());
    response
}

pub(super) fn is_closed(s: &SessionModel) -> bool {
    matches!(s.state, SessionState::Closed { .. })
}

// ---------------------------------------------------------------------------------------------
// Toolbar
// ---------------------------------------------------------------------------------------------

/// New session, reopen (active tab Closed), close session (active tab not Closed); settings and
/// about on the right as icon-only buttons (ARCHITECTURE §12.2, §12.12). "Close session" has the
/// `x` icon, not the square that looked like a check box.
pub fn toolbar(ui: &mut egui::Ui, model: &Model, actions: &mut Vec<Action>) {
    let active = model.active.and_then(|id| model.session(id));
    ui.horizontal(|ui| {
        let new = icon_label(ui, Icon::Plus, ICON_INLINE, t("toolbar.new"));
        if ui.button(new).on_hover_text(t("toolbar.new_tip")).clicked() {
            actions.push(Action::NewSessionDialog);
        }

        let open = icon_label(ui, Icon::Play, ICON_INLINE, t("toolbar.open"));
        let can_open = active.is_some_and(is_closed);
        let r = ui
            .add_enabled(can_open, egui::Button::new(open))
            .on_hover_text(t("toolbar.open_tip"))
            .on_disabled_hover_text(t("toolbar.open_disabled"));
        if r.clicked()
            && let Some(s) = active
        {
            actions.push(Action::Reopen(s.id));
        }

        let close = icon_label(ui, Icon::X, ICON_INLINE, t("toolbar.close"));
        let can_close = active.is_some_and(|s| !is_closed(s));
        let r = ui
            .add_enabled(can_close, egui::Button::new(close))
            .on_hover_text(t("toolbar.close_tip"))
            .on_disabled_hover_text(t("toolbar.close_disabled"));
        if r.clicked()
            && let Some(s) = active
        {
            actions.push(Action::Close(s.id));
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if icon_only_button(ui, Icon::Info, ICON_BUTTON, t("toolbar.about")).clicked() {
                actions.push(Action::ShowAbout);
            }
            if icon_only_button(ui, Icon::Settings, ICON_BUTTON, t("toolbar.settings")).clicked() {
                actions.push(Action::ShowSettings);
            }
        });
    });
}

// ---------------------------------------------------------------------------------------------
// Tabs and the empty screen
// ---------------------------------------------------------------------------------------------

/// Where the tab strip and its tabs ended up. Only the tests read the fields (the app draws and
/// moves on), hence the `dead_code` allowances.
pub struct TabsLayout {
    /// The whole strip, scroll bar included.
    #[cfg_attr(not(test), allow(dead_code))]
    pub outer: egui::Rect,
    /// The part that shows tabs (without the scroll bar).
    #[cfg_attr(not(test), allow(dead_code))]
    pub inner: egui::Rect,
    #[cfg_attr(not(test), allow(dead_code))]
    pub offset_x: f32,
    /// One rectangle per tab, in model order, in screen coordinates.
    #[cfg_attr(not(test), allow(dead_code))]
    pub tabs: Vec<egui::Rect>,
}

/// The session tabs in a horizontal scroll strip (ARCHITECTURE §12.2):
/// - a new or newly active tab is scrolled into view (the last tab scrolled to is kept in egui
///   memory, so it happens once per change);
/// - the vertical mouse wheel scrolls the strip sideways;
/// - the scroll bar has its own space under the tabs instead of floating over their text, and it
///   (with its space) is there only while the tabs overflow the strip.
pub fn tabs(ui: &mut egui::Ui, model: &Model, actions: &mut Vec<Action>) -> TabsLayout {
    let memo = egui::Id::unique("sockworker_tabs_scrolled_to");
    let scrolled_to: Option<SessionId> = ui.data(|d| d.get_temp(memo)).flatten();
    let scroll_to = model.active.filter(|a| Some(*a) != scrolled_to);
    let scope = ui.scope(|ui| {
        ui.style_mut().always_scroll_the_only_direction = true;
        let mut bar = egui::style::ScrollStyle::solid();
        // Show the handle a little even without the pointer, so more tabs are hinted at.
        bar.dormant_handle_opacity = 0.4;
        ui.spacing_mut().scroll = bar;
        egui::ScrollArea::horizontal()
            .id_salt("sockworker_tabs")
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let mut rects = Vec::with_capacity(model.sessions.len());
                    for s in &model.sessions {
                        let r = tab(ui, s, model.active == Some(s.id), actions);
                        if scroll_to == Some(s.id) {
                            r.scroll_to_me(None);
                        }
                        rects.push(r.rect);
                    }
                    rects
                })
                .inner
            })
    });
    if scroll_to.is_some() {
        ui.data_mut(|d| d.insert_temp(memo, scroll_to));
    }
    let out = scope.inner;
    TabsLayout {
        outer: scope.response.rect,
        inner: out.inner_rect,
        offset_x: out.state.clamped_offset().x,
        tabs: out.inner,
    }
}

/// Widest a tab gets (ARCHITECTURE §12.2); a longer name ends in "…" and shows whole on hover.
pub const TAB_MAX_W: f32 = 240.0;
/// Horizontal inner margin of a tab.
const TAB_PAD_X: i8 = 6;

/// One tab (ARCHITECTURE §12.2): one mark only. The active tab is filled with the accent and its
/// name is in the accent text color; the others are flat (no border), with the hover fill under the
/// mouse. Dot, kind icon, name (as wide as it is, at most `TAB_MAX_W` for the whole tab), and the
/// icon-only close button. A click anywhere on the tab but the close button selects it.
fn tab(
    ui: &mut egui::Ui,
    s: &SessionModel,
    active: bool,
    actions: &mut Vec<Action>,
) -> egui::Response {
    let name = session_tab_name(s);
    let pal = theme::palette(ui.visuals());
    let hover_fill = ui.visuals().widgets.hovered.weak_bg_fill;
    let name_color = if active {
        pal.accent_text
    } else {
        ui.visuals().widgets.inactive.text_color()
    };
    let icon = icon_text(kind_icon(&s.kind), ICON_INLINE_SMALL);
    // What the name leaves of TAB_MAX_W: margins, dot, kind icon, close button and the gaps.
    let gap = ui.spacing().item_spacing.x;
    let pad = ui.spacing().button_padding;
    let glyph_w = |text: RichText| {
        egui::WidgetText::from(text)
            .into_galley(
                ui,
                Some(egui::TextWrapMode::Extend),
                f32::INFINITY,
                egui::TextStyle::Body,
            )
            .size()
            .x
    };
    let icon_w = glyph_w(icon.clone());
    // As `icon_only_button` sizes it: the glyph and the button padding, at least a square.
    let close_w = (glyph_w(icon_text(Icon::X, ICON_BUTTON_SMALL)) + 2.0 * pad.x)
        .max(ICON_BUTTON_SMALL + 2.0 * pad.y);
    let fixed = 2.0 * f32::from(TAB_PAD_X) + DOT_SIDE + icon_w + close_w + 3.0 * gap;
    let name_max = (TAB_MAX_W - fixed).floor();
    let elided = text_width(ui, &name, egui::TextStyle::Body) > name_max;

    let builder = egui::UiBuilder::new()
        .id_salt(("sockworker_tab", s.id.0))
        .sense(Sense::click());
    let scope = ui.scope_builder(builder, |ui| {
        let fill = if active {
            pal.accent_fill
        } else if ui.response().hovered() {
            hover_fill
        } else {
            Color32::TRANSPARENT
        };
        egui::Frame::new()
            .inner_margin(egui::Margin::symmetric(TAB_PAD_X, 2))
            .corner_radius(CORNER_RADIUS)
            .fill(fill)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    paint_dot(ui, super::status::dot_of(s))
                        .on_hover_text(super::status::state_text(s));
                    ui.label(icon).on_hover_text(t(kind_key(&s.kind)));
                    ui.scope(|ui| {
                        ui.set_max_width(name_max);
                        ui.add(
                            egui::Label::new(RichText::new(name.as_str()).color(name_color))
                                .truncate()
                                .selectable(false)
                                .show_tooltip_when_elided(false),
                        );
                    });
                    if icon_only_button(ui, Icon::X, ICON_BUTTON_SMALL, t("session.tab_close"))
                        .clicked()
                    {
                        actions.push(Action::RemoveTab(s.id));
                    }
                });
            });
    });
    let mut response = scope.response;
    if elided {
        response = response.on_hover_text(name.as_str());
    }
    if response.clicked() && !active {
        actions.push(Action::SelectTab(s.id));
    }
    response
}

/// No tabs: a hint in the middle and a new-session button.
pub fn empty(ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    let weak = ui.visuals().weak_text_color();
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.3).max(8.0));
        ui.label(icon_text(Icon::Monitor, ICON_EMPTY).color(weak));
        ui.add_space(6.0);
        ui.label(t("session.empty"));
        ui.label(RichText::new(t("session.empty_hint")).color(weak));
        ui.add_space(10.0);
        let new = icon_label(ui, Icon::Plus, ICON_INLINE, t("toolbar.new"));
        if ui.button(new).on_hover_text(t("toolbar.new_tip")).clicked() {
            actions.push(Action::NewSessionDialog);
        }
    });
}

// ---------------------------------------------------------------------------------------------
// New-session window
// ---------------------------------------------------------------------------------------------

/// Width of the new-session window (ARCHITECTURE §12.3). Its height follows the content.
pub const NEW_SESSION_W: f32 = 560.0;
/// Room kept free above and below the window when its body has to scroll (a small app window).
const NEW_SESSION_SCREEN_MARGIN: f32 = 12.0;
/// The window's height besides its scrolling body (title, kinds, bottom row) until measured.
const NEW_SESSION_CHROME_GUESS: f32 = 200.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KindChoice {
    Client,
    Server,
    Udp,
    TlsClient,
    TlsServer,
    Ping,
    RawIp,
    Capture,
}

/// The kind grid, 4 × 2 (ARCHITECTURE §12.3): TCP client, TCP server, TLS client, TLS server / UDP,
/// ping, raw IP, packet capture.
pub const KIND_ORDER: [KindChoice; 8] = [
    KindChoice::Client,
    KindChoice::Server,
    KindChoice::TlsClient,
    KindChoice::TlsServer,
    KindChoice::Udp,
    KindChoice::Ping,
    KindChoice::RawIp,
    KindChoice::Capture,
];

/// Every label the form can show, of every kind and of "advanced": the label column is as wide as
/// the widest of them in the language shown, so the inputs start on one line whatever the kind
/// (ARCHITECTURE §12.3). Check boxes sit in the input column and are not labels.
pub(super) const FORM_LABELS: [&str; 31] = [
    "session.host",
    "session.port",
    "session.connect_timeout",
    "session.bind",
    "session.max_clients",
    "session.ttl",
    "session.local_ip",
    "session.local_port",
    "session.tls_sni",
    "session.tls_verify",
    "session.tls_trust_file",
    "session.tls_versions",
    "session.tls_alpn",
    "session.tls_client_cert",
    "session.tls_client_key",
    "session.tls_identity",
    "session.tls_cert",
    "session.tls_key",
    "session.tls_client_auth",
    "session.tls_ca",
    "session.family",
    "session.ping_interval",
    "session.ping_count",
    "session.ping_timeout",
    "session.ping_size",
    "session.raw_protocol",
    "session.capture_source",
    "session.capture_protocol",
    "session.capture_host",
    "session.capture_port",
    "session.snaplen",
];

impl KindChoice {
    /// The TCP client fields (host, port, time limit, local address) are used.
    fn is_client(self) -> bool {
        matches!(self, KindChoice::Client | KindChoice::TlsClient)
    }

    /// The kind's name in the kind grid.
    fn key(self) -> &'static str {
        match self {
            KindChoice::Client => "session.kind_client",
            KindChoice::Server => "session.kind_server",
            KindChoice::Udp => "session.kind_udp",
            KindChoice::TlsClient => "session.kind_tls_client",
            KindChoice::TlsServer => "session.kind_tls_server",
            KindChoice::Ping => "session.kind_ping",
            KindChoice::RawIp => "session.kind_raw_ip",
            KindChoice::Capture => "session.kind_capture",
        }
    }

    /// The "advanced" TTL applies (the socket kinds and TLS on top of TCP; ARCHITECTURE §5.8).
    fn has_socket_ttl(self) -> bool {
        matches!(
            self,
            KindChoice::Client
                | KindChoice::Server
                | KindChoice::Udp
                | KindChoice::TlsClient
                | KindChoice::TlsServer
        )
    }
}

/// Inputs of the new-session window, as typed.
#[derive(Clone, Debug, PartialEq)]
pub struct NewSessionForm {
    pub kind: KindChoice,
    pub host: String,
    pub client_port: String,
    pub connect_timeout_ms: String,
    pub server_bind: String,
    pub server_port: String,
    pub max_clients: String,
    pub udp_bind: String,
    pub udp_port: String,
    pub broadcast: bool,
    pub nodelay: bool,
    /// Empty = OS default (`None`); never stored in Settings.
    pub ttl: String,
    /// TCP client local (outgoing) address. Empty = automatic (`local_ip` None).
    pub local_ip: String,
    /// TCP client local (outgoing) port. Empty = automatic (`local_port` 0).
    pub local_port: String,
    /// Fields of the extended kinds (`new_kinds.rs`, ARCHITECTURE §12.3).
    pub ext: ExtForm,
    /// Interfaces and capabilities, read when the window opens (ARCHITECTURE §10.1); empty in
    /// tests.
    pub env: SessionEnv,
    /// "Restart as administrator" waits for its confirmation (ARCHITECTURE §12.3); never stored.
    pub restart_asking: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Host,
    Port,
    ConnectTimeout,
    Bind,
    MaxClients,
    Ttl,
    LocalIp,
    LocalPort,
    // Extended kinds (ARCHITECTURE §12.3).
    Sni,
    TrustFile,
    Alpn,
    CertFile,
    KeyFile,
    CaFile,
    Interval,
    Count,
    Timeout,
    Size,
    Protocol,
    HeaderIncluded,
    CaptureProtocol,
    CaptureHost,
    CapturePort,
    Snaplen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldError {
    Empty,
    BadPort,
    BadIp,
    BadHost,
    /// Not a whole number in `min..=max`.
    Range {
        min: u32,
        max: u32,
    },
    /// A local port that is not empty and not 1..=65535.
    BadLocalPort,
    /// The local address is IPv4 and the host an IPv6 literal, or the other way round.
    FamilyMismatch,
    /// Raw IP: the local address is not of the chosen family.
    RawFamily,
    /// An ALPN name that is longer than 255 bytes.
    BadAlpn,
    /// Windows cannot include the IPv6 header (ARCHITECTURE §9.3).
    NoV6HeaderOnWindows,
}

impl From<AddrError> for FieldError {
    fn from(e: AddrError) -> Self {
        match e {
            AddrError::Empty => FieldError::Empty,
            AddrError::BadPort => FieldError::BadPort,
            AddrError::BadIp | AddrError::BadSocketAddr => FieldError::BadIp,
            AddrError::BadHost => FieldError::BadHost,
        }
    }
}

impl FieldError {
    pub(super) fn text_in(self, tx: Texts) -> String {
        match self {
            FieldError::Empty => tx.t("session.err_empty").to_owned(),
            FieldError::BadPort => tx.t("session.err_port").to_owned(),
            FieldError::BadIp => tx.t("session.err_ip").to_owned(),
            FieldError::BadHost => tx.t("session.err_host").to_owned(),
            FieldError::Range { min, max } => tx.tf(
                "session.err_range",
                &[("min", &min.to_string()), ("max", &max.to_string())],
            ),
            FieldError::BadLocalPort => tx.t("session.err_local_port").to_owned(),
            FieldError::FamilyMismatch => tx.t("session.err_local_family").to_owned(),
            FieldError::RawFamily => tx.t("session.err_raw_family").to_owned(),
            FieldError::BadAlpn => tx.t("session.err_alpn").to_owned(),
            FieldError::NoV6HeaderOnWindows => tx.t("session.err_v6_header").to_owned(),
        }
    }
}

/// Host normalization (ARCHITECTURE §6.2): an IP literal (also `[::1]`) without brackets, otherwise
/// the trimmed name.
pub fn normalize_host(s: &str) -> String {
    match parse_ip(s) {
        Ok(ip) => ip.to_string(),
        Err(_) => s.trim().to_owned(),
    }
}

/// `0.0.0.0` or `::` (any address): the Windows firewall may ask.
pub fn is_any_address(s: &str) -> bool {
    parse_ip(s).is_ok_and(|ip| ip.is_unspecified())
}

pub(super) fn parse_ranged(s: &str, min: u32, max: u32) -> Result<u32, FieldError> {
    let s = s.trim();
    if s.is_empty() {
        return Err(FieldError::Empty);
    }
    match s.parse::<u32>() {
        Ok(v) if (min..=max).contains(&v) => Ok(v),
        _ => Err(FieldError::Range { min, max }),
    }
}

pub(super) fn parse_ttl(s: &str) -> Result<Option<u32>, FieldError> {
    if s.trim().is_empty() {
        Ok(None)
    } else {
        parse_ranged(s, TTL_MIN, TTL_MAX).map(Some)
    }
}

/// An empty local port is 0 (the OS picks one); otherwise `parse_port` in 1..=65535
/// (ARCHITECTURE §12.3).
fn parse_local_port(s: &str) -> Result<u16, FieldError> {
    if s.trim().is_empty() {
        return Ok(0);
    }
    match parse_port(s) {
        Ok(0) | Err(_) => Err(FieldError::BadLocalPort),
        Ok(port) => Ok(port),
    }
}

/// An empty local address is `None`; otherwise `parse_ip`. When the host is an IP literal, the
/// local address must be of the same family; a host name is left to the engine
/// (ARCHITECTURE §12.3).
fn parse_local_ip(s: &str, host: &str) -> Result<Option<IpAddr>, FieldError> {
    if s.trim().is_empty() {
        return Ok(None);
    }
    let ip = parse_ip(s).map_err(FieldError::from)?;
    match parse_ip(host) {
        Ok(h) if h.is_ipv4() != ip.is_ipv4() => Err(FieldError::FamilyMismatch),
        _ => Ok(Some(ip)),
    }
}

impl NewSessionForm {
    /// The window's defaults: the last values in Settings. TTL starts empty; a local port of 0
    /// (automatic) is shown as an empty field.
    pub fn from_settings(s: &Settings, kind: KindChoice) -> Self {
        Self {
            kind,
            host: s.client_host.clone(),
            client_port: s.client_port.to_string(),
            connect_timeout_ms: s.connect_timeout_ms.to_string(),
            server_bind: s.server_bind.clone(),
            server_port: s.server_port.to_string(),
            max_clients: s.max_clients.to_string(),
            udp_bind: s.udp_bind.clone(),
            udp_port: s.udp_port.to_string(),
            broadcast: s.udp_broadcast,
            nodelay: s.nodelay,
            ttl: String::new(),
            local_ip: s.client_local_ip.clone(),
            local_port: match s.client_local_port {
                0 => String::new(),
                port => port.to_string(),
            },
            ext: ExtForm::from_settings(s),
            env: SessionEnv::default(),
            restart_asking: false,
        }
    }

    /// The interfaces and capabilities read when the window opened (ARCHITECTURE §10.1). A
    /// remembered capture interface that is gone falls back to 127.0.0.1.
    pub fn set_env(&mut self, env: SessionEnv) {
        self.env = env;
        self.ext.check_interface(&self.env);
    }

    /// The session to open, or every wrong field of the chosen kind (in screen order).
    pub fn build(&self) -> Result<SessionKind, Vec<(Field, FieldError)>> {
        let mut errors = Vec::new();
        let mut check = |field: Field, r: Result<(), FieldError>| {
            if let Err(e) = r {
                errors.push((field, e));
            }
        };
        let ttl = parse_ttl(&self.ttl);
        let kind = match self.kind {
            KindChoice::Client | KindChoice::TlsClient => {
                let tls = self.kind == KindChoice::TlsClient;
                let (host_text, port_text) = if tls {
                    (&self.ext.tls_host, &self.ext.tls_port)
                } else {
                    (&self.host, &self.client_port)
                };
                let host = validate_host(host_text).map_err(FieldError::from);
                let port = parse_port(port_text).map_err(FieldError::from);
                let timeout = parse_ranged(
                    &self.connect_timeout_ms,
                    CONNECT_TIMEOUT_MS_MIN,
                    CONNECT_TIMEOUT_MS_MAX,
                );
                let local_ip = parse_local_ip(&self.local_ip, host_text);
                let local_port = parse_local_port(&self.local_port);
                check(Field::Host, host);
                check(Field::Port, port.map(drop));
                check(Field::ConnectTimeout, timeout.map(drop));
                let tls_parts = tls.then(|| self.ext.tls_client_parts(&mut errors));
                let mut check = |field: Field, r: Result<(), FieldError>| {
                    if let Err(e) = r {
                        errors.push((field, e));
                    }
                };
                check(Field::Ttl, ttl.map(drop));
                check(Field::LocalIp, local_ip.map(drop));
                check(Field::LocalPort, local_port.map(drop));
                match (port, timeout, ttl, local_ip, local_port) {
                    (Ok(port), Ok(connect_timeout_ms), Ok(ttl), Ok(local_ip), Ok(local_port))
                        if errors.is_empty() =>
                    {
                        let tcp = TcpClientConfig {
                            host: normalize_host(host_text),
                            port,
                            connect_timeout_ms,
                            nodelay: self.nodelay,
                            ttl,
                            local_ip,
                            local_port,
                        };
                        match tls_parts.flatten() {
                            None if tls => None,
                            None => Some(SessionKind::TcpClient(tcp)),
                            Some(p) => Some(SessionKind::TlsClient(TlsClientConfig {
                                tcp,
                                server_name: p.server_name,
                                verify: p.verify,
                                versions: p.versions,
                                alpn: p.alpn,
                                identity: p.identity,
                            })),
                        }
                    }
                    _ => None,
                }
            }
            KindChoice::TlsServer => {
                let bind = parse_ip(&self.ext.tls_bind).map_err(FieldError::from);
                let port = parse_port(&self.ext.tls_server_port).map_err(FieldError::from);
                let max = parse_ranged(&self.max_clients, MAX_CLIENTS_MIN, MAX_CLIENTS_MAX);
                check(Field::Bind, bind.map(drop));
                check(Field::Port, port.map(drop));
                check(Field::MaxClients, max.map(drop));
                let parts = self.ext.tls_server_parts(&mut errors);
                if let Err(e) = ttl {
                    errors.push((Field::Ttl, e));
                }
                match (bind, port, max, ttl, parts) {
                    (Ok(ip), Ok(port), Ok(max_clients), Ok(ttl), Some(p)) => {
                        Some(SessionKind::TlsServer(TlsServerConfig {
                            tcp: TcpServerConfig {
                                bind: SocketAddr::new(ip, port),
                                max_clients,
                                nodelay: self.nodelay,
                                ttl,
                            },
                            identity: p.identity,
                            client_auth: p.client_auth,
                            versions: p.versions,
                            alpn: p.alpn,
                        }))
                    }
                    _ => None,
                }
            }
            KindChoice::Ping => self.ext.build_ping(&mut errors),
            KindChoice::RawIp => self.ext.build_raw(&mut errors),
            KindChoice::Capture => self.ext.build_capture(&mut errors),
            KindChoice::Server => {
                let bind = parse_ip(&self.server_bind).map_err(FieldError::from);
                let port = parse_port(&self.server_port).map_err(FieldError::from);
                let max = parse_ranged(&self.max_clients, MAX_CLIENTS_MIN, MAX_CLIENTS_MAX);
                check(Field::Bind, bind.map(drop));
                check(Field::Port, port.map(drop));
                check(Field::MaxClients, max.map(drop));
                check(Field::Ttl, ttl.map(drop));
                match (bind, port, max, ttl) {
                    (Ok(ip), Ok(port), Ok(max_clients), Ok(ttl)) => {
                        Some(SessionKind::TcpServer(TcpServerConfig {
                            bind: SocketAddr::new(ip, port),
                            max_clients,
                            nodelay: self.nodelay,
                            ttl,
                        }))
                    }
                    _ => None,
                }
            }
            KindChoice::Udp => {
                let bind = parse_ip(&self.udp_bind).map_err(FieldError::from);
                let port = parse_port(&self.udp_port).map_err(FieldError::from);
                check(Field::Bind, bind.map(drop));
                check(Field::Port, port.map(drop));
                check(Field::Ttl, ttl.map(drop));
                match (bind, port, ttl) {
                    (Ok(ip), Ok(port), Ok(ttl)) => Some(SessionKind::Udp(UdpConfig {
                        bind: SocketAddr::new(ip, port),
                        broadcast: self.broadcast,
                        ttl,
                    })),
                    _ => None,
                }
            }
        };
        match kind {
            Some(kind) if errors.is_empty() => Ok(kind),
            _ => Err(errors),
        }
    }
}

/// Puts the values of an opened session into Settings (the next window starts from them). TTL is
/// not stored. The client's local address is stored without brackets, empty when automatic.
pub fn remember(settings: &mut Settings, kind: &SessionKind) {
    match kind {
        SessionKind::TcpClient(c) => {
            settings.client_host = c.host.clone();
            settings.client_port = c.port;
            settings.connect_timeout_ms = c.connect_timeout_ms;
            settings.nodelay = c.nodelay;
            settings.client_local_ip = c.local_ip.map(|ip| ip.to_string()).unwrap_or_default();
            settings.client_local_port = c.local_port;
        }
        SessionKind::TcpServer(c) => {
            settings.server_bind = c.bind.ip().to_string();
            settings.server_port = c.bind.port();
            settings.max_clients = c.max_clients;
            settings.nodelay = c.nodelay;
        }
        SessionKind::Udp(c) => {
            settings.udp_bind = c.bind.ip().to_string();
            settings.udp_port = c.bind.port();
            settings.udp_broadcast = c.broadcast;
        }
        SessionKind::TlsClient(c) => {
            settings.tls_client_host = c.tcp.host.clone();
            settings.tls_client_port = c.tcp.port;
            settings.connect_timeout_ms = c.tcp.connect_timeout_ms;
            settings.nodelay = c.tcp.nodelay;
            settings.client_local_ip = c.tcp.local_ip.map(|ip| ip.to_string()).unwrap_or_default();
            settings.client_local_port = c.tcp.local_port;
            new_kinds::remember_tls_client(settings, c);
        }
        SessionKind::TlsServer(c) => {
            settings.tls_server_bind = c.tcp.bind.ip().to_string();
            settings.tls_server_port = c.tcp.bind.port();
            settings.max_clients = c.tcp.max_clients;
            settings.nodelay = c.tcp.nodelay;
            new_kinds::remember_tls_server(settings, c);
        }
        SessionKind::Ping(c) => new_kinds::remember_ping(settings, c),
        SessionKind::RawIp(c) => new_kinds::remember_raw(settings, c),
        SessionKind::Capture(c) => new_kinds::remember_capture(settings, c),
    }
}

/// Reopening a raw IP session that allowed other source addresses asks again (ARCHITECTURE §9.3).
/// The buttons sit at the right; "open without it" is the primary one (ARCHITECTURE §12.12).
pub fn reopen_foreign_window(ctx: &egui::Context, id: SessionId, actions: &mut Vec<Action>) {
    egui::Window::new(t("session.raw_foreign_reopen_title"))
        .id(egui::Id::unique("sockworker_reopen_foreign"))
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(380.0)
        .show(ctx, |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(t("session.raw_foreign_warn")).color(ui.visuals().warn_fg_color),
                )
                .wrap(),
            );
            ui.add_space(8.0);
            right_row(ui, |ui| {
                if primary_button(ui, true, t("session.raw_foreign_reopen_without")).clicked() {
                    actions.push(Action::ReopenRaw {
                        id,
                        allow_foreign: false,
                    });
                }
                if ui.button(t("session.raw_foreign_allow")).clicked() {
                    actions.push(Action::ReopenRaw {
                        id,
                        allow_foreign: true,
                    });
                }
                if ui.button(t("session.raw_foreign_cancel")).clicked() {
                    actions.push(Action::CancelReopen);
                }
            });
        });
}

/// A row of buttons at the right of the window, the first one added rightmost (ARCHITECTURE §12.3:
/// [Cancel] [primary]). Only one row high.
fn right_row<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.horizontal(|ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), add)
            .inner
    })
    .inner
}

fn new_session_window_id() -> egui::Id {
    egui::Id::unique("sockworker_new_session")
}

/// Where the parts of the new-session window ended up, in screen coordinates. Only the tests read
/// most fields (the app draws and moves on), hence the `dead_code` allowances.
#[derive(Clone, Debug, Default)]
pub struct NewSessionLayout {
    /// The whole window; None when it is closed.
    #[cfg_attr(not(test), allow(dead_code))]
    pub window: Option<Rect>,
    /// Id of the "advanced" collapsing header's state (tests open it with it).
    #[cfg_attr(not(test), allow(dead_code))]
    pub advanced: Option<egui::Id>,
    /// Named parts of the local-address rows and the open button: `local_ip.label`,
    /// `local_ip.edit`, `local_ip.error`, `local_hint`, `open`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub parts: Vec<(&'static str, Rect)>,
    /// Other named controls: `cancel`, `notice` (the availability band), `restart`,
    /// `capture_source` (the list), and the
    /// confirmation's `confirm`, `confirm.go`, `confirm.cancel`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub controls: Vec<(&'static str, Rect)>,
    /// The cells of the kind grid, in `KIND_ORDER`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub kinds: Vec<Rect>,
    /// Where each kind's name is drawn in its cell, in `KIND_ORDER`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub kind_texts: Vec<Rect>,
    /// The warning marks drawn on kind cells.
    #[cfg_attr(not(test), allow(dead_code))]
    pub kind_marks: Vec<Rect>,
    /// The input column of every form row, in screen order, with the row's label key.
    #[cfg_attr(not(test), allow(dead_code))]
    pub inputs: Vec<(&'static str, Rect)>,
    /// The visible height of the scrolling body.
    pub body_h: f32,
    /// The body is taller than its visible height (it scrolls).
    #[cfg_attr(not(test), allow(dead_code))]
    pub scrolls: bool,
}

impl NewSessionLayout {
    fn control(&mut self, name: &'static str, rect: Rect) {
        self.controls.push((name, rect));
    }
}

/// What the user did in the window this frame.
#[derive(Clone, Copy, Debug, Default)]
struct Outcome {
    opened: bool,
    cancelled: bool,
    restart: bool,
}

/// "Restart as administrator": at once when no tab is open, otherwise after a confirmation
/// (ARCHITECTURE §12.3). Every tab counts, closed ones too: a restart loses their logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RestartStep {
    Now,
    Ask,
}

pub(super) fn restart_step(tabs: usize) -> RestartStep {
    if tabs == 0 {
        RestartStep::Now
    } else {
        RestartStep::Ask
    }
}

/// The new-session window. Opening pushes `Action::OpenSession` and closes the window.
///
/// `left_top` is the window's place while it is open (the app sets it to `None` when it opens the
/// window). The window is centered when it opens, then its left top corner stays put when error
/// texts make it taller or shorter (ARCHITECTURE §12.3).
///
/// `open_sessions`: the number of tabs (closed ones too), for the "restart as administrator"
/// confirmation (ARCHITECTURE §12.3).
pub fn new_session_window(
    ctx: &egui::Context,
    form: &mut NewSessionForm,
    open: &mut bool,
    left_top: &mut Option<egui::Pos2>,
    open_sessions: usize,
    actions: &mut Vec<Action>,
) {
    new_session_window_in(
        ctx,
        Texts::Current,
        form,
        open,
        left_top,
        open_sessions,
        actions,
    );
}

fn new_session_window_in(
    ctx: &egui::Context,
    tx: Texts,
    form: &mut NewSessionForm,
    open: &mut bool,
    left_top: &mut Option<egui::Pos2>,
    open_sessions: usize,
    actions: &mut Vec<Action>,
) -> NewSessionLayout {
    let mut layout = NewSessionLayout::default();
    if !*open {
        form.restart_asking = false;
        return layout;
    }
    let id = new_session_window_id();
    // The centered place is right only when it was computed from the window's real size: the size
    // egui remembers (from its first pass, or from the last time the window was open) must still
    // be the size the window has now.
    let size_before = egui::AreaState::load(ctx, id).and_then(|s| s.size);
    // The height follows the content; only a small app window makes the body scroll
    // (ARCHITECTURE §12.3). The window's other parts were measured in the last frame.
    let chrome_id = id.with("chrome");
    let chrome: f32 = ctx
        .data(|d| d.get_temp(chrome_id))
        .unwrap_or(NEW_SESSION_CHROME_GUESS);
    let screen_h = ctx.content_rect().height();
    let body_max_h = (screen_h - 2.0 * NEW_SESSION_SCREEN_MARGIN - chrome).max(60.0);

    let mut keep_open = true;
    let mut outcome = Outcome::default();
    let window = egui::Window::new(tx.t("session.new_title"))
        .id(id)
        .open(&mut keep_open)
        .collapsible(false)
        .resizable(false)
        .movable(false)
        .min_width(NEW_SESSION_W)
        .max_width(NEW_SESSION_W);
    let window = match *left_top {
        Some(pos) => window.current_pos(pos),
        None => window.anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]),
    };
    let shown = window.show(ctx, |ui| {
        outcome = form_ui(ui, tx, form, body_max_h, actions, &mut layout);
    });
    layout.window = shown.as_ref().map(|r| r.response.rect);
    if let Some(rect) = layout.window {
        let measured = (rect.height() - layout.body_h).max(0.0);
        ctx.data_mut(|d| d.insert_temp(chrome_id, measured));
    }
    if left_top.is_none()
        && let Some(r) = shown
        && let Some(before) = size_before
        && (r.response.rect.size() - before).length() < 0.5
    {
        *left_top = Some(r.response.rect.min);
    }

    if outcome.restart {
        match restart_step(open_sessions) {
            RestartStep::Now => actions.push(Action::RestartElevated),
            RestartStep::Ask => form.restart_asking = true,
        }
    }
    if form.restart_asking {
        restart_confirm(ctx, tx, open_sessions, form, actions, &mut layout);
    }
    if !keep_open || outcome.opened || outcome.cancelled {
        *open = false;
        form.restart_asking = false;
    }
    layout
}

/// "N tabs and their logs will be closed. Continue?" [Cancel] [Restart] (ARCHITECTURE §12.3). The
/// restart itself (ARCHITECTURE §10.2) is the app's.
fn restart_confirm(
    ctx: &egui::Context,
    tx: Texts,
    tabs: usize,
    form: &mut NewSessionForm,
    actions: &mut Vec<Action>,
    layout: &mut NewSessionLayout,
) {
    let n = tabs as u64;
    let text = tx.tf(
        &count_key("session.restart_confirm", n),
        &[("count", &n.to_string())],
    );
    let modal = egui::Modal::new(egui::Id::unique("sockworker_restart_confirm")).show(ctx, |ui| {
        ui.set_max_width(360.0);
        ui.label(RichText::new(tx.t("session.restart_admin")).heading());
        ui.add_space(6.0);
        let text = ui.add(egui::Label::new(text).wrap()).rect;
        ui.add_space(10.0);
        let (go, cancel) = right_row(ui, |ui| {
            let go = primary_button(ui, true, tx.t("session.restart_go"));
            (go, ui.button(tx.t("session.cancel")))
        });
        (text, go, cancel)
    });
    let (text, go, cancel) = &modal.inner;
    layout.control("confirm", modal.response.rect);
    layout.control("confirm.text", *text);
    layout.control("confirm.go", go.rect);
    layout.control("confirm.cancel", cancel.rect);
    if go.clicked() {
        actions.push(Action::RestartElevated);
        form.restart_asking = false;
    } else if cancel.clicked() || modal.should_close() {
        form.restart_asking = false;
    }
}

/// The window's content: the kind grid, the form of the chosen kind (scrolling when the app
/// window is small) and the bottom row.
fn form_ui(
    ui: &mut egui::Ui,
    tx: Texts,
    form: &mut NewSessionForm,
    body_max_h: f32,
    actions: &mut Vec<Action>,
    layout: &mut NewSessionLayout,
) -> Outcome {
    let width = ui.available_width();
    kind_grid(ui, tx, form, width, layout);
    ui.add_space(8.0);

    let result = form.build();
    let errors: &[(Field, FieldError)] = match &result {
        Ok(_) => &[],
        Err(e) => e,
    };
    let err = |f: Field| errors.iter().find(|(x, _)| *x == f).map(|(_, e)| *e);
    let grid = form_grid(ui, tx, width);
    let mut restart = false;
    let body = egui::ScrollArea::vertical()
        .id_salt("sockworker_new_session_body")
        .max_height(body_max_h)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            let mut fc = FormCtx {
                tx,
                grid,
                err: &err,
                layout: &mut *layout,
            };
            if new_kinds::is_extended(form.kind) {
                restart = new_kinds::fields_ui(ui, &mut fc, form, actions);
            } else {
                basic_rows(ui, &mut fc, form);
            }
            if form.kind.has_socket_ttl() {
                advanced_ui(ui, &mut fc, form);
            }
        });
    layout.body_h = body.inner_rect.height();
    layout.scrolls = body.content_size.y > body.inner_rect.height() + 0.5;

    let blocked = new_kinds::open_block(tx, form);
    let (opened, cancelled) = open_row(ui, tx, &result, blocked, actions, layout);
    Outcome {
        opened,
        cancelled,
        restart,
    }
}

/// The kinds as one segment control of 4 × 2 equal cells (ARCHITECTURE §12.3). A kind that is not
/// fully available here keeps its warning mark, at the right of its cell, with the reason as the
/// cell's tooltip ("needs administrator rights" for raw IP and capture without them).
fn kind_grid(
    ui: &mut egui::Ui,
    tx: Texts,
    form: &mut NewSessionForm,
    width: f32,
    layout: &mut NewSessionLayout,
) {
    let marks: Vec<Option<String>> = KIND_ORDER
        .iter()
        .map(|k| new_kinds::kind_mark(tx, *k, form.ext.cap_iface.as_deref(), &form.env))
        .collect();
    let choices: Vec<Choice<'_, KindChoice>> = KIND_ORDER
        .iter()
        .zip(&marks)
        .map(|(k, mark)| {
            let c = Choice::new(*k, tx.t(k.key()));
            match mark {
                Some(tip) => c.tooltip(tip),
                None => c,
            }
        })
        .collect();
    let cell_w = (width / 4.0).floor();
    let seg = segmented_grid(
        ui,
        "sockworker_new_session_kind",
        &mut form.kind,
        &choices,
        4,
        Some(cell_w),
    );
    let warn = ui.visuals().warn_fg_color;
    let pad = ui.spacing().button_padding.x;
    for ((cell, mark), kind) in seg.cells.iter().zip(&marks).zip(KIND_ORDER) {
        let text_w = text_width(ui, tx.t(kind.key()), TextStyle::Button);
        layout
            .kind_texts
            .push(Rect::from_center_size(cell.center(), vec2(text_w, 1.0)));
        if mark.is_some() {
            let galley = WidgetText::from(icon_text(Icon::TriangleAlert, ICON_INLINE_SMALL))
                .into_galley(
                    ui,
                    Some(TextWrapMode::Extend),
                    f32::INFINITY,
                    TextStyle::Button,
                );
            let size = galley.size();
            let pos = egui::pos2(cell.right() - pad - size.x, cell.center().y - size.y / 2.0);
            layout.kind_marks.push(Rect::from_min_size(pos, size));
            ui.painter().galley(pos, galley, warn);
        }
    }
    layout.kinds = seg.cells;
}

/// The label and input columns of the form for `width` (ARCHITECTURE §12.3): the labels as wide as
/// the widest label of every kind in this language, the inputs the rest.
pub(super) fn form_grid(ui: &egui::Ui, tx: Texts, width: f32) -> FormGrid {
    let labels: Vec<&str> = FORM_LABELS.iter().map(|k| tx.t(k)).collect();
    let label_w = FormGrid::label_width_for(ui, &labels);
    FormGrid::new(
        label_w,
        (width - label_w - ui.spacing().item_spacing.x).floor(),
    )
}

/// What the rows of the new-session form share.
pub(super) struct FormCtx<'a> {
    pub tx: Texts,
    pub grid: FormGrid,
    pub err: &'a dyn Fn(Field) -> Option<FieldError>,
    pub layout: &'a mut NewSessionLayout,
}

/// A text row of the form: the label's key and the field it checks, with an optional term
/// tooltip, unit, placeholder and hint under the input (all dictionary keys).
#[derive(Clone, Copy, Debug)]
pub(super) struct TextRow {
    key: &'static str,
    field: Field,
    tip: Option<&'static str>,
    unit: Option<&'static str>,
    placeholder: Option<&'static str>,
    hint: Option<&'static str>,
}

impl TextRow {
    pub(super) fn new(key: &'static str, field: Field) -> Self {
        TextRow {
            key,
            field,
            tip: None,
            unit: None,
            placeholder: None,
            hint: None,
        }
    }

    /// The term tooltip of the label (ARCHITECTURE §12.3).
    pub(super) fn tip(mut self, key: &'static str) -> Self {
        self.tip = Some(key);
        self
    }

    /// A unit right after the input, e.g. "ms" (ARCHITECTURE §12.3).
    pub(super) fn unit(mut self, key: &'static str) -> Self {
        self.unit = Some(key);
        self
    }

    /// The weak text inside the empty input.
    pub(super) fn placeholder(mut self, key: &'static str) -> Self {
        self.placeholder = Some(key);
        self
    }

    /// A weak line under the input.
    pub(super) fn hint(mut self, key: &'static str) -> Self {
        self.hint = Some(key);
        self
    }
}

/// Where a text row's label, field and error text ended up.
pub(super) struct RowRects {
    label: Rect,
    edit: Rect,
    error: Option<Rect>,
}

impl RowRects {
    /// Adds the label, the field and (when shown) the error under the three names.
    pub(super) fn push_to(&self, parts: &mut Vec<(&'static str, Rect)>, names: [&'static str; 3]) {
        let [label, edit, error] = names;
        parts.push((label, self.label));
        parts.push((edit, self.edit));
        if let Some(e) = self.error {
            parts.push((error, e));
        }
    }
}

impl FormCtx<'_> {
    /// A label, a text field (red border when wrong), its unit, then its error and hint under it.
    pub(super) fn text(&mut self, ui: &mut egui::Ui, row: TextRow, value: &mut String) -> RowRects {
        let tx = self.tx;
        let error = (self.err)(row.field);
        let placeholder = row.placeholder.map_or("", |k| tx.t(k));
        let r = self.grid.row(
            ui,
            tx.t(row.key),
            row.tip.map(|k| tx.t(k)),
            row.unit.map(|k| tx.t(k)),
            |ui| text_input(ui, value, placeholder, error.is_some()),
        );
        self.note_row(row.key, r.input);
        let error = error.map(|e| self.error(ui, &e.text_in(tx)).rect);
        if let Some(h) = row.hint {
            self.hint(ui, tx.t(h));
        }
        RowRects {
            label: r.label.rect,
            edit: r.inner.rect,
            error,
        }
    }

    /// A label and a segment control ("pick one", ARCHITECTURE §12.12).
    pub(super) fn choice<T: PartialEq + Copy>(
        &mut self,
        ui: &mut egui::Ui,
        key: &'static str,
        tip: Option<&'static str>,
        value: &mut T,
        choices: &[Choice<'_, T>],
    ) {
        let tx = self.tx;
        let r = self
            .grid
            .row(ui, tx.t(key), tip.map(|k| tx.t(k)), None, |ui| {
                segmented(ui, ("sockworker_new_session_choice", key), value, choices)
            });
        self.note_row(key, r.input);
    }

    /// A label and any input (e.g. a combo box) in the input column.
    pub(super) fn custom<R>(
        &mut self,
        ui: &mut egui::Ui,
        key: &'static str,
        add: impl FnOnce(&mut egui::Ui) -> R,
    ) -> R {
        let r = self.grid.row(ui, self.tx.t(key), None, None, add);
        self.note_row(key, r.input);
        r.inner
    }

    /// A check box in the input column, its term tooltip on hover.
    pub(super) fn check(
        &mut self,
        ui: &mut egui::Ui,
        key: &str,
        tip: Option<&'static str>,
        value: &mut bool,
    ) -> egui::Response {
        let tx = self.tx;
        self.below(ui, |ui| {
            let r = ui.checkbox(value, tx.t(key));
            match tip {
                Some(k) => r.on_hover_text(tx.t(k)),
                None => r,
            }
        })
    }

    /// Something under the input column, on the inputs' starting line (`FormGrid::below`).
    pub(super) fn below<R>(&self, ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
        self.grid.below(ui, add)
    }

    /// A small wrapped line under the input column.
    fn small_line(&self, ui: &mut egui::Ui, text: RichText) -> egui::Response {
        self.below(ui, |ui| ui.add(egui::Label::new(text.small()).wrap()))
    }

    /// A weak line under the input column (ARCHITECTURE §12.12).
    pub(super) fn hint(&self, ui: &mut egui::Ui, text: &str) -> egui::Response {
        self.small_line(ui, RichText::new(text).weak())
    }

    /// A warning under the input column: small, orange, wrapped (ARCHITECTURE §12.12).
    pub(super) fn warn(&self, ui: &mut egui::Ui, text: &str) -> egui::Response {
        let color = ui.visuals().warn_fg_color;
        self.small_line(ui, RichText::new(text).color(color))
    }

    /// A field error under the input column: small, error color.
    fn error(&self, ui: &mut egui::Ui, text: &str) -> egui::Response {
        let color = ui.visuals().error_fg_color;
        self.small_line(ui, RichText::new(text).color(color))
    }

    /// The error of `field`, if any, under the input column.
    pub(super) fn error_of(&self, ui: &mut egui::Ui, field: Field) {
        if let Some(e) = (self.err)(field) {
            self.error(ui, &e.text_in(self.tx));
        }
    }

    fn note_row(&mut self, key: &'static str, input: Rect) {
        self.layout.inputs.push((key, input));
    }
}

/// The fields of the TCP client, TCP server and UDP (ARCHITECTURE §12.3).
fn basic_rows(ui: &mut egui::Ui, fc: &mut FormCtx<'_>, form: &mut NewSessionForm) {
    match form.kind {
        KindChoice::Client => {
            fc.text(
                ui,
                TextRow::new("session.host", Field::Host),
                &mut form.host,
            );
            fc.text(
                ui,
                TextRow::new("session.port", Field::Port),
                &mut form.client_port,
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
        KindChoice::Server => {
            bind_rows(ui, fc, &mut form.server_bind);
            fc.text(
                ui,
                TextRow::new("session.port", Field::Port),
                &mut form.server_port,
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
        }
        KindChoice::Udp => {
            bind_rows(ui, fc, &mut form.udp_bind);
            fc.text(
                ui,
                TextRow::new("session.port", Field::Port),
                &mut form.udp_port,
            );
            fc.check(ui, "session.broadcast", None, &mut form.broadcast);
        }
        // Drawn by `new_kinds::fields_ui`.
        KindChoice::TlsClient
        | KindChoice::TlsServer
        | KindChoice::Ping
        | KindChoice::RawIp
        | KindChoice::Capture => {}
    }
}

/// The bind address of a server or UDP, the weak "127.0.0.1 is this computer only" line under it,
/// and for any address (0.0.0.0, ::) the firewall note (ARCHITECTURE §12.3).
pub(super) fn bind_rows(ui: &mut egui::Ui, fc: &mut FormCtx<'_>, bind: &mut String) {
    fc.text(
        ui,
        TextRow::new("session.bind", Field::Bind).hint("session.bind_hint"),
        bind,
    );
    if is_any_address(bind) {
        let text = fc.tx.t("session.firewall_hint");
        fc.warn(ui, text);
    }
}

/// The collapsed "advanced" part, in the same columns as the form (ARCHITECTURE §12.3): for the TLS
/// client its SNI, versions, ALPN, certificate, time limit and TCP_NODELAY, then TTL, then the
/// local address and port of a client.
fn advanced_ui(ui: &mut egui::Ui, fc: &mut FormCtx<'_>, form: &mut NewSessionForm) {
    let tx = fc.tx;
    let client = form.kind.is_client();
    let tls = form.kind == KindChoice::TlsClient;
    let mut fields = vec![Field::Ttl];
    if client {
        fields.extend([Field::LocalIp, Field::LocalPort]);
    }
    if tls {
        fields.extend(new_kinds::TLS_CLIENT_ADVANCED);
    }
    let advanced_error = fields.iter().any(|f| (fc.err)(*f).is_some());
    // A value kept in Settings is shown, not hidden under the header; a wrong advanced field keeps
    // the header open, so the red field that blocks "Open" is visible.
    let filled = |s: &str| !s.trim().is_empty();
    let local_set = client && (filled(&form.local_ip) || filled(&form.local_port));
    let tls_set = tls && new_kinds::tls_client_advanced_set(&form.ext);
    ui.add_space(4.0);
    let advanced = egui::CollapsingHeader::new(tx.t("session.advanced"))
        .id_salt("sockworker_new_session_advanced")
        .default_open(advanced_error || local_set || tls_set)
        .open(advanced_error.then_some(true))
        .show_unindented(ui, |ui| {
            if tls {
                new_kinds::tls_client_advanced(ui, fc, form);
            }
            fc.text(
                ui,
                TextRow::new("session.ttl", Field::Ttl)
                    .tip("session.tip_ttl")
                    .hint("session.ttl_hint"),
                &mut form.ttl,
            );
            if client {
                let r = fc.text(
                    ui,
                    TextRow::new("session.local_ip", Field::LocalIp)
                        .placeholder("session.local_auto"),
                    &mut form.local_ip,
                );
                r.push_to(
                    &mut fc.layout.parts,
                    ["local_ip.label", "local_ip.edit", "local_ip.error"],
                );
                let r = fc.text(
                    ui,
                    TextRow::new("session.local_port", Field::LocalPort)
                        .placeholder("session.local_auto"),
                    &mut form.local_port,
                );
                r.push_to(
                    &mut fc.layout.parts,
                    ["local_port.label", "local_port.edit", "local_port.error"],
                );
                let hint = fc.hint(ui, tx.t("session.local_hint")).rect;
                fc.layout.parts.push(("local_hint", hint));
            }
        });
    fc.layout.advanced = Some(advanced.header_response.id);
}

/// The bottom row, at the right: [Cancel] [Open] (ARCHITECTURE §12.3). "Open" is the primary
/// button; it is off while a field is wrong or the kind cannot be opened here, and says why on
/// hover. Returns whether the session was opened, and whether the window was cancelled.
fn open_row(
    ui: &mut egui::Ui,
    tx: Texts,
    result: &Result<SessionKind, Vec<(Field, FieldError)>>,
    blocked: Option<String>,
    actions: &mut Vec<Action>,
    layout: &mut NewSessionLayout,
) -> (bool, bool) {
    ui.add_space(8.0);
    let enabled = result.is_ok() && blocked.is_none();
    let why = match &blocked {
        Some(reason) => tx.tf("session.open_blocked", &[("reason", reason)]),
        None => tx.t("session.open_disabled").to_owned(),
    };
    right_row(ui, |ui| {
        let label = icon_label(ui, Icon::Play, ICON_INLINE, tx.t("session.open"));
        let open = primary_button(ui, enabled, label).on_disabled_hover_text(why);
        layout.parts.push(("open", open.rect));
        let mut opened = false;
        if enabled
            && open.clicked()
            && let Ok(kind) = result
        {
            actions.push(Action::OpenSession(kind.clone()));
            opened = true;
        }
        let cancel = ui.button(tx.t("session.cancel"));
        layout.control("cancel", cancel.rect);
        (opened, cancel.clicked())
    })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, SystemTime};

    use super::*;
    use crate::infra::run_frame;
    use sock_core::{ConnId, CoreError, ErrorCode, Event};

    fn client(host: &str, port: u16) -> SessionKind {
        SessionKind::TcpClient(TcpClientConfig {
            host: host.into(),
            port,
            connect_timeout_ms: 5000,
            nodelay: false,
            ttl: None,
            local_ip: None,
            local_port: 0,
        })
    }

    fn v4(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    fn form(kind: KindChoice) -> NewSessionForm {
        NewSessionForm::from_settings(&Settings::default(), kind)
    }

    /// Tab names in English, from the dictionary table (no process-wide language switch).
    fn tab_name(kind: &SessionKind) -> String {
        tab_name_in(Texts::Table(crate::i18n::session::EN), kind)
    }

    /// Always `{kind} {address}`, no arrow (ARCHITECTURE §12.2).
    #[test]
    fn tab_names_follow_the_kind() {
        assert_eq!(
            tab_name(&client("127.0.0.1", 5000)),
            "TCP client 127.0.0.1:5000"
        );
        assert_eq!(
            tab_name(&client("example.com", 80)),
            "TCP client example.com:80"
        );
        assert_eq!(tab_name(&client("::1", 5000)), "TCP client [::1]:5000");
        let server = SessionKind::TcpServer(TcpServerConfig {
            bind: v4(5000),
            max_clients: 100,
            nodelay: false,
            ttl: None,
        });
        assert_eq!(tab_name(&server), "TCP server 127.0.0.1:5000");
        let udp = SessionKind::Udp(UdpConfig {
            bind: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 6000),
            broadcast: false,
            ttl: None,
        });
        assert_eq!(tab_name(&udp), "UDP [::1]:6000");
        let ko = Texts::Table(crate::i18n::session::KO);
        assert_eq!(tab_name_in(ko, &server), "TCP 서버 127.0.0.1:5000");
        assert_eq!(
            tab_name_in(ko, &client("127.0.0.1", 5000)),
            "TCP 클라이언트 127.0.0.1:5000"
        );
        assert_eq!(tab_name_in(ko, &udp), "UDP [::1]:6000");
        assert_eq!(kind_icon(&udp), Icon::Radio);
        assert_eq!(kind_icon(&server), Icon::Server);
        assert_eq!(kind_icon(&client("a", 1)), Icon::Monitor);
    }

    #[test]
    fn dot_follows_the_state() {
        let failed = CoreError {
            code: ErrorCode::Io,
            message: "m".into(),
        };
        assert_eq!(Dot::of(&SessionState::Opening), Dot::Opening);
        assert_eq!(Dot::of(&SessionState::Open { local: v4(1) }), Dot::Open);
        for reason in [CloseReason::ByUser, CloseReason::ByPeer] {
            assert_eq!(Dot::of(&SessionState::Closed { reason }), Dot::Closed);
        }
        assert_eq!(
            Dot::of(&SessionState::Closed {
                reason: CloseReason::Failed(failed)
            }),
            Dot::Failed
        );
        let colors = [Dot::Open, Dot::Opening, Dot::Closed, Dot::Failed].map(Dot::color);
        for (i, a) in colors.iter().enumerate() {
            for b in &colors[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn form_starts_from_settings() {
        let s = Settings {
            client_host: "example.com".into(),
            client_port: 7,
            udp_broadcast: true,
            nodelay: true,
            ..Settings::default()
        };
        let f = NewSessionForm::from_settings(&s, KindChoice::Udp);
        assert_eq!(f.kind, KindChoice::Udp);
        assert_eq!(f.host, "example.com");
        assert_eq!(f.client_port, "7");
        assert_eq!(f.connect_timeout_ms, "5000");
        assert_eq!(f.server_bind, "127.0.0.1");
        assert_eq!(f.max_clients, "100");
        assert_eq!(f.udp_port, "6000");
        assert!(f.broadcast && f.nodelay);
        assert_eq!(f.ttl, "");
    }

    #[test]
    fn default_form_builds_each_kind() {
        assert_eq!(
            form(KindChoice::Client).build(),
            Ok(client("127.0.0.1", 5000))
        );
        assert_eq!(
            form(KindChoice::Server).build(),
            Ok(SessionKind::TcpServer(TcpServerConfig {
                bind: v4(5000),
                max_clients: 100,
                nodelay: false,
                ttl: None,
            }))
        );
        assert_eq!(
            form(KindChoice::Udp).build(),
            Ok(SessionKind::Udp(UdpConfig {
                bind: v4(6000),
                broadcast: false,
                ttl: None,
            }))
        );
    }

    #[test]
    fn client_host_is_normalized() {
        let mut f = form(KindChoice::Client);
        for (typed, stored) in [
            ("[::1]", "::1"),
            (" ::1 ", "::1"),
            ("  example.com ", "example.com"),
            ("127.0.0.1", "127.0.0.1"),
            ("localhost", "localhost"),
        ] {
            f.host = typed.into();
            match f.build() {
                Ok(SessionKind::TcpClient(c)) => assert_eq!(c.host, stored, "{typed:?}"),
                other => panic!("{typed:?}: {other:?}"),
            }
        }
        assert_eq!(normalize_host("[::1]"), "::1");
        assert_eq!(normalize_host(" my-host "), "my-host");
    }

    #[test]
    fn wrong_client_fields_are_reported() {
        let mut f = form(KindChoice::Client);
        f.host = "my host".into();
        f.client_port = "65536".into();
        f.connect_timeout_ms = "99".into();
        f.ttl = "256".into();
        assert_eq!(
            f.build(),
            Err(vec![
                (Field::Host, FieldError::BadHost),
                (Field::Port, FieldError::BadPort),
                (
                    Field::ConnectTimeout,
                    FieldError::Range {
                        min: CONNECT_TIMEOUT_MS_MIN,
                        max: CONNECT_TIMEOUT_MS_MAX
                    }
                ),
                (
                    Field::Ttl,
                    FieldError::Range {
                        min: TTL_MIN,
                        max: TTL_MAX
                    }
                ),
            ])
        );
        f.host = " ".into();
        f.client_port = "80".into();
        f.connect_timeout_ms = "abc".into();
        f.ttl = "0".into();
        assert_eq!(
            f.build(),
            Err(vec![
                (Field::Host, FieldError::Empty),
                (
                    Field::ConnectTimeout,
                    FieldError::Range {
                        min: CONNECT_TIMEOUT_MS_MIN,
                        max: CONNECT_TIMEOUT_MS_MAX
                    }
                ),
                (
                    Field::Ttl,
                    FieldError::Range {
                        min: TTL_MIN,
                        max: TTL_MAX
                    }
                ),
            ])
        );
    }

    #[test]
    fn edge_values_are_accepted() {
        let mut f = form(KindChoice::Client);
        f.connect_timeout_ms = "100".into();
        f.ttl = " 255 ".into();
        f.client_port = "65535".into();
        f.nodelay = true;
        assert_eq!(
            f.build(),
            Ok(SessionKind::TcpClient(TcpClientConfig {
                host: "127.0.0.1".into(),
                port: 65535,
                connect_timeout_ms: 100,
                nodelay: true,
                ttl: Some(255),
                local_ip: None,
                local_port: 0,
            }))
        );
        let mut f = form(KindChoice::Server);
        f.server_bind = "[::1]".into();
        f.server_port = "0".into();
        f.max_clients = "1000".into();
        f.ttl = "1".into();
        assert_eq!(
            f.build(),
            Ok(SessionKind::TcpServer(TcpServerConfig {
                bind: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
                max_clients: 1000,
                nodelay: false,
                ttl: Some(1),
            }))
        );
    }

    #[test]
    fn wrong_server_and_udp_fields_are_reported() {
        let mut f = form(KindChoice::Server);
        f.server_bind = "localhost".into();
        f.server_port = "".into();
        f.max_clients = "0".into();
        assert_eq!(
            f.build(),
            Err(vec![
                (Field::Bind, FieldError::BadIp),
                (Field::Port, FieldError::Empty),
                (
                    Field::MaxClients,
                    FieldError::Range {
                        min: MAX_CLIENTS_MIN,
                        max: MAX_CLIENTS_MAX
                    }
                ),
            ])
        );
        let mut f = form(KindChoice::Udp);
        f.udp_bind = "1.2.3".into();
        f.udp_port = "-1".into();
        assert_eq!(
            f.build(),
            Err(vec![
                (Field::Bind, FieldError::BadIp),
                (Field::Port, FieldError::BadPort),
            ])
        );
        // Fields of the other kinds do not count.
        f.udp_bind = "127.0.0.1".into();
        f.udp_port = "6000".into();
        f.host = "bad host".into();
        f.max_clients = "x".into();
        assert!(f.build().is_ok());
    }

    #[test]
    fn any_address_is_detected() {
        assert!(is_any_address("0.0.0.0"));
        assert!(is_any_address(" :: "));
        assert!(is_any_address("[::]"));
        assert!(!is_any_address("127.0.0.1"));
        assert!(!is_any_address("::1"));
        assert!(!is_any_address("nonsense"));
    }

    #[test]
    fn remember_puts_the_values_into_settings() {
        let mut s = Settings::default();
        remember(
            &mut s,
            &SessionKind::TcpClient(TcpClientConfig {
                host: "::1".into(),
                port: 7,
                connect_timeout_ms: 300,
                nodelay: true,
                ttl: Some(9),
                local_ip: None,
                local_port: 0,
            }),
        );
        assert_eq!(
            (s.client_host.as_str(), s.client_port, s.connect_timeout_ms),
            ("::1", 7, 300)
        );
        assert!(s.nodelay);
        remember(
            &mut s,
            &SessionKind::TcpServer(TcpServerConfig {
                bind: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8),
                max_clients: 3,
                nodelay: false,
                ttl: None,
            }),
        );
        assert_eq!(
            (s.server_bind.as_str(), s.server_port, s.max_clients),
            ("::1", 8, 3)
        );
        assert!(!s.nodelay);
        remember(
            &mut s,
            &SessionKind::Udp(UdpConfig {
                bind: v4(9),
                broadcast: true,
                ttl: Some(4),
            }),
        );
        assert_eq!((s.udp_bind.as_str(), s.udp_port), ("127.0.0.1", 9));
        assert!(s.udp_broadcast);
        // The form made from it gives the same session back (TTL aside).
        let f = NewSessionForm::from_settings(&s, KindChoice::Client);
        assert_eq!(
            f.build(),
            Ok(SessionKind::TcpClient(TcpClientConfig {
                host: "::1".into(),
                port: 7,
                connect_timeout_ms: 300,
                nodelay: false,
                ttl: None,
                local_ip: None,
                local_port: 0,
            }))
        );
    }

    fn ctx() -> egui::Context {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        ctx
    }

    #[test]
    fn the_window_draws_every_kind_and_errors() {
        let ctx = ctx();
        let mut actions = Vec::new();
        for kind in [KindChoice::Client, KindChoice::Server, KindChoice::Udp] {
            let mut f = form(kind);
            let mut open = true;
            let mut pos = None;
            for _ in 0..2 {
                run_frame(&ctx, |ui| {
                    new_session_window(ui.ctx(), &mut f, &mut open, &mut pos, 0, &mut actions)
                });
            }
            f.host = "bad host".into();
            f.server_bind = "0.0.0.0".into();
            f.udp_bind = "::".into();
            f.ttl = "999".into();
            run_frame(&ctx, |ui| {
                new_session_window(ui.ctx(), &mut f, &mut open, &mut pos, 0, &mut actions)
            });
            assert!(open);
        }
        assert!(actions.is_empty());
    }

    fn sized_input(w: f32, h: f32, events: Vec<egui::Event>) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(w, h),
            )),
            events,
            ..Default::default()
        }
    }

    /// The window opens centered; when error texts make it taller or shorter, or another kind is
    /// chosen, its left top corner stays put. Opening it again (the app clears the place) centers
    /// it again (ARCHITECTURE §12.3).
    #[test]
    fn the_new_session_window_keeps_its_place() {
        let ctx = ctx();
        let (w, h) = (1100.0, 720.0);
        let mut f = form(KindChoice::Client);
        let mut open = true;
        let mut pos = None;
        let mut actions = Vec::new();
        let mut frames = |f: &mut NewSessionForm, pos: &mut Option<egui::Pos2>| {
            for _ in 0..3 {
                let mut out = ctx.run_ui(sized_input(w, h, Vec::new()), |ui| {
                    new_session_window(ui.ctx(), f, &mut open, pos, 0, &mut actions)
                });
                out.textures_delta.clear();
            }
            egui::AreaState::load(&ctx, new_session_window_id())
                .unwrap()
                .rect()
        };
        let first = frames(&mut f, &mut pos);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(w, h));
        assert!(
            (first.center() - screen.center()).length() < 2.0,
            "centered when opened: {first:?}"
        );
        assert_eq!(pos, Some(first.min));

        f.host = "bad host".into();
        f.client_port = "x".into();
        f.connect_timeout_ms = "1".into();
        let taller = frames(&mut f, &mut pos);
        assert!(taller.height() > first.height() + 10.0, "{taller:?}");
        assert_eq!(taller.min, first.min, "the left top stays");

        f.kind = KindChoice::Udp;
        let udp = frames(&mut f, &mut pos);
        assert_ne!(udp.height(), taller.height());
        assert_eq!(udp.min, first.min);

        let mut fixed = form(KindChoice::Client);
        let back = frames(&mut fixed, &mut pos);
        assert_eq!(back.min, first.min);
        assert!((back.height() - first.height()).abs() < 0.5);

        // Opened again with another kind: centered for its own size.
        pos = None;
        let mut server = form(KindChoice::Server);
        server.max_clients = "0".into();
        let again = frames(&mut server, &mut pos);
        assert!(
            (again.center() - screen.center()).length() < 2.0,
            "{again:?}"
        );
        assert_eq!(pos, Some(again.min));
        assert!(actions.is_empty());
    }

    fn client_session(m: &mut Model, port: u16) -> SessionId {
        match m.open_session(client("127.0.0.1", port)) {
            sock_core::Command::Open { session, .. } => session,
            other => panic!("{other:?}"),
        }
    }

    /// The active tab is scrolled into view when it changes, the vertical wheel scrolls the strip
    /// sideways, and the scroll bar has its own space under the tab texts (ARCHITECTURE §12.2).
    #[test]
    fn tabs_follow_the_active_tab_and_the_wheel() {
        let ctx = ctx();
        let (w, h) = (crate::consts::WINDOW_MIN_W, 480.0);
        let mut m = Model::new(1 << 20);
        let mut actions = Vec::new();
        let mut frame = |m: &Model, events: Vec<egui::Event>| {
            let mut layout = None;
            let mut out = ctx.run_ui(sized_input(w, h, events), |ui| {
                egui::Panel::top("tabs_test").show(ui, |ui| {
                    layout = Some(tabs(ui, m, &mut actions));
                });
            });
            out.textures_delta.clear();
            layout.unwrap()
        };
        let settle = |frame: &mut dyn FnMut(&Model, Vec<egui::Event>) -> TabsLayout, m: &Model| {
            let mut l = frame(m, Vec::new());
            // The scroll is animated; time moves by egui's predicted frame time.
            for _ in 0..60 {
                l = frame(m, Vec::new());
            }
            l
        };
        let visible = |l: &TabsLayout, i: usize| {
            let r = l.tabs[i];
            r.min.x + 0.5 >= l.inner.min.x && r.max.x <= l.inner.max.x + 0.5
        };

        let mut ids = Vec::new();
        for n in 0..14u16 {
            ids.push(client_session(&mut m, 5000 + n));
            let l = settle(&mut frame, &m);
            let last = ids.len() - 1;
            assert_eq!(m.active, Some(ids[last]));
            assert!(
                visible(&l, last),
                "new tab {n} is in view: {:?}",
                l.tabs[last]
            );
        }
        let l = settle(&mut frame, &m);
        assert!(
            l.tabs[0].min.x < l.inner.min.x,
            "the strip overflows and the first tab is scrolled away (else the test proves nothing)"
        );
        assert!(l.offset_x > 0.0);
        // The bar has its own space: the tabs end above it.
        let bar = egui::style::ScrollStyle::solid();
        assert!(
            l.outer.max.y - l.inner.max.y >= bar.bar_width,
            "room for the bar: {l:?}",
            l = (l.outer, l.inner)
        );
        for r in &l.tabs {
            assert!(r.max.y <= l.inner.max.y + 0.5, "{r:?} vs {:?}", l.inner);
        }

        // Choosing the first tab brings it back into view.
        m.active = Some(ids[0]);
        let l = settle(&mut frame, &m);
        assert!(visible(&l, 0), "{:?}", l.tabs[0]);
        assert!(l.offset_x < 1.0, "{}", l.offset_x);

        // The vertical wheel over the strip scrolls it sideways.
        let over = l.inner.center();
        let wheel = vec![
            egui::Event::PointerMoved(over),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, -120.0),
                phase: egui::TouchPhase::Move,
                source: egui::MouseWheelSource::Wheel,
                modifiers: egui::Modifiers::NONE,
            },
        ];
        frame(&m, wheel);
        let mut l = frame(&m, vec![egui::Event::PointerMoved(over)]);
        for _ in 0..60 {
            l = frame(&m, vec![egui::Event::PointerMoved(over)]);
        }
        assert!(
            l.offset_x > 20.0,
            "the wheel scrolled sideways: {}",
            l.offset_x
        );
        // The active tab did not change, so nothing pulls the strip back.
        assert_eq!(m.active, Some(ids[0]));
        assert!(actions.is_empty());
    }

    #[test]
    fn toolbar_tabs_and_conn_list_draw() {
        let ctx = ctx();
        let mut m = Model::new(1 << 20);
        let mut actions = Vec::new();
        run_frame(&ctx, |ui| {
            toolbar(ui, &m, &mut actions);
            empty(ui, &mut actions);
        });
        let id = match m.open_session(SessionKind::TcpServer(TcpServerConfig {
            bind: v4(5000),
            max_clients: 100,
            nodelay: false,
            ttl: None,
        })) {
            sock_core::Command::Open { session, .. } => session,
            other => panic!("{other:?}"),
        };
        m.open_session(client("::1", 1));
        m.apply(Event::SessionState {
            session: id,
            state: SessionState::Open { local: v4(5000) },
            at: SystemTime::now(),
        });
        m.apply(Event::ConnOpened {
            session: id,
            conn: ConnId(3),
            peer: v4(50311),
            local: v4(5000),
            at: SystemTime::now(),
        });
        let s = m.session(id).unwrap();
        let out = run_frame(&ctx, |ui| {
            toolbar(ui, &m, &mut actions);
            tabs(ui, &m, &mut actions);
            crate::features::panel::conn_list(ui, s, &mut actions);
        });
        let delay = out.viewport_output.values().next().unwrap().repaint_delay;
        assert!(
            delay <= Duration::from_secs(1),
            "the connection time asks for a repaint: {delay:?}"
        );
        assert!(actions.is_empty());
    }

    // ---------------------------------------------------------------------------------------------
    // Local (outgoing) address and port of the TCP client (ARCHITECTURE §12.3)
    // ---------------------------------------------------------------------------------------------

    type Built = Result<(Option<IpAddr>, u16), Vec<(Field, FieldError)>>;

    /// The local address and port of the client the form builds.
    fn local_of(f: &NewSessionForm) -> Built {
        match f.build()? {
            SessionKind::TcpClient(c) => Ok((c.local_ip, c.local_port)),
            other => panic!("{other:?}"),
        }
    }

    fn client_form(host: &str, local_ip: &str, local_port: &str) -> NewSessionForm {
        NewSessionForm {
            host: host.into(),
            local_ip: local_ip.into(),
            local_port: local_port.into(),
            ..form(KindChoice::Client)
        }
    }

    const LO4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const LO6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

    #[test]
    fn local_fields_fill_the_client_config() {
        let ok: [(&str, &str, &str, Option<IpAddr>, u16); 9] = [
            // Both empty: nothing is bound before connecting.
            ("127.0.0.1", "", "", None, 0),
            ("127.0.0.1", "  ", " ", None, 0),
            // Address only, port only, both.
            ("127.0.0.1", "127.0.0.1", "", Some(LO4), 0),
            ("127.0.0.1", "", "40000", None, 40000),
            ("127.0.0.1", "127.0.0.1", "40000", Some(LO4), 40000),
            // Spaces, brackets and the edges of the port range.
            ("::1", " [::1] ", " 1 ", Some(LO6), 1),
            ("[::1]", "::1", "65535", Some(LO6), 65535),
            // A host name is not checked against the local family (the engine decides).
            ("localhost", "::1", "", Some(LO6), 0),
            ("example.com", "127.0.0.1", "40000", Some(LO4), 40000),
        ];
        for (host, ip, port, want_ip, want_port) in ok {
            assert_eq!(
                local_of(&client_form(host, ip, port)),
                Ok((want_ip, want_port)),
                "host {host:?} local {ip:?} port {port:?}"
            );
        }
        // The rest of the config is as before.
        assert_eq!(
            client_form("127.0.0.1", "127.0.0.1", "40000").build(),
            Ok(SessionKind::TcpClient(TcpClientConfig {
                host: "127.0.0.1".into(),
                port: 5000,
                connect_timeout_ms: 5000,
                nodelay: false,
                ttl: None,
                local_ip: Some(LO4),
                local_port: 40000,
            }))
        );
    }

    #[test]
    fn wrong_local_fields_block_opening() {
        let bad_ip = vec![(Field::LocalIp, FieldError::BadIp)];
        let bad_port = vec![(Field::LocalPort, FieldError::BadLocalPort)];
        let family = vec![(Field::LocalIp, FieldError::FamilyMismatch)];
        for (host, ip, port, want) in [
            ("127.0.0.1", "abc", "", &bad_ip),
            ("127.0.0.1", "1.2.3", "", &bad_ip),
            ("127.0.0.1", "[127.0.0.1]", "", &bad_ip),
            ("127.0.0.1", "", "0", &bad_port),
            ("127.0.0.1", "", "70000", &bad_port),
            ("127.0.0.1", "", "x", &bad_port),
            ("127.0.0.1", "", "-1", &bad_port),
            // The family differs from the host's IP literal.
            ("127.0.0.1", "::1", "", &family),
            ("::1", "127.0.0.1", "40000", &family),
            ("[::1]", "0.0.0.0", "", &family),
        ] {
            assert_eq!(
                local_of(&client_form(host, ip, port)),
                Err(want.clone()),
                "host {host:?} local {ip:?} port {port:?}"
            );
        }
        // Local errors come after the other fields, in screen order.
        let mut f = client_form("127.0.0.1", "abc", "0");
        f.host = "my host".into();
        f.ttl = "0".into();
        let ttl = FieldError::Range {
            min: TTL_MIN,
            max: TTL_MAX,
        };
        assert_eq!(
            f.build(),
            Err(vec![
                (Field::Host, FieldError::BadHost),
                (Field::Ttl, ttl),
                (Field::LocalIp, FieldError::BadIp),
                (Field::LocalPort, FieldError::BadLocalPort),
            ])
        );
        // A host that is not an IP literal does not make "::1" wrong.
        f.local_ip = "::1".into();
        assert_eq!(
            f.build(),
            Err(vec![
                (Field::Host, FieldError::BadHost),
                (Field::Ttl, ttl),
                (Field::LocalPort, FieldError::BadLocalPort),
            ])
        );
    }

    #[test]
    fn local_fields_count_only_for_the_client() {
        for kind in [KindChoice::Server, KindChoice::Udp] {
            let f = NewSessionForm {
                kind,
                ..client_form("127.0.0.1", "abc", "0")
            };
            assert!(f.build().is_ok(), "{kind:?}");
        }
    }

    #[test]
    fn local_fields_come_from_and_go_to_settings() {
        let d = form(KindChoice::Client);
        assert_eq!((d.local_ip.as_str(), d.local_port.as_str()), ("", ""));
        let s = Settings {
            client_local_ip: "::1".into(),
            client_local_port: 40000,
            ..Settings::default()
        };
        let f = NewSessionForm::from_settings(&s, KindChoice::Client);
        assert_eq!(
            (f.local_ip.as_str(), f.local_port.as_str()),
            ("::1", "40000")
        );

        // Opening stores them; the next window starts from them.
        let mut s = Settings::default();
        let opened = client_form("::1", "[::1]", "40000").build().unwrap();
        remember(&mut s, &opened);
        assert_eq!(
            (s.client_local_ip.as_str(), s.client_local_port),
            ("::1", 40000)
        );
        let f = NewSessionForm::from_settings(&s, KindChoice::Client);
        assert_eq!(f.build(), Ok(opened));
        // Automatic again: empty and 0.
        remember(&mut s, &client("127.0.0.1", 5000));
        assert_eq!((s.client_local_ip.as_str(), s.client_local_port), ("", 0));
        // Other kinds leave them alone.
        remember(&mut s, &opened_with_local());
        remember(
            &mut s,
            &SessionKind::Udp(UdpConfig {
                bind: v4(9),
                broadcast: false,
                ttl: None,
            }),
        );
        assert_eq!(
            (s.client_local_ip.as_str(), s.client_local_port),
            ("127.0.0.1", 1)
        );
    }

    fn opened_with_local() -> SessionKind {
        SessionKind::TcpClient(TcpClientConfig {
            host: "127.0.0.1".into(),
            port: 5000,
            connect_timeout_ms: 5000,
            nodelay: false,
            ttl: None,
            local_ip: Some(LO4),
            local_port: 1,
        })
    }

    #[test]
    fn local_error_texts_in_both_languages() {
        use crate::i18n::session::{EN, KO};
        for table in [KO, EN] {
            let tx = Texts::Table(table);
            for e in [FieldError::BadLocalPort, FieldError::FamilyMismatch] {
                let text = e.text_in(tx);
                assert!(!text.is_empty() && !text.contains('{'), "{text}");
            }
        }
        assert_eq!(
            FieldError::BadLocalPort.text_in(Texts::Table(EN)),
            "Enter a port from 1 to 65535, or leave it empty."
        );
    }

    /// Draws the window on a `w` × `h` screen until it settles; the window stays open and does
    /// nothing.
    fn settle_window(
        ctx: &egui::Context,
        (w, h): (f32, f32),
        tx: Texts,
        f: &mut NewSessionForm,
        pos: &mut Option<egui::Pos2>,
    ) -> NewSessionLayout {
        let mut open = true;
        let mut actions = Vec::new();
        let mut layout = NewSessionLayout::default();
        // The header opens with an animation; time moves by egui's predicted frame time.
        for _ in 0..30 {
            let mut out = ctx.run_ui(sized_input(w, h, Vec::new()), |ui| {
                layout = new_session_window_in(ui.ctx(), tx, f, &mut open, pos, 0, &mut actions);
            });
            out.textures_delta.clear();
        }
        assert!(open && actions.is_empty());
        layout
    }

    fn part(l: &NewSessionLayout, name: &str) -> Option<Rect> {
        l.parts.iter().find(|(n, _)| *n == name).map(|(_, r)| *r)
    }

    /// Clicking "Open" (egui input events, no window) pushes the client with the typed local
    /// address and port and closes the window.
    #[test]
    fn the_open_button_sends_the_local_values() {
        let ctx = ctx();
        let size = (1100.0, 720.0);
        let tx = Texts::Table(crate::i18n::session::EN);
        let mut f = client_form("127.0.0.1", "127.0.0.1", "40000");
        let mut pos = None;
        let l = settle_window(&ctx, size, tx, &mut f, &mut pos);
        let at = part(&l, "open").unwrap().center();
        let mut open = true;
        let mut actions = Vec::new();
        let press = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        for events in [
            vec![egui::Event::PointerMoved(at)],
            vec![press(true)],
            vec![press(false)],
        ] {
            let mut out = ctx.run_ui(sized_input(size.0, size.1, events), |ui| {
                new_session_window_in(ui.ctx(), tx, &mut f, &mut open, &mut pos, 0, &mut actions);
            });
            out.textures_delta.clear();
        }
        assert!(!open, "opening closes the window");
        match actions.as_slice() {
            [Action::OpenSession(SessionKind::TcpClient(c))] => {
                assert_eq!((c.local_ip, c.local_port), (Some(LO4), 40000));
            }
            other => panic!("{other:?}"),
        }
    }

    /// The advanced part opens by itself when the client has a local address or port (kept in
    /// Settings), and stays open while one of its fields is wrong.
    #[test]
    fn advanced_opens_for_local_values_and_errors() {
        let is_open = |f: &mut NewSessionForm, close_first: bool| {
            let ctx = ctx();
            let mut pos = None;
            let l = settle_window(
                &ctx,
                (1100.0, 720.0),
                Texts::Table(crate::i18n::session::EN),
                f,
                &mut pos,
            );
            let id = l.advanced.unwrap();
            if close_first {
                let mut s = egui::collapsing_header::CollapsingState::load_with_default_open(
                    &ctx, id, false,
                );
                s.set_open(false);
                s.store(&ctx);
                settle_window(
                    &ctx,
                    (1100.0, 720.0),
                    Texts::Table(crate::i18n::session::EN),
                    f,
                    &mut pos,
                );
            }
            egui::collapsing_header::CollapsingState::load_with_default_open(&ctx, id, false)
                .is_open()
        };
        assert!(!is_open(&mut client_form("127.0.0.1", "", ""), false));
        assert!(is_open(&mut client_form("127.0.0.1", "", "40000"), false));
        assert!(is_open(
            &mut client_form("127.0.0.1", "127.0.0.1", ""),
            false
        ));
        // Closed by the user: a wrong field opens it again.
        assert!(!is_open(
            &mut client_form("127.0.0.1", "127.0.0.1", ""),
            true
        ));
        assert!(is_open(&mut client_form("127.0.0.1", "::1", ""), true));
        assert!(is_open(&mut client_form("127.0.0.1", "", "0"), true));
        // Other kinds do not show the local fields.
        let mut udp = NewSessionForm {
            kind: KindChoice::Udp,
            ..client_form("127.0.0.1", "127.0.0.1", "40000")
        };
        assert!(!is_open(&mut udp, false));
    }

    /// With "advanced" open, at the window widths `WINDOW_MIN_W` and 1100, in Korean and English,
    /// the local fields, their note and the open button are inside the window, inside the screen,
    /// in order, and do not overlap (ARCHITECTURE §12.3).
    #[test]
    fn the_local_fields_fit_the_window() {
        use crate::consts::{WINDOW_DEFAULT_H, WINDOW_MIN_H, WINDOW_MIN_W};
        use crate::i18n::session::{EN, KO};
        let ctx = ctx();
        let overlap = |a: Rect, b: Rect| a.shrink(0.5).intersects(b.shrink(0.5));
        let inside = |outer: Rect, inner: Rect| outer.expand(0.5).contains_rect(inner);
        let mut cases = 0;
        for (w, h) in [(WINDOW_MIN_W, WINDOW_MIN_H), (1100.0, WINDOW_DEFAULT_H)] {
            for (lang, table) in [("ko", KO), ("en", EN)] {
                for (name, host, ip, port) in [
                    ("empty", "127.0.0.1", "", ""),
                    ("set", "127.0.0.1", "127.0.0.1", "40000"),
                    ("errors", "127.0.0.1", "::1", "70000"),
                    ("long", "example.com", "fe80::1234:5678:9abc:def0", "65535"),
                ] {
                    let mut f = client_form(host, ip, port);
                    let mut pos = None;
                    let tx = Texts::Table(table);
                    let first = settle_window(&ctx, (w, h), tx, &mut f, &mut pos);
                    let mut s = egui::collapsing_header::CollapsingState::load_with_default_open(
                        &ctx,
                        first.advanced.unwrap(),
                        false,
                    );
                    s.set_open(true);
                    s.store(&ctx);
                    pos = None;
                    let l = settle_window(&ctx, (w, h), tx, &mut f, &mut pos);
                    let case = format!("{w} {lang} {name}: {l:?}");

                    let screen = Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(w, h));
                    let window = l.window.unwrap();
                    assert!(inside(screen, window), "{case}");
                    let mut want = vec![
                        "local_ip.label",
                        "local_ip.edit",
                        "local_port.label",
                        "local_port.edit",
                        "local_hint",
                        "open",
                    ];
                    if name == "errors" {
                        want.extend(["local_ip.error", "local_port.error"]);
                    }
                    for n in &want {
                        assert!(part(&l, n).is_some(), "{n} is drawn: {case}");
                    }
                    assert_eq!(l.parts.len(), want.len(), "{case}");
                    for (i, (a, ra)) in l.parts.iter().enumerate() {
                        assert!(inside(window, *ra), "{a} inside the window: {case}");
                        for (b, rb) in &l.parts[i + 1..] {
                            assert!(!overlap(*ra, *rb), "{a} and {b} overlap: {case}");
                        }
                    }
                    // In order: address, port, the note, then the open button.
                    let p = |n: &str| part(&l, n).unwrap();
                    // The bottom of a field, or of its error text when there is one.
                    let bottom = |field: &str| {
                        part(&l, &format!("{field}.error"))
                            .unwrap_or_else(|| p(&format!("{field}.edit")))
                            .max
                            .y
                    };
                    assert!(
                        p("local_port.edit").min.y + 0.5 >= bottom("local_ip"),
                        "{case}"
                    );
                    assert!(
                        p("local_hint").min.y + 0.5 >= bottom("local_port"),
                        "{case}"
                    );
                    assert!(p("open").min.y + 0.5 >= p("local_hint").max.y, "{case}");
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 2 * 2 * 4);
    }

    /// Every extended kind, with every optional row and note shown and fields in error, keeps the
    /// window on the smallest screen with "Open" visible, in both languages (ARCHITECTURE §12.3).
    #[test]
    fn the_extended_kinds_fit_the_window() {
        use crate::consts::{WINDOW_MIN_H, WINDOW_MIN_W};
        use crate::features::new_kinds::VerifyChoice;
        use crate::i18n::session::{EN, KO};
        use crate::infra::settings::TlsClientAuthSetting;
        use sock_core::{Availability, Capabilities, Limitation, Reason};
        let ctx = ctx();
        let inside = |outer: Rect, inner: Rect| outer.expand(0.5).contains_rect(inner);
        let screen = Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(WINDOW_MIN_W, WINDOW_MIN_H));
        let env = SessionEnv {
            caps: Some(Capabilities {
                elevated: false,
                ping: Availability::Unavailable(Reason::PingGroupRange),
                raw: Availability::Unavailable(Reason::NotElevated),
                nic_capture: Availability::Limited(Limitation::OutgoingOnly),
                loopback_capture: Availability::Unavailable(Reason::NoCapNetRaw),
                nic_capture_backend: None,
            }),
            interfaces: Vec::new(),
            exe: Some("/usr/bin/sockworker".into()),
        };
        let mut cases = 0;
        for table in [KO, EN] {
            for kind in [
                KindChoice::TlsClient,
                KindChoice::TlsServer,
                KindChoice::Ping,
                KindChoice::RawIp,
                KindChoice::Capture,
            ] {
                let mut f = form(kind);
                f.set_env(env.clone());
                f.ext.tls_verify = VerifyChoice::File;
                f.ext.tls_self_signed = false;
                f.ext.tls_auth = TlsClientAuthSetting::Required;
                f.ext.tls_cert = "c.pem".into();
                f.ext.ping_interval = "1".into();
                f.ext.raw_header = true;
                f.ext.raw_protocol = "999".into();
                f.ext.raw_foreign_asking = true;
                f.ext.cap_snaplen = "1".into();
                let mut pos = None;
                let l = settle_window(
                    &ctx,
                    (WINDOW_MIN_W, WINDOW_MIN_H),
                    Texts::Table(table),
                    &mut f,
                    &mut pos,
                );
                let window = l.window.unwrap();
                assert!(inside(screen, window), "{kind:?}: {window:?}");
                let open = part(&l, "open").unwrap();
                assert!(inside(window, open), "{kind:?}: {open:?} in {window:?}");
                assert!(f.build().is_err(), "{kind:?} has fields in error");
                cases += 1;
            }
        }
        assert_eq!(cases, 2 * 5);
    }

    /// The extended kinds also read `{kind} {address}`. Raw IP shows its local address, the
    /// unspecified one of its family when none was given (ARCHITECTURE §12.2).
    #[test]
    fn extended_tab_names_and_icons() {
        let mut f = form(KindChoice::TlsClient);
        let tls = f.build().unwrap();
        assert_eq!(tab_name(&tls), "TLS client 127.0.0.1:8443");
        assert_eq!(kind_icon(&tls), Icon::Monitor);
        f.kind = KindChoice::TlsServer;
        assert_eq!(tab_name(&f.build().unwrap()), "TLS server 127.0.0.1:8443");
        f.kind = KindChoice::Ping;
        let ping = f.build().unwrap();
        assert_eq!(tab_name(&ping), "Ping 127.0.0.1");
        assert_eq!(kind_icon(&ping), Icon::Repeat);
        f.kind = KindChoice::RawIp;
        f.ext.raw_local = String::new();
        assert_eq!(tab_name(&f.build().unwrap()), "Raw IP 0.0.0.0");
        f.ext.raw_local = "127.0.0.1".into();
        assert_eq!(tab_name(&f.build().unwrap()), "Raw IP 127.0.0.1");
        f.kind = KindChoice::Capture;
        let capture = f.build().unwrap();
        assert_eq!(tab_name(&capture), "Capture 127.0.0.1");
        let ko = Texts::Table(crate::i18n::session::KO);
        assert_eq!(tab_name_in(ko, &capture), "캡처 127.0.0.1");
        assert_eq!(tab_name_in(ko, &ping), "Ping 127.0.0.1");
        assert_eq!(tab_name_in(ko, &tls), "TLS 클라이언트 127.0.0.1:8443");
        f.ext.tls_host = "::1".into();
        f.kind = KindChoice::TlsClient;
        assert_eq!(tab_name(&f.build().unwrap()), "TLS client [::1]:8443");
        for name in [tab_name(&tls), tab_name(&ping), tab_name(&capture)] {
            assert!(!name.contains('→'), "{name}");
        }
        assert!(crate::features::panel::has_conn_list(&tls));
        assert!(!crate::features::panel::has_conn_list(&ping));
    }

    /// A capture on an interface shows the interface's name after the kind word.
    #[test]
    fn a_capture_tab_names_its_interface() {
        use sock_core::{CaptureConfig, CaptureFilter};
        let mut m = Model::new(1 << 20);
        let kind = SessionKind::Capture(CaptureConfig {
            source: CaptureSource::Interface {
                id: "{GUID}".into(),
            },
            filter: CaptureFilter::default(),
            promiscuous: false,
            snaplen: 100,
        });
        let id = match m.open_session(kind) {
            sock_core::Command::Open { session, .. } => session,
            other => panic!("{other:?}"),
        };
        let s = m.session_mut(id).unwrap();
        let en = Texts::Table(crate::i18n::session::EN);
        let ko = Texts::Table(crate::i18n::session::KO);
        assert_eq!(session_tab_name_in(en, s), "Capture {GUID}");
        s.iface_name = Some("Wi-Fi".into());
        assert_eq!(session_tab_name_in(en, s), "Capture Wi-Fi");
        assert_eq!(session_tab_name_in(ko, s), "캡처 Wi-Fi");
    }

    /// One mark per tab (the active one filled with the accent, the others flat), tabs as wide as
    /// their names up to `TAB_MAX_W`, a click on a tab selects it and its `x` removes it, and no
    /// scroll bar (nor its space) while the tabs fit (ARCHITECTURE §12.2).
    #[test]
    fn tabs_have_one_mark_fit_their_names_and_scroll_only_when_needed() {
        let ctx = ctx();
        crate::infra::theme::apply(&ctx, crate::infra::settings::ThemeSetting::Light);
        let (w, h) = (1100.0, 480.0);
        let mut m = Model::new(1 << 20);
        let a = match m.open_session(client("h", 5000)) {
            sock_core::Command::Open { session, .. } => session,
            other => panic!("{other:?}"),
        };
        let long_host = "a-very-long-host-name-that-does-not-fit.example.com";
        let b = match m.open_session(client(long_host, 5001)) {
            sock_core::Command::Open { session, .. } => session,
            other => panic!("{other:?}"),
        };
        m.active = Some(a);
        let mut actions = Vec::new();
        let frame = |events: Vec<egui::Event>, actions: &mut Vec<Action>| {
            let mut layout = None;
            let mut out = ctx.run_ui(sized_input(w, h, events), |ui| {
                egui::Panel::top("tabs_test").show(ui, |ui| {
                    layout = Some(tabs(ui, &m, actions));
                });
            });
            out.textures_delta.clear();
            (layout.unwrap(), out.shapes)
        };
        frame(Vec::new(), &mut actions);
        let (l, _) = frame(Vec::new(), &mut actions);
        assert_eq!(l.tabs.len(), 2);
        assert!(
            (l.outer.height() - l.inner.height()).abs() < 0.5,
            "no bar space while the tabs fit: {:?} {:?}",
            l.outer,
            l.inner
        );
        assert!(l.tabs[1].width() <= TAB_MAX_W + 0.5, "{:?}", l.tabs[1]);
        assert!(
            l.tabs[1].width() > TAB_MAX_W - 10.0,
            "the long name is cut at the max"
        );
        assert!(l.tabs[0].width() < l.tabs[1].width(), "as wide as the name");

        // The active tab is filled with the accent; no tab has a border.
        let (_, shapes) = frame(Vec::new(), &mut actions);
        let accent = crate::infra::theme::ACCENT_FILL_LIGHT;
        fn rects<'a>(s: &'a egui::Shape, out: &mut Vec<&'a egui::epaint::RectShape>) {
            match s {
                egui::Shape::Rect(r) => out.push(r),
                egui::Shape::Vec(v) => v.iter().for_each(|s| rects(s, out)),
                _ => {}
            }
        }
        let mut all = Vec::new();
        for clipped in &shapes {
            rects(&clipped.shape, &mut all);
        }
        let filled: Vec<Rect> = all
            .iter()
            .filter(|r| r.fill == accent)
            .map(|r| r.rect)
            .collect();
        let stroked = all
            .iter()
            .filter(|r| l.tabs.iter().any(|t| t.expand(1.0).contains_rect(r.rect)))
            .filter(|r| r.stroke.width > 0.0 && r.stroke.color != Color32::TRANSPARENT)
            .count();
        assert_eq!(filled.len(), 1, "{filled:?}");
        assert!(
            l.tabs[0].contains_rect(filled[0].shrink(0.5)),
            "{filled:?} in {:?}",
            l.tabs[0]
        );
        assert_eq!(stroked, 0, "flat tabs, no borders");

        // A click on the second tab's name selects it.
        let p = egui::pos2(l.tabs[1].center().x, l.tabs[1].center().y);
        let press = |pressed| {
            vec![
                egui::Event::PointerMoved(p),
                egui::Event::PointerButton {
                    pos: p,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ]
        };
        frame(press(true), &mut actions);
        frame(press(false), &mut actions);
        assert_eq!(actions, vec![Action::SelectTab(b)]);
        actions.clear();

        // Its close button (the right end of the tab) removes it and does not select it.
        let x = egui::pos2(l.tabs[1].max.x - 10.0, l.tabs[1].center().y);
        let press = |pressed| {
            vec![
                egui::Event::PointerMoved(x),
                egui::Event::PointerButton {
                    pos: x,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ]
        };
        frame(press(true), &mut actions);
        frame(press(false), &mut actions);
        assert_eq!(actions, vec![Action::RemoveTab(b)]);
    }

    /// A ping that got its count shows a gray dot on its tab, like the status bar, while the engine
    /// session is still open; before that the dot is green (ARCHITECTURE §12.6).
    #[test]
    fn a_finished_ping_has_a_gray_tab_dot() {
        let ctx = ctx();
        let mut m = Model::new(1 << 20);
        let kind = SessionKind::Ping(sock_core::PingConfig {
            host: "127.0.0.1".into(),
            family: None,
            interval_ms: 1000,
            count: 2,
            timeout_ms: 1000,
            payload_len: 32,
            ttl: None,
            dont_fragment: false,
        });
        let id = match m.open_session(kind) {
            sock_core::Command::Open { session, .. } => session,
            other => panic!("{other:?}"),
        };
        m.apply(Event::SessionState {
            session: id,
            state: SessionState::Open {
                local: "0.0.0.0:0".parse().unwrap(),
            },
            at: SystemTime::now(),
        });
        let reply = |seq: u16| {
            Event::Ping(vec![sock_core::PingResult {
                session: id,
                seq,
                at: SystemTime::UNIX_EPOCH,
                to: "127.0.0.1".parse().unwrap(),
                from: Some("127.0.0.1".parse().unwrap()),
                outcome: sock_core::PingOutcome::Reply,
                rtt_us: Some(250),
                ttl: Some(128),
                bytes: 32,
            }])
        };
        // The fill of the one state dot the tab strip paints.
        let dot = |m: &Model| {
            fn circles(s: &egui::Shape, out: &mut Vec<Color32>) {
                match s {
                    egui::Shape::Circle(c) => out.push(c.fill),
                    egui::Shape::Vec(v) => v.iter().for_each(|s| circles(s, out)),
                    _ => {}
                }
            }
            let mut actions = Vec::new();
            let out = run_frame(&ctx, |ui| {
                tabs(ui, m, &mut actions);
            });
            let mut found = Vec::new();
            for clipped in &out.shapes {
                circles(&clipped.shape, &mut found);
            }
            assert_eq!(found.len(), 1, "one dot: {found:?}");
            found[0]
        };

        m.apply(reply(1));
        assert_eq!(dot(&m), Dot::Open.color(), "pinging: green");
        m.apply(reply(2));
        let s = m.session(id).unwrap();
        assert!(
            matches!(s.state, SessionState::Open { .. }),
            "{:?}",
            s.state
        );
        assert_eq!(dot(&m), Dot::Closed.color(), "finished: gray");
        assert_ne!(Dot::Open.color(), Dot::Closed.color());
    }

    // ---------------------------------------------------------------------------------------------
    // The new-session window (ARCHITECTURE §12.3)
    // ---------------------------------------------------------------------------------------------

    use crate::features::new_kinds::VerifyChoice;
    use crate::i18n::session::{EN, KO};
    use crate::infra::settings::ThemeSetting;
    use sock_core::{Availability, Capabilities, Limitation, Reason};

    /// A context with the fonts, and with the app's theme (text sizes 11/13/12.5/15) when given.
    fn themed(theme: Option<ThemeSetting>) -> egui::Context {
        let ctx = ctx();
        if let Some(t) = theme {
            crate::infra::theme::apply(&ctx, t);
        }
        ctx
    }

    /// Every text drawn, with where.
    fn texts(out: &egui::FullOutput) -> Vec<(String, Rect, f32)> {
        fn walk(shape: &egui::Shape, out: &mut Vec<(String, Rect, f32)>) {
            match shape {
                egui::Shape::Text(t) => {
                    let size = t
                        .galley
                        .job
                        .sections
                        .iter()
                        .map(|s| s.format.font_id.size)
                        .fold(f32::INFINITY, f32::min);
                    let rect = t.galley.rect.translate(t.pos.to_vec2());
                    out.push((t.galley.text().to_owned(), rect, size));
                }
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

    /// One frame of the window on a `w` × `h` screen with `tabs` tabs open.
    struct Frame {
        layout: NewSessionLayout,
        out: egui::FullOutput,
    }

    #[allow(clippy::too_many_arguments)]
    fn frame(
        ctx: &egui::Context,
        (w, h): (f32, f32),
        tx: Texts,
        f: &mut NewSessionForm,
        pos: &mut Option<egui::Pos2>,
        open: &mut bool,
        tabs: usize,
        events: Vec<egui::Event>,
        actions: &mut Vec<Action>,
    ) -> Frame {
        let mut layout = NewSessionLayout::default();
        let mut out = ctx.run_ui(sized_input(w, h, events), |ui| {
            layout = new_session_window_in(ui.ctx(), tx, f, open, pos, tabs, actions);
        });
        out.textures_delta.clear();
        Frame { layout, out }
    }

    /// Settles the window (30 frames), then draws one more frame and returns it.
    fn settled(
        ctx: &egui::Context,
        size: (f32, f32),
        tx: Texts,
        f: &mut NewSessionForm,
        tabs: usize,
    ) -> Frame {
        let mut pos = None;
        let mut open = true;
        let mut actions = Vec::new();
        for _ in 0..30 {
            frame(
                ctx,
                size,
                tx,
                f,
                &mut pos,
                &mut open,
                tabs,
                Vec::new(),
                &mut actions,
            );
        }
        let last = frame(
            ctx,
            size,
            tx,
            f,
            &mut pos,
            &mut open,
            tabs,
            Vec::new(),
            &mut actions,
        );
        assert!(open && actions.is_empty());
        last
    }

    /// Opens "advanced" (when the kind has it) and settles again.
    fn with_advanced_open(
        ctx: &egui::Context,
        size: (f32, f32),
        tx: Texts,
        f: &mut NewSessionForm,
    ) -> Frame {
        let first = settled(ctx, size, tx, f, 0);
        if let Some(id) = first.layout.advanced {
            let mut s =
                egui::collapsing_header::CollapsingState::load_with_default_open(ctx, id, false);
            s.set_open(true);
            s.store(ctx);
        }
        settled(ctx, size, tx, f, 0)
    }

    fn control(l: &NewSessionLayout, name: &str) -> Option<Rect> {
        l.controls.iter().find(|(n, _)| *n == name).map(|(_, r)| *r)
    }

    /// A press and a release at `at`, as three frames.
    fn click(at: egui::Pos2) -> [Vec<egui::Event>; 3] {
        let press = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        [
            vec![egui::Event::PointerMoved(at)],
            vec![press(true)],
            vec![press(false)],
        ]
    }

    fn rights_env() -> SessionEnv {
        SessionEnv {
            caps: Some(Capabilities {
                elevated: false,
                ping: Availability::Unavailable(Reason::PingGroupRange),
                raw: Availability::Unavailable(Reason::NotElevated),
                nic_capture: Availability::Limited(Limitation::OutgoingOnly),
                loopback_capture: Availability::Unavailable(Reason::NoCapNetRaw),
                nic_capture_backend: None,
            }),
            interfaces: Vec::new(),
            exe: Some("/usr/bin/sockworker".into()),
        }
    }

    /// The window is 560 wide whatever the kind and language; the kinds are one segment control of
    /// 4 × 2 equal cells in the documented order, each name inside its cell (ARCHITECTURE §12.3).
    #[test]
    fn the_window_is_560_wide_with_a_4_by_2_kind_grid() {
        for theme in [None, Some(ThemeSetting::Light), Some(ThemeSetting::Dark)] {
            let ctx = themed(theme);
            for table in [KO, EN] {
                let tx = Texts::Table(table);
                for kind in KIND_ORDER {
                    let mut f = form(kind);
                    let l = settled(&ctx, (1100.0, 720.0), tx, &mut f, 0).layout;
                    let window = l.window.unwrap();
                    assert!(
                        (window.width() - NEW_SESSION_W).abs() < 1.0,
                        "{kind:?}: {window:?}"
                    );
                    assert_eq!(l.kinds.len(), 8);
                    for (i, c) in l.kinds.iter().enumerate() {
                        assert!(
                            (c.width() - l.kinds[0].width()).abs() < 0.01,
                            "{:?}",
                            l.kinds
                        );
                        let row = &l.kinds[(i / 4) * 4];
                        assert!((c.top() - row.top()).abs() < 0.01, "4 per row");
                        assert!(window.contains_rect(*c), "{c:?} in {window:?}");
                        let text = l.kind_texts[i];
                        assert!(
                            c.left() <= text.left() && text.right() <= c.right(),
                            "{:?} fits its cell",
                            KIND_ORDER[i]
                        );
                    }
                    assert!(l.kinds[4].top() >= l.kinds[0].bottom() - 0.01, "two rows");
                    assert!((l.kinds[4].left() - l.kinds[0].left()).abs() < 0.01);
                }
            }
        }
        assert_eq!(
            KIND_ORDER,
            [
                KindChoice::Client,
                KindChoice::Server,
                KindChoice::TlsClient,
                KindChoice::TlsServer,
                KindChoice::Udp,
                KindChoice::Ping,
                KindChoice::RawIp,
                KindChoice::Capture,
            ]
        );
    }

    /// A click on a kind cell picks the kind (ARCHITECTURE §12.3).
    #[test]
    fn a_click_on_a_kind_cell_picks_it() {
        let ctx = ctx();
        let size = (1100.0, 720.0);
        let tx = Texts::Table(EN);
        let mut f = form(KindChoice::Client);
        let l = settled(&ctx, size, tx, &mut f, 0).layout;
        let (mut pos, mut open, mut actions) = (l.window.map(|w| w.min), true, Vec::new());
        let capture = l.kinds[7].center();
        for events in click(capture) {
            frame(
                &ctx,
                size,
                tx,
                &mut f,
                &mut pos,
                &mut open,
                0,
                events,
                &mut actions,
            );
        }
        assert_eq!(f.kind, KindChoice::Capture);
        assert!(open && actions.is_empty());
    }

    /// The inputs of every row of every kind, "advanced" included, start on one vertical line in
    /// each language; every label is one the label column was sized for (ARCHITECTURE §12.3).
    #[test]
    fn inputs_start_on_one_line_whatever_the_kind() {
        for theme in [None, Some(ThemeSetting::Light)] {
            let ctx = themed(theme);
            for table in [KO, EN] {
                let tx = Texts::Table(table);
                let mut lefts = Vec::new();
                for kind in KIND_ORDER {
                    let mut f = form(kind);
                    f.ext.tls_verify = VerifyChoice::File;
                    f.ext.tls_self_signed = false;
                    f.ext.tls_auth = crate::infra::settings::TlsClientAuthSetting::Required;
                    let l = with_advanced_open(&ctx, (1100.0, 720.0), tx, &mut f).layout;
                    assert!(!l.inputs.is_empty(), "{kind:?}");
                    for (key, input) in &l.inputs {
                        assert!(FORM_LABELS.contains(key), "{key} is sized for");
                        lefts.push((kind, *key, input.left()));
                        assert!(
                            l.window.unwrap().expand(0.5).contains_rect(*input),
                            "{kind:?} {key}: {input:?} inside the window"
                        );
                    }
                }
                let first = lefts[0].2;
                for (kind, key, left) in &lefts {
                    assert!(
                        (left - first).abs() < 0.5,
                        "{kind:?} {key}: {left} vs {first}"
                    );
                }
            }
        }
    }

    /// The keys of the rows drawn, in order.
    fn row_keys(l: &NewSessionLayout) -> Vec<&'static str> {
        l.inputs.iter().map(|(k, _)| *k).collect()
    }

    /// The TLS client shows host, port and certificate check; SNI, versions, ALPN, the client
    /// certificate, the time limit and TCP_NODELAY are under "advanced" (ARCHITECTURE §12.3).
    #[test]
    fn the_tls_client_keeps_three_rows_and_the_rest_is_advanced() {
        let ctx = ctx();
        let tx = Texts::Table(EN);
        let mut f = form(KindChoice::TlsClient);
        let l = settled(&ctx, (1100.0, 720.0), tx, &mut f, 0).layout;
        assert_eq!(
            row_keys(&l),
            ["session.host", "session.port", "session.tls_verify"]
        );
        let l = with_advanced_open(&ctx, (1100.0, 720.0), tx, &mut f).layout;
        assert_eq!(
            row_keys(&l),
            [
                "session.host",
                "session.port",
                "session.tls_verify",
                "session.tls_sni",
                "session.tls_versions",
                "session.tls_alpn",
                "session.tls_client_cert",
                "session.tls_client_key",
                "session.connect_timeout",
                "session.ttl",
                "session.local_ip",
                "session.local_port",
            ]
        );
        // A wrong advanced field opens it again; a remembered SNI shows it from the start.
        let mut wrong = form(KindChoice::TlsClient);
        wrong.ext.tls_cert = "c.pem".into();
        let ctx = self::ctx();
        let l = settled(&ctx, (1100.0, 720.0), tx, &mut wrong, 0).layout;
        assert!(row_keys(&l).contains(&"session.tls_client_key"));
        let mut sni = form(KindChoice::TlsClient);
        sni.ext.tls_sni = "example.com".into();
        let ctx = self::ctx();
        let l = settled(&ctx, (1100.0, 720.0), tx, &mut sni, 0).layout;
        assert!(row_keys(&l).contains(&"session.tls_sni"));
    }

    /// Units after the input ("ms"), not in the label; certificate check "off" has its warning
    /// right under its row (ARCHITECTURE §12.3); texts are 11 or more with the app's theme
    /// (ARCHITECTURE §12.12).
    #[test]
    fn units_follow_inputs_and_the_off_warning_is_under_its_row() {
        let ctx = themed(Some(ThemeSetting::Light));
        for table in [KO, EN] {
            let tx = Texts::Table(table);
            let mut f = form(KindChoice::Client);
            let fr = settled(&ctx, (1100.0, 720.0), tx, &mut f, 0);
            let all = texts(&fr.out);
            let label = tx.t("session.connect_timeout");
            assert!(!label.contains("ms"), "{label}");
            let (_, label_rect, _) = all.iter().find(|(t, _, _)| t == label).unwrap();
            let (_, ms, _) = all
                .iter()
                .find(|(t, r, _)| t == "ms" && (r.center().y - label_rect.center().y).abs() < 6.0)
                .expect("ms on the time limit's row");
            let (_, input) = fr
                .layout
                .inputs
                .iter()
                .find(|(k, _)| *k == "session.connect_timeout")
                .unwrap();
            assert!(
                input.contains_rect(*ms),
                "the unit is inside the input column"
            );
            for (t, _, size) in &all {
                assert!(*size >= 11.0, "{t:?} is {size}");
            }

            let mut f = form(KindChoice::TlsClient);
            f.ext.tls_verify = VerifyChoice::Off;
            let fr = settled(&ctx, (1100.0, 720.0), tx, &mut f, 0);
            let all = texts(&fr.out);
            let warn = tx.t("session.tls_verify_off_warn");
            let (_, w, size) = all.iter().find(|(t, _, _)| t == warn).unwrap();
            let (_, verify) = fr
                .layout
                .inputs
                .iter()
                .find(|(k, _)| *k == "session.tls_verify")
                .unwrap();
            assert!(w.top() >= verify.bottom() - 0.5, "{w:?} under {verify:?}");
            assert!(w.top() - verify.bottom() < 12.0, "right under it");
            assert!(
                (w.left() - verify.left()).abs() < 1.0,
                "in the input column: {w:?} {verify:?}"
            );
            assert!(*size >= 11.0);
        }
    }

    /// A server or UDP bind address has the weak "127.0.0.1 is this computer only" line; the
    /// firewall note stays for any address (ARCHITECTURE §12.3).
    #[test]
    fn bind_addresses_say_who_can_connect() {
        let ctx = ctx();
        let tx = Texts::Table(EN);
        let hint = tx.t("session.bind_hint");
        let firewall = tx.t("session.firewall_hint");
        for kind in [KindChoice::Server, KindChoice::Udp, KindChoice::TlsServer] {
            let mut f = form(kind);
            let shown = |f: &mut NewSessionForm| {
                let out = settled(&ctx, (1100.0, 720.0), tx, f, 0).out;
                let all = texts(&out);
                let has = |s: &str| all.iter().any(|(t, _, _)| t == s);
                (has(hint), has(firewall))
            };
            assert_eq!(shown(&mut f), (true, false), "{kind:?}");
            f.server_bind = "0.0.0.0".into();
            f.udp_bind = "0.0.0.0".into();
            f.ext.tls_bind = "::".into();
            assert_eq!(shown(&mut f), (true, true), "{kind:?}");
        }
        let mut client = form(KindChoice::Client);
        let out = settled(&ctx, (1100.0, 720.0), tx, &mut client, 0).out;
        assert!(!texts(&out).iter().any(|(t, _, _)| t == hint));
    }

    /// The window grows with its content; only a small app window makes the body scroll, and then
    /// the window and its buttons stay on the screen (ARCHITECTURE §12.3).
    #[test]
    fn the_body_scrolls_only_in_a_small_app_window() {
        use crate::consts::{WINDOW_MIN_H, WINDOW_MIN_W};
        for theme in [None, Some(ThemeSetting::Light)] {
            let ctx = themed(theme);
            for table in [KO, EN] {
                let tx = Texts::Table(table);
                for kind in KIND_ORDER {
                    let mut f = form(kind);
                    let l = with_advanced_open(&ctx, (1100.0, 720.0), tx, &mut f).layout;
                    assert!(!l.scrolls, "{kind:?} fits 1100 × 720: {:?}", l.window);
                }
                let mut tall = form(KindChoice::TlsServer);
                tall.ext.tls_self_signed = false;
                tall.ext.tls_auth = crate::infra::settings::TlsClientAuthSetting::Required;
                tall.server_bind = "0.0.0.0".into();
                tall.ext.tls_bind = "0.0.0.0".into();
                tall.max_clients = "0".into();
                tall.ext.tls_server_port = "x".into();
                let screen =
                    Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(WINDOW_MIN_W, WINDOW_MIN_H));
                let l = settled(&ctx, (WINDOW_MIN_W, WINDOW_MIN_H), tx, &mut tall, 0).layout;
                let window = l.window.unwrap();
                assert!(l.scrolls, "{window:?}");
                assert!(screen.expand(0.5).contains_rect(window), "{window:?}");
                for r in [part(&l, "open").unwrap(), control(&l, "cancel").unwrap()] {
                    assert!(window.contains_rect(r), "{r:?} in {window:?}");
                }
            }
        }
    }

    /// [Cancel] [Open] at the right of the bottom row, "Open" the primary button (accent fill);
    /// "Cancel" closes the window without opening anything (ARCHITECTURE §12.3).
    #[test]
    fn cancel_and_open_sit_at_the_right() {
        let ctx = themed(Some(ThemeSetting::Light));
        let size = (1100.0, 720.0);
        let tx = Texts::Table(EN);
        let mut f = form(KindChoice::Udp);
        let fr = settled(&ctx, size, tx, &mut f, 0);
        let l = &fr.layout;
        let (window, open, cancel) = (
            l.window.unwrap(),
            part(l, "open").unwrap(),
            control(l, "cancel").unwrap(),
        );
        assert!(cancel.right() <= open.left(), "cancel, then open");
        assert!((open.center().y - cancel.center().y).abs() < 1.0, "one row");
        assert!(
            window.right() - open.right() < 12.0,
            "at the right: {open:?} {window:?}"
        );
        let mut accent = Vec::new();
        for c in &fr.out.shapes {
            if let egui::Shape::Rect(r) = &c.shape
                && r.fill == crate::infra::theme::ACCENT_FILL_LIGHT
            {
                accent.push(r.rect);
            }
        }
        assert!(
            accent.iter().any(|r| r.intersects(open)),
            "the open button is filled with the accent"
        );
        let (mut pos, mut opened, mut actions) = (Some(window.min), true, Vec::new());
        for events in click(cancel.center()) {
            frame(
                &ctx,
                size,
                tx,
                &mut f,
                &mut pos,
                &mut opened,
                0,
                events,
                &mut actions,
            );
        }
        assert!(!opened, "cancel closes the window");
        assert!(actions.is_empty());
    }

    /// A kind that needs rights this process lacks keeps its warning mark with the tooltip "needs
    /// administrator rights" (CAP_NET_RAW on Linux); its form starts with a band and "Open" is off.
    /// The mark never covers the kind's name (ARCHITECTURE §12.3).
    #[test]
    fn missing_rights_mark_the_kind_and_block_opening() {
        use crate::features::new_kinds::{kind_mark, open_block};
        let env = rights_env();
        let tx = Texts::Table(EN);
        let mark = |k| kind_mark(tx, k, None, &env);
        assert_eq!(
            mark(KindChoice::RawIp).as_deref(),
            Some("Needs administrator rights")
        );
        assert_eq!(
            mark(KindChoice::Capture).as_deref(),
            Some("Needs CAP_NET_RAW")
        );
        assert!(mark(KindChoice::Ping).unwrap().contains("ping_group_range"));
        assert_eq!(mark(KindChoice::Client), None);
        assert_eq!(
            kind_mark(tx, KindChoice::Ping, None, &SessionEnv::default()),
            None
        );
        assert_eq!(
            kind_mark(tx, KindChoice::Capture, Some("eth0"), &env).as_deref(),
            Some(tx.t("session.cap_outgoing_only"))
        );
        let mut f = form(KindChoice::RawIp);
        f.set_env(env.clone());
        assert_eq!(
            open_block(tx, &f).as_deref(),
            Some("Needs administrator rights.")
        );
        f.kind = KindChoice::Client;
        assert_eq!(open_block(tx, &f), None);
        // A limit does not block.
        f.kind = KindChoice::Capture;
        f.ext.cap_iface = Some("eth0".into());
        assert_eq!(open_block(tx, &f), None);

        for theme in [None, Some(ThemeSetting::Light)] {
            let ctx = themed(theme);
            for table in [KO, EN] {
                let tx = Texts::Table(table);
                let mut f = form(KindChoice::RawIp);
                f.set_env(env.clone());
                let l = settled(&ctx, (1100.0, 720.0), tx, &mut f, 0).layout;
                assert_eq!(l.kind_marks.len(), 3, "ping, raw IP, capture");
                for (m, (cell, text)) in l
                    .kind_marks
                    .iter()
                    .zip(l.kinds[5..].iter().zip(&l.kind_texts[5..]))
                {
                    assert!(cell.contains_rect(*m), "{m:?} in {cell:?}");
                    assert!(text.right() < m.left(), "{text:?} clear of {m:?}");
                }
                let notice = control(&l, "notice").expect("the band");
                let first_row = l.inputs[0].1;
                assert!(notice.bottom() <= first_row.top(), "the band is at the top");
                // "Open" does nothing.
                let at = part(&l, "open").unwrap().center();
                let (mut pos, mut open, mut actions) = (l.window.map(|w| w.min), true, Vec::new());
                for events in click(at) {
                    frame(
                        &ctx,
                        (1100.0, 720.0),
                        tx,
                        &mut f,
                        &mut pos,
                        &mut open,
                        0,
                        events,
                        &mut actions,
                    );
                }
                assert!(open && actions.is_empty(), "{actions:?}");
            }
        }
    }

    #[test]
    fn restart_asks_only_when_tabs_are_open() {
        assert_eq!(restart_step(0), RestartStep::Now);
        assert_eq!(restart_step(1), RestartStep::Ask);
        assert_eq!(restart_step(7), RestartStep::Ask);
        let text = |table, n: u64| {
            Texts::Table(table).tf(
                &count_key("session.restart_confirm", n),
                &[("count", &n.to_string())],
            )
        };
        assert_eq!(text(EN, 1), "1 tab and its log will be closed. Continue?");
        assert_eq!(
            text(EN, 3),
            "3 tabs and their logs will be closed. Continue?"
        );
        assert_eq!(text(KO, 3), "탭 3개와 그 로그가 닫힙니다. 계속할까요?");
    }

    /// On Windows, where the band offers "restart as administrator": with no tab it restarts at
    /// once; with tabs it asks "N tabs and their logs will be closed. Continue?" and restarts only
    /// on [Restart] (ARCHITECTURE §12.3).
    #[cfg(windows)]
    #[test]
    fn restart_as_administrator_confirms_when_tabs_are_open() {
        let ctx = themed(Some(ThemeSetting::Light));
        let size = (1100.0, 720.0);
        let tx = Texts::Table(EN);
        let start = |tabs| {
            let mut f = form(KindChoice::RawIp);
            f.set_env(rights_env());
            let l = settled(&ctx, size, tx, &mut f, tabs).layout;
            let restart = control(&l, "restart").expect("the restart button");
            assert!(control(&l, "notice").unwrap().contains_rect(restart));
            (f, l.window.map(|w| w.min), restart.center())
        };
        let run =
            |f: &mut NewSessionForm, pos: &mut Option<egui::Pos2>, at: egui::Pos2, tabs: usize| {
                let (mut open, mut actions) = (true, Vec::new());
                for events in click(at) {
                    frame(
                        &ctx,
                        size,
                        tx,
                        f,
                        pos,
                        &mut open,
                        tabs,
                        events,
                        &mut actions,
                    );
                }
                // One more frame to draw what the click led to.
                let after = frame(
                    &ctx,
                    size,
                    tx,
                    f,
                    pos,
                    &mut open,
                    tabs,
                    Vec::new(),
                    &mut actions,
                );
                (actions, after)
            };

        // No tab: at once.
        let (mut f, mut pos, at) = start(0);
        let (actions, after) = run(&mut f, &mut pos, at, 0);
        assert_eq!(actions, vec![Action::RestartElevated]);
        assert!(control(&after.layout, "confirm").is_none());

        // Two tabs: asked first; Cancel goes back.
        let (mut f, mut pos, at) = start(2);
        let (actions, after) = run(&mut f, &mut pos, at, 2);
        assert!(actions.is_empty());
        assert!(f.restart_asking);
        let shown = texts(&after.out);
        assert!(
            shown
                .iter()
                .any(|(t, _, _)| t == "2 tabs and their logs will be closed. Continue?"),
            "{shown:?}"
        );
        let cancel = control(&after.layout, "confirm.cancel").unwrap().center();
        let (actions, after) = run(&mut f, &mut pos, cancel, 2);
        assert!(actions.is_empty() && !f.restart_asking);
        assert!(control(&after.layout, "confirm").is_none());

        // Asked again; Restart restarts.
        let (_, after) = run(&mut f, &mut pos, at, 2);
        let go = control(&after.layout, "confirm.go").unwrap().center();
        let (actions, _) = run(&mut f, &mut pos, go, 2);
        assert_eq!(actions, vec![Action::RestartElevated]);
        assert!(!f.restart_asking);
    }

    /// The capture list stays in the input column, also for a long interface name
    /// (ARCHITECTURE §12.3).
    #[test]
    fn the_capture_list_stays_in_its_column() {
        let ctx = themed(Some(ThemeSetting::Light));
        let tx = Texts::Table(EN);
        let mut f = form(KindChoice::Capture);
        let long = "Hyper-V Virtual Ethernet Adapter for the Default Switch and more words";
        f.set_env(SessionEnv {
            caps: None,
            interfaces: vec![sock_core::InterfaceInfo {
                id: "{GUID}".into(),
                name: long.into(),
                addrs: vec!["192.0.2.5".parse().unwrap(), "fe80::5".parse().unwrap()],
                is_loopback: false,
                is_up: true,
            }],
            exe: None,
        });
        f.ext.cap_iface = Some("{GUID}".into());
        let l = settled(&ctx, (1100.0, 720.0), tx, &mut f, 0).layout;
        let combo = control(&l, "capture_source").unwrap();
        let (_, column) = l
            .inputs
            .iter()
            .find(|(k, _)| *k == "session.capture_source")
            .unwrap();
        assert!(
            column.expand(0.5).contains_rect(combo),
            "{combo:?} in {column:?}"
        );
    }
}
