//! App constants (ARCHITECTURE §4).

/// First-run window size (logical pixels).
pub const WINDOW_DEFAULT_W: f32 = 1100.0;
pub const WINDOW_DEFAULT_H: f32 = 820.0;
/// What the title bar, the window frame and the task bar take of a monitor (logical pixels): the
/// first-run window is cut to the monitor height minus this.
pub const WINDOW_SCREEN_MARGIN: f32 = 120.0;
pub const WINDOW_MIN_W: f32 = 720.0;
pub const WINDOW_MIN_H: f32 = 480.0;

/// Most bytes shown in a log row.
pub const LOG_ROW_PREVIEW_BYTES: usize = 256;
/// Narrowest input line of the send bar; below it the bar goes to two rows (ARCHITECTURE §12.7).
pub const SEND_INPUT_MIN_W: f32 = 200.0;
/// Number of sent-history entries.
pub const HISTORY_MAX: usize = 50;
/// Days to keep diagnostic log files.
pub const DIAG_LOG_KEEP_DAYS: u32 = 7;
/// Wait after a settings change before saving.
pub const SETTINGS_SAVE_DEBOUNCE_MS: u32 = 1000;

/// Defaults of the new-session window.
pub const DEFAULT_CLIENT_HOST: &str = "127.0.0.1";
pub const DEFAULT_CLIENT_PORT: u16 = 5000;
pub const DEFAULT_SERVER_BIND: &str = "127.0.0.1";
pub const DEFAULT_SERVER_PORT: u16 = 5000;
pub const DEFAULT_UDP_BIND: &str = "127.0.0.1";
pub const DEFAULT_UDP_PORT: u16 = 6000;
pub const DEFAULT_UDP_REMOTE: &str = "127.0.0.1:6001";
/// Defaults of the extended kinds in the new-session window (ARCHITECTURE §12.3).
pub const DEFAULT_TLS_HOST: &str = "127.0.0.1";
pub const DEFAULT_TLS_PORT: u16 = 8443;
pub const DEFAULT_TLS_BIND: &str = "127.0.0.1";
pub const DEFAULT_PING_HOST: &str = "127.0.0.1";
/// ICMP.
pub const DEFAULT_RAW_PROTOCOL: u8 = 1;
/// Destination of a raw IP send (the send bar).
pub const DEFAULT_RAW_REMOTE: &str = "127.0.0.1";
