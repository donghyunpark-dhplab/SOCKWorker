//! Privileges and "restart as administrator" (ARCHITECTURE §10).
//!
//! - Windows: the token says whether the process is elevated; "restart as administrator" saves
//!   the settings, starts this exe with `ShellExecuteExW("runas")` and passes the user's SID. The
//!   new process compares it with its own: a different user (another administrator's credentials,
//!   "over-the-shoulder") uses that user's data folder, which an info toast tells.
//! - Linux: there is no restart (pkexec does not pass the desktop session); the new-session window
//!   shows the setcap command. The status bar shows CAP_NET_RAW from the last `capabilities()`.
//!
//! The order logic is plain functions so the tests can run it without the UAC prompt.

use std::io;

use sock_core::{Availability, Capabilities};

/// The argument that carries the parent's SID to the elevated process.
pub const ELEVATED_FROM: &str = "--elevated-from=";
/// `ERROR_CANCELLED`: the user said no to the UAC prompt.
pub const ERROR_CANCELLED: u32 = 1223;

/// What the status bar shows (ARCHITECTURE §12.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Privilege {
    /// Windows, elevated token.
    Admin,
    /// Windows, not elevated.
    Standard,
    /// Linux: raw sockets can be opened.
    CapNetRaw,
    /// Linux: they cannot.
    NoCapNetRaw,
    /// Not known yet (Linux before the first `capabilities()`).
    Unknown,
}

impl Privilege {
    /// Dictionary keys of the word and its tooltip.
    pub fn keys(self) -> Option<(&'static str, &'static str)> {
        match self {
            Privilege::Admin => Some(("status.priv_admin", "status.priv_admin_tip")),
            Privilege::Standard => Some(("status.priv_standard", "status.priv_standard_tip")),
            Privilege::CapNetRaw => Some(("status.priv_cap", "status.priv_cap_tip")),
            Privilege::NoCapNetRaw => Some(("status.priv_no_cap", "status.priv_no_cap_tip")),
            Privilege::Unknown => None,
        }
    }
}

/// Windows: from the token at start. Linux: from one `capabilities()` read at start, so the status
/// bar shows the raw IP and capture rights from the first frame; Unknown when the read does not say.
pub fn startup_privilege() -> Privilege {
    #[cfg(windows)]
    {
        match super::ffi::token_state() {
            Some(t) if t.elevated => Privilege::Admin,
            Some(_) => Privilege::Standard,
            None => Privilege::Unknown,
        }
    }
    #[cfg(not(windows))]
    {
        from_read(Some(&sock_core::capabilities()))
    }
}

/// A `capabilities()` read, or none when it could not be made: Unknown (no status-bar text).
/// Start-up and the new-session window both decide through [`from_caps`], so the status bar says the
/// same before and after the window first opens.
#[cfg_attr(windows, allow(dead_code))]
fn from_read(c: Option<&Capabilities>) -> Privilege {
    c.map_or(Privilege::Unknown, from_caps)
}

/// Off Windows: CAP_NET_RAW when raw sockets open; "no raw IP/capture permission" whatever the
/// reason they do not (no CAP_NET_RAW, an AppImage, a user namespace, ...).
fn raw_rights(c: &Capabilities) -> Privilege {
    match &c.raw {
        Availability::Available | Availability::Limited(_) => Privilege::CapNetRaw,
        Availability::Unavailable(_) => Privilege::NoCapNetRaw,
    }
}

/// From a `capabilities()` result: Windows the token, Linux whether raw sockets open.
pub fn from_caps(c: &Capabilities) -> Privilege {
    if cfg!(windows) {
        if c.elevated {
            Privilege::Admin
        } else {
            Privilege::Standard
        }
    } else {
        raw_rights(c)
    }
}

/// The SID passed by the process that restarted this one.
pub fn parent_sid(args: impl Iterator<Item = String>) -> Option<String> {
    args.into_iter()
        .find_map(|a| a.strip_prefix(ELEVATED_FROM).map(str::to_owned))
        .filter(|s| !s.is_empty())
}

/// Whether the restarted process runs as another user than the one who asked (OTS).
pub fn other_user(parent: Option<&str>, current: Option<&str>) -> bool {
    matches!((parent, current), (Some(p), Some(c)) if !p.eq_ignore_ascii_case(c))
}

/// The user's SID now (Windows), for the restart argument and the OTS check.
pub fn current_sid() -> Option<String> {
    #[cfg(windows)]
    {
        super::ffi::token_state().and_then(|t| t.user_sid)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// How a restart went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Restart {
    /// The elevated process started; this one ends.
    Started,
    /// The user cancelled the UAC prompt (1223); this one goes on.
    Cancelled,
    /// The settings could not be saved; nothing was started.
    SaveFailed(String),
    /// The start failed for another reason.
    Failed(String),
}

/// The order of ARCHITECTURE §10.2: save the settings → runas → started: end; cancelled (1223):
/// go on.
pub fn restart(
    save: impl FnOnce() -> io::Result<()>,
    runas: impl FnOnce() -> Result<(), u32>,
) -> Restart {
    if let Err(e) = save() {
        return Restart::SaveFailed(e.to_string());
    }
    match runas() {
        Ok(()) => Restart::Started,
        Err(ERROR_CANCELLED) => Restart::Cancelled,
        Err(code) => Restart::Failed(io::Error::from_raw_os_error(code as i32).to_string()),
    }
}

/// Starts this exe again as administrator with the user's SID (Windows). Other OSes: an
/// "unsupported" error code (the button is not shown there).
pub fn runas_self() -> Result<(), u32> {
    #[cfg(windows)]
    {
        // ERROR_FILE_NOT_FOUND when the exe path cannot be read.
        let exe = std::env::current_exe().map_err(|_| 2u32)?;
        let params = match current_sid() {
            Some(sid) => format!("{ELEVATED_FROM}{sid}"),
            None => String::new(),
        };
        super::ffi::runas(&exe, &params).map_err(|e| e.0)
    }
    #[cfg(not(windows))]
    {
        // ERROR_NOT_SUPPORTED
        Err(50)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sock_core::Reason;
    use std::cell::RefCell;

    #[test]
    fn restart_saves_first_then_starts() {
        let order = RefCell::new(Vec::new());
        let r = restart(
            || {
                order.borrow_mut().push("save");
                Ok(())
            },
            || {
                order.borrow_mut().push("runas");
                Ok(())
            },
        );
        assert_eq!(r, Restart::Started);
        assert_eq!(*order.borrow(), ["save", "runas"]);
    }

    #[test]
    fn cancel_and_errors_go_on() {
        assert_eq!(
            restart(|| Ok(()), || Err(ERROR_CANCELLED)),
            Restart::Cancelled
        );
        assert!(matches!(restart(|| Ok(()), || Err(5)), Restart::Failed(_)));
        let mut ran = false;
        let r = restart(
            || Err(io::Error::other("disk full")),
            || {
                ran = true;
                Ok(())
            },
        );
        assert_eq!(r, Restart::SaveFailed("disk full".into()));
        assert!(!ran, "no restart without saved settings");
    }

    #[test]
    fn parent_sid_and_other_user() {
        let args = |v: &[&str]| {
            v.iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
                .into_iter()
        };
        assert_eq!(parent_sid(args(&["sw.exe"])), None);
        assert_eq!(parent_sid(args(&["sw.exe", "--elevated-from="])), None);
        assert_eq!(
            parent_sid(args(&["sw.exe", "--elevated-from=S-1-5-21-1"])).as_deref(),
            Some("S-1-5-21-1")
        );
        assert!(!other_user(None, Some("S-1")));
        assert!(!other_user(Some("S-1"), None));
        assert!(!other_user(Some("S-1-5"), Some("s-1-5")));
        assert!(other_user(Some("S-1-5-21-1"), Some("S-1-5-21-2")));
    }

    #[test]
    fn the_start_up_read_shows_the_rights_from_the_first_frame() {
        let mut c = Capabilities {
            elevated: false,
            ping: Availability::Available,
            raw: Availability::Available,
            nic_capture: Availability::Available,
            loopback_capture: Availability::Available,
            nic_capture_backend: None,
        };
        // Every reason raw sockets do not open reads as "no permission", at start as in the window.
        assert_eq!(raw_rights(&c), Privilege::CapNetRaw);
        for reason in [Reason::NoCapNetRaw, Reason::AppImage, Reason::Namespace] {
            c.raw = Availability::Unavailable(reason);
            assert_eq!(raw_rights(&c), Privilege::NoCapNetRaw);
        }
        assert!(Privilege::NoCapNetRaw.keys().is_some());
        // The start-up read and the window's read decide alike.
        assert_eq!(from_read(Some(&c)), from_caps(&c));
        // No read: no status-bar text.
        assert_eq!(from_read(None), Privilege::Unknown);
        assert_eq!(Privilege::Unknown.keys(), None);
    }

    #[test]
    fn privilege_from_capabilities() {
        let mut c = Capabilities {
            elevated: true,
            ping: Availability::Available,
            raw: Availability::Available,
            nic_capture: Availability::Available,
            loopback_capture: Availability::Available,
            nic_capture_backend: None,
        };
        if cfg!(windows) {
            assert_eq!(from_caps(&c), Privilege::Admin);
            c.elevated = false;
            assert_eq!(from_caps(&c), Privilege::Standard);
        } else {
            assert_eq!(from_caps(&c), Privilege::CapNetRaw);
            c.raw = Availability::Unavailable(Reason::NoCapNetRaw);
            assert_eq!(from_caps(&c), Privilege::NoCapNetRaw);
        }
        assert_eq!(Privilege::Unknown.keys(), None);
        for p in [
            Privilege::Admin,
            Privilege::Standard,
            Privilege::CapNetRaw,
            Privilege::NoCapNetRaw,
        ] {
            let (word, tip) = p.keys().unwrap();
            for table in [crate::i18n::session::KO, crate::i18n::session::EN] {
                for k in [word, tip] {
                    assert!(table.iter().any(|(x, _)| *x == k), "{k}");
                }
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_startup_privilege_is_known() {
        assert_ne!(startup_privilege(), Privilege::Unknown);
        assert!(current_sid().is_some_and(|s| s.starts_with("S-1-")));
    }
}
