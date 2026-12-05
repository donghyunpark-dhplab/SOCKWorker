//! Screens. Draw functions read the model and push `Action`s; the app applies them after the frame.

pub mod log_view;
pub mod new_kinds;
pub mod panel;
pub mod send;
pub mod sessions;
pub mod settings;
pub mod status;

use sock_core::export::ExportFormat;
use sock_core::{ConnId, SessionId, SessionKind};

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    NewSessionDialog,
    OpenSession(SessionKind),
    Reopen(SessionId),
    /// A raw IP session that allowed other source addresses, answered again (ARCHITECTURE §9.3).
    ReopenRaw {
        id: SessionId,
        allow_foreign: bool,
    },
    /// The reopen question was cancelled.
    CancelReopen,
    Close(SessionId),
    RemoveTab(SessionId),
    SelectTab(SessionId),
    Send(SessionId),
    CancelSend(SessionId),
    Disconnect(SessionId, ConnId),
    ClearLog(SessionId),
    SaveLog(SessionId, ExportFormat),
    /// Capture sessions: the packet rows as a pcap file (ARCHITECTURE §7.2).
    SavePcap(SessionId),
    /// Windows: save the settings and start again as administrator (ARCHITECTURE §10.2).
    RestartElevated,
    OpenDataFolder,
    Copy(String),
    ShowSettings,
    ShowAbout,
}
