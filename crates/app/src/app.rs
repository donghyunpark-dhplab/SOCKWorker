//! The application (ARCHITECTURE §11.3): the engine's events go through a channel into the model
//! at the start of every frame, the screens push `Action`s, and the actions are applied after the
//! frame. It also keeps the window size and saves the settings (debounced, and on exit).

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant, SystemTime};

use eframe::egui;
use sock_core::export::{ExportFormat, export_log};
use sock_core::limits::CAPTURE_SNAPLEN;
use sock_core::logbuf::{LogBuffer, LogEvent};
use sock_core::packet::ip_of_ethernet;
use sock_core::pcap::PcapWriter;
use sock_core::{Command, Engine, Event, EventSink, LinkType, SessionId, SessionKind};
use worker_ui::toast::{ToastLevel, Toasts};

use crate::consts::{
    SETTINGS_SAVE_DEBOUNCE_MS, WINDOW_DEFAULT_H, WINDOW_DEFAULT_W, WINDOW_MIN_H, WINDOW_MIN_W,
    WINDOW_SCREEN_MARGIN,
};
use crate::features::new_kinds::{self, SessionEnv};
use crate::features::sessions::{self, KindChoice, NewSessionForm};
use crate::features::settings::{self as settings_view, SettingsChange};
use crate::features::{Action, log_view, panel, send, status};
use crate::infra::elevation::{self, Privilege, Restart};
use crate::infra::save_dialog::{self, FileKind, InAppAnswer, InAppDialog, Next, Outcome};
use crate::infra::settings::{self, Settings};
use crate::infra::toast;
use crate::infra::{about, diaglog, i18n, localtime, open_folder, theme};
use crate::model::{ComposeError, Model, NoticeLevel};

const MIB: usize = 1024 * 1024;
/// Most engine events taken in one frame; the rest wait for the next frame (asked for at once), so a
/// flood of data cannot freeze the window.
const EVENTS_PER_FRAME: usize = 4096;
/// Longest kept part of a session name in an export file name (ARCHITECTURE §7.3).
const SAFE_NAME_CHARS: usize = 60;

/// Puts the engine's events into a channel and wakes the window. Counts the `Data` bytes that the
/// app has not taken in yet, so the engine can slow TCP reads down (ARCHITECTURE §5.5).
struct Sink {
    tx: Sender<Event>,
    ctx: egui::Context,
    backlog: Arc<AtomicUsize>,
}

/// The app's end of the channel.
struct Inbox {
    rx: Receiver<Event>,
    /// Shared with the `Sink`: `Data` bytes sent and not yet applied to the model.
    backlog: Arc<AtomicUsize>,
}

/// The first-run size cut to a monitor of `monitor` logical pixels: never above what the monitor
/// holds (less `WINDOW_SCREEN_MARGIN` high), never below the minimum size.
fn fit_to_monitor(w: f32, h: f32, monitor: egui::Vec2) -> (f32, f32) {
    let max_w = (monitor.x - WINDOW_SCREEN_MARGIN / 2.0).max(WINDOW_MIN_W);
    let max_h = (monitor.y - WINDOW_SCREEN_MARGIN).max(WINDOW_MIN_H);
    (w.min(max_w), h.min(max_h))
}

/// A connected sink and inbox.
fn channel(ctx: &egui::Context) -> (Sink, Inbox) {
    let (tx, rx) = mpsc::channel();
    let backlog = Arc::new(AtomicUsize::new(0));
    let sink = Sink {
        tx,
        ctx: ctx.clone(),
        backlog: Arc::clone(&backlog),
    };
    (sink, Inbox { rx, backlog })
}

/// Bytes of all chunks of a `Data` event; 0 for the other events.
fn data_bytes(event: &Event) -> usize {
    match event {
        Event::Data(chunks) => chunks.iter().map(|c| c.bytes.len()).sum(),
        _ => 0,
    }
}

/// Subtracts without going below 0.
fn take_backlog(backlog: &AtomicUsize, n: usize) {
    if n > 0 {
        let _ = backlog.try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
            Some(v.saturating_sub(n))
        });
    }
}

impl EventSink for Sink {
    fn emit(&self, event: Event) {
        // Counted before sending, so the app never takes away more than was added.
        let n = data_bytes(&event);
        if n > 0 {
            self.backlog.fetch_add(n, Ordering::AcqRel);
        }
        if self.tx.send(event).is_ok() {
            self.ctx.request_repaint();
        } else {
            // The app is gone: nobody will take these bytes in.
            take_backlog(&self.backlog, n);
        }
    }

    fn backlog_bytes(&self) -> usize {
        self.backlog.load(Ordering::Acquire)
    }
}

/// What the app does with files and other programs. Tests swap these out.
struct Io {
    data_dir: PathBuf,
    save_settings: fn(&Settings) -> io::Result<()>,
    open_folder: fn(&Path) -> io::Result<()>,
    /// Interfaces and capabilities for the new-session window (ARCHITECTURE §10.1).
    read_env: fn() -> SessionEnv,
    /// Starts this exe as administrator; Err is the OS error code (1223 = cancelled).
    runas: fn() -> Result<(), u32>,
    /// Asks where to save a log or pcap (ARCHITECTURE §12.10); runs on its own thread.
    ask_save: save_dialog::AskFn,
}

impl Io {
    fn real() -> Io {
        Io {
            data_dir: settings::data_dir(),
            save_settings: settings::save,
            open_folder,
            read_env: SessionEnv::read,
            runas: elevation::runas_self,
            ask_save: save_dialog::ask,
        }
    }
}

/// A file waiting for its place (ARCHITECTURE §12.10). The bytes are made when Save is pressed.
struct SaveJob {
    session: SessionId,
    kind: FileKind,
    bytes: Vec<u8>,
    /// A line for the toast after saving (pcap: rows left out).
    note: Option<String>,
}

/// An open OS save dialog: what it was asked and where its answer comes.
struct PendingSave {
    job: SaveJob,
    req: save_dialog::Request,
    rx: Receiver<Outcome>,
}

/// Saving state (ARCHITECTURE §12.10): at most one save dialog at a time.
#[derive(Default)]
struct Saves {
    /// The OS dialog is open; its answer comes through `pending.rx`.
    pending: Option<PendingSave>,
    /// The in-app save window (Linux without zenity or kdialog) is open.
    in_app: Option<(SaveJob, InAppDialog)>,
    /// Repaints the window when the dialog answers (None in tests).
    wake: Option<egui::Context>,
}

impl Saves {
    fn busy(&self) -> bool {
        self.pending.is_some() || self.in_app.is_some()
    }
}

pub struct App {
    /// The window has the first-run size and has not met the monitor yet (cut to it once).
    fit_to_monitor: bool,
    settings: Settings,
    model: Model,
    toasts: Toasts,
    engine: Option<Engine>,
    events: Inbox,
    show_about: bool,
    show_settings: bool,
    new_session_open: bool,
    new_session: NewSessionForm,
    /// Height of the send bar and the status bar drawn last, kept clear of toasts
    /// (ARCHITECTURE §12.9).
    bottom_inset: f32,
    /// The hex dump drawn last (only its header row while it is folded), which toasts keep clear
    /// of too when there is room.
    toast_avoid: Vec<egui::Rect>,
    /// The last failed send of each session, shown under its input line.
    compose_errors: HashMap<SessionId, ComposeError>,
    /// Settings changed and not saved yet since this moment.
    settings_changed_at: Option<Instant>,
    /// Text for the clipboard, handed to egui after the actions.
    to_copy: Vec<String>,
    /// Shown on the status bar (ARCHITECTURE §12.8).
    privilege: Privilege,
    /// A raw IP session that allowed other source addresses waits for the question again before
    /// it is reopened (ARCHITECTURE §9.3).
    reopen_foreign: Option<SessionId>,
    /// The elevated process started: close the window after this frame.
    close_requested: bool,
    /// The save dialog of a log or pcap (ARCHITECTURE §12.10).
    saves: Saves,
    io: Io,
}

impl App {
    /// Called from the app creation callback: makes the engine whose events wake `ctx`.
    pub fn new(settings: Settings, ctx: &egui::Context) -> App {
        let (sink, inbox) = channel(ctx);
        let engine = Engine::new(Arc::new(sink));
        let mut app = App::with_parts(settings, Some(engine), inbox, Io::real());
        app.fit_to_monitor =
            (app.settings.window_w, app.settings.window_h) == (WINDOW_DEFAULT_W, WINDOW_DEFAULT_H);
        app.saves.wake = Some(ctx.clone());
        app.privilege = elevation::startup_privilege();
        diaglog::info(&format!("start: privilege {:?}", app.privilege));
        let parent = elevation::parent_sid(std::env::args());
        app.note_other_user(parent.as_deref(), elevation::current_sid().as_deref());
        app
    }

    /// Restarted with another administrator's credentials (OTS), this process uses that user's
    /// data folder; an info toast says so (ARCHITECTURE §10.2).
    fn note_other_user(&mut self, parent: Option<&str>, current: Option<&str>) {
        if elevation::other_user(parent, current) {
            diaglog::info("start: restarted as administrator by another user");
            self.toasts.push(
                ToastLevel::Info,
                i18n::t("toast.other_user").to_owned(),
                Some(self.io.data_dir.display().to_string()),
                None,
            );
        }
    }

    fn with_parts(settings: Settings, engine: Option<Engine>, events: Inbox, io: Io) -> App {
        let model = Model::new(settings.log_cap_mb as usize * MIB);
        let new_session = NewSessionForm::from_settings(&settings, KindChoice::Client);
        App {
            fit_to_monitor: false,
            settings,
            model,
            toasts: Toasts::new(),
            engine,
            events,
            show_about: false,
            show_settings: false,
            new_session_open: false,
            new_session,
            bottom_inset: 0.0,
            toast_avoid: Vec::new(),
            compose_errors: HashMap::new(),
            settings_changed_at: None,
            to_copy: Vec::new(),
            privilege: Privilege::Unknown,
            reopen_foreign: None,
            close_requested: false,
            saves: Saves::default(),
            io,
        }
    }

    /// The first-run window taller than the monitor can hold is cut to it, once, at the first frame
    /// that knows the monitor (`ViewportInfo::monitor_size`; winit gives no monitor before the
    /// window exists). A saved size is never touched.
    fn fit_to_monitor(&mut self, ctx: &egui::Context) {
        if !self.fit_to_monitor {
            return;
        }
        let Some(monitor) = ctx.input(|i| i.viewport().monitor_size) else {
            return;
        };
        self.fit_to_monitor = false;
        let (w, h) = fit_to_monitor(self.settings.window_w, self.settings.window_h, monitor);
        if (w, h) != (self.settings.window_w, self.settings.window_h) {
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(w, h)));
        }
    }

    /// Remembers the window's normal (not maximized, minimized or full screen) size for the next start.
    fn track_window_size(&mut self, ctx: &egui::Context) {
        let size = ctx.input(|i| {
            let v = i.viewport();
            let normal = !v.maximized.unwrap_or(false)
                && !v.minimized.unwrap_or(false)
                && !v.fullscreen.unwrap_or(false);
            v.inner_rect.filter(|_| normal).map(|r| r.size())
        });
        if let Some(size) = size {
            self.apply_window_size(size.x, size.y);
        }
    }

    fn apply_window_size(&mut self, w: f32, h: f32) {
        if w.is_finite() && h.is_finite() && w >= WINDOW_MIN_W && h >= WINDOW_MIN_H {
            self.settings.window_w = w;
            self.settings.window_h = h;
        }
    }

    /// Engine events into the model. Returns whether events are left for the next frame.
    fn drain_events(&mut self) -> bool {
        for _ in 0..EVENTS_PER_FRAME {
            match self.events.rx.try_recv() {
                Ok(ev) => {
                    let n = data_bytes(&ev);
                    self.model.apply(ev);
                    take_backlog(&self.events.backlog, n);
                }
                Err(_) => return false,
            }
        }
        true
    }

    /// `model.notices` into toasts and the diagnostic log. Order (ARCHITECTURE §12.9): the summary
    /// (from the error code), a hint line for some codes (`toast::hint_key`), the OS's words
    /// (message).
    fn notices_to_toasts(&mut self) {
        for n in self.model.notices.drain(..) {
            let line = format!(
                "notice (session {}): {:?}: {}",
                n.session.map_or("-".to_owned(), |s| s.0.to_string()),
                n.error.code,
                n.error.message
            );
            let level = match n.level {
                NoticeLevel::Warning => {
                    diaglog::warn(&line);
                    ToastLevel::Warning
                }
                NoticeLevel::Error => {
                    diaglog::error(&line);
                    ToastLevel::Error
                }
            };
            let hint = toast::hint_key(n.error.code).map(|k| i18n::t(k).to_owned());
            self.toasts.push_with_hint(
                level,
                i18n::t(n.error.code.key()).to_owned(),
                hint,
                Some(n.error.message),
            );
        }
    }

    /// Applies one action. Commands for the engine go to `submit`.
    fn apply_action(&mut self, action: Action, submit: &mut dyn FnMut(Command)) {
        match action {
            Action::NewSessionDialog => {
                if !self.new_session_open {
                    self.new_session =
                        NewSessionForm::from_settings(&self.settings, self.new_session.kind);
                    // Capabilities only when the window opens, never every frame
                    // (ARCHITECTURE §10.1).
                    let env = (self.io.read_env)();
                    if let Some(caps) = &env.caps {
                        self.privilege = elevation::from_caps(caps);
                        diaglog::info(&format!("capabilities: {caps:?}"));
                    }
                    self.new_session.set_env(env);
                    self.new_session_open = true;
                }
            }
            Action::OpenSession(kind) => {
                sessions::remember(&mut self.settings, &kind);
                self.settings_changed();
                self.new_session_open = false;
                let is_udp = matches!(kind, SessionKind::Udp(_));
                let is_raw = matches!(kind, SessionKind::RawIp(_));
                // A capture's tab shows the interface's name, not its id (ARCHITECTURE §12.2).
                let iface_name = new_kinds::interface_name(&self.new_session.env, &kind);
                let cmd = self.model.open_session(kind);
                // A UDP session starts with the remote address used last, raw IP too
                // (ARCHITECTURE §12.7).
                if let Command::Open { session, .. } = &cmd
                    && let Some(s) = self.model.session_mut(*session)
                {
                    if is_udp {
                        s.composer.udp_remote = self.settings.udp_remote.clone();
                    }
                    if is_raw {
                        s.composer.raw_remote = self.settings.raw_remote.clone();
                    }
                    s.iface_name = iface_name;
                }
                submit(cmd);
            }
            Action::Reopen(id) => {
                // Other source addresses are asked again at every open (ARCHITECTURE §9.3).
                let foreign = self.model.session(id).is_some_and(
                    |s| matches!(&s.kind, SessionKind::RawIp(c) if c.allow_foreign_source),
                );
                if foreign {
                    self.reopen_foreign = Some(id);
                } else if let Some(c) = self.model.reopen(id) {
                    submit(c);
                }
            }
            Action::ReopenRaw { id, allow_foreign } => {
                self.reopen_foreign = None;
                if let Some(s) = self.model.session_mut(id)
                    && let SessionKind::RawIp(c) = &mut s.kind
                {
                    c.allow_foreign_source = allow_foreign && c.header_included;
                }
                if let Some(c) = self.model.reopen(id) {
                    submit(c);
                }
            }
            Action::CancelReopen => self.reopen_foreign = None,
            Action::SavePcap(id) => self.save_pcap(id, SystemTime::now()),
            Action::RestartElevated => self.restart_elevated(),
            Action::Close(id) => {
                if let Some(c) = self.model.close_session(id) {
                    submit(c);
                }
            }
            Action::RemoveTab(id) => {
                self.compose_errors.remove(&id);
                if let Some(c) = self.model.remove_tab(id) {
                    submit(c);
                }
            }
            Action::SelectTab(id) => {
                if self.model.session(id).is_some() {
                    self.model.active = Some(id);
                }
            }
            Action::Send(id) => match self.model.build_send(id) {
                Ok(c) => {
                    self.compose_errors.remove(&id);
                    // A UDP send remembers its remote address (ARCHITECTURE §12.7).
                    if let Some(s) = self.model.session(id)
                        && matches!(s.kind, SessionKind::Udp(_))
                        && s.composer.udp_remote != self.settings.udp_remote
                    {
                        self.settings.udp_remote = s.composer.udp_remote.clone();
                        self.settings_changed();
                    }
                    if let Some(s) = self.model.session(id)
                        && matches!(s.kind, SessionKind::RawIp(_))
                        && s.composer.raw_remote != self.settings.raw_remote
                    {
                        self.settings.raw_remote = s.composer.raw_remote.clone();
                        self.settings_changed();
                    }
                    submit(c);
                }
                Err(e) => {
                    self.compose_errors.insert(id, e);
                }
            },
            Action::CancelSend(id) => {
                if let Some(c) = self.model.cancel_send(id) {
                    submit(c);
                }
            }
            Action::Disconnect(id, conn) => {
                if let Some(c) = self.model.disconnect(id, conn) {
                    submit(c);
                }
            }
            Action::ClearLog(id) => self.model.clear_log(id),
            Action::SaveLog(id, format) => self.save_log(id, format, SystemTime::now()),
            Action::OpenDataFolder => self.open_data_folder(),
            Action::Copy(text) => self.to_copy.push(text),
            Action::ShowSettings => self.show_settings = true,
            Action::ShowAbout => self.show_about = true,
        }
    }

    /// Order (ARCHITECTURE §10.2): save the settings, start the elevated process, end this one
    /// when it started; a cancelled prompt goes on with a toast.
    fn restart_elevated(&mut self) {
        let save = self.io.save_settings;
        let settings = &self.settings;
        match elevation::restart(|| save(settings), self.io.runas) {
            Restart::Started => {
                diaglog::info("restart as administrator: started, closing");
                self.settings_changed_at = None;
                self.close_requested = true;
            }
            Restart::Cancelled => {
                diaglog::info("restart as administrator: cancelled");
                self.toasts.push(
                    ToastLevel::Info,
                    i18n::t("toast.restart_cancelled").to_owned(),
                    None,
                    None,
                );
            }
            Restart::SaveFailed(e) | Restart::Failed(e) => {
                diaglog::error(&format!("restart as administrator: {e}"));
                self.toasts.push(
                    ToastLevel::Error,
                    i18n::t("toast.restart_failed").to_owned(),
                    Some(e),
                    None,
                );
            }
        }
    }

    /// Asks where to save the packet rows of a capture session (ARCHITECTURE §7.2, §12.10).
    /// Nothing to write: a warning instead of the dialog.
    fn save_pcap(&mut self, id: SessionId, now: SystemTime) {
        if self.save_dialog_busy() {
            return;
        }
        let Some(s) = self.model.session(id) else {
            return;
        };
        let snaplen = match &s.kind {
            SessionKind::Capture(c) => c.snaplen,
            _ => CAPTURE_SNAPLEN,
        };
        // The interface's name, not its id (a GUID on Windows), as on the tab.
        let tab = sessions::session_tab_name(s);
        let pcap = match pcap_bytes(&s.log, snaplen) {
            Ok(p) => p,
            Err(e) => {
                diaglog::error(&format!("pcap of session {}: {e}", id.0));
                self.toasts.push(
                    ToastLevel::Error,
                    i18n::t("session.log_save_failed").to_owned(),
                    Some(e.to_string()),
                    None,
                );
                return;
            }
        };
        if pcap.written == 0 {
            self.toasts.push(
                ToastLevel::Warning,
                i18n::t("session.pcap_nothing").to_owned(),
                None,
                None,
            );
            return;
        }
        let note = (pcap.skipped > 0).then(|| {
            i18n::tf(
                "session.pcap_skipped",
                &[("count", &pcap.skipped.to_string())],
            )
        });
        let job = SaveJob {
            session: id,
            kind: FileKind::Pcap,
            bytes: pcap.bytes,
            note,
        };
        self.ask_where(job, &safe_file_name(&tab), now);
    }

    /// Asks where to save the session's log (ARCHITECTURE §12.10); the text is made now.
    fn save_log(&mut self, id: SessionId, format: ExportFormat, now: SystemTime) {
        if self.save_dialog_busy() {
            return;
        }
        let Some(s) = self.model.session(id) else {
            return;
        };
        // A capture on an interface: its name, not its id (a GUID on Windows), as on the tab.
        let tab = sessions::session_tab_name(s);
        let header = format!("SockWorker {} log, {}", env!("CARGO_PKG_VERSION"), tab);
        // Connection rows in the current language (ARCHITECTURE §7.1).
        let text = export_rows(
            &s.log,
            &s.view.summary_seqs,
            &s.conn_numbers(),
            format,
            &header,
            &|event| log_view::event_text(&s.kind, event),
        );
        let job = SaveJob {
            session: id,
            kind: FileKind::Text,
            bytes: text.into_bytes(),
            note: None,
        };
        self.ask_where(job, &safe_file_name(&tab), now);
    }

    /// One save dialog at a time (ARCHITECTURE §12.10): while one is open, another Save only
    /// says so.
    fn save_dialog_busy(&mut self) -> bool {
        let busy = self.saves.busy();
        if busy {
            self.toasts.push(
                ToastLevel::Info,
                i18n::t("toast.save_dialog_open").to_owned(),
                None,
                None,
            );
        }
        busy
    }

    /// The folder the dialog starts in: the last one used when it still exists, else
    /// `data_dir/exports` (made here).
    fn save_folder(&self) -> io::Result<PathBuf> {
        let last = PathBuf::from(&self.settings.export_dir);
        if !self.settings.export_dir.is_empty() && last.is_dir() {
            return Ok(last);
        }
        let exports = self.io.data_dir.join("exports");
        fs::create_dir_all(&exports)?;
        Ok(exports)
    }

    /// Opens the save dialog on its own thread for `job`, starting at `{stem}-{stamp}.{ext}` (or
    /// `-2`, ... when taken) in the save folder. The answer is taken in `poll_save`.
    fn ask_where(&mut self, job: SaveJob, stem: &str, now: SystemTime) {
        let dir = match self.save_folder() {
            Ok(d) => d,
            Err(e) => {
                diaglog::error(&format!(
                    "save of session {}: folder {}: {e}",
                    job.session.0,
                    self.io.data_dir.join("exports").display()
                ));
                self.toasts.push(
                    ToastLevel::Error,
                    i18n::t("session.log_save_failed").to_owned(),
                    Some(e.to_string()),
                    None,
                );
                return;
            }
        };
        let stem = format!("{stem}-{}", localtime::stamp_for_file(now));
        let name = save_dialog::first_free_name(&dir, &stem, job.kind.ext(), |p| p.exists());
        // No owner window: eframe 0.37 gives the HWND only through the raw-window-handle trait,
        // which the app cannot name without a new dependency.
        let req = save_dialog::Request::new(dir, name, job.kind, None);
        match save_dialog::spawn(self.io.ask_save, req.clone(), self.saves.wake.clone()) {
            Ok(rx) => self.saves.pending = Some(PendingSave { job, req, rx }),
            Err(e) => self.save_dialog_failed(&e.to_string()),
        }
    }

    fn save_dialog_failed(&mut self, why: &str) {
        diaglog::error(&format!("save dialog: {why}"));
        self.toasts.push(
            ToastLevel::Error,
            i18n::t("toast.save_dialog_failed").to_owned(),
            Some(why.to_owned()),
            None,
        );
    }

    /// Takes the dialog's answer when it has come (called every frame; never waits).
    fn poll_save(&mut self) {
        let outcome = match &self.saves.pending {
            Some(p) => match p.rx.try_recv() {
                Ok(o) => o,
                Err(mpsc::TryRecvError::Empty) => return,
                Err(mpsc::TryRecvError::Disconnected) => {
                    Outcome::Failed("the dialog thread ended without an answer".to_owned())
                }
            },
            None => return,
        };
        if let Some(p) = self.saves.pending.take() {
            self.finish_save(p.job, &p.req, outcome);
        }
    }

    /// Chosen: write; cancelled: nothing; in-app: open the app's own window at `req`'s path. A
    /// failed dialog is an error toast on Windows; on Linux it is one WARN line and the same
    /// window, with no toast (`save_dialog::next_step`, ARCHITECTURE §12.10).
    fn finish_save(&mut self, job: SaveJob, req: &save_dialog::Request, outcome: Outcome) {
        match save_dialog::next_step(outcome, save_dialog::FALLBACK_IN_APP) {
            Next::Write(path) => self.write_save(job, &path),
            Next::Nothing => {
                diaglog::info(&format!("save of session {}: cancelled", job.session.0));
            }
            Next::ErrorToast(why) => self.save_dialog_failed(&why),
            Next::InApp { warn } => {
                match warn {
                    Some(line) => diaglog::warn(&line),
                    None => diaglog::info("save dialog: no zenity or kdialog, asking in the app"),
                }
                let dlg = InAppDialog::new(req);
                self.saves.in_app = Some((job, dlg));
            }
        }
    }

    /// Draws the in-app save window while it is open and acts on its answer.
    fn show_in_app_save(&mut self, ctx: &egui::Context) {
        let Some((_, dlg)) = &mut self.saves.in_app else {
            return;
        };
        let Some(answer) = save_dialog::show_in_app(ctx, dlg) else {
            return;
        };
        if let Some((job, _)) = self.saves.in_app.take() {
            match answer {
                InAppAnswer::Save(path) => self.write_save(job, &path),
                InAppAnswer::Cancel => {
                    diaglog::info(&format!("save of session {}: cancelled", job.session.0));
                }
            }
        }
    }

    /// Writes the chosen file (the dialog already asked before overwriting), remembers its folder
    /// and tells where, with an "open folder" button.
    fn write_save(&mut self, job: SaveJob, path: &Path) {
        match fs::write(path, &job.bytes) {
            Ok(()) => {
                diaglog::info(&format!(
                    "saved {} of session {}: {} ({} bytes)",
                    job.kind.ext(),
                    job.session.0,
                    path.display(),
                    job.bytes.len()
                ));
                let folder = path.parent().map(Path::to_path_buf);
                if let Some(dir) = &folder {
                    let dir = dir.display().to_string();
                    if !dir.is_empty() && dir != self.settings.export_dir {
                        self.settings.export_dir = dir;
                        self.settings_changed();
                    }
                }
                self.toasts.push_path(
                    ToastLevel::Success,
                    i18n::t("session.log_saved").to_owned(),
                    path,
                    job.note,
                    folder,
                );
            }
            Err(e) => {
                diaglog::error(&format!(
                    "save of session {} to {}: {e}",
                    job.session.0,
                    path.display()
                ));
                self.toasts.push(
                    ToastLevel::Error,
                    i18n::t("session.log_save_failed").to_owned(),
                    Some(e.to_string()),
                    None,
                );
            }
        }
    }

    fn open_data_folder(&mut self) {
        let dir = &self.io.data_dir;
        if let Err(e) = fs::create_dir_all(dir).and_then(|()| (self.io.open_folder)(dir)) {
            diaglog::error(&format!("open data folder {}: {e}", dir.display()));
            self.toasts.push(
                ToastLevel::Error,
                i18n::tf("toast.open_folder_failed", &[("error", &e.to_string())]),
                None,
                None,
            );
        }
    }

    /// The "open folder" button of a toast (a saved file's folder) was clicked; a failure goes to
    /// the diagnostic log and becomes an error toast.
    fn open_toast_folder(&mut self, path: &Path) {
        if let Err(e) = (self.io.open_folder)(path) {
            diaglog::error(&format!("open folder {}: {e}", path.display()));
            self.toasts.push(
                ToastLevel::Error,
                i18n::tf("toast.open_folder_failed", &[("error", &e.to_string())]),
                None,
                None,
            );
        }
    }

    fn apply_settings_change(&mut self, ctx: &egui::Context, change: SettingsChange) {
        if change.lang {
            i18n::set_lang(settings_view::lang_of(self.settings.lang));
        }
        if change.theme {
            theme::apply(ctx, self.settings.theme);
        }
        if change.log_cap {
            self.model
                .set_log_cap(self.settings.log_cap_mb as usize * MIB);
        }
        if change.any() {
            self.settings_changed();
        }
    }

    fn settings_changed(&mut self) {
        self.settings_changed_at = Some(Instant::now());
    }

    /// Saves `SETTINGS_SAVE_DEBOUNCE_MS` after the last change; until then asks for a repaint then.
    fn save_settings_when_due(&mut self, ctx: &egui::Context) {
        let Some(at) = self.settings_changed_at else {
            return;
        };
        let wait = Duration::from_millis(u64::from(SETTINGS_SAVE_DEBOUNCE_MS));
        let elapsed = at.elapsed();
        if elapsed >= wait {
            self.settings_changed_at = None;
            if let Err(e) = (self.io.save_settings)(&self.settings) {
                diaglog::error(&format!("cannot save settings: {e}"));
            }
        } else {
            ctx.request_repaint_after(wait - elapsed);
        }
    }

    /// Whether a card (a dialog or a question) is open in this frame. The app knows its cards, so
    /// the window behind follows at once (`worker_ui::card::block_back` would be a pass late).
    fn card_open(&self) -> bool {
        self.show_about
            || self.show_settings
            || self.new_session_open
            || self.saves.in_app.is_some()
            || self.reopen_foreign.is_some()
    }

    /// The panels: toolbar, tabs, status bar, send bar, the session's left panel, log. While a
    /// card is open each panel disables its own content in the first line of its closure (SRF-2):
    /// never the root `Ui`, which would draw the panel fills half transparent.
    fn draw(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let block = self.card_open();
        let ctx = ui.ctx().clone();
        // The toolbar and the status bar are bands (SRF-1, TBR-1, STS-1).
        egui::Panel::top("sockworker_toolbar")
            .frame(worker_ui::theme::bar_frame(&ctx))
            .show(ui, |ui| {
                if block {
                    ui.disable();
                }
                ui.add_space(3.0);
                sessions::toolbar(ui, &self.model, actions);
                ui.add_space(1.0);
            });
        if !self.model.sessions.is_empty() {
            egui::Panel::top("sockworker_tabs").show(ui, |ui| {
                if block {
                    ui.disable();
                }
                ui.add_space(2.0);
                sessions::tabs(ui, &self.model, actions);
            });
        }
        let active = self.model.active;
        let privilege = self
            .privilege
            .keys()
            .map(|(word, tip)| (i18n::t(word), i18n::t(tip)));
        let status_bar = egui::Panel::bottom("sockworker_status")
            .frame(worker_ui::theme::bar_frame(&ctx))
            .show(ui, |ui| {
                if block {
                    ui.disable();
                }
                status::show(ui, active.and_then(|id| self.model.session(id)), privilege);
            });
        // Toasts stay above the status bar, and above the send bar when there is one.
        self.bottom_inset = status_bar.response.rect.height();
        self.toast_avoid.clear();

        let Some(s) = active.and_then(|id| self.model.session_mut(id)) else {
            egui::CentralPanel::default().show(ui, |ui| {
                if block {
                    ui.disable();
                }
                sessions::empty(ui, actions);
            });
            return;
        };
        let id = s.id;
        let error = self.compose_errors.get(&id);
        // Ping and capture sessions send nothing (ARCHITECTURE §12.7): no send bar.
        let out = if send::has_send_bar(&s.kind) {
            let send_bar = egui::Panel::bottom("sockworker_send").show(ui, |ui| {
                if block {
                    ui.disable();
                }
                send::show(ui, s, error, actions)
            });
            self.bottom_inset += send_bar.response.rect.height();
            send_bar.inner
        } else {
            send::SendOutput::default()
        };
        panel::show(ui, s, actions, block);
        // The central panel's own parts (the log's tool bar, rows and hex dump) disable
        // themselves: a disabled `Ui` here would draw their panel fills half transparent.
        let log =
            egui::CentralPanel::default().show(ui, |ui| log_view::show(ui, s, actions, block));
        // Toasts keep clear of the hex dump too, open or folded to its header row (they move up
        // above it while there is room, ARCHITECTURE §12.9).
        self.toast_avoid.push(log.inner);

        if out.edited {
            self.compose_errors.remove(&id);
        }
        match out.nav {
            Some(send::HistoryNav::Prev) => self.model.history_prev(id),
            Some(send::HistoryNav::Next) => self.model.history_next(id),
            None => {}
        }
    }
}

/// Invisible characters that reorder the text shown after them (Unicode format characters, Cf),
/// so a name could look like another one ("a\u{202E}txt.exe" shows as "aexe.txt"). std cannot
/// tell the general category, so the bidirectional controls are listed:
/// ALM U+061C, LRM/RLM U+200E-U+200F, LRE..RLO U+202A-U+202E, LRI..PDI U+2066-U+2069.
fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Windows device names that cannot be a file name, with or without an extension.
const RESERVED_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// A session name made fit for a file name (ARCHITECTURE §7.3): letters and digits of any script
/// stay (a Korean tab name stays Korean).
/// Only the characters Windows or Linux forbid (`\ / : * ? " < > |`), control characters,
/// bidirectional controls (`is_bidi_control`) and white space become `_`. Cut to 60 characters,
/// without dots or spaces at the end; a Windows device name (CON, NUL, COM1, ...) gets a `_` in
/// front.
pub fn safe_file_name(tab: &str) -> String {
    let cut: String = tab
        .chars()
        .map(|c| {
            if c.is_control()
                || is_bidi_control(c)
                || c.is_whitespace()
                || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
            {
                '_'
            } else {
                c
            }
        })
        .take(SAFE_NAME_CHARS)
        .collect();
    let name = cut.trim_end_matches(['.', ' ']);
    let base = name.split('.').next().unwrap_or(name);
    if RESERVED_NAMES.iter().any(|r| r.eq_ignore_ascii_case(base)) {
        format!("_{name}")
    } else {
        name.to_owned()
    }
}

/// The log as text (`export_log`). A ping or packet row (ARCHITECTURE §7.1) puts its summary in the
/// content column: always for Text, and for Hex when the row has no bytes (a ping result, which
/// `export_log` writes so itself). A connection row (ARCHITECTURE §7.1) has `fmt_event`'s sentence.
fn export_rows(
    log: &LogBuffer,
    summary_seqs: &[u64],
    nums: &crate::model::ConnNumbers,
    format: ExportFormat,
    header: &str,
    fmt_event: &dyn Fn(&LogEvent) -> String,
) -> String {
    let text = export_log(
        log.iter(),
        format,
        header,
        &localtime::format_iso,
        fmt_event,
    );
    let mut lines = text.lines();
    let mut out = String::with_capacity(text.len());
    if let Some(first) = lines.next() {
        out.push_str(first);
        out.push('\n');
    }
    // One line per entry: `to_text_escaped` and `to_hex` never put a line break or a tab in it,
    // and `export_log` keeps a summary or a sentence on one line.
    for (line, e) in lines.zip(log.iter()) {
        // A ping run's summary row has no direction: "-" like a connection row (GM-31).
        let line = if summary_seqs.contains(&e.seq) {
            let mut fields: Vec<&str> = line.splitn(3, '\t').collect();
            if fields.len() == 3 {
                fields[1] = "-";
            }
            std::borrow::Cow::Owned(fields.join("\t"))
        } else {
            std::borrow::Cow::Borrowed(line)
        };
        // The connection as the tab numbers it (`SessionModel::conn_no`), as on screen.
        let line = match e.conn {
            Some(conn) => {
                let mut fields: Vec<&str> = line.as_ref().splitn(6, '\t').collect();
                let number = format!("#{}", nums.no(conn).0);
                if fields.len() == 6 {
                    fields[3] = &number;
                }
                std::borrow::Cow::Owned(fields.join("\t"))
            }
            None => line,
        };
        let line = line.as_ref();
        // Text of a packet row: its summary in place of the escaped bytes.
        let summary = e
            .summary
            .as_deref()
            .filter(|_| format == ExportFormat::Text && !e.bytes.is_empty());
        match (summary, line.rsplit_once('\t')) {
            (Some(s), Some((head, _))) => {
                out.push_str(head);
                out.push('\t');
                out.push_str(&s.replace(['\t', '\n', '\r'], " "));
            }
            _ => out.push_str(line),
        }
        out.push('\n');
    }
    out
}

/// A pcap file of the packet rows (ARCHITECTURE §7.2).
struct Pcap {
    bytes: Vec<u8>,
    written: u64,
    /// Ethernet rows without an IP packet, left out of a mixed (Raw) file.
    skipped: u64,
}

/// Only rows with `packet` are written. One link type: that type. Mixed: Raw, and Ethernet rows
/// are cut to their IP packet (`ip_of_ethernet`); a frame that is not IP is skipped and counted.
fn pcap_bytes(log: &LogBuffer, snaplen: u32) -> io::Result<Pcap> {
    let mut links = log.iter().filter_map(|e| e.packet.map(|p| p.link));
    let link = match links.next() {
        Some(first) if links.all(|l| l == first) => first,
        Some(_) => LinkType::Raw,
        None => LinkType::Raw,
    };
    let mut w = PcapWriter::new(Vec::new(), link, snaplen)?;
    let (mut written, mut skipped) = (0, 0);
    for e in log.iter() {
        let Some(meta) = e.packet else {
            continue;
        };
        let (data, orig_len) = if link == LinkType::Raw && meta.link == LinkType::Ethernet {
            match ip_of_ethernet(&e.bytes) {
                Some(ip) => {
                    let header = (e.bytes.len() - ip.len()) as u32;
                    (ip, meta.orig_len.saturating_sub(header))
                }
                None => {
                    skipped += 1;
                    continue;
                }
            }
        } else {
            (&e.bytes[..], meta.orig_len)
        };
        w.write_packet(e.at, data, orig_len)?;
        written += 1;
    }
    Ok(Pcap {
        bytes: w.into_inner(),
        written,
        skipped,
    })
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.fit_to_monitor(&ctx);
        self.track_window_size(&ctx);
        if self.drain_events() {
            ctx.request_repaint();
        }
        self.notices_to_toasts();
        // The save dialog's answer, when it has come (ARCHITECTURE §12.10).
        self.poll_save();

        let mut actions = Vec::new();
        let new_session = egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::N);
        if ctx.input_mut(|i| i.consume_shortcut(&new_session)) {
            actions.push(Action::NewSessionDialog);
        }

        self.draw(ui, &mut actions);
        sessions::new_session_window(
            &ctx,
            &mut self.new_session,
            &mut self.new_session_open,
            self.model.sessions.len(),
            &mut actions,
        );
        let change = settings_view::show(
            &ctx,
            &mut self.show_settings,
            &mut self.settings,
            &mut actions,
        );
        self.apply_settings_change(&ctx, change);
        about::show(&ctx, &mut self.show_about);
        if let Some(id) = self.reopen_foreign {
            sessions::reopen_foreign_window(&ctx, id, &mut actions);
        }
        self.show_in_app_save(&ctx);

        let engine = self.engine.take();
        let mut submit = |c: Command| {
            if let Some(e) = &engine {
                e.submit(c);
            }
        };
        for action in actions {
            self.apply_action(action, &mut submit);
        }
        self.engine = engine;
        for text in self.to_copy.drain(..) {
            ctx.copy_text(text);
        }

        let clicked = self
            .toasts
            .show(&ctx, &toast::texts(), self.bottom_inset, &self.toast_avoid);
        for folder in clicked.open_folder {
            self.open_toast_folder(&folder);
        }
        self.save_settings_when_due(&ctx);
        worker_ui::focus::paint_ring(&ctx);
        if self.close_requested {
            // The elevated process runs; this one ends through `on_exit` (ARCHITECTURE §10.2).
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        match (self.io.save_settings)(&self.settings) {
            Ok(()) => diaglog::info(&format!(
                "exit: saved settings (window {}x{})",
                self.settings.window_w, self.settings.window_h
            )),
            Err(e) => diaglog::error(&format!("exit: cannot save settings: {e}")),
        }
        if let Some(engine) = &self.engine {
            engine.shutdown();
            diaglog::info("exit: engine shut down");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn the_first_run_window_is_cut_to_the_monitor() {
        let fit = |m: (f32, f32)| fit_to_monitor(1100.0, 820.0, egui::vec2(m.0, m.1));
        assert_eq!(fit((1920.0, 1080.0)), (1100.0, 820.0));
        assert_eq!(fit((1366.0, 768.0)), (1100.0, 648.0));
        assert_eq!(fit((1024.0, 600.0)), (964.0, 480.0));
    }
    use crate::model::{ComposeTarget, SendMode};
    use sock_core::{
        CloseReason, ConnId, CoreError, DataChunk, Direction, ErrorCode, Repeat, SendId,
        SendTarget, SessionState, TcpClientConfig, TcpServerConfig, UdpConfig,
    };

    fn no_save(_: &Settings) -> io::Result<()> {
        Ok(())
    }

    /// Tests never show the UAC prompt: the stand-in says "cancelled".
    fn no_runas() -> Result<(), u32> {
        Err(elevation::ERROR_CANCELLED)
    }

    thread_local! {
        static OPENED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    fn record_open(p: &Path) -> io::Result<()> {
        OPENED.with(|o| o.borrow_mut().push(p.to_owned()));
        Ok(())
    }

    /// Tests never show a real save dialog (ARCHITECTURE §12.10): this stand-in takes the default
    /// path, in the exports folder the first time.
    fn answer_default(r: &save_dialog::Request) -> Outcome {
        Outcome::Chosen(r.default_path())
    }

    /// Waits for the save dialog's answer (the stand-in runs on its own thread) and takes it,
    /// as a later frame's `poll_save` would.
    fn answer_save(app: &mut App) {
        let p = app.saves.pending.take().expect("a save dialog is open");
        let outcome =
            p.rx.recv_timeout(Duration::from_secs(10))
                .expect("the save dialog answers");
        app.finish_save(p.job, &p.req, outcome);
    }

    /// A fresh folder under the temp folder for one test (never the real data folder).
    fn temp_dir(name: &str) -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sockworker-app-test-{}-{name}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    /// An app without an engine; its sink lets a test play the engine.
    fn test_app(data_dir: PathBuf) -> (App, Sink) {
        let (sink, inbox) = channel(&egui::Context::default());
        let io = Io {
            data_dir,
            save_settings: no_save,
            open_folder: record_open,
            read_env: SessionEnv::default,
            runas: no_runas,
            ask_save: answer_default,
        };
        (App::with_parts(Settings::default(), None, inbox, io), sink)
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn client_kind() -> SessionKind {
        SessionKind::TcpClient(TcpClientConfig {
            host: "127.0.0.1".into(),
            port: 5000,
            connect_timeout_ms: 5000,
            nodelay: false,
            ttl: None,
            local_ip: None,
            local_port: 0,
        })
    }

    fn server_kind() -> SessionKind {
        SessionKind::TcpServer(TcpServerConfig {
            bind: addr(5000),
            max_clients: 100,
            nodelay: true,
            ttl: None,
        })
    }

    fn udp_kind() -> SessionKind {
        SessionKind::Udp(UdpConfig {
            bind: addr(6000),
            broadcast: false,
            ttl: None,
        })
    }

    /// Applies one action and returns the commands it made.
    fn act(app: &mut App, action: Action) -> Vec<Command> {
        let mut cmds = Vec::new();
        app.apply_action(action, &mut |c| cmds.push(c));
        cmds
    }

    fn open(app: &mut App, kind: SessionKind) -> SessionId {
        let cmds = act(app, Action::OpenSession(kind.clone()));
        match cmds.as_slice() {
            [Command::Open { session, kind: k }] => {
                assert_eq!(k, &kind);
                *session
            }
            other => panic!("{other:?}"),
        }
    }

    /// A capture on an interface takes the interface's name from the new-session window's list
    /// for its tab, instead of the id (a GUID on Windows) (ARCHITECTURE §12.2). An id that is not
    /// listed, and 127.0.0.1, keep the kind's own tab name. The kind word is "Capture". English
    /// text: holds the language lock.
    #[test]
    fn a_capture_tab_shows_the_interface_name() {
        use sock_core::{CaptureConfig, CaptureFilter, CaptureSource, InterfaceInfo};
        const GUID: &str = "{6B29FC40-CA47-1067-B31D-00DD010662DA}";
        let _lang = i18n::set_lang_test_lock();
        let (mut app, _sink) = test_app(temp_dir("iface-name"));
        app.new_session.set_env(SessionEnv {
            caps: None,
            interfaces: vec![InterfaceInfo {
                id: GUID.to_string(),
                name: "Wi-Fi".to_string(),
                addrs: vec!["192.168.0.10".parse().unwrap()],
                is_loopback: false,
                is_up: true,
            }],
            exe: None,
        });
        let capture = |source| {
            SessionKind::Capture(CaptureConfig {
                source,
                filter: CaptureFilter::default(),
                promiscuous: false,
                snaplen: CAPTURE_SNAPLEN,
            })
        };
        let wifi = open(
            &mut app,
            capture(CaptureSource::Interface { id: GUID.into() }),
        );
        let unlisted = open(
            &mut app,
            capture(CaptureSource::Interface {
                id: "{unlisted}".into(),
            }),
        );
        let lo = open(&mut app, capture(CaptureSource::LoopbackV4));
        let tab = |app: &App, id| sessions::session_tab_name(app.model.session(id).unwrap());
        assert_eq!(tab(&app, wifi), "Capture Wi-Fi");
        assert_eq!(tab(&app, unlisted), "Capture {unlisted}");
        assert_eq!(tab(&app, lo), "Capture 127.0.0.1");
        // The contract keeps the id; a reopen opens the same interface under the same name.
        state(
            &mut app,
            wifi,
            SessionState::Closed {
                reason: CloseReason::ByUser,
            },
        );
        match act(&mut app, Action::Reopen(wifi)).as_slice() {
            [Command::Open { kind, .. }] => {
                assert_eq!(kind, &capture(CaptureSource::Interface { id: GUID.into() }))
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(tab(&app, wifi), "Capture Wi-Fi");
    }

    fn state(app: &mut App, session: SessionId, state: SessionState) {
        app.model.apply(Event::SessionState {
            session,
            state,
            at: SystemTime::now(),
        });
    }

    fn opened(app: &mut App, session: SessionId) {
        state(app, session, SessionState::Open { local: addr(5000) });
    }

    fn chunk(session: SessionId, conn: Option<u64>, dir: Direction, bytes: &[u8]) -> DataChunk {
        DataChunk {
            session,
            conn: conn.map(ConnId),
            peer: addr(50311),
            dir,
            at: SystemTime::now(),
            bytes: bytes.to_vec(),
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Pure helpers
    // ---------------------------------------------------------------------------------------------

    #[test]
    fn window_size_is_kept_only_when_sane() {
        let (mut app, _tx) = test_app(temp_dir("window"));
        app.apply_window_size(900.0, 600.0);
        assert_eq!(
            (app.settings.window_w, app.settings.window_h),
            (900.0, 600.0)
        );
        app.apply_window_size(10.0, 10.0);
        app.apply_window_size(f32::NAN, 600.0);
        app.apply_window_size(f32::INFINITY, 600.0);
        assert_eq!(
            (app.settings.window_w, app.settings.window_h),
            (900.0, 600.0)
        );
    }

    /// Letters and digits of any script stay; only forbidden characters, control characters and
    /// white space become `_` (ARCHITECTURE §7.3).
    #[test]
    fn file_names_are_made_safe() {
        assert_eq!(
            safe_file_name("TCP 서버 127.0.0.1:5000"),
            "TCP_서버_127.0.0.1_5000"
        );
        assert_eq!(safe_file_name("→ 127.0.0.1:5000"), "→_127.0.0.1_5000");
        assert_eq!(safe_file_name("[::1]:6000"), "[__1]_6000");
        assert_eq!(safe_file_name("a-b_c.d"), "a-b_c.d");
        assert_eq!(safe_file_name("한글"), "한글");
        assert_eq!(
            safe_file_name("a\\b/c:d*e?f\"g<h>i|j\tk\u{0}l\u{3000}m"),
            "a_b_c_d_e_f_g_h_i_j_k_l_m"
        );
        let long = "x".repeat(100);
        assert_eq!(safe_file_name(&long).len(), 60);
        let long_wide = "가".repeat(100);
        assert_eq!(safe_file_name(&long_wide), "가".repeat(60));
        assert_eq!(safe_file_name(""), "");
        // No dot or space at the end (Windows drops them).
        assert_eq!(safe_file_name("name..."), "name");
        assert_eq!(safe_file_name("a. ."), "a._");
        // Windows device names.
        assert_eq!(safe_file_name("CON"), "_CON");
        assert_eq!(safe_file_name("nul.txt"), "_nul.txt");
        assert_eq!(safe_file_name("Com1"), "_Com1");
        assert_eq!(safe_file_name("CONSOLE"), "CONSOLE");
        assert_eq!(safe_file_name("LPT10"), "LPT10");
        // Bidirectional controls cannot disguise the name.
        assert_eq!(safe_file_name("a\u{202E}txt.exe"), "a_txt.exe");
        assert_eq!(
            safe_file_name("\u{061C}\u{200E}\u{200F}\u{202A}\u{2066}\u{2069}b"),
            "______b"
        );
    }

    /// The default name never points at an existing file: `-2`, `-3`, ... (the old rule).
    #[test]
    fn default_names_skip_existing_files() {
        let dir = temp_dir("names");
        fs::create_dir_all(&dir).unwrap();
        let exists = |p: &Path| p.exists();
        assert_eq!(
            save_dialog::first_free_name(&dir, "s-1", "txt", exists),
            "s-1.txt"
        );
        fs::write(dir.join("s-1.txt"), "one").unwrap();
        assert_eq!(
            save_dialog::first_free_name(&dir, "s-1", "txt", exists),
            "s-1-2.txt"
        );
        assert_eq!(
            save_dialog::first_free_name(&dir, "s-1", "pcap", exists),
            "s-1.pcap"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    // ---------------------------------------------------------------------------------------------
    // Actions
    // ---------------------------------------------------------------------------------------------

    #[test]
    fn open_session_opens_a_tab_and_remembers_the_values() {
        let (mut app, _tx) = test_app(temp_dir("open"));
        assert!(act(&mut app, Action::NewSessionDialog).is_empty());
        assert!(app.new_session_open);
        let id = open(&mut app, server_kind());
        assert!(!app.new_session_open, "opening closes the window");
        assert_eq!(app.model.active, Some(id));
        assert_eq!(app.model.sessions.len(), 1);
        assert!(app.settings.nodelay, "the values go into Settings");
        assert!(app.settings_changed_at.is_some(), "and are saved later");

        // The window starts from them next time, on the kind chosen last.
        app.new_session.kind = KindChoice::Server;
        app.new_session.max_clients = "7".into();
        act(&mut app, Action::NewSessionDialog);
        assert_eq!(app.new_session.kind, KindChoice::Server);
        assert_eq!(app.new_session.max_clients, "100");
        assert!(app.new_session.nodelay);
        // Asking again while open keeps what was typed.
        app.new_session.max_clients = "8".into();
        act(&mut app, Action::NewSessionDialog);
        assert_eq!(app.new_session.max_clients, "8");
    }

    /// The local address and port typed in the window go into the command's `TcpClientConfig` and
    /// into Settings, and the next window starts from them (ARCHITECTURE §12.3).
    #[test]
    fn open_client_carries_and_remembers_the_local_address_and_port() {
        let (mut app, _tx) = test_app(temp_dir("local"));
        act(&mut app, Action::NewSessionDialog);
        app.new_session.kind = KindChoice::Client;
        app.new_session.host = "::1".into();
        app.new_session.local_ip = "[::1]".into();
        app.new_session.local_port = "40000".into();
        let kind = app.new_session.build().unwrap();
        open(&mut app, kind.clone());
        match &kind {
            SessionKind::TcpClient(c) => {
                assert_eq!(c.local_ip, Some(std::net::Ipv6Addr::LOCALHOST.into()));
                assert_eq!(c.local_port, 40000);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            (
                app.settings.client_local_ip.as_str(),
                app.settings.client_local_port
            ),
            ("::1", 40000)
        );
        act(&mut app, Action::NewSessionDialog);
        assert_eq!(
            (
                app.new_session.local_ip.as_str(),
                app.new_session.local_port.as_str()
            ),
            ("::1", "40000")
        );

        // Emptied fields: automatic, and Settings forgets the fixed values.
        app.new_session.local_ip.clear();
        app.new_session.local_port = " ".into();
        let kind = app.new_session.build().unwrap();
        open(&mut app, kind.clone());
        match &kind {
            SessionKind::TcpClient(c) => assert_eq!((c.local_ip, c.local_port), (None, 0)),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            (
                app.settings.client_local_ip.as_str(),
                app.settings.client_local_port
            ),
            ("", 0)
        );
    }

    #[test]
    fn send_builds_a_command_or_keeps_the_error() {
        let (mut app, _tx) = test_app(temp_dir("send"));
        let id = open(&mut app, client_kind());
        // Not open yet.
        assert!(act(&mut app, Action::Send(id)).is_empty());
        assert_eq!(app.compose_errors.get(&id), Some(&ComposeError::NotOpen));
        opened(&mut app, id);
        app.model.session_mut(id).unwrap().composer.input = "hi\\n".into();
        let cmds = act(&mut app, Action::Send(id));
        assert_eq!(
            cmds,
            [Command::Send {
                session: id,
                send: SendId(1),
                target: SendTarget::AllConns,
                data: b"hi\n".to_vec(),
                repeat: None,
            }]
        );
        assert!(app.compose_errors.is_empty(), "success clears the error");
        // A codec error is kept for the screen.
        app.model.session_mut(id).unwrap().composer.mode = SendMode::Hex;
        app.model.session_mut(id).unwrap().composer.input = "4".into();
        assert!(act(&mut app, Action::Send(id)).is_empty());
        assert!(matches!(
            app.compose_errors.get(&id),
            Some(ComposeError::Codec(_))
        ));
    }

    // ---------------------------------------------------------------------------------------------
    // Extended kinds (ARCHITECTURE §3.2)
    // ---------------------------------------------------------------------------------------------

    fn raw_kind(allow_foreign_source: bool) -> SessionKind {
        SessionKind::RawIp(sock_core::RawIpConfig {
            family: sock_core::IpFamily::V4,
            protocol: 17,
            local: None,
            header_included: true,
            allow_foreign_source,
        })
    }

    fn capture_kind() -> SessionKind {
        SessionKind::Capture(sock_core::CaptureConfig {
            source: sock_core::CaptureSource::LoopbackV4,
            filter: Default::default(),
            promiscuous: false,
            snaplen: 1000,
        })
    }

    fn env_with_caps() -> SessionEnv {
        SessionEnv {
            caps: Some(sock_core::Capabilities {
                elevated: false,
                ping: sock_core::Availability::Available,
                raw: sock_core::Availability::Unavailable(sock_core::Reason::NotElevated),
                nic_capture: sock_core::Availability::Unavailable(sock_core::Reason::NotElevated),
                loopback_capture: sock_core::Availability::Unavailable(
                    sock_core::Reason::NotElevated,
                ),
                nic_capture_backend: None,
            }),
            interfaces: Vec::new(),
            exe: None,
        }
    }

    #[test]
    fn the_new_session_window_reads_capabilities_once_when_it_opens() {
        use std::sync::atomic::AtomicU32;
        static READS: AtomicU32 = AtomicU32::new(0);
        fn counted() -> SessionEnv {
            READS.fetch_add(1, Ordering::Relaxed);
            env_with_caps()
        }
        let (mut app, _tx) = test_app(temp_dir("caps"));
        app.io.read_env = counted;
        act(&mut app, Action::NewSessionDialog);
        act(&mut app, Action::NewSessionDialog); // already open: not read again
        assert_eq!(READS.load(Ordering::Relaxed), 1);
        assert!(app.new_session.env.caps.is_some());
        let want = if cfg!(windows) {
            Privilege::Standard
        } else {
            Privilege::NoCapNetRaw
        };
        assert_eq!(app.privilege, want);
        // Frames of the open window do not read them again.
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        app.new_session.kind = KindChoice::RawIp;
        for _ in 0..2 {
            let mut actions = Vec::new();
            worker_ui::test_support::run_frame(&ctx, |ui| {
                sessions::new_session_window(
                    ui.ctx(),
                    &mut app.new_session,
                    &mut app.new_session_open,
                    0,
                    &mut actions,
                )
            });
        }
        assert_eq!(READS.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn restart_saves_then_closes_or_goes_on() {
        use std::sync::atomic::AtomicU32;
        static SAVES: AtomicU32 = AtomicU32::new(0);
        fn counted_save(_: &Settings) -> io::Result<()> {
            SAVES.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        fn started() -> Result<(), u32> {
            Ok(())
        }
        fn failed() -> Result<(), u32> {
            Err(5)
        }
        fn broken_save(_: &Settings) -> io::Result<()> {
            Err(io::Error::other("read-only"))
        }
        let (mut app, _tx) = test_app(temp_dir("restart"));
        app.io.save_settings = counted_save;
        // Cancelled: goes on with an info toast.
        act(&mut app, Action::RestartElevated);
        assert!(!app.close_requested);
        assert_eq!(app.toasts.len(), 1);
        assert_eq!(SAVES.load(Ordering::Relaxed), 1, "saved before runas");
        // Failed: an error toast.
        app.io.runas = failed;
        act(&mut app, Action::RestartElevated);
        assert!(!app.close_requested);
        assert_eq!(app.toasts.len(), 2);
        // Settings not saved: nothing starts.
        app.io.save_settings = broken_save;
        app.io.runas = started;
        act(&mut app, Action::RestartElevated);
        assert!(!app.close_requested);
        assert_eq!(app.toasts.len(), 3);
        // Started: the window closes.
        app.io.save_settings = counted_save;
        act(&mut app, Action::RestartElevated);
        assert!(app.close_requested);
        assert_eq!(SAVES.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn another_user_gets_an_info_toast() {
        let (mut app, _tx) = test_app(temp_dir("ots"));
        app.note_other_user(None, Some("S-1-5-21-1"));
        app.note_other_user(Some("S-1-5-21-1"), Some("S-1-5-21-1"));
        assert!(app.toasts.is_empty());
        app.note_other_user(Some("S-1-5-21-1"), Some("S-1-5-21-2"));
        assert_eq!(app.toasts.len(), 1);
    }

    /// Allowing other source addresses is asked again before a reopen (ARCHITECTURE §9.3).
    #[test]
    fn reopening_a_foreign_source_session_asks_again() {
        let (mut app, _tx) = test_app(temp_dir("reopen-foreign"));
        let id = open(&mut app, raw_kind(true));
        let closed = SessionState::Closed {
            reason: sock_core::CloseReason::ByUser,
        };
        state(&mut app, id, closed.clone());
        assert!(act(&mut app, Action::Reopen(id)).is_empty());
        assert_eq!(app.reopen_foreign, Some(id));
        assert!(act(&mut app, Action::CancelReopen).is_empty());
        assert_eq!(app.reopen_foreign, None);
        // Without it: reopened with the source check on.
        act(&mut app, Action::Reopen(id));
        let cmds = act(
            &mut app,
            Action::ReopenRaw {
                id,
                allow_foreign: false,
            },
        );
        assert_eq!(cmds.len(), 1);
        assert!(matches!(
            &cmds[0],
            Command::Open { kind: SessionKind::RawIp(c), .. } if !c.allow_foreign_source
        ));
        assert_eq!(app.reopen_foreign, None);
        // Not asking any more once it is off.
        state(&mut app, id, closed);
        assert_eq!(act(&mut app, Action::Reopen(id)).len(), 1);
        // The raw destination comes from and goes to the settings.
        app.settings.raw_remote = "::1".into();
        let other = open(&mut app, raw_kind(false));
        assert_eq!(app.model.session(other).unwrap().composer.raw_remote, "::1");
        opened(&mut app, other);
        {
            let c = &mut app.model.session_mut(other).unwrap().composer;
            c.raw_remote = "127.0.0.2".into();
            c.input = "x".into();
        }
        assert_eq!(act(&mut app, Action::Send(other)).len(), 1);
        assert_eq!(app.settings.raw_remote, "127.0.0.2");
    }

    fn packet_entry(log: &mut sock_core::logbuf::LogBuffer, link: LinkType, data: Vec<u8>) {
        let meta = sock_core::logbuf::PacketMeta {
            link,
            orig_len: data.len() as u32 + 10,
            dir_known: true,
            csum_offloaded: false,
        };
        log.push_entry(
            SystemTime::UNIX_EPOCH,
            None,
            addr(0),
            Direction::Rx,
            data,
            Some("pkt".into()),
            Some(meta),
        );
    }

    fn ipv4_packet() -> Vec<u8> {
        let mut p = vec![
            0x45, 0, 0, 20, 0, 1, 0, 0, 64, 253, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1,
        ];
        let c = sock_core::checksum::ipv4_header_checksum(&p);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p
    }

    fn ethernet_of(ip: &[u8], ethertype: u16) -> Vec<u8> {
        let mut f = vec![0u8; 12];
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(ip);
        f
    }

    /// One link type is kept; mixed types become Raw, Ethernet frames are cut to their IP packet,
    /// and frames that are not IP are skipped and counted (ARCHITECTURE §7.2).
    #[test]
    fn pcap_writes_packet_rows_only() {
        let mut log = sock_core::logbuf::LogBuffer::new(1 << 20);
        log.push(&chunk(SessionId(1), None, Direction::Rx, b"not a packet"));
        packet_entry(
            &mut log,
            LinkType::Ethernet,
            ethernet_of(&ipv4_packet(), 0x0800),
        );
        packet_entry(
            &mut log,
            LinkType::Ethernet,
            ethernet_of(&[1, 2, 3], 0x0806),
        );
        let p = pcap_bytes(&log, 1000).unwrap();
        assert_eq!((p.written, p.skipped), (2, 0));
        // Nanosecond magic, little endian; link type 1 (Ethernet) at offset 20.
        assert_eq!(&p.bytes[..4], &0xa1b2_3c4d_u32.to_le_bytes());
        assert_eq!(&p.bytes[20..24], &1u32.to_le_bytes());

        packet_entry(&mut log, LinkType::Raw, ipv4_packet());
        let p = pcap_bytes(&log, 1000).unwrap();
        assert_eq!((p.written, p.skipped), (2, 1), "the ARP frame is left out");
        assert_eq!(&p.bytes[20..24], &101u32.to_le_bytes());
        // Each record: 16-byte header with incl_len 20 (the IP packet) and orig_len 30 - 14.
        let first = &p.bytes[24..40];
        assert_eq!(&first[8..12], &20u32.to_le_bytes());
        assert_eq!(&first[12..16], &(20u32 + 14 + 10 - 14).to_le_bytes());
        assert_eq!(p.bytes.len(), 24 + 2 * (16 + 20));

        let empty = sock_core::logbuf::LogBuffer::new(1 << 20);
        assert_eq!(pcap_bytes(&empty, 1000).unwrap().written, 0);
    }

    #[test]
    fn save_pcap_writes_a_file_or_warns() {
        let dir = temp_dir("pcap");
        let (mut app, _tx) = test_app(dir.clone());
        let id = open(&mut app, capture_kind());
        let now = SystemTime::now();
        app.save_pcap(id, now);
        assert_eq!(app.toasts.len(), 1, "nothing to save: a warning");
        assert!(!dir.join("exports").exists());
        packet_entry(
            &mut app.model.session_mut(id).unwrap().log,
            LinkType::Raw,
            ipv4_packet(),
        );
        app.save_pcap(id, now);
        answer_save(&mut app);
        let files: Vec<_> = fs::read_dir(dir.join("exports"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].extension().unwrap(), "pcap");
        let bytes = fs::read(&files[0]).unwrap();
        // The header snaplen is the session's.
        assert_eq!(&bytes[16..20], &1000u32.to_le_bytes());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A capture on an interface saves its log and pcap under the interface's name, and the
    /// log header says it, as the tab does (not the id, a GUID on Windows). The tab name starts
    /// with the kind word "Capture" (ARCHITECTURE §12.2). English text: holds the language lock.
    #[test]
    fn saved_capture_files_use_the_interface_name() {
        use sock_core::{CaptureConfig, CaptureFilter, CaptureSource, InterfaceInfo};
        const GUID: &str = "{6B29FC40-CA47-1067-B31D-00DD010662DA}";
        let _lang = i18n::set_lang_test_lock();
        let dir = temp_dir("iface-save");
        let (mut app, _sink) = test_app(dir.clone());
        app.new_session.set_env(SessionEnv {
            caps: None,
            interfaces: vec![InterfaceInfo {
                id: GUID.to_string(),
                name: "Wi-Fi 2".to_string(),
                addrs: vec!["192.168.0.10".parse().unwrap()],
                is_loopback: false,
                is_up: true,
            }],
            exe: None,
        });
        let id = open(
            &mut app,
            SessionKind::Capture(CaptureConfig {
                source: CaptureSource::Interface { id: GUID.into() },
                filter: CaptureFilter::default(),
                promiscuous: false,
                snaplen: CAPTURE_SNAPLEN,
            }),
        );
        packet_entry(
            &mut app.model.session_mut(id).unwrap().log,
            LinkType::Raw,
            ipv4_packet(),
        );
        let now = SystemTime::now();
        app.save_log(id, ExportFormat::Text, now);
        answer_save(&mut app);
        app.save_pcap(id, now);
        answer_save(&mut app);
        let exports = dir.join("exports");
        let stem = format!("Capture_Wi-Fi_2-{}", localtime::stamp_for_file(now));
        let text = fs::read_to_string(exports.join(format!("{stem}.txt"))).unwrap();
        let header = format!(
            "# SockWorker {} log, Capture Wi-Fi 2\n",
            env!("CARGO_PKG_VERSION")
        );
        assert!(text.starts_with(&header), "{text}");
        assert!(exports.join(format!("{stem}.pcap")).is_file());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A ping run's summary row has "-" in the direction column; a result row keeps "RX" (GM-31).
    #[test]
    fn the_ping_summary_row_has_no_direction_in_the_export() {
        let mut log = sock_core::logbuf::LogBuffer::new(1 << 20);
        let mut push = |summary: &str| {
            log.push_entry(
                SystemTime::UNIX_EPOCH,
                None,
                addr(0),
                Direction::Rx,
                Vec::new(),
                Some(summary.into()),
                None,
            )
        };
        let result = push("timeout seq=4");
        let run = push("run summary");
        let no_event = |_: &LogEvent| String::new();
        for format in [ExportFormat::Text, ExportFormat::Hex] {
            let text = export_rows(&log, &[run], &Default::default(), format, "H", &no_event);
            let lines: Vec<Vec<&str>> = text
                .lines()
                .skip(1)
                .map(|l| l.split('\t').collect())
                .collect();
            assert_eq!(lines[(result - 1) as usize][1], "RX");
            assert_eq!(lines[(run - 1) as usize][1], "-");
            assert_eq!(lines[(run - 1) as usize][5], "run summary");
        }
    }

    #[test]
    fn text_export_shows_summaries() {
        let mut log = sock_core::logbuf::LogBuffer::new(1 << 20);
        log.push(&chunk(SessionId(1), None, Direction::Rx, b"hi"));
        log.push_entry(
            SystemTime::UNIX_EPOCH,
            None,
            addr(0),
            Direction::Rx,
            Vec::new(),
            Some("timeout seq=4".into()),
            None,
        );
        packet_entry(&mut log, LinkType::Raw, vec![0x45, 0x00]);
        let no_event = |_: &LogEvent| String::new();
        let text = export_rows(
            &log,
            &[],
            &Default::default(),
            ExportFormat::Text,
            "H",
            &no_event,
        );
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0], "# H");
        assert!(lines[1].ends_with("\thi"));
        assert!(lines[2].ends_with("\t0\ttimeout seq=4"), "{}", lines[2]);
        assert!(lines[3].ends_with("\t2\tpkt"), "{}", lines[3]);
        let hex = export_rows(
            &log,
            &[],
            &Default::default(),
            ExportFormat::Hex,
            "H",
            &no_event,
        );
        let lines: Vec<&str> = hex.lines().collect();
        assert!(
            lines[2].ends_with("\ttimeout seq=4"),
            "a ping row has no bytes"
        );
        assert!(lines[3].ends_with("\t45 00"), "a packet row keeps its hex");
    }

    /// The re-open question is a card: the panels behind it are blocked like for any dialog.
    #[test]
    fn the_reopen_question_counts_as_a_card() {
        let (mut app, _tx) = test_app(temp_dir("reopen-card"));
        assert!(!app.card_open());
        app.reopen_foreign = Some(SessionId(1));
        assert!(app.card_open());
    }

    #[test]
    fn extended_sessions_draw_in_the_app() {
        let (mut app, _tx) = test_app(temp_dir("draw-ext"));
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        app.privilege = Privilege::Standard;
        for kind in [capture_kind(), raw_kind(false)] {
            let id = open(&mut app, kind);
            opened(&mut app, id);
            let mut actions = Vec::new();
            worker_ui::test_support::run_frame(&ctx, |ui| app.draw(ui, &mut actions));
        }
        app.reopen_foreign = Some(SessionId(1));
        let mut actions = Vec::new();
        worker_ui::test_support::run_frame(&ctx, |ui| {
            sessions::reopen_foreign_window(ui.ctx(), SessionId(1), &mut actions)
        });
        assert!(actions.is_empty());
    }

    #[test]
    fn udp_remote_comes_from_and_goes_to_settings() {
        let (mut app, _tx) = test_app(temp_dir("udp-remote"));
        app.settings.udp_remote = "[::1]:7001".into();
        let udp = open(&mut app, udp_kind());
        assert_eq!(
            app.model.session(udp).unwrap().composer.udp_remote,
            "[::1]:7001",
            "a new UDP session starts with the remembered remote"
        );
        // Other kinds keep the model's default.
        let client = open(&mut app, client_kind());
        assert_eq!(
            app.model.session(client).unwrap().composer.udp_remote,
            crate::consts::DEFAULT_UDP_REMOTE
        );

        // A failed send does not remember the address.
        opened(&mut app, udp);
        app.settings_changed_at = None;
        {
            let c = &mut app.model.session_mut(udp).unwrap().composer;
            c.udp_remote = "127.0.0.1:7002".into();
            c.input = String::new();
        }
        assert!(act(&mut app, Action::Send(udp)).is_empty());
        assert_eq!(app.settings.udp_remote, "[::1]:7001");
        assert!(app.settings_changed_at.is_none());

        // A successful send does, and it is saved later.
        app.model.session_mut(udp).unwrap().composer.input = "x".into();
        let cmds = act(&mut app, Action::Send(udp));
        assert!(matches!(
            cmds.as_slice(),
            [Command::Send {
                target: SendTarget::Datagram(a),
                ..
            }] if *a == addr(7002)
        ));
        assert_eq!(app.settings.udp_remote, "127.0.0.1:7002");
        assert!(app.settings_changed_at.is_some());

        // A TCP send leaves it alone.
        opened(&mut app, client);
        app.settings_changed_at = None;
        app.model.session_mut(client).unwrap().composer.input = "y".into();
        assert_eq!(act(&mut app, Action::Send(client)).len(), 1);
        assert_eq!(app.settings.udp_remote, "127.0.0.1:7002");
        assert!(app.settings_changed_at.is_none());

        // The next UDP session starts from it.
        let udp2 = open(&mut app, udp_kind());
        assert_eq!(
            app.model.session(udp2).unwrap().composer.udp_remote,
            "127.0.0.1:7002"
        );
    }

    #[test]
    fn repeat_then_cancel() {
        let (mut app, _tx) = test_app(temp_dir("repeat"));
        let id = open(&mut app, udp_kind());
        opened(&mut app, id);
        {
            let c = &mut app.model.session_mut(id).unwrap().composer;
            c.input = "x".into();
            c.repeat_on = true;
            c.repeat_interval_ms = 10;
            c.repeat_count = 5;
        }
        let cmds = act(&mut app, Action::Send(id));
        assert_eq!(
            cmds,
            [Command::Send {
                session: id,
                send: SendId(1),
                target: SendTarget::Datagram("127.0.0.1:6001".parse().unwrap()),
                data: b"x".to_vec(),
                repeat: Some(Repeat {
                    interval_ms: 10,
                    count: 5
                }),
            }]
        );
        assert_eq!(app.model.session(id).unwrap().active_send, Some(SendId(1)));
        assert_eq!(
            act(&mut app, Action::CancelSend(id)),
            [Command::CancelSend {
                session: id,
                send: SendId(1)
            }]
        );
    }

    #[test]
    fn close_reopen_disconnect_and_remove() {
        let (mut app, _tx) = test_app(temp_dir("close"));
        let server = open(&mut app, server_kind());
        let udp = open(&mut app, udp_kind());
        opened(&mut app, server);
        assert_eq!(
            act(&mut app, Action::Disconnect(server, ConnId(3))),
            [Command::Disconnect {
                session: server,
                conn: ConnId(3)
            }]
        );
        assert_eq!(
            act(&mut app, Action::Close(server)),
            [Command::Close { session: server }]
        );
        assert!(
            act(&mut app, Action::Reopen(server)).is_empty(),
            "not closed yet"
        );
        state(
            &mut app,
            server,
            SessionState::Closed {
                reason: CloseReason::ByUser,
            },
        );
        assert!(act(&mut app, Action::Close(server)).is_empty());
        assert!(act(&mut app, Action::Disconnect(server, ConnId(3))).is_empty());
        assert!(act(&mut app, Action::CancelSend(server)).is_empty());
        assert_eq!(
            act(&mut app, Action::Reopen(server)),
            [Command::Open {
                session: server,
                kind: server_kind()
            }]
        );

        // Tabs: select, then remove an open one (Close goes out) and a closed one (nothing).
        assert_eq!(app.model.active, Some(udp));
        act(&mut app, Action::SelectTab(server));
        assert_eq!(app.model.active, Some(server));
        act(&mut app, Action::SelectTab(SessionId(99)));
        assert_eq!(app.model.active, Some(server), "unknown tab: no change");
        app.compose_errors.insert(udp, ComposeError::Empty);
        assert_eq!(
            act(&mut app, Action::RemoveTab(udp)),
            [Command::Close { session: udp }]
        );
        assert!(app.compose_errors.is_empty());
        state(
            &mut app,
            server,
            SessionState::Closed {
                reason: CloseReason::ByPeer,
            },
        );
        assert!(act(&mut app, Action::RemoveTab(server)).is_empty());
        assert!(app.model.sessions.is_empty());
        assert_eq!(app.model.active, None);
    }

    #[test]
    fn clear_copy_and_windows() {
        let (mut app, _tx) = test_app(temp_dir("misc"));
        let id = open(&mut app, udp_kind());
        app.model
            .apply(Event::Data(vec![chunk(id, None, Direction::Rx, b"abc")]));
        assert_eq!(app.model.session(id).unwrap().log.len(), 1);
        assert!(act(&mut app, Action::ClearLog(id)).is_empty());
        let s = app.model.session(id).unwrap();
        assert!(s.log.is_empty());
        assert_eq!(s.counters.rx_bytes, 3, "statistics stay");

        assert!(act(&mut app, Action::Copy("61 62".into())).is_empty());
        assert_eq!(app.to_copy, ["61 62"]);
        act(&mut app, Action::ShowSettings);
        act(&mut app, Action::ShowAbout);
        assert!(app.show_settings && app.show_about);
    }

    /// The file name and header use the tab name, "TCP client 127.0.0.1:5000" (ARCHITECTURE §12.2,
    /// §7.3). English text: holds the language lock.
    #[test]
    fn save_log_writes_the_export_and_tells_where() {
        let _lang = i18n::set_lang_test_lock();
        let data = temp_dir("save");
        let (mut app, _tx) = test_app(data.clone());
        let id = open(&mut app, client_kind());
        app.model.apply(Event::Data(vec![
            chunk(id, Some(3), Direction::Tx, b"hi\r\n"),
            chunk(id, Some(3), Direction::Rx, b"ok"),
        ]));
        let now = SystemTime::now();
        app.save_log(id, ExportFormat::Text, now);
        answer_save(&mut app);
        app.save_log(id, ExportFormat::Hex, now);
        answer_save(&mut app);
        assert_eq!(app.toasts.len(), 2);

        let exports = data.join("exports");
        let stem = format!(
            "TCP_client_127.0.0.1_5000-{}",
            localtime::stamp_for_file(now)
        );
        let text = fs::read_to_string(exports.join(format!("{stem}.txt"))).unwrap();
        let hex = fs::read_to_string(exports.join(format!("{stem}-2.txt"))).unwrap();
        let header = format!(
            "# SockWorker {} log, TCP client 127.0.0.1:5000\n",
            env!("CARGO_PKG_VERSION")
        );
        assert!(text.starts_with(&header), "{text}");
        assert!(
            text.contains("\tTX\t127.0.0.1:50311\t#3\t4\thi\\r\\n\n"),
            "{text}"
        );
        assert!(
            hex.contains("\tRX\t127.0.0.1:50311\t#3\t2\t6F 6B\n"),
            "{hex}"
        );
        assert_eq!(text.lines().count(), 3);

        // Unknown session: nothing.
        app.save_log(SessionId(42), ExportFormat::Text, now);
        assert_eq!(app.toasts.len(), 2);
        fs::remove_dir_all(&data).unwrap();
    }

    /// Connection rows are saved as `{time}\t-\t{peer}\t{#conn}\t0\t{sentence}`, the sentence in
    /// the language of the moment of saving (ARCHITECTURE §7.1). Holds the language lock.
    #[test]
    fn save_log_writes_connection_rows_in_the_current_language() {
        let _lang = i18n::set_lang_test_lock();
        let data = temp_dir("save-events");
        let (mut app, _tx) = test_app(data.clone());
        let id = open(&mut app, client_kind());
        let now = SystemTime::now();
        app.model.apply(Event::ConnOpened {
            session: id,
            conn: ConnId(3),
            peer: addr(5000),
            local: addr(50311),
            at: now,
        });
        app.model.apply(Event::ConnClosed {
            session: id,
            conn: ConnId(3),
            reason: CloseReason::ByPeer,
            at: now,
        });
        let mut saved = Vec::new();
        for (lang, format) in [
            (i18n::Lang::Ko, ExportFormat::Text),
            (i18n::Lang::En, ExportFormat::Hex),
        ] {
            i18n::set_lang(lang);
            app.save_log(id, format, now);
            answer_save(&mut app);
            let mut files = files_in(&data.join("exports"));
            files.retain(|f| !saved.contains(f));
            assert_eq!(files.len(), 1, "{files:?}");
            saved.push(files.remove(0));
        }
        i18n::set_lang(i18n::Lang::En);
        let ko = fs::read_to_string(&saved[0]).unwrap();
        let en = fs::read_to_string(&saved[1]).unwrap();
        let time = localtime::format_iso(now);
        let row = |sentence: &str| format!("{time}\t-\t127.0.0.1:5000\t#1\t0\t{sentence}\n");
        for (text, opened, closed) in [
            (
                &ko,
                "연결됨 · 로컬 127.0.0.1:50311",
                "연결 끊김 · 상대가 닫음",
            ),
            (
                &en,
                "Connected · local 127.0.0.1:50311",
                "Disconnected · closed by peer",
            ),
        ] {
            assert_eq!(text.lines().count(), 3, "{text}");
            assert!(
                text.ends_with(&format!("{}{}", row(opened), row(closed))),
                "{text}"
            );
        }
        fs::remove_dir_all(&data).unwrap();
    }

    #[test]
    fn save_log_failure_is_a_toast() {
        let data = temp_dir("save-fail");
        fs::create_dir_all(&data).unwrap();
        // A file where the exports folder should be.
        fs::write(data.join("exports"), "x").unwrap();
        let (mut app, _tx) = test_app(data.clone());
        let id = open(&mut app, udp_kind());
        act(&mut app, Action::SaveLog(id, ExportFormat::Text));
        assert_eq!(app.toasts.len(), 1);
        assert!(!app.saves.busy(), "no dialog without a folder");
        fs::remove_dir_all(&data).unwrap();
    }

    /// A session with one logged chunk, for the save tests.
    fn app_with_log(tag: &str) -> (App, Sink, SessionId, PathBuf) {
        let data = temp_dir(tag);
        let (mut app, sink) = test_app(data.clone());
        let id = open(&mut app, client_kind());
        app.model
            .apply(Event::Data(vec![chunk(id, Some(3), Direction::Rx, b"ok")]));
        (app, sink, id, data)
    }

    fn files_in(dir: &Path) -> Vec<PathBuf> {
        match fs::read_dir(dir) {
            Ok(rd) => rd.map(|e| e.unwrap().path()).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// A cancelled dialog writes nothing and says nothing (ARCHITECTURE §12.10).
    #[test]
    fn a_cancelled_save_writes_nothing() {
        fn cancel(_: &save_dialog::Request) -> Outcome {
            Outcome::Cancelled
        }
        let (mut app, _sink, id, data) = app_with_log("save-cancel");
        app.io.ask_save = cancel;
        act(&mut app, Action::SaveLog(id, ExportFormat::Text));
        answer_save(&mut app);
        assert!(files_in(&data.join("exports")).is_empty());
        assert!(app.toasts.is_empty());
        assert!(!app.saves.busy());
        assert_eq!(app.settings.export_dir, "");
        fs::remove_dir_all(&data).unwrap();
    }

    /// A dialog that cannot be shown is an error toast where there is no fallback (Windows); with
    /// it (Linux) there is no toast and the app's own window opens. Nothing is written either way.
    #[test]
    fn a_failed_save_dialog_is_an_error_toast_or_the_in_app_window() {
        fn fail(_: &save_dialog::Request) -> Outcome {
            Outcome::Failed("CommDlgExtendedError 0x3003".into())
        }
        let (mut app, _sink, id, data) = app_with_log("save-dialog-fail");
        app.io.ask_save = fail;
        act(&mut app, Action::SaveLog(id, ExportFormat::Hex));
        answer_save(&mut app);
        if save_dialog::FALLBACK_IN_APP {
            assert!(app.toasts.is_empty());
            assert!(app.saves.in_app.is_some());
        } else {
            assert_eq!(app.toasts.len(), 1);
            assert!(app.saves.in_app.is_none());
        }
        assert!(files_in(&data.join("exports")).is_empty());
        fs::remove_dir_all(&data).unwrap();
    }

    /// While a dialog is open, another Save (log or pcap) opens no second dialog, only an info
    /// toast (ARCHITECTURE §12.10).
    #[test]
    fn a_second_save_while_the_dialog_is_open_only_says_so() {
        let (mut app, _sink, id, data) = app_with_log("save-twice");
        act(&mut app, Action::SaveLog(id, ExportFormat::Text));
        assert!(app.saves.busy());
        act(&mut app, Action::SaveLog(id, ExportFormat::Hex));
        act(&mut app, Action::SavePcap(id));
        assert_eq!(app.toasts.len(), 2, "two 'already open' toasts");
        answer_save(&mut app);
        assert!(!app.saves.busy());
        assert_eq!(files_in(&data.join("exports")).len(), 1);
        assert_eq!(app.toasts.len(), 3, "and the saved one");
        fs::remove_dir_all(&data).unwrap();
    }

    /// The answer is taken by a later frame's `poll_save`, which never waits.
    #[test]
    fn poll_save_takes_the_answer_when_it_comes() {
        let (mut app, _sink, id, data) = app_with_log("save-poll");
        let now = SystemTime::now();
        app.save_log(id, ExportFormat::Text, now);
        let until = Instant::now() + Duration::from_secs(10);
        while app.saves.busy() {
            assert!(Instant::now() < until, "no answer");
            app.poll_save();
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(files_in(&data.join("exports")).len(), 1);
        assert_eq!(app.toasts.len(), 1);
        fs::remove_dir_all(&data).unwrap();
    }

    /// The folder used by the stand-in below (one per test process).
    fn elsewhere() -> PathBuf {
        std::env::temp_dir().join(format!(
            "sockworker-app-test-{}-elsewhere",
            std::process::id()
        ))
    }

    /// A file chosen in another folder is written there (an existing file is replaced: the dialog
    /// asked), and the next dialog starts in that folder (ARCHITECTURE §12.10).
    #[test]
    fn saving_elsewhere_remembers_the_folder() {
        fn mine(_: &save_dialog::Request) -> Outcome {
            Outcome::Chosen(elsewhere().join("내 로그.txt"))
        }
        let (mut app, _sink, id, data) = app_with_log("save-elsewhere");
        let other = elsewhere();
        let _ = fs::remove_dir_all(&other);
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("내 로그.txt"), "old").unwrap();
        app.io.ask_save = mine;
        act(&mut app, Action::SaveLog(id, ExportFormat::Text));
        let first = app.saves.pending.as_ref().unwrap().req.dir.clone();
        assert_eq!(first, data.join("exports"), "the first time: exports");
        answer_save(&mut app);
        let text = fs::read_to_string(other.join("내 로그.txt")).unwrap();
        assert!(text.starts_with("# SockWorker"), "{text}");
        assert_eq!(app.settings.export_dir, other.display().to_string());
        assert!(app.settings_changed_at.is_some(), "the folder is saved");

        app.io.ask_save = answer_default;
        act(&mut app, Action::SaveLog(id, ExportFormat::Hex));
        assert_eq!(app.saves.pending.as_ref().unwrap().req.dir, other);
        answer_save(&mut app);
        assert_eq!(files_in(&other).len(), 2);
        // A remembered folder that is gone: back to exports.
        fs::remove_dir_all(&other).unwrap();
        act(&mut app, Action::SaveLog(id, ExportFormat::Hex));
        assert_eq!(
            app.saves.pending.as_ref().unwrap().req.dir,
            data.join("exports")
        );
        answer_save(&mut app);
        fs::remove_dir_all(&data).unwrap();
    }

    /// Linux without zenity or kdialog: the app's own window asks. Escape cancels it without
    /// writing; while it is open, Save only says so.
    #[test]
    fn in_app_save_window_opens_and_cancels() {
        fn in_app(_: &save_dialog::Request) -> Outcome {
            Outcome::InApp
        }
        let (mut app, _sink, id, data) = app_with_log("save-in-app");
        app.io.ask_save = in_app;
        act(&mut app, Action::SaveLog(id, ExportFormat::Text));
        answer_save(&mut app);
        assert!(app.saves.in_app.is_some());
        act(&mut app, Action::SaveLog(id, ExportFormat::Text));
        assert_eq!(app.toasts.len(), 1, "already open");

        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let _ = frame(&ctx, &mut app);
        assert!(app.saves.in_app.is_some(), "drawn, no answer yet");
        let input = egui::RawInput {
            events: vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| {
            let mut f = eframe::Frame::_new_kittest();
            eframe::App::ui(&mut app, ui, &mut f);
        });
        out.textures_delta.clear();
        assert!(app.saves.in_app.is_none());
        assert!(files_in(&data.join("exports")).is_empty());

        // Save: written like a dialog's choice.
        act(&mut app, Action::SaveLog(id, ExportFormat::Text));
        answer_save(&mut app);
        let (job, _) = app.saves.in_app.take().unwrap();
        let path = data.join("exports").join("typed.txt");
        app.write_save(job, &path);
        assert!(path.is_file());
        fs::remove_dir_all(&data).unwrap();
    }

    #[test]
    fn open_data_folder_creates_and_opens_it() {
        let data = temp_dir("open-folder");
        let (mut app, _tx) = test_app(data.clone());
        OPENED.with(|o| o.borrow_mut().clear());
        assert!(act(&mut app, Action::OpenDataFolder).is_empty());
        assert!(data.is_dir());
        assert_eq!(
            OPENED.with(|o| o.borrow().clone()),
            std::slice::from_ref(&data)
        );
        assert!(app.toasts.is_empty());
        fs::remove_dir_all(&data).unwrap();
    }

    /// The "open folder" button of a toast: the app opens the folder; when that fails, an error
    /// toast says so.
    #[test]
    fn a_toast_folder_is_opened_and_a_failure_becomes_a_toast() {
        fn cannot_open(_: &Path) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::NotFound, "not a folder"))
        }
        let (mut app, _tx) = test_app(temp_dir("toast-folder"));
        let folder = PathBuf::from("exports");
        OPENED.with(|o| o.borrow_mut().clear());
        app.open_toast_folder(&folder);
        assert_eq!(
            OPENED.with(|o| o.borrow().clone()),
            std::slice::from_ref(&folder)
        );
        assert!(app.toasts.is_empty());

        app.io.open_folder = cannot_open;
        app.open_toast_folder(&folder);
        assert_eq!(app.toasts.len(), 1, "an error toast");
    }

    #[test]
    fn events_reach_the_model_and_notices_become_toasts() {
        let (mut app, tx) = test_app(temp_dir("events"));
        let id = open(&mut app, client_kind());
        let err = CoreError {
            code: ErrorCode::ConnectRefused,
            message: "connect 127.0.0.1:5000: refused".into(),
        };
        tx.emit(Event::SessionState {
            session: id,
            state: SessionState::Closed {
                reason: CloseReason::Failed(err.clone()),
            },
            at: SystemTime::now(),
        });
        tx.emit(Event::Notice {
            session: None,
            error: err,
        });
        assert!(!app.drain_events());
        assert!(matches!(
            app.model.session(id).unwrap().state,
            SessionState::Closed { .. }
        ));
        assert_eq!(app.model.notices.len(), 2);
        app.notices_to_toasts();
        assert!(app.model.notices.is_empty());
        assert_eq!(app.toasts.len(), 2);
    }

    #[test]
    fn a_flood_of_events_is_taken_over_several_frames() {
        let (mut app, tx) = test_app(temp_dir("flood"));
        let id = open(&mut app, udp_kind());
        for _ in 0..EVENTS_PER_FRAME + 1 {
            tx.emit(Event::Data(vec![chunk(id, None, Direction::Rx, b"x")]));
        }
        assert!(app.drain_events(), "more left");
        assert!(!app.drain_events());
        assert_eq!(
            app.model.session(id).unwrap().counters.rx_chunks,
            EVENTS_PER_FRAME as u64 + 1
        );
    }

    fn backlog(app: &App) -> usize {
        app.events.backlog.load(Ordering::Acquire)
    }

    #[test]
    fn sink_sends_and_wakes() {
        let (sink, inbox) = channel(&egui::Context::default());
        sink.emit(Event::Notice {
            session: None,
            error: CoreError {
                code: ErrorCode::Io,
                message: "m".into(),
            },
        });
        assert!(inbox.rx.try_recv().is_ok());
        drop(inbox);
        // A closed channel is not an error for the engine, and leaves no backlog behind.
        sink.emit(Event::Data(vec![chunk(
            SessionId(1),
            None,
            Direction::Rx,
            b"abc",
        )]));
        assert_eq!(sink.backlog_bytes(), 0);
    }

    #[test]
    fn data_backlog_grows_on_emit_and_returns_to_zero_when_taken_in() {
        let (mut app, sink) = test_app(temp_dir("backlog"));
        let id = open(&mut app, udp_kind());
        assert_eq!(sink.backlog_bytes(), 0);
        sink.emit(Event::Data(vec![
            chunk(id, None, Direction::Rx, b"hello"),
            chunk(id, None, Direction::Tx, b"abc"),
        ]));
        sink.emit(Event::Data(vec![chunk(id, None, Direction::Rx, &[0; 100])]));
        // Data of an unknown session still counts until the app takes it in.
        sink.emit(Event::Data(vec![chunk(
            SessionId(77),
            None,
            Direction::Rx,
            b"zz",
        )]));
        sink.emit(Event::Data(vec![]));
        assert_eq!(sink.backlog_bytes(), 5 + 3 + 100 + 2);
        assert_eq!(backlog(&app), sink.backlog_bytes(), "one shared counter");
        assert!(!app.drain_events());
        assert_eq!(sink.backlog_bytes(), 0);
        assert_eq!(app.model.session(id).unwrap().counters.rx_bytes, 105);
    }

    #[test]
    fn backlog_is_taken_in_frame_by_frame() {
        let (mut app, sink) = test_app(temp_dir("backlog-frames"));
        let id = open(&mut app, udp_kind());
        for _ in 0..EVENTS_PER_FRAME + 2 {
            sink.emit(Event::Data(vec![chunk(id, None, Direction::Rx, b"xy")]));
        }
        assert!(app.drain_events());
        assert_eq!(
            sink.backlog_bytes(),
            4,
            "the two events left for the next frame"
        );
        assert!(!app.drain_events());
        assert_eq!(sink.backlog_bytes(), 0);
    }

    #[test]
    fn other_events_are_not_counted() {
        let (mut app, sink) = test_app(temp_dir("backlog-other"));
        let id = open(&mut app, server_kind());
        let at = SystemTime::now();
        sink.emit(Event::SessionState {
            session: id,
            state: SessionState::Open { local: addr(5000) },
            at,
        });
        sink.emit(Event::ConnOpened {
            session: id,
            conn: ConnId(1),
            peer: addr(50000),
            local: addr(5000),
            at,
        });
        sink.emit(Event::SendDone {
            session: id,
            send: SendId(1),
            times: 1,
            outcome: sock_core::SendOutcome::Completed,
        });
        sink.emit(Event::Notice {
            session: Some(id),
            error: CoreError {
                code: ErrorCode::QueueFull,
                message: "m".into(),
            },
        });
        sink.emit(Event::ConnClosed {
            session: id,
            conn: ConnId(1),
            reason: CloseReason::ByPeer,
            at,
        });
        assert_eq!(sink.backlog_bytes(), 0);
        assert!(!app.drain_events());
        assert_eq!(sink.backlog_bytes(), 0);
        assert_eq!(data_bytes(&Event::Data(vec![])), 0);
    }

    #[test]
    fn log_cap_change_reaches_every_session() {
        let ctx = egui::Context::default();
        let (mut app, _tx) = test_app(temp_dir("cap"));
        let id = open(&mut app, udp_kind());
        app.settings.log_cap_mb = 2;
        app.apply_settings_change(
            &ctx,
            SettingsChange {
                lang: false,
                theme: false,
                log_cap: true,
            },
        );
        assert_eq!(app.model.session(id).unwrap().log.cap_bytes(), 2 * MIB);
        let id2 = open(&mut app, udp_kind());
        assert_eq!(app.model.session(id2).unwrap().log.cap_bytes(), 2 * MIB);
        assert!(app.settings_changed_at.is_some());
    }

    #[test]
    fn settings_are_saved_after_the_debounce() {
        let ctx = egui::Context::default();
        let (mut app, _tx) = test_app(temp_dir("debounce"));
        app.settings_changed();
        app.save_settings_when_due(&ctx);
        assert!(app.settings_changed_at.is_some(), "not yet");
        app.settings_changed_at =
            Some(Instant::now() - Duration::from_millis(u64::from(SETTINGS_SAVE_DEBOUNCE_MS) + 1));
        app.save_settings_when_due(&ctx);
        assert!(app.settings_changed_at.is_none(), "saved");
    }

    // ---------------------------------------------------------------------------------------------
    // Frames
    // ---------------------------------------------------------------------------------------------

    fn frame(ctx: &egui::Context, app: &mut App) -> egui::FullOutput {
        frame_sized(ctx, app, 1100.0, 720.0)
    }

    fn frame_sized(ctx: &egui::Context, app: &mut App, w: f32, h: f32) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(w, h),
            )),
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| {
            let mut frame = eframe::Frame::_new_kittest();
            eframe::App::ui(app, ui, &mut frame);
        });
        out.textures_delta.clear();
        out
    }

    /// SRF-2: behind an open dialog the scrim is the only shade, once. The panels (toolbar, tabs,
    /// status bar, send bar, the log) keep opaque fills while their content is disabled; a root
    /// `Ui` disabled before them would draw the fills half transparent, and the window behind the
    /// card far darker.
    #[test]
    fn the_scrim_is_the_only_shade_behind_an_open_dialog() {
        fn walk(s: &egui::Shape, found: &mut Vec<egui::Color32>) {
            match s {
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, found)),
                egui::Shape::Rect(r)
                    if r.rect.width() >= 1000.0
                        && r.rect.height() >= 20.0
                        && r.fill != egui::Color32::TRANSPARENT =>
                {
                    found.push(r.fill)
                }
                _ => {}
            }
        }
        for theme in [egui::Theme::Light, egui::Theme::Dark] {
            let ctx = egui::Context::default();
            crate::infra::fonts::install(&ctx);
            crate::infra::theme::apply(&ctx, settings::ThemeSetting::Light);
            ctx.set_theme(theme);
            let (mut app, _tx) = test_app(temp_dir(&format!("scrim-{theme:?}")));
            let id = open(&mut app, udp_kind());
            opened(&mut app, id);
            app.show_settings = true;
            assert!(app.card_open());
            let mut out = None;
            // Enough passes for the scrim's fade-in to end.
            for _ in 0..60 {
                out = Some(frame(&ctx, &mut app));
            }
            let mut large = Vec::new();
            for c in &out.unwrap().shapes {
                walk(&c.shape, &mut large);
            }
            let scrim = worker_ui::card::scrim_color(&ctx);
            let count = large.iter().filter(|c| **c == scrim).count();
            assert_eq!(count, 1, "{theme:?}: one scrim: {large:?}");
            let panels: Vec<_> = large.iter().filter(|c| **c != scrim).collect();
            assert!(
                panels.len() >= 6,
                "{theme:?}: toolbar, tabs, status bar, send bar, log bar, log: {large:?}"
            );
            assert!(
                panels.iter().all(|c| c.a() == 255),
                "{theme:?}: opaque panel fills: {large:?}"
            );
        }
    }

    /// The app keeps the status bar, and the send bar when a tab is open, clear of toasts
    /// (ARCHITECTURE §12.9).
    #[test]
    fn toasts_stay_above_the_send_bar_and_the_status_bar() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let (w, h) = (WINDOW_MIN_W, WINDOW_MIN_H);
        let (mut app, _tx) = test_app(temp_dir("toast-inset"));
        let toast_rect = |ctx: &egui::Context| {
            egui::AreaState::load(ctx, worker_ui::toast::area_id())
                .unwrap()
                .rect()
        };

        // No tab: only the status bar.
        app.toasts
            .push(ToastLevel::Error, "e".into(), Some("detail".into()), None);
        for _ in 0..2 {
            frame_sized(&ctx, &mut app, w, h);
        }
        let status_only = app.bottom_inset;
        assert!(status_only > 10.0 && status_only < 60.0, "{status_only}");
        assert!(
            toast_rect(&ctx).max.y <= h - status_only,
            "{:?}",
            toast_rect(&ctx)
        );

        // A UDP tab (the widest controls) with an error under its input: the send bar counts too.
        let udp = open(&mut app, udp_kind());
        opened(&mut app, udp);
        app.compose_errors.insert(udp, ComposeError::RepeatRange);
        for _ in 0..2 {
            frame_sized(&ctx, &mut app, w, h);
        }
        let inset = app.bottom_inset;
        assert!(
            inset > status_only + 60.0,
            "send bar rows, error and repeat row: {inset} vs {status_only}"
        );
        let rect = toast_rect(&ctx);
        assert!(
            rect.max.y <= h - inset,
            "{rect:?} must end above {}",
            h - inset
        );
        assert!(rect.max.x <= w, "{rect:?}");
    }

    /// With a tab open, toasts keep clear of the hex dump when the window has room above it.
    #[test]
    fn toasts_keep_clear_of_the_hex_dump() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let (w, h) = (1100.0, 720.0);
        let (mut app, _tx) = test_app(temp_dir("toast-dump"));
        let udp = open(&mut app, udp_kind());
        opened(&mut app, udp);
        app.toasts
            .push(ToastLevel::Error, "e".into(), Some("detail".into()), None);
        for _ in 0..3 {
            frame_sized(&ctx, &mut app, w, h);
        }
        assert_eq!(app.toast_avoid.len(), 1, "the dump of the open tab");
        let dump = app.toast_avoid[0];
        assert!(dump.height() > 20.0, "{dump:?}");
        let rect = egui::AreaState::load(&ctx, worker_ui::toast::area_id())
            .unwrap()
            .rect();
        assert!(rect.max.y <= dump.top() + 0.5, "{rect:?} above {dump:?}");
    }

    /// Folded to its header, the hex dump keeps its header row clear of toasts: the header is
    /// avoided, and toasts stay above it (ARCHITECTURE §12.9).
    #[test]
    fn a_folded_hex_dump_keeps_its_header_clear() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let (w, h) = (1100.0, 720.0);
        let (mut app, _tx) = test_app(temp_dir("toast-dump-folded"));
        let udp = open(&mut app, udp_kind());
        opened(&mut app, udp);
        let dump = egui::Id::unique(("sockworker_log_dump", udp.0));
        let mut state =
            egui::collapsing_header::CollapsingState::load_with_default_open(&ctx, dump, true);
        state.set_open(false);
        state.store(&ctx);
        app.toasts
            .push(ToastLevel::Error, "e".into(), Some("detail".into()), None);
        for _ in 0..3 {
            frame_sized(&ctx, &mut app, w, h);
        }
        assert_eq!(app.toast_avoid.len(), 1, "the dump's header row");
        let header = app.toast_avoid[0];
        let bars_top = h - app.bottom_inset;
        assert!(
            header.height() > 10.0 && header.height() < 40.0,
            "one row: {header:?}"
        );
        assert!(
            header.bottom() <= bars_top && header.bottom() > bars_top - 20.0,
            "{header:?} just above the bars at {bars_top}"
        );
        let rect = egui::AreaState::load(&ctx, worker_ui::toast::area_id())
            .unwrap()
            .rect();
        assert!(
            rect.max.y <= header.top() + 0.5,
            "{rect:?} above {header:?}"
        );
    }

    /// An error toast that comes while the new-session window is open keeps clear of the window,
    /// and above all of its [Cancel] [Open] row (the toast is drawn over the windows).
    #[test]
    fn a_toast_keeps_clear_of_the_new_session_window() {
        let _lang = i18n::set_lang_test_lock();
        i18n::set_lang(i18n::Lang::Ko);
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        crate::infra::theme::apply(&ctx, settings::ThemeSetting::Light);
        let (w, h) = (1100.0, 720.0);
        let (mut app, _tx) = test_app(temp_dir("toast-dialog"));
        let client = open(&mut app, client_kind());
        opened(&mut app, client);
        act(&mut app, Action::NewSessionDialog);
        app.toasts.push_with_hint(
            ToastLevel::Error,
            i18n::t("error.connect_refused").to_owned(),
            Some(i18n::t("toast.hint_connect_refused").to_owned()),
            Some(
                "connect 127.0.0.1:5001: No connection could be made because the target machine \
                 actively refused it. (os error 10061)"
                    .into(),
            ),
        );
        let mut out = frame_sized(&ctx, &mut app, w, h);
        for _ in 0..12 {
            out = frame_sized(&ctx, &mut app, w, h);
        }
        assert!(app.new_session_open);
        let window = egui::AreaState::load(
            &ctx,
            worker_ui::dialog::Dialog::new("sockworker_new_session", "", 0.0).id(),
        )
        .expect("the new-session window")
        .rect();
        // The bottom row: from the top of [Cancel] and [Open] down to the window's bottom, across
        // the window.
        let (open_text, cancel_text) = (i18n::t("session.open"), i18n::t("session.cancel"));
        let row_top = out
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t)
                    if (t.galley.text().ends_with(open_text) || t.galley.text() == cancel_text)
                        && window.contains(t.pos) =>
                {
                    Some(t.pos.y)
                }
                _ => None,
            })
            .fold(f32::INFINITY, f32::min);
        assert!(
            row_top.is_finite() && row_top > window.center().y,
            "{row_top} in {window:?}"
        );
        let row = egui::Rect::from_min_max(
            egui::pos2(window.left(), row_top - 4.0),
            window.right_bottom(),
        );
        let toast = egui::AreaState::load(&ctx, worker_ui::toast::area_id())
            .unwrap()
            .rect();
        assert!(toast.height() > 40.0, "{toast:?}");
        let covered = |r: egui::Rect| {
            let i = toast.intersect(r);
            i.width() > 0.0 && i.height() > 0.0
        };
        assert!(!covered(row), "{toast:?} covers the bottom row {row:?}");
        // There is room above the window: the toast covers none of it.
        assert!(!covered(window), "{toast:?} covers the window {window:?}");
        i18n::set_lang(i18n::Lang::En);
    }

    #[test]
    fn every_screen_draws_without_panicking() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        crate::infra::theme::apply(&ctx, settings::ThemeSetting::Dark);
        let (mut app, _tx) = test_app(temp_dir("frames"));

        // No tabs, with every window open.
        app.show_about = true;
        app.show_settings = true;
        act(&mut app, Action::NewSessionDialog);
        for _ in 0..2 {
            assert!(!frame(&ctx, &mut app).shapes.is_empty());
        }
        app.show_about = false;
        app.show_settings = false;
        app.new_session_open = false;

        // A server with two connections and data, a client running a repeat, a UDP session,
        // a failed (closed) session and one still opening.
        let server = open(&mut app, server_kind());
        opened(&mut app, server);
        for (conn, port) in [(3, 50311), (4, 50312)] {
            app.model.apply(Event::ConnOpened {
                session: server,
                conn: ConnId(conn),
                peer: addr(port),
                local: addr(5000),
                at: SystemTime::now(),
            });
        }
        app.model.apply(Event::Data(vec![
            chunk(server, Some(3), Direction::Rx, b"hello"),
            chunk(server, Some(3), Direction::Tx, b"world"),
        ]));
        app.model.session_mut(server).unwrap().composer.target = ComposeTarget::Conn(ConnId(4));

        let client = open(&mut app, client_kind());
        opened(&mut app, client);
        app.model.session_mut(client).unwrap().active_send = Some(SendId(7));

        let udp = open(&mut app, udp_kind());
        opened(&mut app, udp);
        app.model.apply(Event::Data(vec![chunk(
            udp,
            None,
            Direction::Rx,
            &[0, 1, 2],
        )]));
        app.compose_errors.insert(udp, ComposeError::RepeatRange);

        let failed = open(&mut app, client_kind());
        state(
            &mut app,
            failed,
            SessionState::Closed {
                reason: CloseReason::Failed(CoreError {
                    code: ErrorCode::ConnectRefused,
                    message: "refused".into(),
                }),
            },
        );
        let opening = open(&mut app, udp_kind());

        for id in [server, client, udp, failed, opening] {
            act(&mut app, Action::SelectTab(id));
            for _ in 0..2 {
                assert!(!frame(&ctx, &mut app).shapes.is_empty());
            }
        }
        // The failure became a toast in the first frame.
        assert!(!app.toasts.is_empty());
        assert!(app.model.notices.is_empty());

        // Light theme, windows over a session.
        crate::infra::theme::apply(&ctx, settings::ThemeSetting::Light);
        app.show_settings = true;
        act(&mut app, Action::NewSessionDialog);
        frame(&ctx, &mut app);
    }

    // ---------------------------------------------------------------------------------------------
    // With the real engine (127.0.0.1, port 0)
    // ---------------------------------------------------------------------------------------------

    fn engine_app() -> App {
        let (sink, inbox) = channel(&egui::Context::default());
        let engine = Engine::new(Arc::new(sink));
        let io = Io {
            data_dir: temp_dir("engine"),
            save_settings: no_save,
            open_folder: record_open,
            read_env: SessionEnv::default,
            runas: no_runas,
            ask_save: answer_default,
        };
        App::with_parts(Settings::default(), Some(engine), inbox, io)
    }

    fn act_engine(app: &mut App, action: Action) {
        let engine = app.engine.take().unwrap();
        app.apply_action(action, &mut |c| engine.submit(c));
        app.engine = Some(engine);
    }

    /// Drains events until `done` holds (at most 15 s: a refused connect on Windows loopback takes
    /// about 2 s, longer when the whole suite runs in parallel).
    fn wait_for(app: &mut App, what: &str, done: impl Fn(&App) -> bool) {
        let until = Instant::now() + Duration::from_secs(15);
        while !done(app) {
            assert!(Instant::now() < until, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(5));
            app.drain_events();
        }
    }

    fn local_of(app: &App, id: SessionId) -> Option<SocketAddr> {
        match app.model.session(id)?.state {
            SessionState::Open { local } => Some(local),
            _ => None,
        }
    }

    #[test]
    fn a_server_and_a_client_talk_through_the_engine() {
        let mut app = engine_app();
        act_engine(
            &mut app,
            Action::OpenSession(SessionKind::TcpServer(TcpServerConfig {
                bind: addr(0),
                max_clients: 10,
                nodelay: false,
                ttl: None,
            })),
        );
        let server = app.model.active.unwrap();
        wait_for(&mut app, "server open", |a| local_of(a, server).is_some());
        let port = local_of(&app, server).unwrap().port();

        let form = NewSessionForm {
            kind: KindChoice::Client,
            host: " 127.0.0.1 ".into(),
            client_port: port.to_string(),
            ..NewSessionForm::from_settings(&Settings::default(), KindChoice::Client)
        };
        act_engine(&mut app, Action::OpenSession(form.build().unwrap()));
        let client = app.model.active.unwrap();
        wait_for(&mut app, "client open", |a| local_of(a, client).is_some());
        wait_for(&mut app, "server conn", |a| {
            !a.model.session(server).unwrap().conns.is_empty()
        });

        app.model.session_mut(client).unwrap().composer.input = "hello".into();
        act_engine(&mut app, Action::Send(client));
        wait_for(&mut app, "server rx", |a| {
            a.model.session(server).unwrap().counters.rx_bytes == 5
        });
        app.model.session_mut(server).unwrap().composer.input = "world".into();
        act_engine(&mut app, Action::Send(server));
        wait_for(&mut app, "client rx", |a| {
            a.model.session(client).unwrap().counters.rx_bytes == 5
        });

        act_engine(&mut app, Action::Close(server));
        wait_for(&mut app, "client closed by peer", |a| {
            matches!(
                a.model.session(client).unwrap().state,
                SessionState::Closed { .. }
            )
        });
        eframe::App::on_exit(&mut app, None);
        assert_eq!(app.engine.as_ref().unwrap().live_threads(), 0);
        wait_for(&mut app, "backlog back to 0", |a| backlog(a) == 0);
    }

    #[test]
    fn udp_sessions_talk_through_the_engine() {
        let mut app = engine_app();
        let udp = |app: &mut App| {
            act_engine(
                app,
                Action::OpenSession(SessionKind::Udp(UdpConfig {
                    bind: addr(0),
                    broadcast: false,
                    ttl: None,
                })),
            );
            let id = app.model.active.unwrap();
            wait_for(app, "udp open", |a| local_of(a, id).is_some());
            id
        };
        let a = udp(&mut app);
        let b = udp(&mut app);
        let b_addr = local_of(&app, b).unwrap();
        {
            let c = &mut app.model.session_mut(a).unwrap().composer;
            c.udp_remote = b_addr.to_string();
            c.input = "\\x01\\x02".into();
        }
        act_engine(&mut app, Action::Send(a));
        wait_for(&mut app, "b rx", |x| {
            x.model.session(b).unwrap().counters.rx_bytes == 2
        });
        assert_eq!(
            app.model.session(b).unwrap().last_rx_peer,
            local_of(&app, a)
        );
        eframe::App::on_exit(&mut app, None);
        assert_eq!(app.engine.as_ref().unwrap().live_threads(), 0);
        wait_for(&mut app, "backlog back to 0", |a| backlog(a) == 0);
    }

    /// A port nothing listens on (bound, then released).
    fn closed_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    /// The connect-failed rows of a session's log.
    fn connect_failed_rows(app: &App, id: SessionId) -> Vec<sock_core::logbuf::LogEntry> {
        let log = &app.model.session(id).unwrap().log;
        log.iter()
            .filter(|e| matches!(e.event, Some(LogEvent::ConnectFailed(_))))
            .cloned()
            .collect()
    }

    /// RULES LOG-5: a failed connect attempt of a TCP client is a log row with the refusal, also
    /// after reopening, and it is in the text and hex exports.
    #[test]
    fn a_refused_tcp_connect_is_a_log_row_and_is_exported() {
        let _lang = i18n::set_lang_test_lock();
        i18n::set_lang(i18n::Lang::En);
        // Another test running at the same time can bind the released port and accept the
        // connect; then the round is tried again with a new port.
        for _ in 0..3 {
            if refused_tcp_connect_round() {
                return;
            }
        }
        panic!("every released port was taken by another test");
    }

    /// Whether the session is open: its connect was accepted (the port was taken meanwhile).
    fn is_open(app: &App, id: SessionId) -> bool {
        matches!(
            app.model.session(id).unwrap().state,
            SessionState::Open { .. }
        )
    }

    /// One round of `a_refused_tcp_connect_is_a_log_row_and_is_exported`. False when a connect
    /// was accepted instead of refused.
    fn refused_tcp_connect_round() -> bool {
        let mut app = engine_app();
        let port = closed_port();
        let SessionKind::TcpClient(mut cfg) = client_kind() else {
            unreachable!()
        };
        cfg.port = port;
        act_engine(&mut app, Action::OpenSession(SessionKind::TcpClient(cfg)));
        let id = app.model.active.unwrap();
        wait_for(&mut app, "client closed", |a| {
            is_open(a, id)
                || matches!(
                    a.model.session(id).unwrap().state,
                    SessionState::Closed { .. }
                )
        });
        if is_open(&app, id) {
            return false;
        }
        let rows = connect_failed_rows(&app, id);
        assert_eq!(rows.len(), 1);
        let Some(LogEvent::ConnectFailed(e)) = &rows[0].event else {
            unreachable!()
        };
        assert_eq!(e.code, sock_core::ErrorCode::ConnectRefused);
        assert_eq!(rows[0].peer, addr(port));
        assert_eq!(rows[0].conn, None);
        assert_eq!(app.model.session(id).unwrap().log.len(), 1);

        // Reopening and failing again adds a second row.
        let cmd = app.model.reopen(id).unwrap();
        app.engine.as_ref().unwrap().submit(cmd);
        wait_for(&mut app, "second failure", |a| {
            is_open(a, id) || connect_failed_rows(a, id).len() == 2
        });
        if is_open(&app, id) {
            return false;
        }

        let s = app.model.session(id).unwrap();
        for format in [ExportFormat::Text, ExportFormat::Hex] {
            let text = export_rows(
                &s.log,
                &s.view.summary_seqs,
                &s.conn_numbers(),
                format,
                "H",
                &|event| log_view::event_text(&s.kind, event),
            );
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.len(), 3, "{text}");
            for line in &lines[1..] {
                let want = format!(
                    "\t-\t127.0.0.1:{port}\t-\t0\tConnection failed \u{b7} The peer refused the connection"
                );
                assert!(line.ends_with(&want), "{line}");
            }
        }
        true
    }

    /// The same for a TLS client: the connect is refused before any handshake.
    #[test]
    fn a_refused_tls_connect_is_a_log_row() {
        // As above: a round whose port was taken meanwhile is tried again.
        for _ in 0..3 {
            if refused_tls_connect_round() {
                return;
            }
        }
        panic!("every released port was taken by another test");
    }

    fn refused_tls_connect_round() -> bool {
        use sock_core::{TlsClientConfig, TlsVerify, TlsVersions};
        let mut app = engine_app();
        let SessionKind::TcpClient(mut tcp) = client_kind() else {
            unreachable!()
        };
        tcp.port = closed_port();
        let kind = SessionKind::TlsClient(TlsClientConfig {
            tcp,
            server_name: None,
            verify: TlsVerify::Off,
            versions: TlsVersions::Any,
            alpn: Vec::new(),
            identity: None,
        });
        act_engine(&mut app, Action::OpenSession(kind));
        let id = app.model.active.unwrap();
        // A TLS client is open only after its handshake; a taken port accepts the TCP connect and
        // then fails the handshake, which is a connect-failed row with another code.
        wait_for(&mut app, "a failed TLS connect row", |a| {
            connect_failed_rows(a, id).len() == 1
        });
        let rows = connect_failed_rows(&app, id);
        let Some(LogEvent::ConnectFailed(e)) = &rows[0].event else {
            unreachable!()
        };
        e.code == sock_core::ErrorCode::ConnectRefused
    }

    /// UDP (and a server's bind failure) make no connect-failed row.
    #[test]
    fn a_failed_udp_open_makes_no_connect_failed_row() {
        let (mut app, tx) = test_app(temp_dir("udp-no-row"));
        let id = open(&mut app, udp_kind());
        tx.emit(Event::SessionState {
            session: id,
            state: SessionState::Closed {
                reason: sock_core::CloseReason::Failed(sock_core::CoreError {
                    code: sock_core::ErrorCode::AddrInUse,
                    message: "bind".into(),
                }),
            },
            at: SystemTime::now(),
        });
        app.drain_events();
        assert!(connect_failed_rows(&app, id).is_empty());
        assert!(app.model.session(id).unwrap().log.is_empty());
    }
}
