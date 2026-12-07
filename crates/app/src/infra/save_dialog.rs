//! Where to save a log or a pcap file (ARCHITECTURE §12.10).
//!
//! - Windows: comdlg32 `GetSaveFileNameW` (`ffi.rs`), which asks before overwriting.
//! - Linux: `zenity` or `kdialog` when one is on PATH; otherwise a small window in the app (path
//!   field, Save and Cancel). When the tool is found but fails (not a cancel), the app logs one
//!   WARN line and opens the same window, so a save never ends in an error toast.
//! - The OS dialog blocks, so it runs on its own thread (`spawn`); the answer comes through a
//!   channel and wakes the window. The app swaps the asking function out in tests (`AskFn`): no
//!   test opens a real dialog.
//!
//! The command lines and the reading of their answers are plain functions, tested on every OS.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};

use eframe::egui::{self, RichText};
use worker_ui::dialog::{Answer, Dialog, DialogButtons};
use worker_ui::widgets::text_input;

use super::i18n;

/// Tries `name.ext`, `name-2.ext`, ... up to this many (ARCHITECTURE §7.3).
const SAME_NAME_TRIES: u32 = 100;
/// Width of the in-app save window.
const IN_APP_WIDTH: f32 = 480.0;

/// What is saved: picks the extension and the file type filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    Text,
    Pcap,
}

impl FileKind {
    pub fn ext(self) -> &'static str {
        match self {
            FileKind::Text => "txt",
            FileKind::Pcap => "pcap",
        }
    }

    /// The filter's name, e.g. "Text files (*.txt)".
    fn filter_key(self) -> &'static str {
        match self {
            FileKind::Text => "common.save_filter_text",
            FileKind::Pcap => "common.save_filter_pcap",
        }
    }

    fn title_key(self) -> &'static str {
        match self {
            FileKind::Text => "common.save_title_log",
            FileKind::Pcap => "common.save_title_pcap",
        }
    }
}

/// What the dialog shows first. The texts are taken in the current language when it is made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub dir: PathBuf,
    /// File name with its extension, without a folder.
    pub name: String,
    pub kind: FileKind,
    pub title: String,
    pub filter_name: String,
    pub all_files: String,
    /// The owner window (Windows HWND), when known.
    pub owner: Option<isize>,
}

impl Request {
    pub fn new(dir: PathBuf, name: String, kind: FileKind, owner: Option<isize>) -> Request {
        Request {
            dir,
            name,
            kind,
            title: i18n::t(kind.title_key()).to_owned(),
            filter_name: i18n::t(kind.filter_key()).to_owned(),
            all_files: i18n::t("common.save_filter_all").to_owned(),
            owner,
        }
    }

    /// The folder and the name together.
    pub fn default_path(&self) -> PathBuf {
        self.dir.join(&self.name)
    }
}

/// The dialog's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Write here (an existing file was confirmed by the dialog).
    Chosen(PathBuf),
    /// The user closed the dialog: write nothing.
    Cancelled,
    /// The dialog could not be shown or failed; the text says why.
    Failed(String),
    /// No OS dialog (Linux without zenity or kdialog): ask in the app's own window.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    InApp,
}

/// Whether a failed OS dialog falls back to the app's own window instead of an error toast
/// (ARCHITECTURE §12.10): on Linux zenity or kdialog may be missing pieces or fail to start, and
/// the in-app window always works.
pub const FALLBACK_IN_APP: bool = cfg!(target_os = "linux");

/// What the app does with the dialog's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Next {
    /// Write the file here.
    Write(PathBuf),
    /// Write nothing.
    Nothing,
    /// Error toast and an error line (Windows: the dialog failed).
    ErrorToast(String),
    /// Open the in-app window; `warn` is the line to log when it replaces a failed dialog.
    InApp { warn: Option<String> },
}

/// The step after the dialog's answer. The line in `warn` holds the command and its exit code
/// only, never a file path (the texts of `Outcome::Failed` carry none).
pub fn next_step(outcome: Outcome, fallback_in_app: bool) -> Next {
    match outcome {
        Outcome::Chosen(path) => Next::Write(path),
        Outcome::Cancelled => Next::Nothing,
        Outcome::InApp => Next::InApp { warn: None },
        Outcome::Failed(why) if fallback_in_app => Next::InApp {
            warn: Some(format!("save dialog failed ({why}), asking in the app")),
        },
        Outcome::Failed(why) => Next::ErrorToast(why),
    }
}

/// Asks where to save; blocks until the answer. The app keeps one in `Io` (tests use a fake).
pub type AskFn = fn(&Request) -> Outcome;

/// Runs `ask` on its own thread. The answer comes through the receiver; then `wake` repaints the
/// window so the next frame takes it.
pub fn spawn(
    ask: AskFn,
    req: Request,
    wake: Option<egui::Context>,
) -> io::Result<Receiver<Outcome>> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("save-dialog".into())
        .spawn(move || {
            let outcome = ask(&req);
            // The app may be gone; then nobody wants the answer.
            let _ = tx.send(outcome);
            if let Some(ctx) = wake {
                ctx.request_repaint();
            }
        })?;
    Ok(rx)
}

/// `stem.ext` in `dir`, or `stem-2.ext`, ... when the name is taken (the old rule, so the default
/// never points at an existing file). After `SAME_NAME_TRIES` names: `stem.ext` (the dialog asks
/// before overwriting).
pub fn first_free_name(
    dir: &Path,
    stem: &str,
    ext: &str,
    exists: impl Fn(&Path) -> bool,
) -> String {
    (1..=SAME_NAME_TRIES)
        .map(|n| {
            if n == 1 {
                format!("{stem}.{ext}")
            } else {
                format!("{stem}-{n}.{ext}")
            }
        })
        .find(|name| !exists(&dir.join(name)))
        .unwrap_or_else(|| format!("{stem}.{ext}"))
}

/// The real dialog of this OS.
pub fn ask(req: &Request) -> Outcome {
    imp::ask(req)
}

// ───────────────────────────── Windows ─────────────────────────────

/// `OPENFILENAMEW.lpstrFilter` for one kind and "all files": "name\0pattern\0" pairs and a final
/// NUL.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_filter(kind: FileKind, filter_name: &str, all_files: &str) -> Vec<u16> {
    let pattern = format!("*.{}", kind.ext());
    let mut out = Vec::new();
    for part in [filter_name, pattern.as_str(), all_files, "*.*"] {
        out.extend(part.encode_utf16());
        out.push(0);
    }
    out.push(0);
    out
}

/// `GetSaveFileNameW`'s result as an outcome: a path, a cancel (error code 0) or an error code.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_outcome(result: Result<Option<PathBuf>, u32>) -> Outcome {
    match result {
        Ok(Some(path)) => Outcome::Chosen(path),
        Ok(None) => Outcome::Cancelled,
        Err(code) => Outcome::Failed(format!("CommDlgExtendedError 0x{code:04X}")),
    }
}

#[cfg(windows)]
mod imp {
    use super::{Outcome, Request, windows_filter, windows_outcome};
    use crate::infra::ffi;

    pub fn ask(req: &Request) -> Outcome {
        let filter = windows_filter(req.kind, &req.filter_name, &req.all_files);
        windows_outcome(ffi::save_file_name(&ffi::SaveFileArgs {
            owner: req.owner.unwrap_or(0),
            title: &req.title,
            initial_dir: &req.dir,
            file_name: &req.name,
            filter: &filter,
            default_ext: req.kind.ext(),
        }))
    }
}

// ───────────────────────────── Linux ─────────────────────────────

/// A save dialog program for Linux.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum Tool {
    Zenity,
    Kdialog,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl Tool {
    fn program(self) -> &'static str {
        match self {
            Tool::Zenity => "zenity",
            Tool::Kdialog => "kdialog",
        }
    }
}

/// The first of zenity and kdialog found in the folders of `path_var` (PATH), with its full path.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn find_tool(path_var: Option<&OsStr>, is_file: impl Fn(&Path) -> bool) -> Option<(Tool, PathBuf)> {
    let path_var = path_var?;
    [Tool::Zenity, Tool::Kdialog].into_iter().find_map(|tool| {
        std::env::split_paths(path_var)
            .filter(|dir| !dir.as_os_str().is_empty())
            .map(|dir| dir.join(tool.program()))
            .find(|p| is_file(p))
            .map(|p| (tool, p))
    })
}

/// Arguments for the tool: save mode, confirm overwrite, start at `req.default_path()`, the
/// kind's filter and "all files".
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn tool_args(tool: Tool, req: &Request) -> Vec<OsString> {
    let start = req.default_path().into_os_string();
    let pattern = format!("*.{}", req.kind.ext());
    match tool {
        Tool::Zenity => {
            let mut filename = OsString::from("--filename=");
            filename.push(&start);
            vec![
                "--file-selection".into(),
                "--save".into(),
                "--confirm-overwrite".into(),
                format!("--title={}", req.title).into(),
                filename,
                format!("--file-filter={} | {pattern}", req.filter_name).into(),
                format!("--file-filter={} | *", req.all_files).into(),
            ]
        }
        Tool::Kdialog => vec![
            "--title".into(),
            req.title.clone().into(),
            "--getsavefilename".into(),
            start,
            format!("{pattern}|{}", req.filter_name).into(),
        ],
    }
}

/// The tool's answer: exit 0 and a path on stdout = chosen, exit 1 = cancelled, anything else
/// (or no path) = failed. `code` is None when the tool was ended by a signal. The failure text has
/// the tool's name and the code only: stderr may hold a path, so it is not used.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn tool_outcome(tool: Tool, code: Option<i32>, stdout: &[u8]) -> Outcome {
    match code {
        Some(0) => {
            // One line; only the line break is cut (a name may end with a space).
            let mut out = stdout;
            while let [rest @ .., b'\n' | b'\r'] = out {
                out = rest;
            }
            if out.is_empty() {
                Outcome::Cancelled
            } else {
                Outcome::Chosen(path_of_bytes(out))
            }
        }
        Some(1) => Outcome::Cancelled,
        _ => {
            let code = code.map_or("a signal".to_owned(), |c| format!("exit code {c}"));
            Outcome::Failed(format!("{}: {code}", tool.program()))
        }
    }
}

#[cfg(unix)]
fn path_of_bytes(b: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(OsStr::from_bytes(b))
}

#[cfg(not(unix))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn path_of_bytes(b: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(b).into_owned())
}

#[cfg(target_os = "linux")]
mod imp {
    use std::path::Path;
    use std::process::{Command, Stdio};

    use super::{Outcome, Request, find_tool, tool_args, tool_outcome};

    pub fn ask(req: &Request) -> Outcome {
        let path_var = std::env::var_os("PATH");
        let Some((tool, program)) = find_tool(path_var.as_deref(), Path::is_file) else {
            return Outcome::InApp;
        };
        let out = Command::new(&program)
            .args(tool_args(tool, req))
            .stdin(Stdio::null())
            .output();
        match out {
            Ok(o) => tool_outcome(tool, o.status.code(), &o.stdout),
            Err(e) => Outcome::Failed(format!("{}: {e}", tool.program())),
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    use super::{Outcome, Request};

    pub fn ask(_req: &Request) -> Outcome {
        Outcome::InApp
    }
}

// ───────────────────────────── in-app window ─────────────────────────────

/// The app's own save window (Linux without zenity or kdialog): a path field, Export and Cancel.
pub struct InAppDialog {
    title: String,
    /// Open until the user answers (`worker_ui::dialog::Dialog` clears it).
    open: bool,
    path: String,
    /// What the checks below were made for, so the disk is looked at only when the path changes.
    checked: Option<String>,
    folder_missing: bool,
    exists: bool,
}

/// What the user did in the in-app window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InAppAnswer {
    Save(PathBuf),
    Cancel,
}

impl InAppDialog {
    pub fn new(req: &Request) -> InAppDialog {
        InAppDialog {
            title: req.title.clone(),
            open: true,
            path: req.default_path().display().to_string(),
            checked: None,
            folder_missing: false,
            exists: false,
        }
    }

    /// Looks at the disk again only when the path changed.
    fn check(&mut self) {
        if self.checked.as_deref() == Some(self.path.as_str()) {
            return;
        }
        let p = Path::new(self.path.trim());
        let folder = p.parent().filter(|d| !d.as_os_str().is_empty());
        self.folder_missing = p.file_name().is_none() || folder.is_none_or(|d| !d.is_dir());
        self.exists = p.is_file();
        self.checked = Some(self.path.clone());
    }
}

/// Draws the in-app save window (`worker_ui::dialog::Dialog`): the path field and its note, then
/// [Cancel] [Export] at the right; Export is off while the folder is missing, and says why. Enter
/// in the field exports, Escape cancels. Returns the answer in the frame it was given.
pub fn show_in_app(ctx: &egui::Context, dlg: &mut InAppDialog) -> Option<InAppAnswer> {
    dlg.check();
    let can_save = !dlg.folder_missing;
    let blocked = (!can_save).then(|| i18n::t("common.save_blocked"));
    let buttons =
        DialogButtons::new(i18n::t("common.save"), i18n::t("common.cancel")).blocked(blocked);
    let title = dlg.title.clone();
    let dialog = Dialog::new("sockworker-save-in-app", &title, IN_APP_WIDTH);
    let (folder_missing, exists) = (dlg.folder_missing, dlg.exists);
    let path = &mut dlg.path;
    let shown = dialog.show(ctx, &mut dlg.open, &buttons, |ui| {
        ui.label(i18n::t("common.save_file"));
        let resp = text_input(ui, path, "", folder_missing);
        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if folder_missing {
            ui.label(
                RichText::new(i18n::t("common.save_no_folder"))
                    .small()
                    .color(ui.visuals().error_fg_color),
            );
        } else if exists {
            ui.label(
                RichText::new(i18n::t("common.save_overwrite"))
                    .small()
                    .color(ui.visuals().warn_fg_color),
            );
        }
        let escape = ui.input(|i| i.key_pressed(egui::Key::Escape));
        (enter, escape)
    })?;
    let (enter, escape) = shown.inner;
    let save = || InAppAnswer::Save(PathBuf::from(dlg.path.trim()));
    let answer = match shown.answer {
        Some(Answer::Primary) => Some(save()),
        Some(Answer::Cancel) => Some(InAppAnswer::Cancel),
        None if enter && can_save => Some(save()),
        None if escape => Some(InAppAnswer::Cancel),
        None => None,
    };
    if answer.is_some() {
        dlg.open = false;
        if shown.answer.is_none() {
            // Closed by Enter or Escape: the dialog forgets its place, as when it closes itself.
            let mut closed = false;
            let _ = dialog.show(ctx, &mut closed, &buttons, |_| ());
        }
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(kind: FileKind) -> Request {
        Request {
            dir: PathBuf::from("/home/me/로그 폴더"),
            name: format!("TCP 서버 127.0.0.1_5000-20261204-101500.{}", kind.ext()),
            kind,
            title: "Save log".into(),
            filter_name: "Text files (*.txt)".into(),
            all_files: "All files".into(),
            owner: None,
        }
    }

    fn strs(v: &[OsString]) -> Vec<String> {
        v.iter().map(|s| s.to_string_lossy().into_owned()).collect()
    }

    #[test]
    fn first_free_name_skips_taken_names() {
        let dir = Path::new("d");
        let none = |_: &Path| false;
        assert_eq!(first_free_name(dir, "a", "txt", none), "a.txt");
        let taken = |p: &Path| p == dir.join("a.txt") || p == dir.join("a-2.txt");
        assert_eq!(first_free_name(dir, "a", "txt", taken), "a-3.txt");
        assert_eq!(first_free_name(dir, "a", "pcap", |_: &Path| true), "a.pcap");
    }

    #[test]
    fn windows_filter_is_pairs_and_a_final_nul() {
        let f = windows_filter(FileKind::Pcap, "pcap 파일", "모든 파일");
        let text = String::from_utf16(&f).unwrap();
        assert_eq!(text, "pcap 파일\0*.pcap\0모든 파일\0*.*\0\0");
    }

    #[test]
    fn windows_cancel_and_error_are_told_apart() {
        assert_eq!(
            windows_outcome(Ok(Some(PathBuf::from("C:\\x.txt")))),
            Outcome::Chosen(PathBuf::from("C:\\x.txt"))
        );
        assert_eq!(windows_outcome(Ok(None)), Outcome::Cancelled);
        assert_eq!(
            windows_outcome(Err(0x3003)),
            Outcome::Failed("CommDlgExtendedError 0x3003".into())
        );
    }

    #[test]
    fn tools_are_found_on_path_in_order() {
        let a = PathBuf::from("bin-a");
        let b = PathBuf::from("bin-b");
        let path = std::env::join_paths([&a, &b]).unwrap();
        let only_kdialog = |p: &Path| p == b.join("kdialog");
        assert_eq!(
            find_tool(Some(&path), only_kdialog),
            Some((Tool::Kdialog, b.join("kdialog")))
        );
        let both = |p: &Path| p == b.join("kdialog") || p == b.join("zenity");
        assert_eq!(
            find_tool(Some(&path), both),
            Some((Tool::Zenity, b.join("zenity")))
        );
        assert_eq!(find_tool(Some(&path), |_: &Path| false), None);
        assert_eq!(find_tool(None, |_: &Path| true), None);
    }

    #[test]
    fn tool_command_lines() {
        let r = req(FileKind::Text);
        let start = r.default_path().display().to_string();
        assert_eq!(
            strs(&tool_args(Tool::Zenity, &r)),
            [
                "--file-selection".to_owned(),
                "--save".into(),
                "--confirm-overwrite".into(),
                "--title=Save log".into(),
                format!("--filename={start}"),
                "--file-filter=Text files (*.txt) | *.txt".into(),
                "--file-filter=All files | *".into(),
            ]
        );
        assert_eq!(
            strs(&tool_args(Tool::Kdialog, &r)),
            [
                "--title".to_owned(),
                "Save log".into(),
                "--getsavefilename".into(),
                start,
                "*.txt|Text files (*.txt)".into(),
            ]
        );
    }

    #[test]
    fn tool_answers() {
        for tool in [Tool::Zenity, Tool::Kdialog] {
            assert_eq!(
                tool_outcome(tool, Some(0), b"/tmp/a b .txt\n"),
                Outcome::Chosen(PathBuf::from("/tmp/a b .txt"))
            );
            assert_eq!(tool_outcome(tool, Some(0), b"\n"), Outcome::Cancelled);
            assert_eq!(tool_outcome(tool, Some(1), b""), Outcome::Cancelled);
        }
        assert_eq!(
            tool_outcome(Tool::Zenity, Some(255), b""),
            Outcome::Failed("zenity: exit code 255".into())
        );
        assert_eq!(
            tool_outcome(Tool::Kdialog, None, b""),
            Outcome::Failed("kdialog: a signal".into())
        );
    }

    /// A failed dialog becomes the in-app window (with one WARN line) only where the fallback is
    /// on; a cancel and a choice never change (ARCHITECTURE §12.10).
    #[test]
    fn next_step_turns_a_failure_into_the_in_app_window_only_with_the_fallback() {
        let why = "zenity: exit code 255";
        let failed = || Outcome::Failed(why.into());
        match next_step(failed(), true) {
            Next::InApp { warn: Some(w) } => {
                assert!(w.contains(why), "{w}");
                assert!(!w.contains('/'), "no path in the line: {w}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(next_step(failed(), false), Next::ErrorToast(why.into()));
        let path = PathBuf::from("/tmp/a.txt");
        for fallback in [true, false] {
            assert_eq!(next_step(Outcome::Cancelled, fallback), Next::Nothing);
            assert_eq!(
                next_step(Outcome::Chosen(path.clone()), fallback),
                Next::Write(path.clone())
            );
            assert_eq!(
                next_step(Outcome::InApp, fallback),
                Next::InApp { warn: None }
            );
        }
    }

    /// The fake dialog runs on the thread, its answer comes through the channel.
    #[test]
    fn spawn_hands_the_answer_over() {
        fn fake(r: &Request) -> Outcome {
            Outcome::Chosen(r.default_path())
        }
        let r = req(FileKind::Pcap);
        let want = r.default_path();
        let rx = spawn(fake, r, None).unwrap();
        let got = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
        assert_eq!(got, Outcome::Chosen(want));
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "sockworker-save-dialog-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// The in-app window: a missing folder blocks Save, an existing file is announced, and the
    /// buttons answer. Drawn with the theme.
    #[test]
    fn in_app_window_checks_the_path() {
        let dir = temp_dir("in-app");
        std::fs::write(dir.join("old.txt"), "x").unwrap();
        let mut r = req(FileKind::Text);
        r.dir = dir.clone();
        r.name = "old.txt".into();
        let mut d = InAppDialog::new(&r);
        d.check();
        assert!(d.exists && !d.folder_missing);
        d.path = dir.join("new.txt").display().to_string();
        d.check();
        assert!(!d.exists && !d.folder_missing);
        d.path = dir
            .join("no-such-folder")
            .join("x.txt")
            .display()
            .to_string();
        d.check();
        assert!(d.folder_missing);
        d.path = String::new();
        d.check();
        assert!(d.folder_missing, "an empty path cannot be saved");

        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        crate::infra::theme::apply(&ctx, crate::infra::settings::ThemeSetting::Light);
        d.path = dir.join("old.txt").display().to_string();
        for _ in 0..2 {
            let out = worker_ui::test_support::run_frame(&ctx, |ui| {
                assert_eq!(show_in_app(ui.ctx(), &mut d), None);
            });
            assert!(!out.shapes.is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
