//! Foundation services used by the screens (ARCHITECTURE §11.2).

pub mod about;
pub mod app_icon;
pub mod diaglog;
pub mod elevation;
mod ffi;
pub mod fonts;
pub mod i18n;
pub mod icons;
pub mod localtime;
pub mod save_dialog;
pub mod settings;
pub mod theme;
pub mod toast;
pub mod widgets;

use std::io;
use std::path::Path;
use std::process::{Child, Command};

/// Windows: explorer.exe, Linux: xdg-open (std::process::Command).
///
/// Returns once the program is started (it is not waited for: explorer.exe reports failure even on
/// success). A path that is not an existing folder is an error.
pub fn open_folder(path: &Path) -> io::Result<()> {
    if !path.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("not a folder: {}", path.display()),
        ));
    }
    let child = open_command(path).spawn()?;
    reap(child);
    Ok(())
}

#[cfg(windows)]
fn open_command(path: &Path) -> Command {
    let mut c = Command::new("explorer.exe");
    c.arg(path);
    c
}

#[cfg(not(windows))]
fn open_command(path: &Path) -> Command {
    let mut c = Command::new("xdg-open");
    c.arg(path);
    c
}

/// Waits for the child on a helper thread so a finished `xdg-open` does not stay a zombie.
fn reap(mut child: Child) {
    let _ = std::thread::Builder::new()
        .name("open-folder-reaper".into())
        .spawn(move || {
            let _ = child.wait();
        });
}

/// Runs one headless egui pass for tests. The texture changes are dropped (egui panics otherwise).
#[cfg(test)]
pub(crate) fn run_frame(
    ctx: &eframe::egui::Context,
    run_ui: impl FnMut(&mut eframe::egui::Ui),
) -> eframe::egui::FullOutput {
    let mut out = ctx.run_ui(eframe::egui::RawInput::default(), run_ui);
    out.textures_delta.clear();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_folder_is_an_error() {
        let p = std::env::temp_dir().join("sockworker-no-such-folder-4711");
        let e = open_folder(&p).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_file_is_not_a_folder() {
        let p = std::env::temp_dir().join(format!(
            "sockworker-open-folder-file-{}",
            std::process::id()
        ));
        std::fs::write(&p, "x").unwrap();
        let e = open_folder(&p).unwrap_err();
        std::fs::remove_file(&p).unwrap();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn the_command_names_the_platform_opener() {
        let c = open_command(Path::new("x"));
        let prog = c.get_program().to_string_lossy().into_owned();
        assert_eq!(
            prog,
            if cfg!(windows) {
                "explorer.exe"
            } else {
                "xdg-open"
            }
        );
        assert_eq!(c.get_args().count(), 1);
    }
}
