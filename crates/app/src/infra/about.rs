//! About window (ARCHITECTURE §12.11): name, version, description, license, copyright, data
//! folder, icons, third-party notices, lucide notice.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use eframe::egui::{self, Align2, RichText};

use super::icons::{Icon, icon_label};
use super::{diaglog, i18n, open_folder, settings};
use crate::consts::ICON_INLINE;

const LICENSE: &str = "MIT OR Apache-2.0";
const COPYRIGHT: &str = "Copyright (c) 2026 DHPLab Consulting";
/// The lucide license (ISC), shown on demand.
const LUCIDE_LICENSE: &str = include_str!("../../assets/LICENSE-lucide.txt");
/// The third-party notices shipped with the program (ARCHITECTURE §17.2).
const NOTICES_FILE: &str = "THIRD-PARTY-NOTICES.txt";

/// Where the notices may be, for the program in `exe_dir`: next to it (Windows installer, zip);
/// on Linux also the doc folder next to `bin` (`usr/bin/..` → `usr/share/doc/sockworker`), which
/// covers the deb (`/usr/...`) and the AppImage (its `AppDir/usr/...`).
fn notices_candidates(exe_dir: &Path) -> Vec<PathBuf> {
    let mut v = vec![exe_dir.join(NOTICES_FILE)];
    if cfg!(target_os = "linux") {
        v.push(exe_dir.join("../share/doc/sockworker").join(NOTICES_FILE));
    }
    v
}

/// The notices file, looked up once (not every frame).
fn notices_path() -> Option<&'static Path> {
    static PATH: OnceLock<Option<PathBuf>> = OnceLock::new();
    PATH.get_or_init(|| {
        let exe = std::env::current_exe().ok()?;
        notices_candidates(exe.parent()?)
            .into_iter()
            .find(|p| p.is_file())
    })
    .as_deref()
}

/// Opens a file with the OS's default program: Windows explorer.exe, Linux xdg-open.
fn open_file(path: &Path) -> io::Result<()> {
    let program = if cfg!(windows) {
        "explorer.exe"
    } else {
        "xdg-open"
    };
    let mut child = Command::new(program).arg(path).spawn()?;
    // Waited for on a helper thread so a finished xdg-open does not stay a zombie.
    std::thread::Builder::new()
        .name("open-file-reaper".into())
        .spawn(move || {
            let _ = child.wait();
        })?;
    Ok(())
}

/// A row of the facts grid: the name in the normal color, the value strong (ARCHITECTURE §12.12).
fn name_cell(ui: &mut egui::Ui, key: &str) {
    ui.label(i18n::t(key));
}

/// About window. `open` is the window's open flag; the close button of the title bar clears it.
pub fn show(ctx: &egui::Context, open: &mut bool) {
    if !*open {
        return;
    }
    egui::Window::new(i18n::t("about.title"))
        .open(open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(420.0)
        .show(ctx, |ui| {
            ui.set_max_width(420.0);
            ui.heading(i18n::t("common.app_name"));
            ui.label(i18n::tf(
                "about.version",
                &[("version", env!("CARGO_PKG_VERSION"))],
            ));
            ui.add_space(4.0);
            ui.label(i18n::t("about.description"));
            ui.add_space(8.0);
            // One grid, so every value starts on the same line.
            egui::Grid::new("about-grid")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    name_cell(ui, "about.license");
                    ui.label(RichText::new(LICENSE).strong());
                    ui.end_row();
                    name_cell(ui, "about.copyright");
                    ui.label(RichText::new(COPYRIGHT).strong());
                    ui.end_row();
                    name_cell(ui, "about.data_folder");
                    ui.add(
                        egui::Label::new(
                            RichText::new(settings::data_dir().display().to_string()).strong(),
                        )
                        .wrap()
                        .selectable(true),
                    );
                    ui.end_row();
                    name_cell(ui, "about.icons");
                    ui.label(RichText::new("lucide").strong());
                    ui.end_row();
                    name_cell(ui, "about.third_party");
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(NOTICES_FILE).strong());
                        let path = notices_path();
                        let resp = ui
                            .add_enabled(
                                path.is_some(),
                                egui::Button::new(i18n::t("about.open_file")),
                            )
                            .on_disabled_hover_text(i18n::t("about.third_party_missing"));
                        if resp.clicked()
                            && let Some(p) = path
                            && let Err(e) = open_file(p)
                        {
                            diaglog::error(&format!("open {}: {e}", p.display()));
                        }
                    });
                    ui.end_row();
                });
            ui.add_space(4.0);
            let open_label = icon_label(
                ui,
                Icon::FolderOpen,
                ICON_INLINE,
                i18n::t("about.open_data_folder"),
            );
            if ui.button(open_label).clicked() {
                let dir = settings::data_dir();
                if let Err(e) = std::fs::create_dir_all(&dir).and_then(|()| open_folder(&dir)) {
                    diaglog::error(&format!("open data folder {}: {e}", dir.display()));
                }
            }
            ui.add_space(8.0);
            egui::CollapsingHeader::new(i18n::t("about.lucide_notice"))
                .id_salt("about-lucide")
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(180.0)
                        .show(ui, |ui| {
                            ui.label(RichText::new(LUCIDE_LICENSE).monospace().small());
                        });
                });
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn license_text_is_the_isc_notice() {
        assert!(LUCIDE_LICENSE.contains("ISC License"), "{LUCIDE_LICENSE}");
        assert!(LUCIDE_LICENSE.contains("Lucide Icons and Contributors"));
    }

    #[test]
    fn facts_follow_design() {
        assert_eq!(LICENSE, "MIT OR Apache-2.0");
        assert_eq!(COPYRIGHT, "Copyright (c) 2026 DHPLab Consulting");
        assert!(!env!("CARGO_PKG_VERSION").is_empty());
    }

    /// The notices next to the program first; the deb's doc folder only on Linux.
    #[test]
    fn notices_are_looked_up_next_to_the_program() {
        let dir = Path::new("prog");
        let c = notices_candidates(dir);
        assert_eq!(c[0], dir.join("THIRD-PARTY-NOTICES.txt"));
        assert_eq!(c.len(), if cfg!(target_os = "linux") { 2 } else { 1 });
    }

    #[test]
    fn window_draws_and_closed_window_does_not() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let mut open = true;
        let out = crate::infra::run_frame(&ctx, |ui| show(ui.ctx(), &mut open));
        assert!(!out.shapes.is_empty(), "the window paints something");
        assert!(open);
        let mut closed = false;
        let out = crate::infra::run_frame(&ctx, |ui| show(ui.ctx(), &mut closed));
        assert!(out.shapes.is_empty());
        assert!(!closed);
    }

    /// With the theme: every value of the facts grid starts on the same line.
    #[test]
    fn values_start_on_one_line() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        crate::infra::theme::apply(&ctx, crate::infra::settings::ThemeSetting::Light);
        let mut open = true;
        let mut out = crate::infra::run_frame(&ctx, |ui| show(ui.ctx(), &mut open));
        for _ in 0..2 {
            out = crate::infra::run_frame(&ctx, |ui| show(ui.ctx(), &mut open));
        }
        let left_of = |what: &str| {
            out.shapes
                .iter()
                .find_map(|c| match &c.shape {
                    egui::Shape::Text(t) if t.galley.text() == what => Some(t.pos.x),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{what} not drawn"))
        };
        let x = left_of(LICENSE);
        for v in [COPYRIGHT, "lucide", NOTICES_FILE] {
            assert!((left_of(v) - x).abs() < 0.5, "{v}");
        }
    }
}
