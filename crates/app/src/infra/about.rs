//! About window (ARCHITECTURE §12.11): name, version, description, license, copyright, data
//! folder, icons, third-party notices, lucide notice.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use eframe::egui::{self, RichText};
use worker_ui::dialog::Dialog;
use worker_ui::fold::Fold;
use worker_ui::icons::{ICON_SMALL, icon_label};
use worker_ui::widgets::FactsGrid;

use super::icons::Icon;
use super::{diaglog, i18n, open_folder, settings};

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

/// Width of the about window's content.
const ABOUT_W: f32 = 420.0;

/// The company logo for a light background (horizontal, 640 px wide). Neither its colours nor its
/// proportions are changed (BRAND).
const COMPANY_LOGO_PNG: &[u8] = include_bytes!("../../assets/brand/dhplab-logo-horizontal-640.png");
/// The company logo for a dark background (the brand folder's on-dark file, reduced to 640 px the
/// same way as the light one).
const COMPANY_LOGO_ON_DARK_PNG: &[u8] =
    include_bytes!("../../assets/brand/dhplab-logo-horizontal-on-dark-640.png");
/// Shown width of the logo (BRAND: at least 140).
const LOGO_W: f32 = 180.0;

/// The logo file for the theme: the dark theme gets the on-dark file (BRAND). Only the given files
/// are picked, nothing is recoloured.
fn company_logo_png(dark_mode: bool) -> &'static [u8] {
    if dark_mode {
        COMPANY_LOGO_ON_DARK_PNG
    } else {
        COMPANY_LOGO_PNG
    }
}

/// The logo texture for the theme, loaded once per context.
fn company_logo(ctx: &egui::Context, dark_mode: bool) -> egui::TextureHandle {
    let id = egui::Id::unique(("sockworker_company_logo", dark_mode));
    if let Some(t) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(id)) {
        return t;
    }
    let png = eframe::icon_data::from_png_bytes(company_logo_png(dark_mode))
        .expect("the embedded logo PNG is valid");
    let image = egui::ColorImage::from_rgba_unmultiplied(
        [png.width as usize, png.height as usize],
        &png.rgba,
    );
    let name = if dark_mode {
        "company_logo_on_dark"
    } else {
        "company_logo"
    };
    let t = ctx.load_texture(name, image, egui::TextureOptions::LINEAR);
    ctx.data_mut(|d| d.insert_temp(id, t.clone()));
    t
}

/// The names of the facts grid, for the width of its name column.
const FACT_NAMES: [&str; 5] = [
    "about.license",
    "about.copyright",
    "about.data_folder",
    "about.icons",
    "about.third_party",
];

/// About window (`worker_ui::dialog::Dialog` without a bottom row). `open` is the window's open
/// flag; the close button of the title bar and Escape clear it. The dialog keeps its place while
/// it is open and forgets it when it closes, so the app calls this every frame, open or not.
/// The title names the app, so the body does not repeat the name: the version, the
/// description, then the facts in one read-only grid (`worker_ui::widgets::FactsGrid`, every value
/// on one line; the data folder broken only after folder separators, ARCHITECTURE §12.12).
pub fn show(ctx: &egui::Context, open: &mut bool) {
    Dialog::new("sockworker_about", i18n::t("about.title"), ABOUT_W).show_plain(
        ctx,
        open,
        i18n::t("common.close"),
        |ui| {
            ui.label(i18n::tf(
                "about.version",
                &[("version", env!("CARGO_PKG_VERSION"))],
            ));
            ui.add_space(4.0);
            ui.label(i18n::t("about.description"));
            // The company logo for the theme, under the description and above the facts (as
            // RouteWorker). Clear space: at least a quarter of the mark's height (BRAND).
            ui.add_space(8.0);
            let logo = company_logo(ui.ctx(), ui.ctx().theme() == egui::Theme::Dark);
            let [lw, lh] = logo.size();
            ui.vertical_centered(|ui| {
                ui.add(egui::Image::new((
                    logo.id(),
                    egui::vec2(LOGO_W, LOGO_W * lh as f32 / lw as f32),
                )));
            });
            ui.add_space(8.0);
            let names: Vec<&str> = FACT_NAMES.iter().map(|k| i18n::t(k)).collect();
            let name_w = FactsGrid::name_width_for(ui, &names);
            let value_w = (ABOUT_W - name_w - ui.spacing().item_spacing.x).floor();
            let grid = FactsGrid::new(name_w, value_w);
            grid.text_row(ui, i18n::t("about.license"), LICENSE);
            grid.text_row(ui, i18n::t("about.copyright"), COPYRIGHT);
            let folder = settings::data_dir().display().to_string();
            grid.path_row(ui, i18n::t("about.data_folder"), &folder);
            grid.text_row(ui, i18n::t("about.icons"), "lucide");
            grid.row(ui, i18n::t("about.third_party"), |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(NOTICES_FILE).strong());
                    let path = notices_path();
                    let resp = ui
                        .add_enabled(
                            path.is_some(),
                            egui::Button::new(worker_ui::widgets::button_text(
                                ui,
                                i18n::t("about.open_file"),
                            )),
                        )
                        .on_disabled_hover_text(i18n::t("about.third_party_missing"));
                    if resp.clicked()
                        && let Some(p) = path
                        && let Err(e) = open_file(p)
                    {
                        diaglog::error(&format!("open {}: {e}", p.display()));
                    }
                });
            });
            ui.add_space(4.0);
            let open_label = icon_label(
                ui,
                Icon::FolderOpen,
                ICON_SMALL,
                i18n::t("about.open_data_folder"),
            );
            if ui.button(open_label).clicked() {
                let dir = settings::data_dir();
                if let Err(e) = std::fs::create_dir_all(&dir).and_then(|()| open_folder(&dir)) {
                    diaglog::error(&format!("open data folder {}: {e}", dir.display()));
                }
            }
            ui.add_space(8.0);
            Fold::new(i18n::t("about.lucide_notice"))
                .id_salt("about-lucide")
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(180.0)
                        .show(ui, |ui| {
                            ui.label(RichText::new(LUCIDE_LICENSE).monospace().small());
                        });
                });
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The company logo follows the theme: the on-dark file in the dark theme (BRAND); both are
    /// valid 640 px wide PNGs.
    #[test]
    fn the_company_logo_follows_the_theme() {
        assert_eq!(company_logo_png(false), COMPANY_LOGO_PNG);
        assert_eq!(company_logo_png(true), COMPANY_LOGO_ON_DARK_PNG);
        assert_ne!(COMPANY_LOGO_PNG, COMPANY_LOGO_ON_DARK_PNG);
        for png in [COMPANY_LOGO_PNG, COMPANY_LOGO_ON_DARK_PNG] {
            let image = eframe::icon_data::from_png_bytes(png).unwrap();
            assert_eq!(image.width, 640);
        }
        let ctx = egui::Context::default();
        let light = company_logo(&ctx, false);
        let dark = company_logo(&ctx, true);
        assert_ne!(light.id(), dark.id());
        assert_eq!(company_logo(&ctx, true).id(), dark.id(), "loaded once");
    }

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
        let out = worker_ui::test_support::run_frame(&ctx, |ui| show(ui.ctx(), &mut open));
        assert!(!out.shapes.is_empty(), "the window paints something");
        assert!(open);
        let mut closed = false;
        let out = worker_ui::test_support::run_frame(&ctx, |ui| show(ui.ctx(), &mut closed));
        assert!(out.shapes.is_empty());
        assert!(!closed);
    }

    /// Escape closes the window, as the close button of its title bar does.
    #[test]
    fn escape_closes_the_window() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let mut open = true;
        for _ in 0..3 {
            worker_ui::test_support::run_frame(&ctx, |ui| show(ui.ctx(), &mut open));
        }
        assert!(open, "open until closed");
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
        let _ = ctx.run_ui(input, |ui| show(ui.ctx(), &mut open));
        assert!(!open, "Escape closes it");
    }

    /// With the theme: every value of the facts grid starts on the same line.
    #[test]
    fn values_start_on_one_line() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        crate::infra::theme::apply(&ctx, crate::infra::settings::ThemeSetting::Light);
        let mut open = true;
        let mut out = worker_ui::test_support::run_frame(&ctx, |ui| show(ui.ctx(), &mut open));
        for _ in 0..2 {
            out = worker_ui::test_support::run_frame(&ctx, |ui| show(ui.ctx(), &mut open));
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

    /// The title names the app and the body does not say it again; nothing in the window is larger
    /// than the title (ARCHITECTURE §12.11).
    #[test]
    fn the_body_does_not_repeat_the_title() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        crate::infra::theme::apply(&ctx, crate::infra::settings::ThemeSetting::Light);
        let mut open = true;
        let mut out = worker_ui::test_support::run_frame(&ctx, |ui| show(ui.ctx(), &mut open));
        for _ in 0..2 {
            out = worker_ui::test_support::run_frame(&ctx, |ui| show(ui.ctx(), &mut open));
        }
        let texts: Vec<(String, f32)> = out
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => {
                    let size = t
                        .galley
                        .job
                        .sections
                        .iter()
                        .map(|s| s.format.font_id.size)
                        .fold(0.0, f32::max);
                    Some((t.galley.text().to_owned(), size))
                }
                _ => None,
            })
            .collect();
        let value = |table: &[(&'static str, &'static str)], key: &str| {
            table
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| *v)
                .unwrap()
        };
        let (ko, en) = (crate::i18n::common::KO, crate::i18n::common::EN);
        let titles = [value(ko, "about.title"), value(en, "about.title")];
        let names = [value(ko, "common.app_name"), value(en, "common.app_name")];
        let title = texts
            .iter()
            .find(|(t, _)| titles.contains(&t.as_str()))
            .expect("the title");
        assert_eq!(title.1, worker_ui::theme::TEXT_HEADING);
        for (text, size) in &texts {
            assert!(!names.contains(&text.as_str()), "the name again: {texts:?}");
            assert!(*size <= worker_ui::theme::TEXT_HEADING, "{text:?}: {size}");
        }
    }
}
