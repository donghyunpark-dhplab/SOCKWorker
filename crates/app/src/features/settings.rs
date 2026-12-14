//! Settings window (ARCHITECTURE §12.11): language, theme, log cap. The app applies a change at
//! once and saves `SETTINGS_SAVE_DEBOUNCE_MS` later.

use eframe::egui::{self, Rect, vec2};
use sock_core::limits::{LOG_CAP_MB_MAX, LOG_CAP_MB_MIN};
use worker_ui::dialog::Dialog;
use worker_ui::icons::{ICON_SMALL, icon_label};
use worker_ui::widgets::FormGrid;

use super::Action;
use crate::infra::i18n::{self, Lang, t};
use crate::infra::icons::Icon;
use crate::infra::settings::{LangSetting, Settings, ThemeSetting};

/// What the window changed this frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SettingsChange {
    pub lang: bool,
    pub theme: bool,
    pub log_cap: bool,
}

impl SettingsChange {
    pub fn any(self) -> bool {
        self.lang || self.theme || self.log_cap
    }
}

/// The screen language of a setting (System follows the OS).
pub fn lang_of(setting: LangSetting) -> Lang {
    match setting {
        LangSetting::System => i18n::os_lang(),
        LangSetting::Ko => Lang::Ko,
        LangSetting::En => Lang::En,
    }
}

fn lang_key(v: LangSetting) -> &'static str {
    match v {
        LangSetting::System => "settings.lang_system",
        LangSetting::Ko => "settings.lang_ko",
        LangSetting::En => "settings.lang_en",
    }
}

fn theme_key(v: ThemeSetting) -> &'static str {
    match v {
        ThemeSetting::System => "settings.theme_system",
        ThemeSetting::Dark => "settings.theme_dark",
        ThemeSetting::Light => "settings.theme_light",
    }
}

/// Width of the settings window, whatever the language (it does not follow the content): the
/// narrowest card, `worker_ui::card::MIN_CONTENT_WIDTH` of content with the card's padding and ring.
pub const SETTINGS_W: f32 = 422.0;

/// Where the settings window and its content ended up, in screen coordinates. Only the tests
/// read it.
#[derive(Clone, Copy, Debug, Default)]
#[cfg_attr(not(test), allow(dead_code))]
struct SettingsLayout {
    /// The whole window; None when it is closed.
    window: Option<Rect>,
    /// What the body drew.
    content: Option<Rect>,
}

/// The settings window (`worker_ui::dialog::Dialog` without a bottom row: a change applies at
/// once). The close button of the title bar and Escape close it.
pub fn show(
    ctx: &egui::Context,
    open: &mut bool,
    settings: &mut Settings,
    actions: &mut Vec<Action>,
) -> SettingsChange {
    show_in(ctx, open, settings, actions).0
}

fn show_in(
    ctx: &egui::Context,
    open: &mut bool,
    settings: &mut Settings,
    actions: &mut Vec<Action>,
) -> (SettingsChange, SettingsLayout) {
    let mut change = SettingsChange::default();
    let mut layout = SettingsLayout::default();
    if !*open {
        return (change, layout);
    }
    let before = settings.clone();
    let shown = settings_dialog(ctx).show_plain(ctx, open, t("common.close"), |ui| {
        body(ui, settings, actions);
        ui.min_rect()
    });
    if let Some(shown) = shown {
        layout.window = Some(shown.window);
        layout.content = Some(shown.inner);
    }
    change.lang = settings.lang != before.lang;
    change.theme = settings.theme != before.theme;
    change.log_cap = settings.log_cap_mb != before.log_cap_mb;
    (change, layout)
}

/// The frame of the settings window: `SETTINGS_W` wide, its content as wide as the window's frame
/// leaves; as tall as its content; the same margin at the left and the right.
fn settings_dialog(ctx: &egui::Context) -> Dialog<'static> {
    let frame = worker_ui::card::card_frame(ctx);
    let content_w =
        (SETTINGS_W - frame.total_margin().sum().x).max(worker_ui::card::MIN_CONTENT_WIDTH);
    Dialog::new("sockworker_settings", t("settings.title"), content_w)
}

/// The settings as a form: the inputs fill their column and end on one line with the "MB" unit
/// slot, so the content reaches the right margin.
fn body(ui: &mut egui::Ui, settings: &mut Settings, actions: &mut Vec<Action>) {
    let labels = [
        t("settings.lang"),
        t("settings.theme"),
        t("settings.log_cap"),
    ];
    let mb = t("settings.mb");
    let label_w = FormGrid::label_width_for(ui, &labels);
    let unit_w = FormGrid::unit_width_for(ui, &[mb]);
    let gap = ui.spacing().item_spacing.x;
    let input_w = ui.available_width() - label_w - unit_w - 2.0 * gap;
    let grid = FormGrid::new(label_w, input_w).unit_column(unit_w);

    grid.row(ui, labels[0], None, None, |ui| {
        egui::ComboBox::from_id_salt("sockworker_settings_lang")
            .width(ui.available_width())
            .selected_text(t(lang_key(settings.lang)))
            .show_ui(ui, |ui| {
                worker_ui::widgets::menu_items(ui);
                for v in [LangSetting::System, LangSetting::Ko, LangSetting::En] {
                    ui.selectable_value(&mut settings.lang, v, t(lang_key(v)));
                }
            });
    });
    grid.row(ui, labels[1], None, None, |ui| {
        egui::ComboBox::from_id_salt("sockworker_settings_theme")
            .width(ui.available_width())
            .selected_text(t(theme_key(settings.theme)))
            .show_ui(ui, |ui| {
                worker_ui::widgets::menu_items(ui);
                for v in [
                    ThemeSetting::System,
                    ThemeSetting::Dark,
                    ThemeSetting::Light,
                ] {
                    ui.selectable_value(&mut settings.theme, v, t(theme_key(v)));
                }
            });
    });
    grid.row(ui, labels[2], None, Some(mb), |ui| {
        let size = vec2(ui.available_width(), ui.spacing().interact_size.y);
        ui.add_sized(
            size,
            egui::DragValue::new(&mut settings.log_cap_mb).range(LOG_CAP_MB_MIN..=LOG_CAP_MB_MAX),
        );
    });
    grid.hint(ui, t("settings.log_cap_hint"));
    ui.add_space(8.0);
    let label = icon_label(ui, Icon::FolderOpen, ICON_SMALL, t("settings.data_folder"));
    if ui.button(label).clicked() {
        actions.push(Action::OpenDataFolder);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use worker_ui::test_support::run_frame;

    #[test]
    fn fixed_languages_map_directly() {
        assert_eq!(lang_of(LangSetting::Ko), Lang::Ko);
        assert_eq!(lang_of(LangSetting::En), Lang::En);
        assert_eq!(lang_of(LangSetting::System), i18n::os_lang());
    }

    #[test]
    fn keys_are_distinct() {
        let langs = [LangSetting::System, LangSetting::Ko, LangSetting::En].map(lang_key);
        let themes = [
            ThemeSetting::System,
            ThemeSetting::Dark,
            ThemeSetting::Light,
        ]
        .map(theme_key);
        for list in [langs, themes] {
            for (i, a) in list.iter().enumerate() {
                assert!(!list[i + 1..].contains(a));
            }
        }
    }

    /// SPC-2: the margin from the window's left edge to its content equals the one from the
    /// content's right end to the window's right edge, in Korean and in English; the window is
    /// `SETTINGS_W` wide in both (WIN-2).
    #[test]
    fn the_settings_window_has_equal_side_margins() {
        let _lang = i18n::set_lang_test_lock();
        for lang in [Lang::Ko, Lang::En] {
            i18n::set_lang(lang);
            let ctx = egui::Context::default();
            crate::infra::fonts::install(&ctx);
            crate::infra::theme::apply(&ctx, ThemeSetting::Light);
            let mut s = Settings::default();
            let mut open = true;
            let mut actions = Vec::new();
            let mut layout = SettingsLayout::default();
            // Enough passes for the window to measure itself, settle and fade in.
            for _ in 0..12 {
                let input = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(1100.0, 720.0))),
                    ..Default::default()
                };
                let mut out = ctx.run_ui(input, |ui| {
                    layout = show_in(ui.ctx(), &mut open, &mut s, &mut actions).1;
                });
                out.textures_delta.clear();
            }
            let window = layout.window.expect("open");
            let content = layout.content.expect("drawn");
            let left = content.left() - window.left();
            let right = window.right() - content.right();
            assert!(left > 0.0, "{lang:?}: {left}");
            assert!(
                (left - right).abs() < 0.5,
                "{lang:?}: left {left} vs right {right} ({content:?} in {window:?})"
            );
            assert!(
                (window.width() - SETTINGS_W).abs() < 1.0,
                "{lang:?}: {window:?}"
            );
        }
    }

    #[test]
    fn the_window_draws_and_reports_no_change_untouched() {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        let mut s = Settings::default();
        let mut open = true;
        let mut actions = Vec::new();
        let mut change = SettingsChange {
            lang: true,
            theme: true,
            log_cap: true,
        };
        for _ in 0..2 {
            run_frame(&ctx, |ui| {
                change = show(ui.ctx(), &mut open, &mut s, &mut actions)
            });
        }
        assert!(!change.any());
        assert!(open);
        assert!(actions.is_empty());
        let mut closed = false;
        run_frame(&ctx, |ui| {
            change = show(ui.ctx(), &mut closed, &mut s, &mut actions)
        });
        assert_eq!(change, SettingsChange::default());
    }
}
