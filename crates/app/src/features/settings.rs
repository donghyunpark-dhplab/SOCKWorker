//! Settings window (ARCHITECTURE §12.11): language, theme, log cap. The app applies a change at
//! once and saves `SETTINGS_SAVE_DEBOUNCE_MS` later.

use eframe::egui::{self, RichText};
use sock_core::limits::{LOG_CAP_MB_MAX, LOG_CAP_MB_MIN};

use super::Action;
use crate::consts::ICON_INLINE;
use crate::infra::i18n::{self, Lang, t};
use crate::infra::icons::{Icon, icon_label};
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

pub fn show(
    ctx: &egui::Context,
    open: &mut bool,
    settings: &mut Settings,
    actions: &mut Vec<Action>,
) -> SettingsChange {
    let mut change = SettingsChange::default();
    if !*open {
        return change;
    }
    let before = settings.clone();
    egui::Window::new(t("settings.title"))
        .id(egui::Id::unique("sockworker_settings"))
        .open(open)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(360.0)
        .show(ctx, |ui| {
            egui::Grid::new("sockworker_settings_grid")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    ui.label(t("settings.lang"));
                    egui::ComboBox::from_id_salt("sockworker_settings_lang")
                        .selected_text(t(lang_key(settings.lang)))
                        .show_ui(ui, |ui| {
                            for v in [LangSetting::System, LangSetting::Ko, LangSetting::En] {
                                ui.selectable_value(&mut settings.lang, v, t(lang_key(v)));
                            }
                        });
                    ui.end_row();

                    ui.label(t("settings.theme"));
                    egui::ComboBox::from_id_salt("sockworker_settings_theme")
                        .selected_text(t(theme_key(settings.theme)))
                        .show_ui(ui, |ui| {
                            for v in [
                                ThemeSetting::System,
                                ThemeSetting::Dark,
                                ThemeSetting::Light,
                            ] {
                                ui.selectable_value(&mut settings.theme, v, t(theme_key(v)));
                            }
                        });
                    ui.end_row();

                    ui.label(t("settings.log_cap"));
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::DragValue::new(&mut settings.log_cap_mb)
                                .range(LOG_CAP_MB_MIN..=LOG_CAP_MB_MAX),
                        );
                        ui.label(t("settings.mb"));
                    });
                    ui.end_row();
                });
            ui.label(RichText::new(t("settings.log_cap_hint")).weak().small());
            ui.add_space(8.0);
            let label = icon_label(ui, Icon::FolderOpen, ICON_INLINE, t("settings.data_folder"));
            if ui.button(label).clicked() {
                actions.push(Action::OpenDataFolder);
            }
        });
    change.lang = settings.lang != before.lang;
    change.theme = settings.theme != before.theme;
    change.log_cap = settings.log_cap_mb != before.log_cap_mb;
    change
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infra::run_frame;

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
