#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod consts;
mod features;
mod i18n;
mod infra;
mod model;

use std::sync::Arc;

use eframe::egui;

use crate::consts::{WINDOW_MIN_H, WINDOW_MIN_W};
use crate::features::settings::lang_of;
use crate::infra::settings;
use crate::infra::{app_icon, diaglog, fonts, i18n as text, theme};

const APP_ID: &str = "com.dhplab.sockworker";

fn main() -> eframe::Result {
    // Order: data folder → diagnostic log → panic hook → settings → language → window.
    let data_dir = settings::data_dir();
    diaglog::init(&data_dir.join("logs"));
    // Before any socket: a desktop launch on Linux starts with too few descriptors for
    // MAX_CLIENTS_MAX connections.
    match sock_core::raise_open_file_limit() {
        Ok(Some((soft, hard))) => {
            diaglog::info(&format!("open file limit raised to {soft} (hard {hard})"))
        }
        Ok(None) => {}
        Err(e) => diaglog::warn(&format!("open file limit not raised: {e}")),
    }
    diaglog::install_panic_hook();
    diaglog::info(&format!(
        "start: SockWorker {}, data folder {}",
        env!("CARGO_PKG_VERSION"),
        data_dir.display()
    ));

    let settings = settings::load();
    text::set_lang(lang_of(settings.lang));

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("SockWorker")
        .with_app_id(APP_ID)
        .with_inner_size([settings.window_w, settings.window_h])
        .with_min_inner_size([WINDOW_MIN_W, WINDOW_MIN_H]);
    if let Some(icon) = app_icon::window_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    let theme_setting = settings.theme;
    let result = eframe::run_native(
        "SockWorker",
        options,
        Box::new(move |cc| {
            diaglog::info(&display_facts(cc));
            fonts::install(&cc.egui_ctx);
            theme::apply(&cc.egui_ctx, theme_setting);
            Ok(Box::new(app::App::new(settings, &cc.egui_ctx)))
        }),
    );
    if let Err(e) = &result {
        diaglog::error(&format!("window loop ended with an error: {e}"));
    }
    result
}

/// What the window runs on, for the diagnostic log. Facts only: the backend winit picked is not
/// reachable without another dependency, so on Unix the variables it decides by are logged
/// instead. The GL shader version comes from a safe egui_glow helper.
fn display_facts(cc: &eframe::CreationContext<'_>) -> String {
    let gl = match &cc.gl {
        Some(gl) => format!(
            "gl: shader version {:?}",
            eframe::egui_glow::ShaderVersion::get(gl)
        ),
        None => "gl: none".to_owned(),
    };
    if cfg!(windows) {
        return gl;
    }
    let var = |name: &str| std::env::var_os(name);
    let set = |name: &str| if var(name).is_some() { "set" } else { "unset" };
    let session = var("XDG_SESSION_TYPE").map_or_else(
        || "(unset)".to_owned(),
        |v| v.to_string_lossy().into_owned(),
    );
    format!(
        "session: XDG_SESSION_TYPE={session}, WAYLAND_DISPLAY {}, DISPLAY {}; {gl}",
        set("WAYLAND_DISPLAY"),
        set("DISPLAY")
    )
}
