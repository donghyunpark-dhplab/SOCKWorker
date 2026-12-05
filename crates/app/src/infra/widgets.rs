//! Shared widgets (ARCHITECTURE §12.12), used by every screen so that a choice, a button, a form
//! row and a notice look the same everywhere.
//!
//! - [`segmented`], [`segmented_grid`]: "pick one" as cells framed together; the chosen cell has
//!   the accent, a chosen "danger" cell is orange instead.
//! - [`primary_button`] (accent fill, one per window), [`icon_only_button`] (no background until
//!   hovered). The secondary button is egui's own `ui.button`.
//! - [`FormGrid`]: a label column and an input column of fixed widths, so input fields start on
//!   one line whatever the label; an optional term tooltip on the label and a unit after the
//!   input (the new-session window uses it).
//! - [`notice_band`]: a warning or information band with room for one button.
//! - [`log_selected_bg`], [`state_color`]: the selected log row background and the state dot
//!   colors.
//!
//! Colors come from `theme` ([`theme::palette`]), so they follow the dark or light visuals of the
//! `Ui` even where `theme::apply` was not called (tests).

use std::hash::Hash;

use eframe::egui::{
    self, Align, Color32, CornerRadius, InnerResponse, Layout, Rect, Response, RichText, Sense,
    Stroke, StrokeKind, TextStyle, TextWrapMode, Ui, Visuals, WidgetInfo, WidgetText, vec2,
};

use super::icons::{Icon, icon_text};
use super::theme::{self, CORNER_RADIUS, STATE_GRAY, STATE_GREEN, STATE_RED, STATE_YELLOW};
use crate::consts::ICON_INLINE;

// ---------------------------------------------------------------------------------------------
// Segment control
// ---------------------------------------------------------------------------------------------

/// One choice of a segment control. Build it with [`Choice::new`] and the setters.
#[derive(Clone, Copy, Debug)]
pub struct Choice<'a, T> {
    pub value: T,
    pub text: &'a str,
    /// An icon before the text (drawn from the lucide font, `ICON_INLINE`).
    pub icon: Option<Icon>,
    /// Shown on hover, also while the choice is disabled (say why).
    pub tooltip: Option<&'a str>,
    /// A risky choice (e.g. certificate check "off"): when chosen it is drawn with an orange
    /// border and orange text instead of the accent (ARCHITECTURE §12.12).
    pub danger: bool,
    pub enabled: bool,
}

impl<'a, T> Choice<'a, T> {
    pub fn new(value: T, text: &'a str) -> Self {
        Choice {
            value,
            text,
            icon: None,
            tooltip: None,
            danger: false,
            enabled: true,
        }
    }

    #[allow(dead_code)] // Not used by any screen yet; only the tests use it.
    pub fn icon(mut self, icon: Icon) -> Self {
        self.icon = Some(icon);
        self
    }

    pub fn tooltip(mut self, tooltip: &'a str) -> Self {
        self.tooltip = Some(tooltip);
        self
    }

    pub fn danger(mut self) -> Self {
        self.danger = true;
        self
    }

    #[allow(dead_code)] // Not used by any screen yet; only the tests use it.
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}

/// What a segment control drew.
pub struct Segments {
    /// The whole control. `changed()` is true in the frame the user picked another value.
    pub response: Response,
    /// One rectangle per choice, in the order given (all the same size).
    pub cells: Vec<Rect>,
}

/// "Pick one" in one row of equal-width cells (ARCHITECTURE §12.12), for texts, toggles and
/// choices. Every cell is as wide as the widest text. Clicking an enabled
/// cell sets `current` to its value.
pub fn segmented<T: PartialEq + Copy>(
    ui: &mut Ui,
    id_salt: impl Hash + std::fmt::Debug,
    current: &mut T,
    choices: &[Choice<'_, T>],
) -> Segments {
    segmented_grid(ui, id_salt, current, choices, choices.len(), None)
}

/// [`segmented`] in rows of `columns` cells (e.g. the session kinds, 4 × 2, ARCHITECTURE §12.3).
/// `cell_width`: a fixed cell width (e.g. to fill a window's width); None = the widest choice.
/// A cell is never narrower than its widest choice.
pub fn segmented_grid<T: PartialEq + Copy>(
    ui: &mut Ui,
    id_salt: impl Hash + std::fmt::Debug,
    current: &mut T,
    choices: &[Choice<'_, T>],
    columns: usize,
    cell_width: Option<f32>,
) -> Segments {
    let base = ui.make_persistent_id(id_salt);
    let n = choices.len();
    if n == 0 {
        let (_, response) = ui.allocate_exact_size(vec2(0.0, 0.0), Sense::hover());
        return Segments {
            response,
            cells: Vec::new(),
        };
    }
    let cols = columns.clamp(1, n);
    let rows = n.div_ceil(cols);
    let pad = ui.spacing().button_padding;
    let icon_gap = ui.spacing().icon_spacing;

    let galleys: Vec<_> = choices
        .iter()
        .map(|c| {
            let text = WidgetText::from(c.text).into_galley(
                ui,
                Some(TextWrapMode::Extend),
                f32::INFINITY,
                TextStyle::Button,
            );
            let icon = c.icon.map(|i| {
                WidgetText::from(icon_text(i, ICON_INLINE)).into_galley(
                    ui,
                    Some(TextWrapMode::Extend),
                    f32::INFINITY,
                    TextStyle::Button,
                )
            });
            (icon, text)
        })
        .collect();
    let widest = galleys
        .iter()
        .map(|(icon, text)| icon.as_ref().map_or(0.0, |g| g.size().x + icon_gap) + text.size().x)
        .fold(0.0, f32::max)
        + 2.0 * pad.x;
    let cell_w = cell_width.unwrap_or(0.0).max(widest).ceil();
    let tallest = galleys
        .iter()
        .map(|(i, t)| t.size().y.max(i.as_ref().map_or(0.0, |g| g.size().y)))
        .fold(0.0, f32::max);
    let cell_h = ui.spacing().interact_size.y.max(tallest + 2.0 * pad.y);

    let (outer, mut response) = ui.allocate_exact_size(
        vec2(cell_w * cols as f32, cell_h * rows as f32),
        Sense::hover(),
    );
    let visuals = ui.visuals().clone();
    let pal = theme::palette(&visuals);
    let border = border_color(&visuals);
    let r = CORNER_RADIUS;
    let mut cells = Vec::with_capacity(n);
    let mut danger_cell = None;

    for (i, (choice, (icon, text))) in choices.iter().zip(galleys).enumerate() {
        let (row, col) = (i / cols, i % cols);
        let rect = Rect::from_min_size(
            outer.min + vec2(cell_w * col as f32, cell_h * row as f32),
            vec2(cell_w, cell_h),
        );
        cells.push(rect);
        let sense = if choice.enabled {
            Sense::click()
        } else {
            Sense::hover()
        };
        let mut resp = ui.interact(rect, base.with(i), sense);
        let selected = *current == choice.value;
        if choice.enabled && resp.clicked() && !selected {
            *current = choice.value;
            response.mark_changed();
        }
        // The value may have just changed: paint what is chosen now.
        let selected = *current == choice.value;
        let hovered = choice.enabled && resp.hovered();

        let fill = match (selected, choice.danger) {
            (true, false) if hovered => Some(pal.accent_hover),
            (true, false) => Some(pal.accent_fill),
            (false, _) if hovered => Some(visuals.widgets.hovered.weak_bg_fill),
            _ => None,
        };
        let last_row = row + 1 == rows;
        let corners = CornerRadius {
            nw: if row == 0 && col == 0 { r } else { 0 },
            ne: if row == 0 && (col + 1 == cols) { r } else { 0 },
            sw: if last_row && col == 0 { r } else { 0 },
            se: if last_row && col + 1 == cols { r } else { 0 },
        };
        if let Some(fill) = fill {
            ui.painter().rect_filled(rect, corners, fill);
        }
        let color = if !choice.enabled {
            visuals.weak_text_color()
        } else if selected && choice.danger {
            pal.warn_text
        } else if selected {
            pal.accent_text
        } else {
            visuals.widgets.inactive.text_color()
        };
        let w = icon.as_ref().map_or(0.0, |g| g.size().x + icon_gap) + text.size().x;
        let mut x = rect.center().x - w / 2.0;
        if let Some(g) = icon {
            let pos = egui::pos2(x, rect.center().y - g.size().y / 2.0);
            x += g.size().x + icon_gap;
            ui.painter().galley(pos, g, color);
        }
        let pos = egui::pos2(x, rect.center().y - text.size().y / 2.0);
        ui.painter().galley(pos, text, color);
        if selected && choice.danger {
            danger_cell = Some((rect, corners));
        }

        if let Some(tip) = choice.tooltip {
            resp = resp.on_hover_text(tip);
        }
        let (enabled, label) = (choice.enabled, choice.text);
        resp.widget_info(|| {
            WidgetInfo::selected(egui::Role::RadioButton, enabled, selected, label)
        });
    }

    // Lines between the cells, then the frame around them all.
    let stroke = Stroke::new(1.0, border);
    let painter = ui.painter();
    for col in 1..cols {
        let x = outer.min.x + cell_w * col as f32;
        painter.vline(x, outer.y_range(), stroke);
    }
    for row in 1..rows {
        let y = outer.min.y + cell_h * row as f32;
        painter.hline(outer.x_range(), y, stroke);
    }
    painter.rect_stroke(outer, CornerRadius::same(r), stroke, StrokeKind::Inside);
    if let Some((rect, corners)) = danger_cell {
        painter.rect_stroke(
            rect,
            corners,
            Stroke::new(1.0, pal.warn_text),
            StrokeKind::Inside,
        );
    }
    Segments { response, cells }
}

/// The line color of framed groups (segments): the input border in the light theme, the
/// separator color in the dark one.
fn border_color(visuals: &Visuals) -> Color32 {
    if visuals.dark_mode {
        visuals.widgets.noninteractive.bg_stroke.color
    } else {
        theme::INPUT_BORDER_LIGHT
    }
}

// ---------------------------------------------------------------------------------------------
// Buttons
// ---------------------------------------------------------------------------------------------

/// The primary button of a window (ARCHITECTURE §12.12): accent fill, accent text and border; the
/// accent hover fill under the mouse. One per window (e.g. "Open" of the new-session window).
/// `text` may be an `icons::icon_label` job.
pub fn primary_button(ui: &mut Ui, enabled: bool, text: impl Into<WidgetText>) -> Response {
    let pal = theme::palette(ui.visuals());
    let text = text.into();
    ui.scope(|ui| {
        let w = &mut ui.visuals_mut().widgets;
        for (v, fill) in [
            (&mut w.inactive, pal.accent_fill),
            (&mut w.hovered, pal.accent_hover),
            (&mut w.active, pal.accent_hover),
        ] {
            v.weak_bg_fill = fill;
            v.bg_fill = fill;
            v.bg_stroke = Stroke::new(1.0, pal.accent_text);
            v.fg_stroke.color = pal.accent_text;
        }
        ui.add_enabled(enabled, egui::Button::new(text))
    })
    .inner
}

/// A button that shows only an icon (ARCHITECTURE §12.12): no background or border at rest, the
/// hover background under the mouse. The tooltip is also its accessible label (in place of the
/// icon's glyph), so it is required.
pub fn icon_only_button(ui: &mut Ui, icon: Icon, size: f32, tooltip: &str) -> Response {
    let side = size + 2.0 * ui.spacing().button_padding.y;
    let button = egui::Button::new(icon_text(icon, size))
        .frame_when_inactive(false)
        .min_size(vec2(side, side));
    let response = ui.add(button).on_hover_text(tooltip);
    let enabled = response.enabled();
    response.widget_info(|| WidgetInfo::labeled(egui::Role::Button, enabled, tooltip));
    response
}

// ---------------------------------------------------------------------------------------------
// Form grid
// ---------------------------------------------------------------------------------------------

/// The width of `text` in one line of `style`.
pub fn text_width(ui: &Ui, text: &str, style: TextStyle) -> f32 {
    WidgetText::from(text)
        .into_galley(ui, Some(TextWrapMode::Extend), f32::INFINITY, style)
        .size()
        .x
}

/// A label that explains a term on hover (ARCHITECTURE §12.3: NODELAY, SNI, ALPN, ...). With a
/// tooltip, a dotted line under the text says there is one. Normal text color (a label).
pub fn term_label(ui: &mut Ui, text: &str, tooltip: Option<&str>) -> Response {
    let label = egui::Label::new(text).truncate().sense(Sense::hover());
    let resp = ui.add(label);
    match tooltip {
        Some(tip) => {
            let y = resp.rect.bottom() - 1.0;
            let color = ui.visuals().weak_text_color();
            ui.painter().extend(egui::Shape::dotted_line(
                &[
                    egui::pos2(resp.rect.left(), y),
                    egui::pos2(resp.rect.right(), y),
                ],
                color,
                3.0,
                0.6,
            ));
            resp.on_hover_text(tip)
        }
        None => resp,
    }
}

/// Rows of a label column and an input column, both of fixed width (ARCHITECTURE §12.3): every
/// input starts on the same vertical line whatever its label. Choose `label_width` with
/// [`FormGrid::label_width_for`] over every label the form can show (all kinds of one language),
/// so changing what the form shows does not move the line.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FormGrid {
    pub label_width: f32,
    pub input_width: f32,
}

/// One row of a [`FormGrid`].
pub struct FormRow<R> {
    /// What `add_input` returned.
    pub inner: R,
    pub label: Response,
    /// The input column of the row (fixed width; the unit is inside it, at the right of the input).
    pub input: Rect,
}

impl FormGrid {
    pub fn new(label_width: f32, input_width: f32) -> Self {
        FormGrid {
            label_width,
            input_width,
        }
    }

    /// The widest of `labels` in the body text style, plus a little room.
    pub fn label_width_for(ui: &Ui, labels: &[&str]) -> f32 {
        let widest = labels
            .iter()
            .map(|l| text_width(ui, l, TextStyle::Body))
            .fold(0.0, f32::max);
        (widest + ui.spacing().item_spacing.x).ceil()
    }

    /// Where the input column starts, from the left of the grid.
    pub fn input_offset(&self, ui: &Ui) -> f32 {
        self.label_width + ui.spacing().item_spacing.x
    }

    /// A row: the label (with its term tooltip, if any) in the label column, then `add_input`
    /// in the input column. With a `unit` (e.g. "ms"), the unit is put right after the input
    /// and `add_input` gets the width left for the input: give the field
    /// `desired_width(ui.available_width())` (or use [`text_input`]).
    pub fn row<R>(
        &self,
        ui: &mut Ui,
        label: &str,
        term_tip: Option<&str>,
        unit: Option<&str>,
        add_input: impl FnOnce(&mut Ui) -> R,
    ) -> FormRow<R> {
        let h = ui.spacing().interact_size.y;
        let unit_w = unit.map_or(0.0, |u| {
            text_width(ui, u, TextStyle::Body) + ui.spacing().item_spacing.x
        });
        let label_w = self.label_width;
        let input_w = self.input_width;
        ui.horizontal(|ui| {
            let label = ui
                .allocate_ui_with_layout(
                    vec2(label_w, h),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.set_min_size(vec2(label_w, h));
                        term_label(ui, label, term_tip)
                    },
                )
                .inner;
            let cell = ui.allocate_ui_with_layout(
                vec2(input_w, h),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.set_min_size(vec2(input_w, h));
                    let inner = ui
                        .allocate_ui_with_layout(
                            vec2((input_w - unit_w).max(0.0), h),
                            Layout::left_to_right(Align::Center),
                            add_input,
                        )
                        .inner;
                    if let Some(u) = unit {
                        ui.label(u);
                    }
                    inner
                },
            );
            FormRow {
                inner: cell.inner,
                label,
                input: cell.response.rect,
            }
        })
        .inner
    }

    /// Something under the input column of the row above (a field error, a hint, a check box),
    /// on the inputs' starting line. `add_space` adds no item spacing after itself, so the space
    /// is the whole offset.
    pub fn below<R>(&self, ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
        let offset = self.input_offset(ui);
        let input_w = self.input_width;
        ui.horizontal(|ui| {
            ui.add_space(offset);
            ui.vertical(|ui| {
                ui.set_max_width(input_w);
                add(ui)
            })
            .inner
        })
        .inner
    }

    /// A field error under the input column: small, error color, wrapped to the column.
    #[allow(dead_code)] // Not used by any screen yet; only the tests use it.
    pub fn error(&self, ui: &mut Ui, text: &str) -> Response {
        let color = ui.visuals().error_fg_color;
        self.below(ui, |ui| {
            ui.add(egui::Label::new(RichText::new(text).small().color(color)).wrap())
        })
    }

    /// A hint under the input column: small and weak, wrapped to the column.
    #[allow(dead_code)] // Not used by any screen yet; only the tests use it.
    pub fn hint(&self, ui: &mut Ui, text: &str) -> Response {
        self.below(ui, |ui| {
            ui.add(egui::Label::new(RichText::new(text).small().weak()).wrap())
        })
    }
}

/// A one-line text field as wide as the room left, with the error border when `error`
/// (the red border of a wrong field, ARCHITECTURE §12.3).
pub fn text_input(ui: &mut Ui, value: &mut String, hint: &str, error: bool) -> Response {
    let mut edit = egui::TextEdit::singleline(value)
        .hint_text(hint)
        .desired_width(ui.available_width());
    if error {
        let stroke = Stroke::new(1.0, ui.visuals().error_fg_color);
        let frame = egui::Frame::new()
            .fill(ui.visuals().text_edit_bg_color())
            .stroke(stroke)
            .corner_radius(CORNER_RADIUS)
            .inner_margin(ui.spacing().button_padding);
        edit = edit.frame(frame);
    }
    ui.add(edit)
}

// ---------------------------------------------------------------------------------------------
// Notice band
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeKind {
    /// Orange: something blocks or may surprise (e.g. "needs administrator rights").
    Warning,
    /// Blue: good to know.
    #[allow(dead_code)] // Not used by any screen yet; only the tests use it.
    Info,
}

/// A band as wide as the room: a tinted background, a thin border and an icon in the notice
/// color, the text (wrapped), then `add_contents` under the text, for one button (e.g. the
/// primary "Restart as administrator") and a weak line. Pass `|_| ()` for none.
pub fn notice_band<R>(
    ui: &mut Ui,
    kind: NoticeKind,
    text: &str,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> InnerResponse<R> {
    let pal = theme::palette(ui.visuals());
    let (fill, color, icon) = match kind {
        NoticeKind::Warning => (pal.warn_fill, pal.warn_text, Icon::TriangleAlert),
        NoticeKind::Info => (pal.info_fill, pal.accent_text, Icon::Info),
    };
    egui::Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, color))
        .corner_radius(CORNER_RADIUS)
        .inner_margin(egui::Margin::symmetric(8, 6))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_top(|ui| {
                ui.label(icon_text(icon, ICON_INLINE).color(color));
                ui.vertical(|ui| {
                    ui.add(egui::Label::new(text).wrap());
                    add_contents(ui)
                })
                .inner
            })
            .inner
        })
}

// ---------------------------------------------------------------------------------------------
// Colors
// ---------------------------------------------------------------------------------------------

/// Background of the selected log row (ARCHITECTURE §12.5): a light blue, only behind the row; the
/// row's text colors stay as they are.
pub fn log_selected_bg(visuals: &Visuals) -> Color32 {
    theme::palette(visuals).log_selected
}

/// The four state colors (ARCHITECTURE §12.12), the same in both themes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateColor {
    /// Open, listening.
    Green,
    /// Connecting, opening.
    Yellow,
    /// Failed, error.
    Red,
    /// Closed, finished.
    Gray,
}

/// The color of a state dot.
pub fn state_color(state: StateColor) -> Color32 {
    match state {
        StateColor::Green => STATE_GREEN,
        StateColor::Yellow => STATE_YELLOW,
        StateColor::Red => STATE_RED,
        StateColor::Gray => STATE_GRAY,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infra::settings::ThemeSetting;

    fn ctx(theme: ThemeSetting) -> egui::Context {
        let ctx = egui::Context::default();
        crate::infra::fonts::install(&ctx);
        theme::apply(&ctx, theme);
        ctx
    }

    fn input(events: Vec<egui::Event>) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(800.0, 600.0))),
            events,
            ..Default::default()
        }
    }

    fn run(ctx: &egui::Context, events: Vec<egui::Event>, mut f: impl FnMut(&mut Ui)) {
        let mut out = ctx.run_ui(input(events), |ui| {
            egui::CentralPanel::default().show(ui, |ui| f(ui));
        });
        out.textures_delta.clear();
    }

    fn click_at(p: egui::Pos2, pressed: bool) -> Vec<egui::Event> {
        vec![
            egui::Event::PointerMoved(p),
            egui::Event::PointerButton {
                pos: p,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            },
        ]
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Pick {
        A,
        B,
        C,
    }

    fn choices() -> [Choice<'static, Pick>; 3] {
        [
            Choice::new(Pick::A, "Text"),
            Choice::new(Pick::B, "A much longer choice").icon(Icon::Server),
            Choice::new(Pick::C, "Off").danger().tooltip("not checked"),
        ]
    }

    /// One frame of a segment control: its cells and whether it changed.
    fn seg_frame(
        ctx: &egui::Context,
        events: Vec<egui::Event>,
        current: &mut Pick,
        list: &[Choice<'_, Pick>],
    ) -> (Vec<Rect>, bool) {
        let mut got = (Vec::new(), false);
        run(ctx, events, |ui| {
            let s = segmented(ui, "pick", current, list);
            got = (s.cells, s.response.changed());
        });
        got
    }

    #[test]
    fn segments_have_equal_cells_and_a_click_picks() {
        let ctx = ctx(ThemeSetting::Light);
        let list = choices();
        let mut current = Pick::A;
        let mut changes = 0;
        let (cells, _) = seg_frame(&ctx, Vec::new(), &mut current, &list);
        assert_eq!(cells.len(), 3);
        for c in &cells {
            assert!((c.width() - cells[0].width()).abs() < 0.01, "{cells:?}");
            assert!((c.top() - cells[0].top()).abs() < 0.01, "one row");
        }
        assert!(cells[0].max.x <= cells[1].min.x + 0.01);
        let c = cells[2].center();
        for _ in 0..2 {
            for pressed in [true, false] {
                let (_, changed) = seg_frame(&ctx, click_at(c, pressed), &mut current, &list);
                changes += usize::from(changed);
            }
            // Clicking the chosen cell again changes nothing.
            assert_eq!(current, Pick::C);
            assert_eq!(changes, 1);
        }
    }

    #[test]
    fn a_disabled_choice_cannot_be_picked() {
        let ctx = ctx(ThemeSetting::Dark);
        let mut current = Pick::A;
        let list = [
            Choice::new(Pick::A, "A"),
            Choice::new(Pick::B, "B").enabled(false).tooltip("why"),
        ];
        let (cells, _) = seg_frame(&ctx, Vec::new(), &mut current, &list);
        let c = cells[1].center();
        for pressed in [true, false] {
            let (_, changed) = seg_frame(&ctx, click_at(c, pressed), &mut current, &list);
            assert!(!changed);
        }
        assert_eq!(current, Pick::A);
    }

    #[test]
    fn a_segment_grid_has_rows_of_equal_cells() {
        let ctx = ctx(ThemeSetting::Light);
        let mut current = 0u8;
        let names = ["a", "bb", "ccc", "dddd", "e", "f", "g", "packet capture"];
        let list: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, n)| Choice::new(i as u8, n))
            .collect();
        let mut cells = Vec::new();
        run(&ctx, Vec::new(), |ui| {
            cells = segmented_grid(ui, "grid", &mut current, &list, 4, Some(120.0)).cells;
        });
        assert_eq!(cells.len(), 8);
        for c in &cells {
            assert!((c.width() - 120.0).abs() < 0.01 || c.width() > 120.0);
            assert!((c.width() - cells[0].width()).abs() < 0.01);
        }
        assert!((cells[4].left() - cells[0].left()).abs() < 0.01, "column 1");
        assert!(cells[4].top() >= cells[0].bottom() - 0.01, "second row");
        assert!((cells[3].top() - cells[0].top()).abs() < 0.01);
    }

    #[test]
    fn buttons_draw_and_icon_only_has_its_size() {
        for theme in [ThemeSetting::Dark, ThemeSetting::Light] {
            let ctx = ctx(theme);
            let mut sizes = Vec::new();
            run(&ctx, Vec::new(), |ui| {
                sizes.push(primary_button(ui, true, "Open").rect.size());
                sizes.push(primary_button(ui, false, "Open").rect.size());
                sizes.push(icon_only_button(ui, Icon::X, 13.0, "Close").rect.size());
            });
            assert!(sizes[0].x > 20.0 && sizes[0].y > 10.0, "{sizes:?}");
            assert_eq!(sizes[0], sizes[1]);
            assert!(sizes[2].x >= 13.0 && sizes[2].y >= 13.0, "{sizes:?}");
        }
    }

    #[test]
    fn a_primary_button_clicks() {
        let ctx = ctx(ThemeSetting::Light);
        let frame = |events| {
            let mut got = (Rect::NOTHING, false);
            run(&ctx, events, |ui| {
                let r = primary_button(ui, true, "Open");
                got = (r.rect, r.clicked());
            });
            got
        };
        let (rect, _) = frame(Vec::new());
        let c = rect.center();
        let clicks = [frame(click_at(c, true)), frame(click_at(c, false))]
            .iter()
            .filter(|(_, clicked)| *clicked)
            .count();
        assert_eq!(clicks, 1);
    }

    /// The inputs of every row start on one line, whatever the label, and a unit stays inside the
    /// input column (ARCHITECTURE §12.3).
    #[test]
    fn form_inputs_start_on_one_line() {
        let ctx = ctx(ThemeSetting::Light);
        let mut rows = Vec::new();
        let mut fields = Vec::new();
        let mut values = [String::from("5000"), String::new(), String::from("x")];
        run(&ctx, Vec::new(), |ui| {
            let labels = ["Host", "A rather long label", "Connect timeout"];
            let lw = FormGrid::label_width_for(ui, &labels);
            assert!(lw >= text_width(ui, labels[1], TextStyle::Body));
            let grid = FormGrid::new(lw, 220.0);
            let [a, b, c] = &mut values;
            let r = grid.row(ui, labels[0], None, None, |ui| text_input(ui, a, "", false));
            fields.push(r.inner.rect);
            rows.push(r.input);
            let r = grid.row(ui, labels[1], Some("A term."), None, |ui| {
                text_input(ui, b, "empty = auto", false)
            });
            fields.push(r.inner.rect);
            rows.push(r.input);
            let r = grid.row(ui, labels[2], None, Some("ms"), |ui| {
                text_input(ui, c, "", true)
            });
            fields.push(r.inner.rect);
            rows.push(r.input);
            grid.error(ui, "Enter a whole number from 1 to 60000.");
            grid.hint(ui, "A hint.");
        });
        for r in &rows {
            assert!((r.left() - rows[0].left()).abs() < 0.5, "{rows:?}");
            assert!((r.width() - 220.0).abs() < 0.5, "{r:?}");
        }
        for f in &fields {
            assert!((f.left() - rows[0].left()).abs() < 0.5, "{fields:?}");
        }
        assert!(
            fields[2].right() < rows[2].right() - 10.0,
            "room for the unit"
        );
        assert!((fields[0].right() - rows[0].right()).abs() < 1.0);
    }

    /// What goes under the input column (`below`, `error`, `hint`) starts on the inputs' line,
    /// not one item spacing left of it, and stays inside the column.
    #[test]
    fn below_error_and_hint_start_on_the_input_line() {
        let ctx = ctx(ThemeSetting::Light);
        let mut input = Rect::NOTHING;
        let mut under = Vec::new();
        let mut value = String::from("5000");
        let mut checked = false;
        run(&ctx, Vec::new(), |ui| {
            let grid = FormGrid::new(FormGrid::label_width_for(ui, &["Port"]), 220.0);
            input = grid
                .row(ui, "Port", None, None, |ui| {
                    text_input(ui, &mut value, "", true)
                })
                .input;
            under.push(grid.below(ui, |ui| ui.checkbox(&mut checked, "Check")).rect);
            under.push(grid.error(ui, "Enter a whole number from 1 to 65535.").rect);
            under.push(grid.hint(ui, "A hint.").rect);
        });
        assert!(input.width() > 0.0, "{input:?}");
        for r in &under {
            assert!((r.left() - input.left()).abs() < 0.5, "{r:?} vs {input:?}");
            assert!(r.right() <= input.right() + 0.5, "{r:?} vs {input:?}");
        }
    }

    /// The tooltip of an icon-only button is its accessible name, not the icon's glyph.
    #[test]
    fn an_icon_only_button_is_named_by_its_tooltip() {
        let ctx = ctx(ThemeSetting::Light);
        ctx.enable_accesskit();
        let mut out = ctx.run_ui(input(Vec::new()), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                icon_only_button(ui, Icon::X, 13.0, "Close session");
            });
        });
        out.textures_delta.clear();
        let update = out
            .platform_output
            .accesskit_update
            .as_ref()
            .expect("accesskit on");
        let buttons: Vec<_> = update
            .nodes
            .iter()
            .filter(|(_, n)| n.role() == egui::Role::Button)
            .map(|(_, n)| n.label().map(str::to_owned))
            .collect();
        assert_eq!(buttons, vec![Some("Close session".to_owned())]);
    }

    #[test]
    fn a_notice_band_fills_the_width_and_holds_a_button() {
        for theme in [ThemeSetting::Dark, ThemeSetting::Light] {
            let ctx = ctx(theme);
            for kind in [NoticeKind::Warning, NoticeKind::Info] {
                let mut band = Rect::NOTHING;
                let mut width = 0.0;
                let mut ran = false;
                run(&ctx, Vec::new(), |ui| {
                    width = ui.available_width();
                    band = notice_band(ui, kind, "Needs administrator rights.", |ui| {
                        ran = true;
                        primary_button(ui, true, "Restart as administrator");
                    })
                    .response
                    .rect;
                });
                assert!(ran);
                assert!((band.width() - width).abs() < 1.0, "{band:?} vs {width}");
            }
        }
    }

    #[test]
    fn colors_follow_the_design() {
        let dark = Visuals::dark();
        let light = Visuals::light();
        assert_eq!(log_selected_bg(&light), Color32::from_rgb(0xEF, 0xF6, 0xFF));
        assert_eq!(log_selected_bg(&dark), Color32::from_rgb(0x17, 0x25, 0x54));
        let all = [
            StateColor::Green,
            StateColor::Yellow,
            StateColor::Red,
            StateColor::Gray,
        ]
        .map(state_color);
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
        let g = state_color(StateColor::Green);
        assert!(g.g() > g.r() && g.g() > g.b(), "green: {g:?}");
    }
}
