//! Screen state, pure code without egui types (ARCHITECTURE §11.2).

mod composer;
mod log_view;
mod rows;
mod session;

pub use composer::{ComposeError, ComposeTarget, Composer, SendMode};
pub use log_view::{ConnFilter, DirFilter, LogView, ViewMode};
pub use rows::format_ms;
pub use session::{ConnModel, ConnNumbers, Model, NoticeLevel, SessionModel};
